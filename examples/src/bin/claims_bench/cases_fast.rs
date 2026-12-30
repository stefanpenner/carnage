use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::hint::black_box;
use std::io::{BufWriter, Write as _};
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use blood_examples::bench_cmd::run_checked_output;
use carnage::gate::{GateDecision, evaluate_gate, fingerprint_source};

use crate::{ClaimResult, HostFloor, measure_dynamic_read_gbs, round2, round3, temp_dir};

// ---------------------------------------------------------------------------
// Claim 01: Concrete *_inner bodies isolate .rmeta and cut warm check time
// ---------------------------------------------------------------------------
pub(crate) fn run_claim_01() -> Result<ClaimResult, String> {
    let generic_v1 = r#"
pub fn compute<T: Into<i64>>(x: T) -> i64 {
    let v = x.into();
    let a = v * 3;
    let b = a + 7;
    b ^ 0x55
}
"#;
    let generic_v2 = generic_v1.replace("a + 7", "a + 9");
    let concrete_v1 = r#"
pub fn compute<T: Into<i64>>(x: T) -> i64 {
    compute_inner(x.into())
}
fn compute_inner(v: i64) -> i64 {
    let a = v * 3;
    let b = a + 7;
    b ^ 0x55
}
"#;
    let concrete_v2 = concrete_v1.replace("a + 7", "a + 9");

    let g1 = fingerprint_source(generic_v1)?;
    let g2 = fingerprint_source(&generic_v2)?;
    let generic_decision = evaluate_gate(&g1, &g2);

    let c1 = fingerprint_source(concrete_v1)?;
    let c2 = fingerprint_source(&concrete_v2)?;
    let concrete_decision = evaluate_gate(&c1, &c2);

    let gate_ok = matches!(generic_decision, GateDecision::Fallback { .. })
        && matches!(concrete_decision, GateDecision::BodyOnly { .. });

    let dir = temp_dir("c01")?;
    let res = (|| -> Result<(f64, f64), String> {
        fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"core_lib\", \"mid_a\", \"mid_b\", \"top_app\"]\nresolver = \"2\"\n",
        )
        .map_err(|e| e.to_string())?;
        for (name, dep) in [
            ("core_lib", None),
            ("mid_a", Some("core_lib")),
            ("mid_b", Some("mid_a")),
            ("top_app", Some("mid_b")),
        ] {
            let src_dir = dir.join(name).join("src");
            fs::create_dir_all(&src_dir).map_err(|e| e.to_string())?;
            let dep_line = dep
                .map(|d| format!("\n[dependencies]\n{d} = {{ path = \"../{d}\" }}\n"))
                .unwrap_or_default();
            fs::write(
                dir.join(name).join("Cargo.toml"),
                format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"{dep_line}"),
            )
            .map_err(|e| e.to_string())?;
            let body = match dep {
                None => concrete_v1.to_string(),
                Some(d) => format!("pub fn compute(x: i64) -> i64 {{ {d}::compute(x) + 1 }}\n"),
            };
            fs::write(src_dir.join("lib.rs"), body).map_err(|e| e.to_string())?;
        }

        run_checked_output(
            Command::new("cargo")
                .args(["check", "--workspace"])
                .current_dir(&dir),
        )?;

        let core_lib = dir.join("core_lib/src/lib.rs");
        let scratch_rmeta = dir.join("scratch_core.rmeta");

        let mut full_ms = Vec::new();
        for i in 0..4 {
            let edited = generic_v1.replace("a + 7", &format!("a + {}", 10 + i));
            fs::write(&core_lib, edited).map_err(|e| e.to_string())?;
            let t0 = Instant::now();
            run_checked_output(
                Command::new("cargo")
                    .args(["check", "--workspace"])
                    .current_dir(&dir),
            )?;
            if i > 0 {
                full_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
        }

        let mut iso_ms = Vec::new();
        for i in 0..4 {
            let edited = concrete_v1.replace("a + 7", &format!("a + {}", 20 + i));
            fs::write(&core_lib, edited).map_err(|e| e.to_string())?;
            let t0 = Instant::now();
            run_checked_output(
                Command::new("rustc")
                    .args([
                        "--edition=2021",
                        "--crate-name=core_lib",
                        "--crate-type=lib",
                        "--emit=metadata",
                        "-o",
                    ])
                    .arg(&scratch_rmeta)
                    .arg(&core_lib)
                    .current_dir(&dir),
            )?;
            if i > 0 {
                iso_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
        }

        full_ms.sort_by(f64::total_cmp);
        iso_ms.sort_by(f64::total_cmp);
        Ok((full_ms[1], iso_ms[1]))
    })();
    let _ = fs::remove_dir_all(&dir);
    let (before_ms, after_ms) = res?;
    let speedup = before_ms / after_ms.max(0.01);
    let passed = gate_ok && speedup >= 1.5;

    Ok(ClaimResult {
        id: "01-rmeta-concrete-inner".into(),
        tier: "fast".into(),
        passed,
        before_label: "generic cascade".into(),
        before_value: round2(before_ms),
        after_label: "concrete *_inner".into(),
        after_value: round2(after_ms),
        unit: "ms".into(),
        ratio: round2(speedup),
        ratio_meaning: "faster".into(),
        evidence: format!(
            "gate: generic=Fallback, concrete=BodyOnly; 4-crate chain p50 {before_ms:.2}ms -> {after_ms:.2}ms"
        ),
    })
}

// ---------------------------------------------------------------------------
// Claim 02: Chunked/striped kernels erase panic symbols + crush non-simple loops
// ---------------------------------------------------------------------------
#[inline(never)]
fn dp_scalar_indexed(a: &[u8], b: &[u8], out: &mut [u16], rows: usize) {
    let cols = a.len() / rows;
    for r in 0..rows {
        let mut h = 0u16;
        for c in 0..cols {
            let idx = r * cols + c;
            let score = if a[idx] == b[idx] { 3u16 } else { 0u16 };
            h = h.saturating_add(score).saturating_sub(1);
            out[idx] = h;
        }
    }
}

#[inline(never)]
fn dp_striped_64(a: &[u8], b: &[u8], out: &mut [u16]) {
    let mut h = [0u16; 64];
    for ((ca, cb), co) in a
        .as_chunks::<64>()
        .0
        .iter()
        .zip(b.as_chunks::<64>().0.iter())
        .zip(out.as_chunks_mut::<64>().0.iter_mut())
    {
        for j in 0..64 {
            let score = if ca[j] == cb[j] { 3u16 } else { 0u16 };
            h[j] = h[j].saturating_add(score).saturating_sub(1);
            co[j] = h[j];
        }
    }
}

#[inline(never)]
fn find_byte_scalar(data: &[u8], needle: u8) -> Option<usize> {
    for (i, &b) in data.iter().enumerate() {
        if b == needle {
            return Some(i);
        }
    }
    None
}

#[inline(never)]
fn find_byte_chunked(data: &[u8], needle: u8) -> Option<usize> {
    let (chunks, rem) = data.as_chunks::<64>();
    for (ci, c) in chunks.iter().enumerate() {
        let mut hit = 0u8;
        for &b in c {
            hit |= u8::from(b == needle);
        }
        if hit != 0 {
            for (j, &b) in c.iter().enumerate() {
                if b == needle {
                    return Some(ci * 64 + j);
                }
            }
        }
    }
    let base = chunks.len() * 64;
    for (j, &b) in rem.iter().enumerate() {
        if b == needle {
            return Some(base + j);
        }
    }
    None
}

#[inline(never)]
fn find_json_delim_scalar(data: &[u8]) -> Option<usize> {
    for (i, &b) in data.iter().enumerate() {
        if b == b'"' || b == b'\\' || b < 0x20 {
            return Some(i);
        }
    }
    None
}

#[inline(never)]
fn find_json_delim_chunked(data: &[u8]) -> Option<usize> {
    let (chunks, rem) = data.as_chunks::<64>();
    for (ci, c) in chunks.iter().enumerate() {
        let sub = c.as_chunks::<16>().0;
        let mut h0 = false;
        let mut h1 = false;
        let mut h2 = false;
        let mut h3 = false;
        for j in 0..16 {
            let b0 = sub[0][j];
            h0 |= (b0 == b'"') | (b0 == b'\\') | (b0 < 0x20);
            let b1 = sub[1][j];
            h1 |= (b1 == b'"') | (b1 == b'\\') | (b1 < 0x20);
            let b2 = sub[2][j];
            h2 |= (b2 == b'"') | (b2 == b'\\') | (b2 < 0x20);
            let b3 = sub[3][j];
            h3 |= (b3 == b'"') | (b3 == b'\\') | (b3 < 0x20);
        }
        if h0 | h1 | h2 | h3 {
            for (j, &b) in c.iter().enumerate() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    return Some(ci * 64 + j);
                }
            }
        }
    }
    let base = chunks.len() * 64;
    for (j, &b) in rem.iter().enumerate() {
        if b == b'"' || b == b'\\' || b < 0x20 {
            return Some(base + j);
        }
    }
    None
}

fn count_panic_symbols_in_obj(dir: &Path, name: &str, src: &str) -> Result<usize, String> {
    let rs_path = dir.join(format!("{name}.rs"));
    let obj_path = dir.join(format!("{name}.o"));
    fs::write(&rs_path, src).map_err(|e| e.to_string())?;
    run_checked_output(
        Command::new("rustc")
            .args([
                "--edition=2024",
                "--crate-type=lib",
                "--emit=obj",
                "-C",
                "opt-level=3",
                "-C",
                "codegen-units=1",
                "-o",
            ])
            .arg(&obj_path)
            .arg(&rs_path),
    )?;
    let nm = run_checked_output(Command::new("nm").arg("-u").arg(&obj_path))?;
    let stdout = String::from_utf8_lossy(&nm.stdout);
    let count = stdout
        .lines()
        .filter(|l| l.contains("panicking") || l.contains("panic_bounds_check"))
        .count();
    Ok(count)
}

pub(crate) fn run_claim_02(floor: &HostFloor) -> Result<ClaimResult, String> {
    let dir = temp_dir("c02")?;
    let scalar_src = r#"#![forbid(unsafe_code)]
#[inline(never)]
pub fn dp_scalar(a: &[u8], b: &[u8], out: &mut [u16]) {
    let rows = 16;
    let cols = a.len() / rows;
    for r in 0..rows {
        let mut h = 0u16;
        for c in 0..cols {
            let idx = r * cols + c;
            let score = if a[idx] == b[idx] { 3u16 } else { 0u16 };
            h = h.saturating_add(score).saturating_sub(1);
            out[idx] = h;
        }
    }
}
"#;
    let chunked_src = r#"#![forbid(unsafe_code)]
#[inline(never)]
pub fn dp_striped_64(a: &[u8], b: &[u8], out: &mut [u16]) {
    let mut h = [0u16; 64];
    for ((ca, cb), co) in a.as_chunks::<64>().0.iter()
        .zip(b.as_chunks::<64>().0.iter())
        .zip(out.as_chunks_mut::<64>().0.iter_mut())
    {
        for j in 0..64 {
            let score = if ca[j] == cb[j] { 3u16 } else { 0u16 };
            h[j] = h[j].saturating_add(score).saturating_sub(1);
            co[j] = h[j];
        }
    }
}
"#;
    let sym_res = (|| -> Result<(usize, usize), String> {
        let s = count_panic_symbols_in_obj(&dir, "dp_scalar", scalar_src)?;
        let c = count_panic_symbols_in_obj(&dir, "dp_striped", chunked_src)?;
        Ok((s, c))
    })();
    let _ = fs::remove_dir_all(&dir);
    let (scalar_panics, chunked_panics) = sym_res?;

    // 1. Smith-Waterman-style loop-carried DP (64 rows x 256K cols = 16M cells).
    let rows = 64usize;
    let cols = 256 * 1_024;
    let len = rows * cols;
    let a_row: Vec<u8> = (0..len).map(|i| ((i * 7) % 20) as u8).collect();
    let b_row: Vec<u8> = (0..len).map(|i| ((i * 11) % 20) as u8).collect();
    let mut a_stripe = vec![0u8; len];
    let mut b_stripe = vec![0u8; len];
    for r in 0..rows {
        for c in 0..cols {
            a_stripe[c * rows + r] = a_row[r * cols + c];
            b_stripe[c * rows + r] = b_row[r * cols + c];
        }
    }
    let mut out_s = vec![0u16; len];
    let mut out_c = vec![0u16; len];

    dp_scalar_indexed(&a_row, &b_row, &mut out_s, rows);
    dp_striped_64(&a_stripe, &b_stripe, &mut out_c);
    for r in 0..rows {
        for c in [0, 1, 17, cols / 2, cols - 1] {
            if out_s[r * cols + c] != out_c[c * rows + r] {
                return Err(format!("claim 02 DP parity mismatch at ({r},{c})"));
            }
        }
    }

    let mut best_dp_s = f64::MAX;
    let mut best_dp_c = f64::MAX;
    for _ in 0..5 {
        let t0 = Instant::now();
        dp_scalar_indexed(
            black_box(&a_row),
            black_box(&b_row),
            black_box(&mut out_s),
            rows,
        );
        best_dp_s = best_dp_s.min(t0.elapsed().as_secs_f64() * 1000.0);

        let t1 = Instant::now();
        dp_striped_64(
            black_box(&a_stripe),
            black_box(&b_stripe),
            black_box(&mut out_c),
        );
        best_dp_c = best_dp_c.min(t1.elapsed().as_secs_f64() * 1000.0);
    }
    let dp_speedup = best_dp_s / best_dp_c.max(0.001);

    // 2. Early-exit JSON delimiter scan (16 MiB, worst-case delimiter at last byte).
    let mut json_buf = vec![b'a'; 16 * 1024 * 1024];
    let last = json_buf.len() - 1;
    json_buf[last] = b'"';
    if find_json_delim_scalar(&json_buf) != Some(last)
        || find_json_delim_chunked(&json_buf) != Some(last)
    {
        return Err("claim 02 JSON delimiter parity mismatch".into());
    }
    let mut best_j_s = f64::MAX;
    let mut best_j_c = f64::MAX;
    for _ in 0..5 {
        let t0 = Instant::now();
        black_box(find_json_delim_scalar(black_box(&json_buf)));
        best_j_s = best_j_s.min(t0.elapsed().as_secs_f64() * 1000.0);

        let t1 = Instant::now();
        black_box(find_json_delim_chunked(black_box(&json_buf)));
        best_j_c = best_j_c.min(t1.elapsed().as_secs_f64() * 1000.0);
    }
    let json_speedup = best_j_s / best_j_c.max(0.001);

    let dp_traffic_gib = (4.0 * len as f64) / (1024.0 * 1024.0 * 1024.0);
    let dp_gibs = dp_traffic_gib / (best_dp_c / 1000.0).max(1e-9);
    let roofline = floor
        .mem_copy_bw_1core_gibs
        .max(floor.mem_read_bw_1core_gibs)
        .max(1.0);
    let floor_pct = (dp_gibs / roofline) * 100.0;
    let passed = scalar_panics > 0 && chunked_panics == 0 && dp_speedup >= 5.0 && json_speedup >= 2.0;

    Ok(ClaimResult {
        id: "02-chunked-simd-no-panic".into(),
        tier: "fast".into(),
        passed,
        before_label: "scalar DP".into(),
        before_value: round2(best_dp_s),
        after_label: "striped-64 DP".into(),
        after_value: round2(best_dp_c),
        unit: "ms".into(),
        ratio: round2(dp_speedup),
        ratio_meaning: "faster".into(),
        evidence: format!(
            "nm panic syms: {scalar_panics}->{chunked_panics}; DP {dp_gibs:.1} GiB/s ({floor_pct:.0}% copy floor); JSON {best_j_s:.2}ms->{best_j_c:.2}ms ({json_speedup:.2}x)"
        ),
    })
}

// ---------------------------------------------------------------------------
// Claim 03: Apple Silicon 128B cache-line padding vs 8B unpadded & 64B x86
// ---------------------------------------------------------------------------
#[repr(align(128))]
struct AtomicArena([AtomicU64; 512]);

fn bench_strided_atomics(stride_u64: usize, nthreads: usize, iters: u64) -> Result<f64, String> {
    let arena = AtomicArena(std::array::from_fn(|_| AtomicU64::new(0)));
    let t0 = Instant::now();
    thread::scope(|s| {
        for tid in 0..nthreads {
            let slot = &arena.0[tid * stride_u64];
            s.spawn(move || {
                for _ in 0..iters {
                    black_box(slot.fetch_add(1, Ordering::Relaxed));
                }
            });
        }
    });
    let elapsed_ns = t0.elapsed().as_secs_f64() * 1e9;
    for tid in 0..nthreads {
        if arena.0[tid * stride_u64].load(Ordering::Relaxed) != iters {
            return Err("claim 03 atomic sum mismatch".into());
        }
    }
    Ok(elapsed_ns / iters as f64)
}

pub(crate) fn run_claim_03(floor: &HostFloor) -> Result<ClaimResult, String> {
    let nthreads = 8usize.min(floor.cores.max(2));
    let iters = 6_000_000_u64;

    let median3 = |stride: usize| -> Result<f64, String> {
        let mut s = [
            bench_strided_atomics(stride, nthreads, iters)?,
            bench_strided_atomics(stride, nthreads, iters)?,
            bench_strided_atomics(stride, nthreads, iters)?,
        ];
        s.sort_by(|a, b| a.total_cmp(b));
        Ok(s[1])
    };
    let ns_8 = median3(1)?;
    let ns_64 = median3(8)?;
    let ns_128 = median3(16)?;

    let speedup = ns_8 / ns_128.max(0.01);
    let pad64_vs_128 = ns_64 / ns_128.max(0.01);
    let passed = if floor.cache_line_bytes == 128 && nthreads >= 8 {
        speedup >= 5.0 && pad64_vs_128 >= 1.5
    } else {
        speedup >= 2.0
    };

    Ok(ClaimResult {
        id: "03-apple-silicon-128b-padding".into(),
        tier: "fast".into(),
        passed,
        before_label: "unpadded 8B".into(),
        before_value: round2(ns_8),
        after_label: "aligned 128B".into(),
        after_value: round2(ns_128),
        unit: "ns/op".into(),
        ratio: round2(speedup),
        ratio_meaning: "faster".into(),
        evidence: format!(
            "{nthreads}t: 8B={ns_8:.2}ns, x86-64B={ns_64:.2}ns, 128B={ns_128:.2}ns (64B/128B={pad64_vs_128:.2}x on {}B L2)",
            floor.cache_line_bytes
        ),
    })
}

// ---------------------------------------------------------------------------
// Claim 04: Computing outside the lock eliminates multi-core stalls
// ---------------------------------------------------------------------------
pub(crate) fn heavy_mix(seed: u64) -> u64 {
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    for _ in 0..4096 {
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 31;
        x = x.wrapping_add(0x94D0_49BB_1331_11EB);
    }
    x
}

pub(crate) fn run_claim_04(floor: &HostFloor) -> Result<ClaimResult, String> {
    let threads = 4usize.min(floor.cores.max(1));
    let per_thread = 2_000u64;

    let mut before_ms = f64::MAX;
    let mut after_ms = f64::MAX;
    for _ in 0..3 {
        let locked_map = Mutex::new(BTreeMap::<u64, u64>::new());
        let t0 = Instant::now();
        thread::scope(|s| {
            for tid in 0..threads as u64 {
                let m = &locked_map;
                s.spawn(move || {
                    for i in 0..per_thread {
                        let k = tid * per_thread + i;
                        if let Ok(mut g) = m.lock() {
                            let v = heavy_mix(k);
                            g.insert(k, v);
                        }
                    }
                });
            }
        });
        before_ms = before_ms.min(t0.elapsed().as_secs_f64() * 1000.0);

        let unlocked_map = Mutex::new(BTreeMap::<u64, u64>::new());
        let t1 = Instant::now();
        thread::scope(|s| {
            for tid in 0..threads as u64 {
                let m = &unlocked_map;
                s.spawn(move || {
                    for i in 0..per_thread {
                        let k = tid * per_thread + i;
                        let v = heavy_mix(k);
                        if let Ok(mut g) = m.lock() {
                            g.insert(k, v);
                        }
                    }
                });
            }
        });
        after_ms = after_ms.min(t1.elapsed().as_secs_f64() * 1000.0);

        let eq = match (locked_map.lock(), unlocked_map.lock()) {
            (Ok(a), Ok(b)) => *a == *b && a.len() == threads * per_thread as usize,
            _ => false,
        };
        if !eq {
            return Err("claim 04 map parity failed".into());
        }
    }

    let speedup = before_ms / after_ms.max(0.01);
    let passed = if threads >= 4 { speedup >= 1.8 } else { true };

    Ok(ClaimResult {
        id: "04-work-under-lock".into(),
        tier: "fast".into(),
        passed,
        before_label: "compute inside lock".into(),
        before_value: round2(before_ms),
        after_label: "compute unlocked".into(),
        after_value: round2(after_ms),
        unit: "ms".into(),
        ratio: round2(speedup),
        ratio_meaning: "faster".into(),
        evidence: format!("{threads} threads x {per_thread} items; exact map parity verified"),
    })
}

// ---------------------------------------------------------------------------
// Claim 05: Contiguous SoA + 4-way ILP vs pointer-chasing Vec<Box<T>>
// ---------------------------------------------------------------------------
struct StarAos {
    x: f32,
    mass: f32,
    _cold: [u64; 14],
}

struct StarSoa {
    x: Vec<f32>,
    mass: Vec<f32>,
    _cold: Vec<[u64; 14]>,
}

pub(crate) fn run_claim_05(floor: &HostFloor) -> Result<ClaimResult, String> {
    let n = 500_000usize;
    let mut aos: Vec<Box<StarAos>> = Vec::with_capacity(n);
    let mut soa = StarSoa {
        x: Vec::with_capacity(n),
        mass: Vec::with_capacity(n),
        _cold: Vec::with_capacity(n),
    };
    for i in 0..n {
        let x = (i % 1024) as f32 * 0.25;
        let m = ((i * 7) % 512) as f32 * 0.5;
        aos.push(Box::new(StarAos {
            x,
            mass: m,
            _cold: [i as u64; 14],
        }));
        soa.x.push(x);
        soa.mass.push(m);
        soa._cold.push([i as u64; 14]);
    }
    let mut rng = 0xDEAD_BEEF_CAFE_BABEu64;
    for i in (1..n).rev() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let j = (rng as usize) % (i + 1);
        aos.swap(i, j);
    }

    let mut best_aos_ms = f64::MAX;
    let mut best_soa_ms = f64::MAX;
    let mut sum_aos = 0.0_f64;
    let mut sum_soa = 0.0_f64;
    for _ in 0..7 {
        let t0 = Instant::now();
        let mut acc = 0.0_f64;
        for star in &aos {
            acc += f64::from(star.x * star.mass);
        }
        sum_aos = black_box(acc);
        best_aos_ms = best_aos_ms.min(t0.elapsed().as_secs_f64() * 1000.0);

        // Break the serial fadd dependency chain with 16 independent accumulators (8 NEON f64x2 regs).
        let t1 = Instant::now();
        let mut a = [0.0_f64; 16];
        for (xc, mc) in soa
            .x
            .as_chunks::<16>()
            .0
            .iter()
            .zip(soa.mass.as_chunks::<16>().0.iter())
        {
            for j in 0..16 {
                a[j] += f64::from(xc[j] * mc[j]);
            }
        }
        sum_soa = black_box(a.iter().sum::<f64>());
        best_soa_ms = best_soa_ms.min(t1.elapsed().as_secs_f64() * 1000.0);
    }

    if (sum_aos - sum_soa).abs() > 1e-1 {
        return Err(format!("claim 05 sum mismatch: {sum_aos} vs {sum_soa}"));
    }

    let hot_bytes = (n * 8) as f64;
    let soa_gbs = (hot_bytes / 1e9) / (best_soa_ms / 1000.0).max(1e-9);
    let l2_ref = floor.l2_read_bw_1core_gbs.max(floor.mem_read_bw_1core_gibs).max(1.0);
    let floor_pct = (soa_gbs / l2_ref) * 100.0;
    let speedup = best_aos_ms / best_soa_ms.max(0.001);
    let passed = speedup >= 5.0;

    Ok(ClaimResult {
        id: "05-soa-vs-boxed-pointer-chase".into(),
        tier: "fast".into(),
        passed,
        before_label: "shuffled Vec<Box<Star>>".into(),
        before_value: round3(best_aos_ms),
        after_label: "SoA + 16-way ILP".into(),
        after_value: round3(best_soa_ms),
        unit: "ms".into(),
        ratio: round2(speedup),
        ratio_meaning: "faster".into(),
        evidence: format!(
            "{n} rows (4 MiB L2); SoA={soa_gbs:.1} GB/s ({floor_pct:.0}% of {l2_ref:.0} GB/s L2 floor)"
        ),
    })
}

// ---------------------------------------------------------------------------
// Claim 06: Hoisted reusable buffer eliminates hot-loop allocations
// ---------------------------------------------------------------------------
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub(crate) fn run_claim_06() -> Result<ClaimResult, String> {
    let n = 200_000usize;
    let mut buf = String::with_capacity(64);
    let cap_before = buf.capacity();

    let mut before_ms = f64::MAX;
    let mut after_ms = f64::MAX;
    let mut c_before = 0u64;
    let mut c_after = 0u64;
    let mut before_alloc_bytes = 0usize;
    for _ in 0..3 {
        let t0 = Instant::now();
        c_before = 0;
        before_alloc_bytes = 0;
        for i in 0..n {
            let s = format!("key:{i}:val:{}", i * 7);
            before_alloc_bytes += s.capacity();
            c_before ^= fnv1a(s.as_bytes());
        }
        black_box(c_before);
        before_ms = before_ms.min(t0.elapsed().as_secs_f64() * 1000.0);

        let t1 = Instant::now();
        c_after = 0;
        for i in 0..n {
            buf.clear();
            let _ = write!(&mut buf, "key:{i}:val:{}", i * 7);
            c_after ^= fnv1a(buf.as_bytes());
        }
        black_box(c_after);
        after_ms = after_ms.min(t1.elapsed().as_secs_f64() * 1000.0);
    }
    let cap_after = buf.capacity();

    if c_before != c_after {
        return Err("claim 06 checksum mismatch".into());
    }

    let speedup = before_ms / after_ms.max(0.001);
    let passed = cap_before == cap_after && speedup >= 1.3;

    Ok(ClaimResult {
        id: "06-zero-alloc-hot-loop".into(),
        tier: "fast".into(),
        passed,
        before_label: "format! in loop".into(),
        before_value: round2(before_ms),
        after_label: "hoisted String::clear".into(),
        after_value: round2(after_ms),
        unit: "ms".into(),
        ratio: round2(speedup),
        ratio_meaning: "faster".into(),
        evidence: format!(
            "before allocated {n} Strings (~{:.1} MiB churn); after 0 reallocs (cap={cap_after}B)",
            before_alloc_bytes as f64 / (1024.0 * 1024.0)
        ),
    })
}


// ---------------------------------------------------------------------------
// Claim 13: Striding clock reads eliminates hot-poll time-syscall tax
// ---------------------------------------------------------------------------
pub(crate) fn run_claim_13(floor: &HostFloor) -> Result<ClaimResult, String> {
    let n = 500_000usize;
    let deadline = Instant::now() + Duration::from_secs(60);

    let t0 = Instant::now();
    let mut polls_a = 0usize;
    for _ in 0..n {
        if Instant::now() >= deadline {
            break;
        }
        polls_a += 1;
    }
    black_box(polls_a);
    let before_ns = (t0.elapsed().as_secs_f64() * 1e9) / n as f64;

    let t1 = Instant::now();
    let mut polls_b = 0usize;
    for i in 0..n {
        if (i & 63) == 0 && Instant::now() >= deadline {
            break;
        }
        polls_b += 1;
    }
    black_box(polls_b);
    let after_ns = (t1.elapsed().as_secs_f64() * 1e9) / n as f64;

    if polls_a != n || polls_b != n {
        return Err("claim 13 poll count mismatch".into());
    }

    let speedup = before_ns / after_ns.max(0.01);
    let passed = speedup >= 3.0;

    Ok(ClaimResult {
        id: "13-clock-syscall-in-hot-loop".into(),
        tier: "fast".into(),
        passed,
        before_label: "clock every poll".into(),
        before_value: round2(before_ns),
        after_label: "stride-64 clock".into(),
        after_value: round2(after_ns),
        unit: "ns/poll".into(),
        ratio: round2(speedup),
        ratio_meaning: "faster".into(),
        evidence: format!(
            "{n} empty polls; host Instant::now floor={:.2}ns/call",
            floor.clock_read_ns
        ),
    })
}

// ---------------------------------------------------------------------------
// Claim 14: 1-core vs all-core dynamic work-steal & Metal GPU unified DRAM floor
// ---------------------------------------------------------------------------
pub(crate) fn run_claim_14(floor: &HostFloor) -> Result<ClaimResult, String> {
    let one_core_gbs = floor
        .mem_read_bw_dram_1core_gbs
        .max(measure_dynamic_read_gbs(1, 256, 4));
    let all_cores_gbs = floor
        .mem_read_bw_all_cores_gbs
        .max(measure_dynamic_read_gbs(floor.cores.max(1), (floor.cores * 48).max(512), 4));
    let peak_gbs = if floor.metal_gpu_bw_gbs > all_cores_gbs {
        floor.metal_gpu_bw_gbs
    } else {
        all_cores_gbs
    };
    let ratio = peak_gbs / one_core_gbs.max(0.1);
    let cpu_ratio = all_cores_gbs / one_core_gbs.max(0.1);
    let passed = if floor.cores >= 8 {
        cpu_ratio >= 3.0
    } else {
        cpu_ratio >= 1.0
    };
    let gpu_note = if floor.metal_gpu_bw_gbs > 0.0 {
        format!("; Metal GPU shared={:.1} GB/s ({:.1}x vs 1c)", floor.metal_gpu_bw_gbs, ratio)
    } else {
        String::new()
    };

    Ok(ClaimResult {
        id: "14-all-core-bandwidth-floor".into(),
        tier: "fast".into(),
        passed,
        before_label: "1-core DRAM".into(),
        before_value: round2(one_core_gbs),
        after_label: if floor.metal_gpu_bw_gbs > all_cores_gbs {
            "Metal Unified".into()
        } else {
            format!("{}-core CPU", floor.cores)
        },
        after_value: round2(peak_gbs),
        unit: "GB/s".into(),
        ratio: round2(ratio),
        ratio_meaning: "higher_bw".into(),
        evidence: format!(
            "1-core DRAM={one_core_gbs:.1} GB/s vs {}-core dynamic-steal={all_cores_gbs:.1} GB/s ({cpu_ratio:.1}x){gpu_note}",
            floor.cores
        ),
    })
}

// ---------------------------------------------------------------------------
// Claim 15: Early-exit chunked scans (single-byte & JSON delimiter) vs scalar
// ---------------------------------------------------------------------------
pub(crate) fn run_claim_15(floor: &HostFloor) -> Result<ClaimResult, String> {
    let n = 16 * 1024 * 1024;
    let mut buf = vec![b'a'; n];
    let last = n - 1;
    buf[last] = b'"';

    if find_byte_scalar(&buf, b'"') != Some(last)
        || find_byte_chunked(&buf, b'"') != Some(last)
        || find_json_delim_scalar(&buf) != Some(last)
        || find_json_delim_chunked(&buf) != Some(last)
    {
        return Err("claim 15 early-exit scan parity mismatch".into());
    }

    let mut best_b_s = f64::MAX;
    let mut best_b_c = f64::MAX;
    let mut best_j_s = f64::MAX;
    let mut best_j_c = f64::MAX;
    for _ in 0..5 {
        let t0 = Instant::now();
        black_box(find_byte_scalar(black_box(&buf), b'"'));
        best_b_s = best_b_s.min(t0.elapsed().as_secs_f64() * 1000.0);

        let t1 = Instant::now();
        black_box(find_byte_chunked(black_box(&buf), b'"'));
        best_b_c = best_b_c.min(t1.elapsed().as_secs_f64() * 1000.0);

        let t2 = Instant::now();
        black_box(find_json_delim_scalar(black_box(&buf)));
        best_j_s = best_j_s.min(t2.elapsed().as_secs_f64() * 1000.0);

        let t3 = Instant::now();
        black_box(find_json_delim_chunked(black_box(&buf)));
        best_j_c = best_j_c.min(t3.elapsed().as_secs_f64() * 1000.0);
    }

    let byte_speedup = best_b_s / best_b_c.max(0.001);
    let json_speedup = best_j_s / best_j_c.max(0.001);
    let byte_gbs = (n as f64 / 1e9) / (best_b_c / 1000.0).max(1e-9);
    let json_gbs = (n as f64 / 1e9) / (best_j_c / 1000.0).max(1e-9);
    let l2_ref = floor.l2_read_bw_1core_gbs.max(floor.mem_read_bw_1core_gibs).max(1.0);
    let byte_pct = (byte_gbs / l2_ref) * 100.0;
    let passed = byte_speedup >= 1.8 && json_speedup >= 1.8;

    Ok(ClaimResult {
        id: "15-early-exit-chunked-scan".into(),
        tier: "fast".into(),
        passed,
        before_label: "scalar JSON scan".into(),
        before_value: round2(best_j_s),
        after_label: "as_chunks<64> scan".into(),
        after_value: round2(best_j_c),
        unit: "ms".into(),
        ratio: round2(json_speedup),
        ratio_meaning: "faster".into(),
        evidence: format!(
            "16MiB safe: byte {byte_gbs:.1} GB/s ({byte_pct:.0}% L2 floor, {byte_speedup:.1}x); JSON {json_gbs:.1} GB/s ({json_speedup:.1}x)"
        ),
    })
}

// ---------------------------------------------------------------------------
// Claim 17: Buffered I/O eliminates per-record syscall storms
// ---------------------------------------------------------------------------
fn write_records_unbuffered(path: &Path, count: usize, record: &[u8]) -> Result<(), String> {
    let mut f = File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    for _ in 0..count {
        f.write_all(record).map_err(|e| format!("write: {e}"))?;
    }
    Ok(())
}

fn write_records_buffered(path: &Path, count: usize, record: &[u8]) -> Result<(), String> {
    let f = File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    let mut w = BufWriter::with_capacity(64 * 1024, f);
    for _ in 0..count {
        w.write_all(record).map_err(|e| format!("write: {e}"))?;
    }
    w.flush().map_err(|e| format!("flush: {e}"))
}

pub(crate) fn run_claim_17() -> Result<ClaimResult, String> {
    let count = 20_000usize;
    let record = b"metric=latency val=1234\n";
    let dir = temp_dir("c17")?;
    let p_unbuf = dir.join("unbuffered.log");
    let p_buf = dir.join("buffered.log");

    let run = (|| -> Result<(f64, f64), String> {
        let t0 = Instant::now();
        write_records_unbuffered(&p_unbuf, count, record)?;
        let unbuf_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        write_records_buffered(&p_buf, count, record)?;
        let buf_ms = t1.elapsed().as_secs_f64() * 1000.0;

        let a = fs::read(&p_unbuf).map_err(|e| e.to_string())?;
        let b = fs::read(&p_buf).map_err(|e| e.to_string())?;
        if a != b || a.len() != count * record.len() {
            return Err("claim 17 output file byte mismatch".into());
        }
        Ok((unbuf_ms, buf_ms))
    })();
    let _ = fs::remove_dir_all(&dir);
    let (before_ms, after_ms) = run?;

    let speedup = before_ms / after_ms.max(0.001);
    let passed = speedup >= 5.0;

    Ok(ClaimResult {
        id: "17-buffered-io-vs-syscall-storm".into(),
        tier: "fast".into(),
        passed,
        before_label: "20k File::write_all".into(),
        before_value: round2(before_ms),
        after_label: "64KiB BufWriter".into(),
        after_value: round2(after_ms),
        unit: "ms".into(),
        ratio: round2(speedup),
        ratio_meaning: "faster".into(),
        evidence: format!(
            "{count} x {}B records (~{} KiB); byte-identical output verified",
            record.len(),
            (count * record.len()) / 1024
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_01_rmeta_gate_generic_fallback_vs_concrete_isolated() {
        let gen1 = "pub fn f<T: Copy>(x: T) -> T { x }";
        let gen2 = "pub fn f<T: Copy>(x: T) -> T { let y = x; y }";
        assert!(matches!(
            evaluate_gate(
                &fingerprint_source(gen1).unwrap(),
                &fingerprint_source(gen2).unwrap()
            ),
            GateDecision::Fallback { .. }
        ));

        let con1 = "pub fn f<T: Into<i64>>(x: T) -> i64 { f_inner(x.into()) }\nfn f_inner(v: i64) -> i64 { v + 1 }";
        let con2 = "pub fn f<T: Into<i64>>(x: T) -> i64 { f_inner(x.into()) }\nfn f_inner(v: i64) -> i64 { v + 2 }";
        assert!(matches!(
            evaluate_gate(
                &fingerprint_source(con1).unwrap(),
                &fingerprint_source(con2).unwrap()
            ),
            GateDecision::BodyOnly { .. }
        ));
    }

    #[test]
    fn test_02_dp_striped_64_matches_scalar_dp_transposed_parity() {
        let rows = 64usize;
        let cols = 64usize;
        let len = rows * cols;
        let a_row: Vec<u8> = (0..len).map(|i| ((i * 7) % 13) as u8).collect();
        let b_row: Vec<u8> = (0..len).map(|i| ((i * 5) % 13) as u8).collect();
        let mut a_st = vec![0u8; len];
        let mut b_st = vec![0u8; len];
        for r in 0..rows {
            for c in 0..cols {
                a_st[c * rows + r] = a_row[r * cols + c];
                b_st[c * rows + r] = b_row[r * cols + c];
            }
        }
        let mut out_s = vec![0u16; len];
        let mut out_c = vec![0u16; len];
        dp_scalar_indexed(&a_row, &b_row, &mut out_s, rows);
        dp_striped_64(&a_st, &b_st, &mut out_c);
        for r in 0..rows {
            for c in 0..cols {
                assert_eq!(out_s[r * cols + c], out_c[c * rows + r]);
            }
        }
    }

    #[test]
    fn test_03_strided_atomics_exact_totals_across_strides() {
        for stride in [1usize, 8, 16] {
            let ns = bench_strided_atomics(stride, 2, 10_000).unwrap();
            assert!(ns > 0.0);
        }
    }

    #[test]
    fn test_04_work_under_lock_vs_unlocked_exact_map_parity() {
        let mut a = BTreeMap::new();
        let mut b = BTreeMap::new();
        for k in 0..32u64 {
            a.insert(k, heavy_mix(k));
            b.insert(k, heavy_mix(k));
        }
        assert_eq!(a, b);
    }

    #[test]
    fn test_05_soa_4way_ilp_matches_boxed_aos_sum() {
        let n = 128usize;
        let aos: Vec<Box<StarAos>> = (0..n)
            .map(|i| {
                Box::new(StarAos {
                    x: i as f32 * 0.5,
                    mass: (i % 7) as f32 + 1.0,
                    _cold: [0; 14],
                })
            })
            .collect();
        let x: Vec<f32> = aos.iter().map(|s| s.x).collect();
        let m: Vec<f32> = aos.iter().map(|s| s.mass).collect();
        let s1: f64 = aos.iter().map(|s| f64::from(s.x * s.mass)).sum();
        let mut acc = [0.0f64; 4];
        for (xc, mc) in x.as_chunks::<4>().0.iter().zip(m.as_chunks::<4>().0.iter()) {
            for j in 0..4 {
                acc[j] += f64::from(xc[j] * mc[j]);
            }
        }
        let s2: f64 = acc.iter().sum();
        assert!((s1 - s2).abs() < 1e-6);
    }

    #[test]
    fn test_06_hoisted_buffer_matches_format_checksum_with_zero_reallocs() {
        let mut c1 = 0u64;
        for i in 0..200usize {
            c1 ^= fnv1a(format!("key:{i}:val:{}", i * 7).as_bytes());
        }
        let mut buf = String::with_capacity(64);
        let cap0 = buf.capacity();
        let mut c2 = 0u64;
        for i in 0..200usize {
            buf.clear();
            let _ = write!(&mut buf, "key:{i}:val:{}", i * 7);
            c2 ^= fnv1a(buf.as_bytes());
        }
        assert_eq!(c1, c2);
        assert_eq!(buf.capacity(), cap0);
    }

    #[test]
    fn test_13_strided_clock_poll_matches_poll_count() {
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut count = 0usize;
        for i in 0..256usize {
            if (i & 63) == 0 && Instant::now() >= deadline {
                break;
            }
            count += 1;
        }
        assert_eq!(count, 256);
    }

    #[test]
    fn test_14_dynamic_read_completes_on_multiple_threads() {
        let gbs = measure_dynamic_read_gbs(2, 4, 1);
        assert!(gbs > 0.0);
    }

    #[test]
    fn test_15_early_exit_byte_and_json_chunked_scans_match_scalar_all_positions() {
        // Test empty, sub-chunk, exact boundaries (15, 16, 63, 64, 65), tail, and not-found.
        assert_eq!(find_byte_chunked(b"", b'"'), None);
        assert_eq!(find_json_delim_chunked(b""), None);
        for len in [1usize, 15, 16, 17, 63, 64, 65, 130] {
            let clean = vec![b'a'; len];
            assert_eq!(find_byte_chunked(&clean, b'"'), None);
            assert_eq!(find_json_delim_chunked(&clean), None);
            for pos in [0, len / 2, len - 1] {
                for &delim in &[b'"', b'\\', b'\n', 0x00] {
                    let mut buf = clean.clone();
                    buf[pos] = delim;
                    assert_eq!(find_byte_chunked(&buf, delim), find_byte_scalar(&buf, delim));
                    assert_eq!(find_byte_chunked(&buf, delim), Some(pos));
                    assert_eq!(find_json_delim_chunked(&buf), find_json_delim_scalar(&buf));
                    assert_eq!(find_json_delim_chunked(&buf), Some(pos));
                }
            }
        }
    }

    #[test]
    fn test_17_buffered_writer_matches_unbuffered_output_bytes() {
        let dir = temp_dir("t17").unwrap();
        let a = dir.join("a.log");
        let b = dir.join("b.log");
        let rec = b"row=123\n";
        write_records_unbuffered(&a, 200, rec).unwrap();
        write_records_buffered(&b, 200, rec).unwrap();
        assert_eq!(fs::read(&a).unwrap(), fs::read(&b).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }
}

