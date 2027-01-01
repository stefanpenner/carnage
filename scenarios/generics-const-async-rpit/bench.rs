use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const FN_COUNT: usize = 64;
const WARMUP_RUNS: usize = 1;
const MEASURED_RUNS: usize = 5;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_rustc(args: &[String]) -> (Output, Duration) {
    let start = Instant::now();
    let output = Command::new("rustc")
        .args(args)
        .output()
        .expect("failed to invoke rustc");
    (output, start.elapsed())
}

fn rustc_version() -> String {
    let out = Command::new("rustc")
        .arg("--version")
        .output()
        .expect("failed to invoke rustc --version");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn median_ms(samples: &mut [Duration]) -> f64 {
    samples.sort();
    let mid = samples.len() / 2;
    samples[mid].as_secs_f64() * 1000.0
}

/// Extract the byte size of `lib.rmeta` inside an `.rlib` (`ar` archive).
fn rlib_embedded_rmeta_bytes(rlib_path: &Path) -> u64 {
    let data = fs::read(rlib_path).expect("read rlib");
    assert!(data.starts_with(b"!<arch>\n"), "not an ar archive");
    let mut pos = 8usize;
    while pos + 60 <= data.len() {
        let header = &data[pos..pos + 60];
        let name_field = std::str::from_utf8(&header[0..16]).unwrap_or("").trim();
        let size_str = std::str::from_utf8(&header[48..58]).unwrap_or("0").trim();
        let size: usize = size_str.parse().unwrap_or(0);
        let body_start = pos + 60;
        let (member_name, payload_size) = if let Some(ext_len_str) = name_field.strip_prefix("#1/") {
            let ext_len: usize = ext_len_str.parse().unwrap_or(0);
            let ext_name = std::str::from_utf8(&data[body_start..body_start + ext_len])
                .unwrap_or("")
                .trim_end_matches('\0');
            (ext_name.to_string(), size.saturating_sub(ext_len))
        } else {
            (name_field.trim_end_matches('/').to_string(), size)
        };
        if member_name == "lib.rmeta" {
            return payload_size as u64;
        }
        pos = body_start + size + (size % 2);
    }
    panic!("lib.rmeta not found in {}", rlib_path.display());
}

fn body_expr(seed: usize, repeats: usize) -> String {
    let mut s = format!("let mut acc = x.wrapping_add({seed});\n");
    for k in 0..repeats {
        let c1 = (seed + k * 7 + 3) as i64;
        let c2 = (seed + k * 13 + 5) as i64;
        s.push_str(&format!(
            "    acc = acc.wrapping_mul({c1}).wrapping_add({c2}) ^ (acc >> 3);\n"
        ));
    }
    s.push_str("    acc\n");
    s
}

fn gen_concrete_upstream(repeats: usize, tweak: i64) -> String {
    let mut src = String::new();
    for i in 0..FN_COUNT {
        let body = body_expr(i + 1, repeats);
        let extra = if i == 0 { tweak } else { 0 };
        src.push_str(&format!(
            "pub fn f_{i}(x: i64) -> i64 {{\n    {body}    .wrapping_add({extra})\n}}\n"
        ));
    }
    src
}

fn gen_generic_upstream(repeats: usize, tweak: i64) -> String {
    let mut src = String::new();
    for i in 0..FN_COUNT {
        let body = body_expr(i + 1, repeats);
        let extra = if i == 0 { tweak } else { 0 };
        src.push_str(&format!(
            "pub fn f_{i}<T: Copy>(tag: T, x: i64) -> (T, i64) {{\n    let v = {{\n    {body}    }}.wrapping_add({extra});\n    (tag, v)\n}}\n"
        ));
    }
    src
}

fn gen_const_upstream(repeats: usize, tweak: i64) -> String {
    let mut src = String::new();
    for i in 0..FN_COUNT {
        let body = body_expr(i + 1, repeats);
        let extra = if i == 0 { tweak } else { 0 };
        src.push_str(&format!(
            "pub const fn f_{i}(x: i64) -> i64 {{\n    {body}    .wrapping_add({extra})\n}}\n"
        ));
    }
    src
}

fn gen_async_upstream(repeats: usize, tweak: i64) -> String {
    let mut src = String::new();
    for i in 0..FN_COUNT {
        let body = body_expr(i + 1, repeats);
        let extra = if i == 0 { tweak } else { 0 };
        src.push_str(&format!(
            "pub async fn f_{i}(x: i64) -> i64 {{\n    {body}    .wrapping_add({extra})\n}}\n"
        ));
    }
    src
}

fn gen_rpit_upstream(repeats: usize, tweak: i64) -> String {
    let mut src = String::new();
    for i in 0..FN_COUNT {
        let body = body_expr(i + 1, repeats);
        let extra = if i == 0 { tweak } else { 0 };
        src.push_str(&format!(
            "pub fn f_{i}(x: i64) -> impl Iterator<Item = i64> {{\n    let v = {{\n    {body}    }}.wrapping_add({extra});\n    std::iter::once(v)\n}}\n"
        ));
    }
    src
}

fn gen_concrete_downstream() -> String {
    let mut src = String::from("pub fn call_all(x: i64) -> i64 {\n    let mut s = 0i64;\n");
    for i in 0..FN_COUNT {
        src.push_str(&format!("    s = s.wrapping_add(upstream::f_{i}(x));\n"));
    }
    src.push_str("    s\n}\n");
    src
}

fn gen_generic_downstream() -> String {
    let mut src = String::from("pub fn call_all(x: i64) -> i64 {\n    let mut s = 0i64;\n");
    for i in 0..FN_COUNT {
        src.push_str(&format!(
            "    s = s.wrapping_add(upstream::f_{i}({i}u32, x).1);\n"
        ));
    }
    src.push_str("    s\n}\n");
    src
}

fn gen_const_downstream() -> String {
    let mut src = String::from("pub const fn call_all(x: i64) -> i64 {\n    let mut s = 0i64;\n");
    for i in 0..FN_COUNT {
        src.push_str(&format!("    s = s.wrapping_add(upstream::f_{i}(x));\n"));
    }
    src.push_str("    s\n}\npub const TOTAL: i64 = call_all(1);\n");
    src
}

fn gen_async_downstream() -> String {
    let mut src = String::from(
        "fn assert_send<T: Send>(_v: T) {}\npub fn check_all(x: i64) {\n",
    );
    for i in 0..FN_COUNT {
        src.push_str(&format!("    assert_send(upstream::f_{i}(x));\n"));
    }
    src.push_str("}\n");
    src
}

fn gen_rpit_downstream() -> String {
    let mut src = String::from(
        "fn assert_send<T: Send>(_v: T) {}\npub fn check_all(x: i64) {\n",
    );
    for i in 0..FN_COUNT {
        src.push_str(&format!("    assert_send(upstream::f_{i}(x));\n"));
    }
    src.push_str("}\n");
    src
}

struct VariantResult {
    name: &'static str,
    check_rmeta_2op: u64,
    check_rmeta_16op: u64,
    build_rmeta_16op: u64,
    check_total_ms: f64,
    build_down_ms: f64,
}

fn bench_variant(
    dir: &Path,
    name: &'static str,
    gen_up: fn(usize, i64) -> String,
    down_src: &str,
) -> VariantResult {
    let vdir = dir.join(name);
    fs::create_dir_all(&vdir).expect("create variant dir");

    let up_rs = vdir.join("upstream.rs");
    let up_rmeta = vdir.join("libupstream.rmeta");
    let up_rlib = vdir.join("libupstream.rlib");
    let down_rs = vdir.join("downstream.rs");
    let down_rmeta = vdir.join("libdownstream.rmeta");
    let down_rlib = vdir.join("libdownstream.rlib");
    fs::write(&down_rs, down_src).expect("write downstream.rs");

    let up_check_args = vec![
        "--edition=2021".to_string(),
        "--crate-name=upstream".to_string(),
        "--crate-type=lib".to_string(),
        "--emit=metadata".to_string(),
        "-o".to_string(),
        up_rmeta.to_string_lossy().to_string(),
        up_rs.to_string_lossy().to_string(),
    ];
    let down_check_args = vec![
        "--edition=2021".to_string(),
        "--crate-name=downstream".to_string(),
        "--crate-type=lib".to_string(),
        "--emit=metadata".to_string(),
        "--extern".to_string(),
        format!("upstream={}", up_rmeta.to_string_lossy()),
        "-o".to_string(),
        down_rmeta.to_string_lossy().to_string(),
        down_rs.to_string_lossy().to_string(),
    ];
    let up_build_args = vec![
        "--edition=2021".to_string(),
        "--crate-name=upstream".to_string(),
        "--crate-type=lib".to_string(),
        "-o".to_string(),
        up_rlib.to_string_lossy().to_string(),
        up_rs.to_string_lossy().to_string(),
    ];
    let down_build_args = vec![
        "--edition=2021".to_string(),
        "--crate-name=downstream".to_string(),
        "--crate-type=lib".to_string(),
        "--extern".to_string(),
        format!("upstream={}", up_rlib.to_string_lossy()),
        "-o".to_string(),
        down_rlib.to_string_lossy().to_string(),
        down_rs.to_string_lossy().to_string(),
    ];

    // 1. Check .rmeta size at 2 ops/fn vs 16 ops/fn.
    fs::write(&up_rs, gen_up(2, 0)).expect("write small upstream.rs");
    let (out, _) = run_rustc(&up_check_args);
    assert!(
        out.status.success(),
        "{name} small check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let check_rmeta_2op = fs::metadata(&up_rmeta).expect("stat small rmeta").len();

    fs::write(&up_rs, gen_up(16, 0)).expect("write large upstream.rs");
    let (out, _) = run_rustc(&up_check_args);
    assert!(
        out.status.success(),
        "{name} large check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let check_rmeta_16op = fs::metadata(&up_rmeta).expect("stat large rmeta").len();

    // 2. Build .rlib embedded lib.rmeta size at 16 ops/fn.
    let (out, _) = run_rustc(&up_build_args);
    assert!(
        out.status.success(),
        "{name} upstream rlib failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let build_rmeta_16op = rlib_embedded_rmeta_bytes(&up_rlib);

    // 3. Measure 1-line body edit rebuild latency (check total + downstream codegen).
    let mut check_totals = Vec::with_capacity(MEASURED_RUNS);
    let mut build_downs = Vec::with_capacity(MEASURED_RUNS);

    for run in 0..(WARMUP_RUNS + MEASURED_RUNS) {
        fs::write(&up_rs, gen_up(16, (run as i64) + 1)).expect("write edited upstream.rs");
        let (o1, dt_up_chk) = run_rustc(&up_check_args);
        assert!(o1.status.success(), "{name} up check failed");
        let (o2, dt_dn_chk) = run_rustc(&down_check_args);
        assert!(o2.status.success(), "{name} down check failed");

        let (o3, _) = run_rustc(&up_build_args);
        assert!(o3.status.success(), "{name} up build failed");
        let (o4, dt_dn_bld) = run_rustc(&down_build_args);
        assert!(o4.status.success(), "{name} down build failed");

        if run >= WARMUP_RUNS {
            check_totals.push(dt_up_chk + dt_dn_chk);
            build_downs.push(dt_dn_bld);
        }
    }

    VariantResult {
        name,
        check_rmeta_2op,
        check_rmeta_16op,
        build_rmeta_16op,
        check_total_ms: median_ms(&mut check_totals),
        build_down_ms: median_ms(&mut build_downs),
    }
}

fn verify_body_leak_breaks_downstream(
    dir: &Path,
    label: &str,
    up_before: &str,
    up_after: &str,
    down_src: &str,
) -> bool {
    let ldir = dir.join(format!("leak_{label}"));
    fs::create_dir_all(&ldir).expect("create leak dir");
    let up_rs = ldir.join("upstream.rs");
    let up_rmeta = ldir.join("libupstream.rmeta");
    let down_rs = ldir.join("downstream.rs");
    let down_rmeta = ldir.join("libdownstream.rmeta");

    fs::write(&down_rs, down_src).expect("write leak downstream");

    let up_args = vec![
        "--edition=2021".to_string(),
        "--crate-name=upstream".to_string(),
        "--crate-type=lib".to_string(),
        "--emit=metadata".to_string(),
        "-o".to_string(),
        up_rmeta.to_string_lossy().to_string(),
        up_rs.to_string_lossy().to_string(),
    ];
    let down_args = vec![
        "--edition=2021".to_string(),
        "--crate-name=downstream".to_string(),
        "--crate-type=lib".to_string(),
        "--emit=metadata".to_string(),
        "--extern".to_string(),
        format!("upstream={}", up_rmeta.to_string_lossy()),
        "-o".to_string(),
        down_rmeta.to_string_lossy().to_string(),
        down_rs.to_string_lossy().to_string(),
    ];

    fs::write(&up_rs, up_before).expect("write leak upstream before");
    let (o1, _) = run_rustc(&up_args);
    let (o2, _) = run_rustc(&down_args);
    assert!(
        o1.status.success() && o2.status.success(),
        "{label} baseline must compile"
    );

    fs::write(&up_rs, up_after).expect("write leak upstream after");
    let (o3, _) = run_rustc(&up_args);
    assert!(
        o3.status.success(),
        "{label} edited upstream must still compile"
    );
    let (o4, _) = run_rustc(&down_args);
    !o4.status.success()
}

fn main() {
    let tmp = TempDir::new("carnage-gen-const-async-rpit");
    println!("rustc: {}", rustc_version());
    println!(
        "workload: {FN_COUNT} pub fns/crate, 2 vs 16 ops/fn, p50 of {MEASURED_RUNS} runs\n"
    );

    let results = vec![
        bench_variant(
            tmp.path(),
            "concrete",
            gen_concrete_upstream,
            &gen_concrete_downstream(),
        ),
        bench_variant(
            tmp.path(),
            "generic",
            gen_generic_upstream,
            &gen_generic_downstream(),
        ),
        bench_variant(
            tmp.path(),
            "const_fn",
            gen_const_upstream,
            &gen_const_downstream(),
        ),
        bench_variant(
            tmp.path(),
            "async_fn",
            gen_async_upstream,
            &gen_async_downstream(),
        ),
        bench_variant(
            tmp.path(),
            "rpit",
            gen_rpit_upstream,
            &gen_rpit_downstream(),
        ),
    ];

    println!(
        "{:<10} {:>12} {:>13} {:>14} {:>12} {:>12}",
        "variant", "check_2op", "check_16op", "rlib_rmeta16", "check_ms", "down_bld_ms"
    );
    println!("{}", "-".repeat(78));
    for r in &results {
        println!(
            "{:<10} {:>10} B {:>11} B {:>12} B {:>9.2} ms {:>9.2} ms",
            r.name,
            r.check_rmeta_2op,
            r.check_rmeta_16op,
            r.build_rmeta_16op,
            r.check_total_ms,
            r.build_down_ms
        );
    }

    println!("\nbody-only edit breaks downstream (same signature, upstream compiles):");
    let const_breaks = verify_body_leak_breaks_downstream(
        tmp.path(),
        "const",
        "pub const fn size() -> usize { 4 }",
        "pub const fn size() -> usize { 8 }",
        "pub fn check() -> [u8; 4] { [0u8; upstream::size()] }",
    );
    let async_breaks = verify_body_leak_breaks_downstream(
        tmp.path(),
        "async",
        "pub async fn work() -> i64 { 1 }",
        "pub async fn work() -> i64 { let rc = std::rc::Rc::new(1); async {}.await; *rc }",
        "fn assert_send<T: Send>(_v: T) {}\npub fn check() { assert_send(upstream::work()); }",
    );
    let rpit_breaks = verify_body_leak_breaks_downstream(
        tmp.path(),
        "rpit",
        "pub fn make() -> impl Iterator<Item = i64> { std::iter::once(1) }",
        "pub fn make() -> impl Iterator<Item = i64> { let rc = std::rc::Rc::new(1); std::iter::once(1).map(move |x| x + *rc) }",
        "fn assert_send<T: Send>(_v: T) {}\npub fn check() { assert_send(upstream::make()); }",
    );

    println!(
        "  const_fn (CTFE value -> array length type): {}",
        if const_breaks { "BREAKS downstream" } else { "safe" }
    );
    println!(
        "  async_fn (auto-trait Send across .await):   {}",
        if async_breaks { "BREAKS downstream" } else { "safe" }
    );
    println!(
        "  rpit     (hidden type Send auto-trait):     {}",
        if rpit_breaks { "BREAKS downstream" } else { "safe" }
    );
}
