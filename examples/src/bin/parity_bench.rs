//! Apples-to-apples `cargo` vs `carnage` parity benchmark suite.
//!
//! Measures four real-world edit classes on `fixtures/bench-ws` (6 crates, 11 tests):
//!   1. Warm no-op (nothing changed)
//!   2. Concrete body-only edit (`compute_score_inner`)
//!   3. Typical signature edit (adding a new `pub fn` to `bench-core`)
//!   4. Forced worst-case fallback (`const fn version_magic` edit)
//!
//! Enforces two gates:
//!   - Fast paths (no-op + body-only) MUST beat `cargo`.
//!   - Worst-case fallback paths MUST stay within parity of `cargo` (<= 1.15x).
//!
//! Usage:
//!   cargo run --release --bin parity_bench -- [iterations=3] [--strict]

use std::env;
use std::path::Path;
use std::process::Command;

use blood_examples::bench_cmd::{RestoreGuard, find_carnage, must_replace, percentile, time_cmd};

fn run_timed(cmd: &mut Command) -> Result<(f64, String), String> {
    let run = time_cmd(cmd)?;
    let mode = run
        .stdout
        .lines()
        .chain(run.stderr.lines())
        .find_map(|l| {
            let start = l.find('[')?;
            let end = l[start + 1..].find(']')?;
            if l.contains("carnage ") {
                Some(l[start + 1..start + 1 + end].to_string())
            } else {
                None
            }
        })
        .unwrap_or_default();
    Ok((run.ms, mode))
}

#[derive(Debug)]
struct Row {
    scenario: &'static str,
    kind: &'static str,
    cargo_ms: f64,
    carnage_ms: f64,
    mode: String,
    max_ratio: f64,
}

impl Row {
    fn ratio(&self) -> f64 {
        self.carnage_ms / self.cargo_ms.max(0.01)
    }

    fn speedup(&self) -> f64 {
        self.cargo_ms / self.carnage_ms.max(0.01)
    }

    fn passed(&self) -> bool {
        self.ratio() <= self.max_ratio
    }
}

#[allow(clippy::too_many_arguments)]
fn measure_pair(
    ws: &Path,
    carnage: &Path,
    guard: &RestoreGuard,
    scenario: &'static str,
    kind: &'static str,
    n: usize,
    max_ratio: f64,
    mutate: &mut dyn FnMut(usize) -> Result<String, String>,
) -> Result<Row, String> {
    let is_test = kind == "test";
    let mut cargo_samples = Vec::with_capacity(n);
    let mut carnage_samples = Vec::with_capacity(n);
    let mut last_mode = String::new();

    for i in 0..n {
        let src = mutate(i)?;
        guard.write(&src)?;
        let mut cmd = Command::new("cargo");
        cmd.args([if is_test { "test" } else { "check" }, "--workspace"])
            .current_dir(ws);
        let (ms, _) = run_timed(&mut cmd)?;
        cargo_samples.push(ms);
    }
    guard.restore()?;

    // Re-warm carnage baseline before measuring carnage so each scenario starts clean.
    let mut warm = Command::new(carnage);
    warm.args([if is_test { "test" } else { "check" }, "-w"])
        .arg(ws);
    let _ = run_timed(&mut warm)?;

    for i in 0..n {
        let src = mutate(100 + i)?;
        guard.write(&src)?;
        let mut cmd = Command::new(carnage);
        cmd.args([if is_test { "test" } else { "check" }, "-w"])
            .arg(ws);
        let (ms, mode) = run_timed(&mut cmd)?;
        carnage_samples.push(ms);
        last_mode = mode;
    }
    guard.restore()?;

    cargo_samples.sort_by(|a, b| a.total_cmp(b));
    carnage_samples.sort_by(|a, b| a.total_cmp(b));
    Ok(Row {
        scenario,
        kind,
        cargo_ms: percentile(&cargo_samples, 0.50),
        carnage_ms: percentile(&carnage_samples, 0.50),
        mode: last_mode,
        max_ratio,
    })
}

fn run_suite(n: usize, strict: bool) -> Result<(), String> {
    let ws = Path::new("fixtures/bench-ws");
    let target = ws.join("crates/bench-core/src/lib.rs");
    let carnage = find_carnage();
    let guard = RestoreGuard::new(target)?;
    let orig = guard.orig().to_string();

    // Warm both cargo and carnage completely before timing.
    run_timed(Command::new("cargo").args(["check", "--workspace"]).current_dir(ws))?;
    run_timed(Command::new("cargo").args(["test", "--workspace"]).current_dir(ws))?;
    run_timed(Command::new(&carnage).args(["check", "-w"]).arg(ws))?;
    run_timed(Command::new(&carnage).args(["test", "-w"]).arg(ws))?;

    let mut rows = Vec::new();

    // 1. Warm no-op
    rows.push(measure_pair(
        ws,
        &carnage,
        &guard,
        "no-op",
        "check",
        n,
        0.50,
        &mut |_| Ok(orig.clone()),
    )?);
    rows.push(measure_pair(
        ws,
        &carnage,
        &guard,
        "no-op",
        "test",
        n,
        0.50,
        &mut |_| Ok(orig.clone()),
    )?);

    // 2. Concrete body-only edit
    let body_needle = "base.wrapping_add(1)";
    rows.push(measure_pair(
        ws,
        &carnage,
        &guard,
        "body-only",
        "check",
        n,
        0.80,
        &mut |i| {
            must_replace(
                &orig,
                body_needle,
                &format!("base.wrapping_add({} - {})", i + 2, i + 1),
            )
        },
    )?);
    rows.push(measure_pair(
        ws,
        &carnage,
        &guard,
        "body-only",
        "test",
        n,
        0.80,
        &mut |i| {
            must_replace(
                &orig,
                body_needle,
                &format!("base.wrapping_add({} - {})", i + 2, i + 1),
            )
        },
    )?);

    // 3. Typical signature edit (add a new pub fn)
    let sig_needle = "pub fn format_label(id: u64, name: &str) -> String {";
    rows.push(measure_pair(
        ws,
        &carnage,
        &guard,
        "typical-pub-fn",
        "check",
        n,
        1.15,
        &mut |i| {
            must_replace(
                &orig,
                sig_needle,
                &format!("pub fn parity_probe_{i}() -> u32 {{ {i} }}\n\n{sig_needle}"),
            )
        },
    )?);
    rows.push(measure_pair(
        ws,
        &carnage,
        &guard,
        "typical-pub-fn",
        "test",
        n,
        1.15,
        &mut |i| {
            must_replace(
                &orig,
                sig_needle,
                &format!("pub fn parity_probe_{i}() -> u32 {{ {i} }}\n\n{sig_needle}"),
            )
        },
    )?);

    // 4. Forced worst-case fallback (const fn edit — must fail closed to cargo)
    let const_needle = "0x0001_0001";
    rows.push(measure_pair(
        ws,
        &carnage,
        &guard,
        "fallback-const",
        "check",
        n,
        1.15,
        &mut |i| must_replace(&orig, const_needle, &format!("(0x0001_0001 + {i} - {i})")),
    )?);
    rows.push(measure_pair(
        ws,
        &carnage,
        &guard,
        "fallback-const",
        "test",
        n,
        1.15,
        &mut |i| must_replace(&orig, const_needle, &format!("(0x0001_0001 + {i} - {i})")),
    )?);

    println!(
        "\nCargo vs Carnage Parity Suite (fixtures/bench-ws, n={n}, p50 ms):"
    );
    println!(
        "{:<16} {:<6} {:>10} {:>10} {:>9} {:<24} gate",
        "Scenario", "Op", "cargo", "carnage", "speedup", "mode"
    );
    println!("{}", "-".repeat(86));
    let mut failures = Vec::new();
    for r in &rows {
        let ok = r.passed();
        let status = if ok { "PASS" } else { "FAIL" };
        println!(
            "{:<16} {:<6} {:>8.1}ms {:>8.1}ms {:>8.2}x {:<24} {} (<= {:.2}x)",
            r.scenario,
            r.kind,
            r.cargo_ms,
            r.carnage_ms,
            r.speedup(),
            r.mode,
            status,
            r.max_ratio
        );
        if !ok {
            failures.push(format!(
                "{} {}: carnage {:.1}ms vs cargo {:.1}ms ({:.2}x > {:.2}x)",
                r.scenario,
                r.kind,
                r.carnage_ms,
                r.cargo_ms,
                r.ratio(),
                r.max_ratio
            ));
        }
    }

    // Anti-troll soundness assertions: forced const-fn fallback MUST NOT hit a fast path.
    for r in &rows {
        if r.scenario == "fallback-const" && r.kind == "check" && r.mode != "fallback-full" {
            failures.push(format!(
                "SOUNDNESS: fallback-const check must use fallback-full, got {}",
                r.mode
            ));
        }
        if r.scenario == "fallback-const" && r.kind == "test" && r.mode != "fallback-full-test" {
            failures.push(format!(
                "SOUNDNESS: fallback-const test must use fallback-full-test, got {}",
                r.mode
            ));
        }
    }

    if strict && !failures.is_empty() {
        return Err(format!(
            "PARITY REGRESSION ({} failed):\n  - {}",
            failures.len(),
            failures.join("\n  - ")
        ));
    }
    Ok(())
}

fn main() {
    let mut n = 3usize;
    let mut strict = false;
    for arg in env::args().skip(1) {
        if arg == "--strict" {
            strict = true;
        } else if let Ok(parsed) = arg.parse::<usize>() {
            n = parsed.max(1);
        }
    }
    if let Err(e) = run_suite(n, strict) {
        eprintln!("parity_bench error: {e}");
        std::process::exit(1);
    }
}
