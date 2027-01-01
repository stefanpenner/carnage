//! Standalone std Rust benchmark for a 1-line signature/trait edit in `fixtures/bench-ws`.
//! Measures `cargo check --workspace` vs `carnage check` (honest fallback) and verifies
//! cross-crate fault injection when a downstream caller breaks.
//!
//! Compile and run from repo root:
//!   rustc --edition 2021 --crate-type bin scenarios/signature-and-trait-edits/bench.rs -o /tmp/bench_sig
//!   /tmp/bench_sig [iterations]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

struct RestoreGuard {
    path: PathBuf,
    original: Vec<u8>,
}

impl RestoreGuard {
    fn new(path: PathBuf) -> Result<Self, String> {
        let original = fs::read(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        Ok(Self { path, original })
    }

    fn restore(&self) -> Result<(), String> {
        fs::write(&self.path, &self.original)
            .map_err(|e| format!("failed to restore {}: {e}", self.path.display()))
    }
}

impl Drop for RestoreGuard {
    fn drop(&mut self) {
        let _ = fs::write(&self.path, &self.original);
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn find_repo_root() -> Result<PathBuf, String> {
    let cwd = env::current_dir().map_err(|e| format!("current_dir: {e}"))?;
    let candidates = [
        cwd.clone(),
        cwd.join(".."),
        cwd.join("../.."),
    ];
    for cand in candidates {
        if cand.join("fixtures/bench-ws/Cargo.toml").exists() {
            return fs::canonicalize(cand).map_err(|e| format!("canonicalize: {e}"));
        }
    }
    Err("could not locate fixtures/bench-ws/Cargo.toml from current directory".to_string())
}

fn find_carnage(repo_root: &Path) -> PathBuf {
    let release = repo_root.join("target/release/carnage");
    if release.exists() {
        return release;
    }
    let debug = repo_root.join("target/debug/carnage");
    if debug.exists() {
        return debug;
    }
    PathBuf::from("carnage")
}

fn must_replace(orig: &str, needle: &str, replacement: &str) -> Result<String, String> {
    if !orig.contains(needle) {
        return Err(format!("mutation needle not found: {needle:?}"));
    }
    let out = orig.replacen(needle, replacement, 1);
    if out == orig {
        return Err(format!("mutation was a no-op for needle: {needle:?}"));
    }
    Ok(out)
}

struct CmdResult {
    ok: bool,
    ms: f64,
    stdout: String,
    stderr: String,
}

fn run_capture(cmd: &mut Command) -> Result<CmdResult, String> {
    let t0 = Instant::now();
    let out = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to spawn command: {e}"))?;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok(CmdResult {
        ok: out.status.success(),
        ms,
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

fn count_checked_crates(text: &str) -> usize {
    text.lines()
        .filter(|line| line.trim_start().starts_with("Checking bench-"))
        .count()
}

fn count_checked_crates_json(json_stdout: &str) -> usize {
    json_stdout.matches("Checking bench-").count()
}

fn run() -> Result<(), String> {
    let iterations: usize = env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(7);

    let repo_root = find_repo_root()?;
    let ws = repo_root.join("fixtures/bench-ws");
    let target = ws.join("crates/bench-core/src/lib.rs");
    let carnage = find_carnage(&repo_root);

    let guard = RestoreGuard::new(target.clone())?;
    let orig = String::from_utf8(guard.original.clone())
        .map_err(|e| format!("non-utf8 source: {e}"))?;

    let trait_needle = "    fn score_record(&self, rec: &Record) -> i64;";
    let sig_needle = "pub fn format_label(id: u64, name: &str) -> String {";

    // Warmup cargo check --workspace so incremental cache is hot.
    let warm = run_capture(
        Command::new("cargo")
            .args(["check", "--workspace"])
            .current_dir(&ws),
    )?;
    if !warm.ok {
        return Err(format!("warmup cargo check failed:\n{}", warm.stderr));
    }

    // 1. Measure `cargo check --workspace` on 1-line trait signature edits in bench-core.
    let mut cargo_times = Vec::with_capacity(iterations);
    let mut cargo_crates_checked = 0usize;
    for i in 0..iterations {
        let replacement = format!(
            "    fn score_record(&self, rec: &Record) -> i64; fn sig_probe_{i}(&self) -> u64 {{ 0 }}"
        );
        let mutated = must_replace(&orig, trait_needle, &replacement)?;
        fs::write(&target, &mutated).map_err(|e| format!("write failed: {e}"))?;
        let res = run_capture(
            Command::new("cargo")
                .args(["check", "--workspace"])
                .current_dir(&ws),
        )?;
        if !res.ok {
            return Err(format!("cargo check failed on iter {i}:\n{}", res.stderr));
        }
        cargo_crates_checked = count_checked_crates(&res.stderr);
        cargo_times.push(res.ms);
    }
    guard.restore()?;
    cargo_times.sort_by(|a, b| a.total_cmp(b));

    // Warmup carnage state on the clean workspace before timing fallback edits.
    let carnage_warm = run_capture(
        Command::new(&carnage)
            .args(["check", "--workspace"])
            .arg(&ws)
            .arg("--json"),
    )?;
    if !carnage_warm.ok {
        return Err(format!(
            "warmup carnage check failed:\n{}\n{}",
            carnage_warm.stdout, carnage_warm.stderr
        ));
    }

    // 2. Measure `carnage check` on the same 1-line trait signature edits (must fall back honestly).
    let mut carnage_times = Vec::with_capacity(iterations);
    let mut carnage_fallback_count = 0usize;
    let mut carnage_crates_checked = 0usize;
    for i in 0..iterations {
        let replacement = format!(
            "    fn score_record(&self, rec: &Record) -> i64; fn sig_probe_carnage_{i}(&self) -> u64 {{ 0 }}"
        );
        let mutated = must_replace(&orig, trait_needle, &replacement)?;
        fs::write(&target, &mutated).map_err(|e| format!("write failed: {e}"))?;
        let res = run_capture(
            Command::new(&carnage)
                .args(["check", "--workspace"])
                .arg(&ws)
                .arg("--json"),
        )?;
        if !res.ok {
            return Err(format!(
                "carnage check failed on iter {i}:\n{}\n{}",
                res.stdout, res.stderr
            ));
        }
        if res.stdout.contains("\"mode\":\"fallback-full\"") {
            carnage_fallback_count += 1;
        }
        carnage_crates_checked = count_checked_crates_json(&res.stdout);
        carnage_times.push(res.ms);
    }
    guard.restore()?;
    carnage_times.sort_by(|a, b| a.total_cmp(b));

    if carnage_fallback_count != iterations {
        return Err(format!(
            "expected carnage fallback-full on all {iterations} interface edits, got {carnage_fallback_count}"
        ));
    }

    // 3. Cross-crate fault injection: change `format_label` arity in bench-core.
    // bench-core itself still compiles (only bench-engine calls format_label in lib targets).
    let broken = must_replace(
        &orig,
        sig_needle,
        "pub fn format_label(id: u64, name: &str, _extra: u64) -> String {",
    )?;
    fs::write(&target, &broken).map_err(|e| format!("write fault failed: {e}"))?;

    let leaf_only = run_capture(
        Command::new("cargo")
            .args(["check", "-p", "bench-core"])
            .current_dir(&ws),
    )?;
    let cargo_fault = run_capture(
        Command::new("cargo")
            .args(["check", "--workspace"])
            .current_dir(&ws),
    )?;
    let carnage_fault = run_capture(
        Command::new(&carnage)
            .args(["check", "--workspace"])
            .arg(&ws)
            .arg("--json"),
    )?;
    guard.restore()?;

    // Re-sync carnage cache on clean tree so subsequent runs start warm.
    let _ = run_capture(
        Command::new(&carnage)
            .args(["check", "--workspace"])
            .arg(&ws)
            .arg("--json"),
    );

    if !leaf_only.ok {
        return Err("FAULT SETUP ERROR: bench-core alone should still compile".to_string());
    }
    if cargo_fault.ok {
        return Err("SOUNDNESS FAILURE: cargo check --workspace accepted signature mismatch".to_string());
    }
    if carnage_fault.ok {
        return Err("SOUNDNESS FAILURE: carnage check accepted downstream signature mismatch".to_string());
    }

    let cargo_p50 = percentile(&cargo_times, 0.50);
    let cargo_p95 = percentile(&cargo_times, 0.95);
    let carnage_p50 = percentile(&carnage_times, 0.50);
    let carnage_p95 = percentile(&carnage_times, 0.95);

    println!(
        "1-line trait signature edit in bench-core (fixtures/bench-ws, n={iterations}):"
    );
    println!(
        "  cargo check --workspace : p50={cargo_p50:7.2} ms  p95={cargo_p95:7.2} ms  (crates checked: {cargo_crates_checked}/6)"
    );
    println!(
        "  carnage check (fallback)    : p50={carnage_p50:7.2} ms  p95={carnage_p95:7.2} ms  (crates checked: {carnage_crates_checked}/6, fallback={carnage_fallback_count}/{iterations})"
    );
    println!(
        "  fault injection         : bench-core alone PASS, cargo --workspace FAIL, carnage check FAIL (downstream caller in bench-engine caught)"
    );

    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
