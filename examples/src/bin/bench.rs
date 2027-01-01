//! Rust-native benchmark + anti-troll soundness verifier for warm 1-line `fn` body edits:
//!   cargo run --release --bin bench -- check
//!   cargo run --release --bin bench -- test
//!   cargo run --release --bin bench -- all

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

use blood_examples::bench_cmd::{
    RestoreGuard, ensure_carnage, must_replace, percentile, run_status, time_cmd,
};

fn bench_incremental_check(n: usize) -> Result<(), String> {
    let guard = RestoreGuard::new(PathBuf::from("examples/src/incremental.rs"))?;
    let orig = guard.orig().to_string();
    let carnage = ensure_carnage()?;
    let needle = "if qty >= 10 { 20 }";

    // Warmup cargo check
    time_cmd(Command::new("cargo").args(["check", "-p", "blood-examples"]))?;

    let mut cargo_times = Vec::with_capacity(n);
    for i in 0..n {
        let mutated = must_replace(&orig, needle, &format!("if qty >= 10 {{ {} }}", 21 + i))?;
        guard.write(&mutated)?;
        cargo_times.push(
            time_cmd(Command::new("cargo").args(["check", "-p", "blood-examples"]))?.ms,
        );
    }
    guard.restore()?;
    cargo_times.sort_by(|a, b| a.total_cmp(b));

    // Warmup carnage check (must succeed)
    time_cmd(Command::new(&carnage).args(["check", "-w", "."]))?;
    let mut carnage_times = Vec::with_capacity(n);
    for i in 0..n {
        let mutated = must_replace(&orig, needle, &format!("if qty >= 10 {{ {} }}", 31 + i))?;
        guard.write(&mutated)?;
        carnage_times.push(time_cmd(Command::new(&carnage).args(["check", "-w", "."]))?.ms);
    }
    guard.restore()?;
    carnage_times.sort_by(|a, b| a.total_cmp(b));

    // Anti-troll check: inject a real type error inside the function body and assert carnage rejects it.
    let broken = must_replace(&orig, needle, r#"if qty >= 10 { "not_a_u64" }"#)?;
    guard.write(&broken)?;
    let broken_ok = run_status(Command::new(&carnage).args(["check", "-w", "."]))?.success;
    guard.restore()?;
    if broken_ok {
        return Err("SOUNDNESS FAILURE: carnage check accepted a type error!".to_string());
    }

    let cargo_p50 = percentile(&cargo_times, 0.50);
    let carnage_p50 = percentile(&carnage_times, 0.50);
    println!("Warm 1-line fn body check (examples/src/incremental.rs, n={n}):");
    println!("  cargo check   : {:7.2} ms (p50)", cargo_p50);
    println!("  carnage check : {:7.2} ms (p50)  [{:.2}x]", carnage_p50, cargo_p50 / carnage_p50);
    println!("  verified      : type-error fault rejected, speedup confirmed");
    if carnage_p50 >= cargo_p50 {
        return Err(format!("SPEEDUP FAILURE: carnage ({carnage_p50:.2} ms) >= cargo ({cargo_p50:.2} ms)"));
    }
    Ok(())
}

fn bench_workspace_test(n: usize) -> Result<(), String> {
    let ws = Path::new("fixtures/bench-ws");
    let guard = RestoreGuard::new(ws.join("crates/bench-core/src/lib.rs"))?;
    let orig = guard.orig().to_string();
    let carnage = ensure_carnage()?;
    let needle = "base.wrapping_add(1)";

    // Warmup cargo test
    time_cmd(
        Command::new("cargo")
            .args(["test", "--workspace"])
            .current_dir(ws),
    )?;

    let mut cargo_times = Vec::with_capacity(n);
    for i in 0..n {
        let rep = format!("base.wrapping_add({} - {})", i + 1, i);
        let mutated = must_replace(&orig, needle, &rep)?;
        guard.write(&mutated)?;
        cargo_times.push(
            time_cmd(
                Command::new("cargo")
                    .args(["test", "--workspace"])
                    .current_dir(ws),
            )?
            .ms,
        );
    }
    guard.restore()?;
    cargo_times.sort_by(|a, b| a.total_cmp(b));

    // Start a fresh daemon on the benchmark fixture and wait for HotRunner warmup before timing.
    let _ = run_status(Command::new(&carnage).args(["stop", "-w", "fixtures/bench-ws"]));
    time_cmd(
        Command::new(&carnage)
            .args(["test", "-w", "fixtures/bench-ws"])
            .env("CARNAGE_HOT_RUNNER_WAIT_SECS", "60"),
    )?;
    let mut carnage_times = Vec::with_capacity(n);
    for i in 0..n {
        let rep = format!("base.wrapping_add({} - {})", i + 101, i + 100);
        let mutated = must_replace(&orig, needle, &rep)?;
        guard.write(&mutated)?;
        carnage_times.push(
            time_cmd(Command::new(&carnage).args(["test", "-w", "fixtures/bench-ws"]))?.ms,
        );
    }
    guard.restore()?;
    carnage_times.sort_by(|a, b| a.total_cmp(b));

    // Anti-troll check: inject a real logic bug inside compute_score_inner and assert carnage test fails.
    let broken = must_replace(&orig, needle, "base.wrapping_add(999)")?;
    guard.write(&broken)?;
    let broken_ok =
        run_status(Command::new(&carnage).args(["test", "-w", "fixtures/bench-ws"]))?.success;
    guard.restore()?;
    let _ = run_status(Command::new(&carnage).args(["stop", "-w", "fixtures/bench-ws"]));
    if broken_ok {
        return Err("SOUNDNESS FAILURE: carnage test passed with a broken body (edit was lost)!".to_string());
    }

    let cargo_p50 = percentile(&cargo_times, 0.50);
    let carnage_p50 = percentile(&carnage_times, 0.50);
    println!("Warm 1-line fn body test (fixtures/bench-ws, 6 crates, 11 tests, n={n}):");
    println!("  cargo test   : {:7.2} ms (p50)", cargo_p50);
    println!("  carnage test : {:7.2} ms (p50)  [{:.2}x]", carnage_p50, cargo_p50 / carnage_p50);
    println!("  verified     : logic-bug fault failed tests (edit applied), speedup confirmed");
    if carnage_p50 >= cargo_p50 {
        return Err(format!("SPEEDUP FAILURE: carnage ({carnage_p50:.2} ms) >= cargo ({cargo_p50:.2} ms)"));
    }
    Ok(())
}

fn main() {
    let mode = env::args().nth(1).unwrap_or_else(|| "all".to_string());
    let n: usize = env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);

    let res = match mode.as_str() {
        "check" => bench_incremental_check(n),
        "test" => bench_workspace_test(n),
        "all" => bench_incremental_check(n).and_then(|_| bench_workspace_test(n)),
        other => Err(format!("unknown mode '{other}' (use: check | test | all)")),
    };

    if let Err(e) = res {
        eprintln!("bench error: {e}");
        std::process::exit(1);
    }
}
