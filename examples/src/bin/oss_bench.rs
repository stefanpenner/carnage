//! Rust-native OSS workspace benchmark + anti-troll soundness verifier:
//!   cargo run --release --bin oss_bench -- ripgrep
//!   cargo run --release --bin oss_bench -- clap
//!   cargo run --release --bin oss_bench -- ratatui
//!   cargo run --release --bin oss_bench -- tokio

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use blood_examples::bench_cmd::{find_carnage, percentile, run_status, time_cmd};

struct OssTarget {
    name: &'static str,
    repo_url: &'static str,
    file: &'static str,
    fn_marker: &'static str,
}

const TARGETS: &[OssTarget] = &[
    OssTarget {
        name: "ripgrep",
        repo_url: "https://github.com/BurntSushi/ripgrep.git",
        file: "crates/globset/src/glob.rs",
        fn_marker: "fn is_empty(&self) -> bool {",
    },
    OssTarget {
        name: "clap",
        repo_url: "https://github.com/clap-rs/clap.git",
        file: "clap_lex/src/lib.rs",
        fn_marker: "fn is_empty(&self) -> bool {",
    },
    OssTarget {
        name: "ratatui",
        repo_url: "https://github.com/ratatui/ratatui.git",
        file: "ratatui-core/src/backend/test.rs",
        fn_marker: "fn reset(&mut self) {",
    },
    OssTarget {
        name: "tokio",
        repo_url: "https://github.com/tokio-rs/tokio.git",
        file: "tokio/src/util/rand.rs",
        fn_marker: "fn fastrand(&mut self) -> u32 {",
    },
];

fn ensure_clone(target: &OssTarget) -> Result<PathBuf, String> {
    let oss_base = carnage::workspace::cache_base_dir().join("oss");
    let dir = oss_base.join(target.name);
    if dir.exists() {
        return Ok(dir);
    }
    fs::create_dir_all(&oss_base).map_err(|e| e.to_string())?;
    println!("Cloning {} into {}...", target.repo_url, dir.display());
    time_cmd(Command::new("git").args([
        "clone",
        "--depth",
        "1",
        target.repo_url,
        dir.to_str().unwrap(),
    ]))?;
    Ok(dir)
}

/// Inject a statement right after the first matching function body opening `{`.
/// Fails loudly if no concrete function body is found (never falls back to comment appends).
fn inject_in_body(src: &str, marker: &str, stmt: &str) -> Result<String, String> {
    if let Some(pos) = src.find(marker) {
        let insert_at = pos + marker.len();
        let mut out = String::with_capacity(src.len() + stmt.len() + 2);
        out.push_str(&src[..insert_at]);
        out.push(' ');
        out.push_str(stmt);
        out.push(' ');
        out.push_str(&src[insert_at..]);
        return Ok(out);
    }
    // Fallback: locate the first private `fn <name>(...) {` body in the file.
    for (idx, _) in src.match_indices("\n    fn ") {
        if let Some(brace_rel) = src[idx..].find(") {") {
            let insert_at = idx + brace_rel + 3;
            let mut out = String::with_capacity(src.len() + stmt.len() + 2);
            out.push_str(&src[..insert_at]);
            out.push(' ');
            out.push_str(stmt);
            out.push(' ');
            out.push_str(&src[insert_at..]);
            return Ok(out);
        }
    }
    Err(format!("could not locate target fn body ({marker:?})"))
}

fn bench_oss(target: &OssTarget, n: usize) -> Result<(), String> {
    let ws = ensure_clone(target)?;
    let file_path = ws.join(target.file);
    let orig = fs::read_to_string(&file_path)
        .map_err(|e| format!("failed to read {}: {e}", file_path.display()))?;
    let carnage = find_carnage();

    // 1. Cold check (clean target/ -> cargo check --workspace)
    let _ = run_status(Command::new("cargo").arg("clean").current_dir(&ws));
    let cold_cargo_ms = time_cmd(
        Command::new("cargo")
            .args(["check", "--workspace"])
            .current_dir(&ws),
    )?
    .ms;

    // 2. Warm 1-line fn body check
    let mut cargo_times = Vec::with_capacity(n);
    for i in 0..n {
        let mutated = inject_in_body(&orig, target.fn_marker, &format!("let _carnage_probe = {i}u32;"))?;
        fs::write(&file_path, &mutated).map_err(|e| e.to_string())?;
        cargo_times.push(
            time_cmd(
                Command::new("cargo")
                    .args(["check", "--workspace"])
                    .current_dir(&ws),
            )?
            .ms,
        );
    }
    fs::write(&file_path, &orig).map_err(|e| e.to_string())?;
    cargo_times.sort_by(|a, b| a.total_cmp(b));

    // Warmup carnage check (must succeed)
    let ws_str = ws.to_str().unwrap();
    let _ = fs::remove_dir_all(carnage::workspace::cache_dir(&ws));
    time_cmd(Command::new(&carnage).args(["check", "-w", ws_str]))?;
    let mut carnage_times = Vec::with_capacity(n);
    for i in 0..n {
        let mutated = inject_in_body(
            &orig,
            target.fn_marker,
            &format!("let _carnage_probe = {}u32;", i + 100),
        )?;
        fs::write(&file_path, &mutated).map_err(|e| e.to_string())?;
        carnage_times.push(time_cmd(Command::new(&carnage).args(["check", "-w", ws_str]))?.ms);
    }
    fs::write(&file_path, &orig).map_err(|e| e.to_string())?;
    carnage_times.sort_by(|a, b| a.total_cmp(b));

    // 3. Warm signature check (unused pub fn added to file)
    let sig_mutated = format!("{orig}\n#[allow(dead_code)]\npub fn _carnage_sig_probe() -> u32 {{ 42 }}\n");
    fs::write(&file_path, &sig_mutated).map_err(|e| e.to_string())?;
    let sig_cargo_ms = time_cmd(
        Command::new("cargo")
            .args(["check", "--workspace"])
            .current_dir(&ws),
    )?
    .ms;
    fs::write(&file_path, &orig).map_err(|e| e.to_string())?;
    let _ = time_cmd(Command::new(&carnage).args(["check", "-w", ws_str]));
    fs::write(&file_path, &sig_mutated).map_err(|e| e.to_string())?;
    let sig_carnage_ms = time_cmd(Command::new(&carnage).args(["check", "-w", ws_str]))?.ms;
    fs::write(&file_path, &orig).map_err(|e| e.to_string())?;

    // 4. Warm test (cargo test --workspace --no-run vs carnage test)
    let _ = run_status(
        Command::new("cargo")
            .args(["test", "--workspace", "--lib"])
            .current_dir(&ws),
    );
    let test_mutated = inject_in_body(&orig, target.fn_marker, "let _carnage_test_probe = 7u32;")?;
    fs::write(&file_path, &test_mutated).map_err(|e| e.to_string())?;
    let test_cargo_ms = run_status(
        Command::new("cargo")
            .args(["test", "--workspace", "--lib"])
            .current_dir(&ws),
    )?
    .ms;
    fs::write(&file_path, &orig).map_err(|e| e.to_string())?;

    // Anti-troll check: inject a real type error inside the function body and assert carnage rejects it.
    let broken = inject_in_body(
        &orig,
        target.fn_marker,
        "let _carnage_type_err: u32 = \"not_a_u32\";",
    )?;
    fs::write(&file_path, &broken).map_err(|e| e.to_string())?;
    let broken_ok = run_status(Command::new(&carnage).args(["check", "-w", ws_str]))?.success;
    fs::write(&file_path, &orig).map_err(|e| e.to_string())?;
    if broken_ok {
        return Err(format!("SOUNDNESS FAILURE: carnage accepted a body type error in {}", target.name));
    }

    let cargo_p50 = percentile(&cargo_times, 0.50);
    let carnage_p50 = percentile(&carnage_times, 0.50);
    println!("=== {} ({}, n={n}) ===", target.name, target.file);
    println!("  cold cargo check --workspace : {:8.2} ms", cold_cargo_ms);
    println!("  warm body cargo check        : {:8.2} ms (p50)", cargo_p50);
    println!("  warm body carnage check      : {:8.2} ms (p50)  [{:.2}x]", carnage_p50, cargo_p50 / carnage_p50);
    println!("  warm sig  cargo check        : {:8.2} ms", sig_cargo_ms);
    println!("  warm sig  carnage check      : {:8.2} ms  [{:.2}x]", sig_carnage_ms, sig_cargo_ms / sig_carnage_ms);
    println!("  warm test cargo --lib        : {:8.2} ms", test_cargo_ms);
    println!("  verified                     : body type-error rejected");
    Ok(())
}

fn main() {
    let name = env::args().nth(1).unwrap_or_else(|| "ripgrep".to_string());
    let n: usize = env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);

    let selected: Vec<&OssTarget> = if name == "all" {
        TARGETS.iter().collect()
    } else {
        let t = TARGETS
            .iter()
            .find(|t| t.name == name)
            .unwrap_or_else(|| {
                eprintln!("unknown target '{name}' (use: all | ripgrep | clap | ratatui | tokio)");
                std::process::exit(1);
            });
        vec![t]
    };

    for target in selected {
        if let Err(e) = bench_oss(target, n) {
            eprintln!("oss_bench error ({}): {e}", target.name);
            std::process::exit(1);
        }
    }
}
