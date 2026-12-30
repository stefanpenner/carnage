#![forbid(unsafe_code)]

//! Carnage-only local verification and timing runner for `benchmarks/blood/`.
//!
//! This binary does NOT produce a 3-way Blood comparison on its own unless a Blood
//! toolchain is explicitly supplied via `--blood <path>`.
//!
//! Usage:
//!   cargo run --release --bin blood_examples_bench                       # verify + local timing (all W1..W16 + rbench)
//!   cargo run --release --bin blood_examples_bench -- --check            # analyze + ratchet + tests (>0 passed) only
//!   cargo run --release --bin blood_examples_bench -- --blood <path>     # verify Blood binary path alongside local run

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Output, Stdio};
use std::sync::{mpsc, Condvar, Mutex};
use std::time::{Duration, Instant};

use blood_examples::bench_cmd::format_command;

const SUITES: &[&str] = &["1brc", "wasm", "scheduler-eval", "rbench"];
const RBENCH_LIB_TEST_COUNT: usize = 51;
const CMD_TIMEOUT: Duration = Duration::from_secs(180);
const PIPE_DRAIN_GRACE: Duration = Duration::from_millis(200);

struct SchedCase {
    args: &'static [&'static str],
    workload: &'static str,
    runtime: &'static str,
    threads: &'static str,
    required_fields: &'static [(&'static str, &'static str)],
    expected_checksum: &'static str,
}

const SCHED_CASES: &[SchedCase] = &[
    SchedCase {
        args: &["w1", "rt", "8"],
        workload: "w1",
        runtime: "rayon",
        threads: "8",
        required_fields: &[("tasks", "1024"), ("steps", "25141248")],
        expected_checksum: "14514025601935434769",
    },
    SchedCase {
        args: &["w1", "rt", "8", "skewed"],
        workload: "w1",
        runtime: "rayon",
        threads: "8",
        required_fields: &[("tasks", "1024"), ("steps", "25141248")],
        expected_checksum: "8873138302088327670",
    },
    SchedCase {
        args: &["w2", "rt", "8"],
        workload: "w2",
        runtime: "rayon",
        threads: "8",
        required_fields: &[("tasks", "196417")],
        expected_checksum: "2667953151882038700",
    },
    SchedCase {
        args: &["w3", "rt", "8"],
        workload: "w3",
        runtime: "tokio",
        threads: "8",
        required_fields: &[("tasks", "256"), ("blocked_ns", "409600000")],
        expected_checksum: "16472199666848350984",
    },
    SchedCase {
        args: &["w4", "rt", "8", "pingpong"],
        workload: "w4",
        runtime: "tokio",
        threads: "8",
        required_fields: &[("msgs", "10000")],
        expected_checksum: "8651044438531591915",
    },
    SchedCase {
        args: &["w4", "rt", "8", "mpmc"],
        workload: "w4",
        runtime: "tokio",
        threads: "8",
        required_fields: &[("msgs", "100000")],
        expected_checksum: "15186977011465571885",
    },
    SchedCase {
        args: &["w5", "rt", "8", "8"],
        workload: "w5",
        runtime: "tokio",
        threads: "8",
        required_fields: &[("shards", "8"), ("status", "OK"), ("served", "2560")],
        expected_checksum: "3997575159752648406",
    },
    SchedCase {
        args: &["w6", "rt", "8"],
        workload: "w6",
        runtime: "tokio",
        threads: "8",
        required_fields: &[("os_threads", "8"), ("tasks", "64"), ("ops", "1280000")],
        expected_checksum: "8019868315163855111",
    },
    SchedCase {
        args: &["w6", "std", "8"],
        workload: "w6",
        runtime: "std",
        threads: "8",
        required_fields: &[("os_threads", "64"), ("tasks", "64"), ("ops", "1280000")],
        expected_checksum: "8019868315163855111",
    },
    SchedCase {
        args: &["w7", "rt", "8"],
        workload: "w7",
        runtime: "tokio",
        threads: "8",
        required_fields: &[("hogs", "8"), ("probes", "16"), ("samples", "800")],
        expected_checksum: "15195715773473823691",
    },
    SchedCase {
        args: &["w8", "rt", "8"],
        workload: "w8",
        runtime: "tokio",
        threads: "8",
        required_fields: &[("tasks", "100000")],
        expected_checksum: "11461728867786820306",
    },
    SchedCase {
        args: &["w9", "rt", "8", "64"],
        workload: "w9",
        runtime: "tokio",
        threads: "8",
        required_fields: &[("status", "OK"), ("rpcs", "64"), ("completed", "64")],
        expected_checksum: "3911876273976198835",
    },
    SchedCase {
        args: &["w10", "rt", "8", "32"],
        workload: "w10",
        runtime: "rayon",
        threads: "8",
        required_fields: &[("waves", "32"), ("jobs", "16384")],
        expected_checksum: "2358432701284703090",
    },
    SchedCase {
        args: &["w11", "rt", "8", "4"],
        workload: "w11",
        runtime: "tokio",
        threads: "8",
        required_fields: &[("rounds", "4")],
        expected_checksum: "9470725773039849374",
    },
    SchedCase {
        args: &["w12", "rt", "8", "8192"],
        workload: "w12",
        runtime: "tokio",
        threads: "8",
        required_fields: &[("n", "8192"), ("waves", "8")],
        expected_checksum: "12712364022929220313",
    },
    SchedCase {
        args: &["w13", "rt", "8", "lock"],
        workload: "w13",
        runtime: "tokio",
        threads: "8",
        required_fields: &[("mode", "lock"), ("rounds", "8")],
        expected_checksum: "16014718365234136651",
    },
    SchedCase {
        args: &["w14", "rt", "8"],
        workload: "w14",
        runtime: "tokio",
        threads: "8",
        required_fields: &[("waves", "16"), ("subs", "48")],
        expected_checksum: "2865018805991735232",
    },
    SchedCase {
        args: &["w15", "rt", "8", "bitrev"],
        workload: "w15",
        runtime: "tokio",
        threads: "8",
        required_fields: &[("order", "bitrev"), ("waves", "32"), ("n", "4096")],
        expected_checksum: "8519326690525656022",
    },
    SchedCase {
        args: &["w16", "rt", "8", "drain"],
        workload: "w16",
        runtime: "tokio",
        threads: "8",
        required_fields: &[("mode", "drain"), ("epochs", "10")],
        expected_checksum: "616718177770579547",
    },
];

struct CliArgs {
    check_only: bool,
    blood_path: Option<PathBuf>,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut check_only = false;
    let mut blood_path: Option<PathBuf> = None;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--check" => check_only = true,
            "--blood" => {
                let p = it
                    .next()
                    .ok_or_else(|| "--blood requires a path argument".to_string())?;
                blood_path = Some(PathBuf::from(p));
            }
            other => {
                return Err(format!(
                    "unknown argument '{other}'; usage: blood_examples_bench [--check] [--blood <path>]"
                ));
            }
        }
    }
    Ok(CliArgs {
        check_only,
        blood_path,
    })
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

struct PipeCapture {
    rx: mpsc::Receiver<Vec<u8>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

fn spawn_pipe_reader(mut pipe: Box<dyn Read + Send>) -> PipeCapture {
    let (tx, rx) = mpsc::sync_channel(1);
    let handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = pipe.read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    PipeCapture {
        rx,
        handle: Some(handle),
    }
}

fn collect_pipe_output(mut capture: PipeCapture, grace: Option<Duration>) -> Vec<u8> {
    let bytes = match grace {
        None => capture.rx.recv().unwrap_or_default(),
        Some(limit) => match capture.rx.recv_timeout(limit) {
            Ok(buf) => buf,
            Err(_) => return Vec::new(),
        },
    };
    if let Some(handle) = capture.handle.take() {
        let _ = handle.join();
    }
    bytes
}

fn kill_child_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        let pid = child.id();
        if pid > 0 {
            let _ = Command::new("kill")
                .args(["-KILL", "--", &format!("-{pid}")])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn run_command_with_timeout(
    cmd: &mut Command,
    label: &str,
    timeout: Duration,
) -> Result<Output, String> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{label}: failed to spawn {}: {e}", format_command(cmd)))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| format!("{label}: missing piped stdout"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| format!("{label}: missing piped stderr"))?;
    let out_capture = spawn_pipe_reader(Box::new(stdout_pipe));
    let err_capture = spawn_pipe_reader(Box::new(stderr_pipe));

    let deadline = Instant::now() + timeout;
    let wait_mu = Mutex::new(());
    let wait_cv = Condvar::new();
    let mut timed_out = false;
    let mut wait_err: Option<std::io::Error> = None;
    let mut exit_status = None;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_status = Some(status);
                break;
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    timed_out = true;
                    kill_child_tree(&mut child);
                    break;
                }
                let step = (deadline - now).min(Duration::from_millis(20));
                let guard = wait_mu.lock().unwrap_or_else(|e| e.into_inner());
                let _ = wait_cv.wait_timeout(guard, step);
            }
            Err(err) => {
                wait_err = Some(err);
                kill_child_tree(&mut child);
                break;
            }
        }
    }
    let drain_grace = if timed_out || wait_err.is_some() {
        Some(PIPE_DRAIN_GRACE)
    } else {
        None
    };
    let stdout = collect_pipe_output(out_capture, drain_grace);
    let stderr = collect_pipe_output(err_capture, drain_grace);
    if let Some(err) = wait_err {
        return Err(format!("{label}: failed to wait on child: {err}"));
    }
    if timed_out {
        return Err(format!(
            "{label}: timed out after {:.2}s\nstdout: {}\nstderr: {}",
            timeout.as_secs_f64(),
            String::from_utf8_lossy(&stdout).trim(),
            String::from_utf8_lossy(&stderr).trim()
        ));
    }
    let status = exit_status.ok_or_else(|| format!("{label}: missing child exit status"))?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn run_checked_nonempty(cmd: &mut Command, label: &str) -> Result<String, String> {
    let out = run_command_with_timeout(cmd, label, CMD_TIMEOUT)?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        return Err(format!(
            "{label}: exit {}\nstdout: {}\nstderr: {}",
            out.status,
            stdout.trim(),
            stderr.trim()
        ));
    }
    if stdout.trim().is_empty() {
        return Err(format!(
            "{label}: command exited 0 but produced empty stdout (stderr: {})",
            stderr.trim()
        ));
    }
    Ok(stdout)
}

/// Build a release binary via Cargo and resolve its exact artifact path from Cargo's JSON output.
/// Respects `CARGO_TARGET_DIR` and never falls back to `PATH` or a guessed target directory.
fn build_cargo_release_bin(
    manifest_path: &Path,
    package: Option<&str>,
    bin_name: &str,
    extra_env: &[(&str, &str)],
) -> Result<PathBuf, String> {
    let mut cmd = Command::new("cargo");
    cmd.args(["build", "--release", "--message-format=json", "--manifest-path"])
        .arg(manifest_path);
    if let Some(pkg) = package {
        cmd.args(["-p", pkg]);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .map_err(|e| {
            format!(
                "cargo build {bin_name}: failed to spawn {}: {e}",
                format_command(&cmd)
            )
        })?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(format!(
            "cargo build {bin_name}: {} exited {}\n{stderr}",
            format_command(&cmd),
            out.status
        ));
    }
    let mut found: Option<PathBuf> = None;
    for line in stdout.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if val.get("reason").and_then(|v| v.as_str()) != Some("compiler-artifact") {
            continue;
        }
        let target = match val.get("target") {
            Some(t) => t,
            None => continue,
        };
        let name_matches = target.get("name").and_then(|v| v.as_str()) == Some(bin_name);
        let is_bin = target
            .get("kind")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| arr.iter().any(|k| k.as_str() == Some("bin")));
        if name_matches
            && is_bin
            && let Some(exe) = val.get("executable").and_then(|v| v.as_str())
        {
            found = Some(PathBuf::from(exe));
        }
    }
    let exe = found.ok_or_else(|| {
        format!(
            "cargo build {bin_name}: succeeded but emitted no executable artifact for bin '{bin_name}'"
        )
    })?;
    if !exe.is_file() {
        return Err(format!(
            "cargo build {bin_name}: resolved artifact does not exist at {}",
            exe.display()
        ));
    }
    Ok(exe)
}

/// Parse libtest `test result: ok. N passed; F failed; ...` lines and require `total_passed > 0`
/// and zero failures.
fn parse_cargo_test_passed(stdout: &str, label: &str) -> Result<usize, String> {
    let mut summary_lines = 0usize;
    let mut total_passed = 0usize;
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("test result:") else {
            continue;
        };
        summary_lines += 1;
        let rest = rest.trim();
        if !rest.starts_with("ok.") {
            return Err(format!("{label}: non-ok test summary line: {trimmed}"));
        }
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let mut passed: Option<usize> = None;
        let mut failed: Option<usize> = None;
        for pair in tokens.windows(2) {
            let num = pair[0];
            let word = pair[1].trim_end_matches(';');
            if word == "passed" {
                passed = num.parse::<usize>().ok();
            } else if word == "failed" {
                failed = num.parse::<usize>().ok();
            }
        }
        let p = passed.ok_or_else(|| format!("{label}: missing passed count in '{trimmed}'"))?;
        let f = failed.ok_or_else(|| format!("{label}: missing failed count in '{trimmed}'"))?;
        if f != 0 {
            return Err(format!("{label}: {f} tests failed in '{trimmed}'"));
        }
        total_passed += p;
    }
    if summary_lines == 0 {
        return Err(format!(
            "{label}: no 'test result:' summary found in cargo test output"
        ));
    }
    if total_passed == 0 {
        return Err(format!("{label}: executed 0 tests (expected > 0)"));
    }
    Ok(total_passed)
}

fn validate_scheduler_result(stdout: &str, case: &SchedCase) -> Result<String, String> {
    let non_empty: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty.len() != 1 {
        return Err(format!(
            "scheduler-eval {:?}: expected exactly 1 RESULT line, got {} lines",
            case.args,
            non_empty.len()
        ));
    }
    let line = non_empty[0];
    let Some(body) = line.strip_prefix("RESULT ") else {
        return Err(format!(
            "scheduler-eval {:?}: missing 'RESULT ' prefix in '{line}'",
            case.args
        ));
    };
    let mut fields = BTreeMap::new();
    for tok in body.split_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            return Err(format!(
                "scheduler-eval {:?}: malformed token '{tok}' in '{line}'",
                case.args
            ));
        };
        if k.is_empty() || v.is_empty() {
            return Err(format!(
                "scheduler-eval {:?}: empty key/value '{tok}' in '{line}'",
                case.args
            ));
        }
        if fields.insert(k, v).is_some() {
            return Err(format!(
                "scheduler-eval {:?}: duplicate field '{k}' in '{line}'",
                case.args
            ));
        }
    }
    let check_eq = |k: &str, want: &str| -> Result<(), String> {
        let got = fields.get(k).copied().ok_or_else(|| {
            format!(
                "scheduler-eval {:?}: missing field '{k}' in '{line}'",
                case.args
            )
        })?;
        if got != want {
            return Err(format!(
                "scheduler-eval {:?}: field {k}={got}, expected {want}",
                case.args
            ));
        }
        Ok(())
    };
    check_eq("workload", case.workload)?;
    check_eq("runtime", case.runtime)?;
    check_eq("threads", case.threads)?;
    for &(k, want) in case.required_fields {
        check_eq(k, want)?;
    }
    for timing_key in ["elapsed_ns", "cpu_ns"] {
        let raw = fields.get(timing_key).copied().ok_or_else(|| {
            format!(
                "scheduler-eval {:?}: missing '{timing_key}' in '{line}'",
                case.args
            )
        })?;
        let val = raw.parse::<u64>().map_err(|_| {
            format!(
                "scheduler-eval {:?}: invalid u64 {timing_key}={raw}",
                case.args
            )
        })?;
        if val == 0 {
            return Err(format!(
                "scheduler-eval {:?}: {timing_key} must be > 0",
                case.args
            ));
        }
    }
    let got_checksum = fields.get("checksum").copied().ok_or_else(|| {
        format!(
            "scheduler-eval {:?}: missing checksum in '{line}'",
            case.args
        )
    })?;
    if got_checksum.parse::<u64>().is_err() {
        return Err(format!(
            "scheduler-eval {:?}: checksum '{got_checksum}' is not a valid u64",
            case.args
        ));
    }
    if got_checksum != case.expected_checksum {
        return Err(format!(
            "scheduler-eval {:?}: checksum mismatch: got {got_checksum}, expected {}",
            case.args, case.expected_checksum
        ));
    }
    Ok(line.to_string())
}

fn verify_suite(root: &Path, carnage: &Path, suite: &str) -> Result<(), String> {
    let dir = root.join("benchmarks/blood").join(suite);
    let manifest = dir.join("Cargo.toml");
    let t0 = Instant::now();

    // Run `cargo test` before offline `carnage analyze` / `carnage ratchet --check` so fresh
    // CI runners populate the cargo cache for these workspace-excluded standalone crates first.
    let passed = if suite == "rbench" {
        let lib_out = run_checked_nonempty(
            Command::new("cargo")
                .args(["test", "--quiet", "--lib", "--manifest-path"])
                .arg(&manifest),
            "cargo test --lib (rbench)",
        )?;
        let lib_passed = parse_cargo_test_passed(&lib_out, "cargo test --lib (rbench)")?;
        if lib_passed != RBENCH_LIB_TEST_COUNT {
            return Err(format!(
                "rbench --lib: expected exactly {RBENCH_LIB_TEST_COUNT} tests matching Blood parity, got {lib_passed}"
            ));
        }
        let prop_out = run_checked_nonempty(
            Command::new("cargo")
                .args(["test", "--quiet", "--test", "prop", "--manifest-path"])
                .arg(&manifest),
            "cargo test --test prop (rbench)",
        )?;
        let prop_passed = parse_cargo_test_passed(&prop_out, "cargo test --test prop (rbench)")?;
        lib_passed + prop_passed
    } else {
        let mut test_cmd = Command::new("cargo");
        test_cmd.args(["test", "--quiet"]);
        if suite == "wasm" {
            test_cmd.arg("--lib");
            if cfg!(target_os = "macos")
                && std::env::var_os("CC").is_none()
                && Path::new("/usr/bin/cc").is_file()
            {
                test_cmd.env("CC", "/usr/bin/cc");
            }
        }
        test_cmd.arg("--manifest-path").arg(&manifest);
        let test_out = run_checked_nonempty(&mut test_cmd, &format!("cargo test ({suite})"))?;
        parse_cargo_test_passed(&test_out, &format!("cargo test ({suite})"))?
    };

    let card = run_checked_nonempty(
        Command::new(carnage)
            .args(["analyze", "-w"])
            .arg(&dir)
            .arg("--card"),
        &format!("carnage analyze ({suite})"),
    )?;
    let summary = card.lines().next().unwrap_or("");
    if !summary.starts_with("CARNAGE_CARD|") {
        return Err(format!(
            "carnage analyze ({suite}): missing CARNAGE_CARD header in '{summary}'"
        ));
    }
    let ratchet_out = run_checked_nonempty(
        Command::new(carnage)
            .args(["ratchet", "-w"])
            .arg(&dir)
            .arg("--check"),
        &format!("carnage ratchet --check ({suite})"),
    )?;
    if !ratchet_out.contains("carnage ratchet: OK") {
        return Err(format!(
            "carnage ratchet --check ({suite}): missing OK marker in '{ratchet_out}'"
        ));
    }

    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("[ok] benchmarks/blood/{suite:<14} tests={passed:<3} {summary} ({ms:.0} ms)");
    Ok(())
}

fn run_scheduler_case(bin: &Path, case: &SchedCase) -> Result<String, String> {
    let label = format!("scheduler-eval {:?}", case.args);
    let out = run_checked_nonempty(Command::new(bin).args(case.args), &label)?;
    validate_scheduler_result(&out, case)
}

fn bench_scheduler_eval(root: &Path) -> Result<(), String> {
    let dir = root.join("benchmarks/blood/scheduler-eval");
    let rustflags = match std::env::var("RUSTFLAGS") {
        Ok(existing) if !existing.trim().is_empty() => format!("{existing} -C target-cpu=native"),
        _ => "-C target-cpu=native".to_string(),
    };
    let bin = build_cargo_release_bin(
        &dir.join("Cargo.toml"),
        None,
        "scheduler-eval",
        &[("RUSTFLAGS", &rustflags)],
    )?;
    println!(
        "\n=== benchmarks/blood/scheduler-eval (Carnage-only local run, all W1..W16, checksums verified) ==="
    );
    for case in SCHED_CASES {
        let validated = run_scheduler_case(&bin, case)?;
        println!("{validated}");
    }
    Ok(())
}

fn bench_rbench(root: &Path, carnage: &Path) -> Result<(), String> {
    let dir = root.join("benchmarks/blood/rbench");
    let warmup_out = run_checked_nonempty(
        Command::new("cargo")
            .args(["test", "--quiet", "--lib", "--manifest-path"])
            .arg(dir.join("Cargo.toml")),
        "warmup cargo test --lib rbench",
    )?;
    let lib_passed = parse_cargo_test_passed(&warmup_out, "warmup cargo test --lib rbench")?;
    if lib_passed != RBENCH_LIB_TEST_COUNT {
        return Err(format!(
            "rbench warmup: expected {RBENCH_LIB_TEST_COUNT} lib tests, got {lib_passed}"
        ));
    }
    let t0 = Instant::now();
    let out = run_command_with_timeout(
        Command::new(carnage).args(["test", "-w"]).arg(&dir),
        "carnage test rbench",
        CMD_TIMEOUT,
    )?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(format!(
            "carnage test rbench: exit {}\nstdout: {}\nstderr: {}",
            out.status,
            stdout.trim(),
            stderr.trim()
        ));
    }
    if stdout.trim().is_empty() && stderr.trim().is_empty() {
        return Err("carnage test rbench: exited 0 with empty stdout and stderr".into());
    }
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("\n=== benchmarks/blood/rbench ({RBENCH_LIB_TEST_COUNT} lib tests + separate prop test) ===");
    println!("carnage test (single local unedited run): {ms:.1} ms");
    Ok(())
}

fn verify_blood_binary(path: &Path) -> Result<String, String> {
    if !path.exists() {
        return Err(format!(
            "--blood path does not exist: {}",
            path.display()
        ));
    }
    let mut cmd = Command::new(path);
    cmd.arg("--version");
    let out = cmd
        .output()
        .map_err(|e| format!("--blood failed to spawn {}: {e}", format_command(&cmd)))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "--blood {} --version exited {}: {}",
            path.display(),
            out.status,
            stderr.trim()
        ));
    }
    let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if ver.is_empty() {
        return Err(format!(
            "--blood {} --version returned empty stdout",
            path.display()
        ));
    }
    Ok(ver)
}

fn run() -> Result<(), String> {
    let cli = parse_args()?;
    let root = repo_root();
    let carnage = build_cargo_release_bin(
        &root.join("Cargo.toml"),
        Some("carnage"),
        "carnage",
        &[],
    )?;

    if cli.check_only {
        println!(
            "=== Blood example benchmarks check (carnage={} | analyze + ratchet + tests) ===",
            carnage.display()
        );
    } else if let Some(blood) = &cli.blood_path {
        let ver = verify_blood_binary(blood)?;
        println!(
            "=== Carnage-only local verification + timing runner (carnage={} | validated blood --version={ver}; NOT a 3-way Blood comparison) ===",
            carnage.display()
        );
    } else {
        println!(
            "=== Carnage-only local verification and timing runner (NOT a 3-way Blood comparison; pass --blood <path> for Blood toolchain) ==="
        );
        println!("carnage binary: {}", carnage.display());
    }

    for suite in SUITES {
        verify_suite(&root, &carnage, suite)?;
    }
    if cli.check_only {
        return Ok(());
    }
    bench_scheduler_eval(&root)?;
    bench_rbench(&root, &carnage)?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("blood_examples_bench error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cargo_test_passed_rejects_empty_and_zero_passed() {
        assert!(parse_cargo_test_passed("", "empty").is_err());
        assert!(parse_cargo_test_passed(
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;",
            "zero"
        )
        .is_err());
        assert!(parse_cargo_test_passed(
            "test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out;",
            "failed"
        )
        .is_err());
        assert_eq!(
            parse_cargo_test_passed(
                "test result: ok. 51 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;",
                "rbench"
            )
            .unwrap(),
            51
        );
    }

    #[test]
    fn validate_scheduler_result_rejects_empty_bad_marker_and_wrong_checksum() {
        let case = &SCHED_CASES[0];
        assert!(validate_scheduler_result("", case).is_err());
        assert!(validate_scheduler_result("OK workload=w1", case).is_err());
        assert!(validate_scheduler_result(
            "RESULT workload=w1 runtime=rayon threads=8 setup_ns=1 elapsed_ns=10 cpu_ns=10 tasks=1024 steps=25141248 checksum=999",
            case
        )
        .is_err());
        assert!(validate_scheduler_result(
            "RESULT workload=w1 runtime=rayon threads=8 setup_ns=1 elapsed_ns=10 cpu_ns=10 tasks=1024 steps=25141248 checksum=14514025601935434769",
            case
        )
        .is_ok());
    }

    #[test]
    fn run_command_with_timeout_kills_hung_subprocess() {
        let err = run_command_with_timeout(
            Command::new("sleep").arg("10"),
            "hung-sleep",
            Duration::from_millis(80),
        )
        .expect_err("hung process must time out");
        assert!(err.contains("timed out"), "unexpected error: {err}");
    }

    #[cfg(unix)]
    #[test]
    fn run_command_with_timeout_does_not_hang_on_grandchild_holding_pipe() {
        let start = Instant::now();
        let err = run_command_with_timeout(
            Command::new("sh").args(["-c", "sleep 10 & sleep 10"]),
            "hung-grandchild",
            Duration::from_millis(80),
        )
        .expect_err("hung process group must time out");
        assert!(err.contains("timed out"), "unexpected error: {err}");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "timeout hung waiting for descendant pipe: {:?}",
            start.elapsed()
        );
    }
}
