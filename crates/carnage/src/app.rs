use std::env;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode};

use crate::{
    analyze, check, ci, daemon, driver_client, header, impact, init, seed, workspace,
};
use daemon::{DaemonDriverHealth, DaemonRequest, DaemonResponse};

use crate::cli::{
    CliOptions, ParsedCli, Subcommand, USAGE, format_analyze_output,
    format_check_output_with_driver, format_doctor_json, format_doctor_output,
    format_fast_path_test_output_with_log, format_ratchet_output, format_status_output,
    parse_cli_args,
};

fn should_skip_driver_health_probe(
    ok: bool,
    mode: &str,
    driver_health: &DaemonDriverHealth,
) -> bool {
    (ok && mode == "daemon-driver-targeted")
        || matches!(
            driver_health,
            DaemonDriverHealth::Ready | DaemonDriverHealth::Warning(_)
        )
}

fn warn_driver(
    ws: &std::path::Path,
    json: bool,
    ok: bool,
    mode: &str,
    reason: Option<&str>,
    driver_health: &DaemonDriverHealth,
) {
    if should_skip_driver_health_probe(ok, mode, driver_health) {
        if !(ok && mode == "daemon-driver-targeted") {
            match driver_health {
                DaemonDriverHealth::Ready => {
                    if mode.starts_with("fallback-")
                        && crate::cli::should_warn_driver(json, mode)
                        && let Some(warning) =
                            driver_client::fallback_driver_warning(reason, Some(true))
                    {
                        eprintln!("{warning}");
                    }
                }
                DaemonDriverHealth::Warning(warning) => {
                    eprintln!("{warning}");
                }
                DaemonDriverHealth::Unknown => {}
            }
        }
        return;
    }
    // Report ABI failures on stderr even when stdout carries JSON.
    if let Some(warning) =
        driver_client::format_driver_warning(&driver_client::probe_driver_health(ws))
    {
        eprintln!("{warning}");
    } else if mode.starts_with("fallback-") && crate::cli::should_warn_driver(json, mode) {
        let ready = match daemon::send_request(ws, &DaemonRequest::Status) {
            Ok(DaemonResponse::Status(status)) => Some(status.driver_ready),
            _ => None,
        };
        if let Some(warning) = driver_client::fallback_driver_warning(reason, ready) {
            eprintln!("{warning}");
        }
    }
}

fn ensure_daemon(ws_dir: &std::path::Path) -> Result<(), String> {
    if let Ok(DaemonResponse::Status(st)) = daemon::send_request(ws_dir, &DaemonRequest::Status) {
        if st.binary_id == daemon::current_binary_id() {
            return Ok(());
        }
        // Stale daemon binary detected after upgrade: shut it down and restart cleanly.
        let _ = daemon::send_request(ws_dir, &DaemonRequest::Shutdown);
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let _ = workspace::ensure_cache_dir(ws_dir);
    let log_path = workspace::daemon_log_path(ws_dir);
    #[allow(clippy::disallowed_types)]
    let stderr_stdio = std::fs::File::create(&log_path)
        .map(std::process::Stdio::from)
        .unwrap_or_else(|_| std::process::Stdio::null());
    let mut child = Command::new(exe)
        .arg("daemon")
        .arg("-w")
        .arg(ws_dir)
        .env_remove("CARNAGE_PACKAGE")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(stderr_stdio)
        .spawn()
        .map_err(|e| format!("spawn daemon: {e}"))?;
    for _ in 0..600 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if daemon::send_request(ws_dir, &DaemonRequest::Status).is_ok() {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            return Err(format!(
                "daemon exited early ({status}); see {}:\n{}",
                log_path.display(),
                log.trim()
            ));
        }
    }
    let log = std::fs::read_to_string(&log_path).unwrap_or_default();
    Err(format!(
        "daemon did not become ready within 60s; see {}:\n{}",
        log_path.display(),
        log.trim()
    ))
}

pub fn run() -> ExitCode {
    if let Some(code) = check::maybe_run_rustc_wrapper() {
        return code;
    }
    if let Some(code) = crate::hot_runner::maybe_run_hot_worker() {
        return code;
    }
    if let Some(code) = crate::cgr1::producer::maybe_run_cgr1_cli() {
        return code;
    }
    let raw_args: Vec<String> = env::args().collect();
    let default_ws_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let default_verbose =
        env::var("CARNAGE_VERBOSE").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let opts = match parse_cli_args(&raw_args, default_ws_dir, default_verbose) {
        Ok(ParsedCli::Version) => {
            println!("carnage {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Ok(ParsedCli::Header(header_args)) => {
            return header::run_header_wrapper(&header_args);
        }
        Ok(ParsedCli::Help { exit_code }) => {
            eprintln!("{USAGE}");
            return ExitCode::from(exit_code);
        }
        Ok(ParsedCli::Command(opts)) => opts,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };

    let CliOptions {
        cmd,
        ws_dir,
        ws_dirs,
        package,
        json_out,
        card_out,
        tcb_crates: core_crates,
        apply_hot: _,
        prune: _,
        unlock,
        ratchet_categories,
        from_profile,
        profile_secs: _,
        verbose,
        force,
        do_init,
        do_update,
        check_only,
        test_args,
        bin_name,
        base_ref,
        head_ref,
        old_files,
        new_files,
        passthrough_args,
        cargo_extra_args,
        into_target,
        seed_action,
        seed_profile,
        max_commits: _,
        seed_test: _,
        live_check: _,
        ci_action,
        ci_event,
        ci_base_sha,
        ci_rustflags,
        ci_force_full,
        ci_skip_clippy,
        ci_skip_ratchet,
        ci_dogfood_check,
        ci_save_seed,
        ci_cache_hit,
        explain,
        format_git_mq,
        color_mode,
    } = *opts;
    let pkg = package.or_else(|| env::var("CARNAGE_PACKAGE").ok().filter(|s| !s.is_empty()));
    let client_env: Option<std::collections::BTreeMap<String, String>> =
        Some(env::vars().collect());
    let cmd = cmd.as_str();

    match Subcommand::parse(cmd) {
        Some(Subcommand::Ratchet) => {
            let read_only = analyze::ratchet_read_only(check_only);
            if do_init && read_only {
                eprintln!("carnage ratchet error: cannot update ratchet in read-only mode");
                return ExitCode::from(1);
            }
            if do_init && let Err(e) = init::run_init(&ws_dir, force) {
                eprintln!("carnage ratchet --init error: {e}");
                return ExitCode::from(1);
            }
            match analyze::run_ratchet_with_categories(
                &ws_dir,
                do_init || do_update || force,
                check_only,
                unlock,
                &ratchet_categories,
            ) {
                Ok(res) => {
                    if json_out {
                        match serde_json::to_string_pretty(&res) {
                            Ok(json) => println!("{json}"),
                            Err(e) => {
                                eprintln!("carnage ratchet error: {e}");
                                return ExitCode::from(1);
                            }
                        }
                    } else if res.ok {
                        println!("{}", format_ratchet_output(&res, read_only));
                    } else {
                        eprintln!("{}", format_ratchet_output(&res, read_only));
                    }
                    if res.ok {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("carnage ratchet error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some(Subcommand::Analyze) => match analyze::run_analyze(&ws_dir) {
            Ok(report) => {
                if core_crates {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string(&report.tcb_crates).unwrap_or_default()
                        );
                    } else {
                        for name in report.tcb_crates {
                            println!("{name}");
                        }
                    }
                } else if json_out {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                } else {
                    let missing = !card_out && driver_client::locate_driver_binary().is_none();
                    print!("{}", format_analyze_output(&report, card_out, missing));
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("carnage analyze error: {e}");
                ExitCode::from(1)
            }
        },
        Some(Subcommand::Init) => match init::run_init(&ws_dir, force) {
            Ok(report) => {
                if json_out {
                    let mut m = serde_json::Map::new();
                    m.insert("created".into(), serde_json::to_value(&report.created).unwrap_or_default());
                    m.insert("overwritten".into(), serde_json::to_value(&report.overwritten).unwrap_or_default());
                    m.insert("skipped".into(), serde_json::to_value(&report.skipped).unwrap_or_default());
                    println!("{}", serde_json::Value::Object(m));
                } else {
                    for p in &report.created {
                        println!("created:     {}", p.display());
                    }
                    for p in &report.overwritten {
                        println!("overwritten: {}", p.display());
                    }
                    for p in &report.skipped {
                        println!("skipped:     {}", p.display());
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("carnage init error: {e}");
                ExitCode::from(1)
            }
        },
        Some(Subcommand::InstallDriver) => match driver_client::install_driver() {
            Ok(path) => {
                if json_out {
                    let mut m = serde_json::Map::new();
                    m.insert("ok".into(), serde_json::Value::Bool(true));
                    m.insert("driver_path".into(), serde_json::to_value(&path).unwrap_or_default());
                    println!("{}", serde_json::Value::Object(m));
                } else {
                    println!("carnage-driver installed ({})", path.display());
                    println!(
                        "{}",
                        driver_client::format_driver_health_status(
                            &driver_client::probe_driver_at(&ws_dir, Some(&path))
                        )
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("carnage install-driver error: {e}");
                ExitCode::from(1)
            }
        },
        Some(Subcommand::Doctor) => {
            let health = driver_client::probe_driver_health(&ws_dir);
            let driver_status = driver_client::format_driver_health_status(&health);
            let (rustc_ver, driver_bin) = match &health {
                driver_client::DriverHealth::Ready {
                    path,
                    rustc_version,
                    ..
                }
                | driver_client::DriverHealth::AbiMismatch {
                    path,
                    rustc_version,
                    ..
                } => (rustc_version.clone(), path.display().to_string()),
                driver_client::DriverHealth::Missing => (
                    Command::new("rustc").arg("--version").output().map_or_else(
                        |_| "missing".into(),
                        |o| String::from_utf8_lossy(&o.stdout).trim().to_string(),
                    ),
                    "missing (run `carnage install-driver`)".into(),
                ),
            };
            let daemon_status = match daemon::send_request(&ws_dir, &DaemonRequest::Status) {
                Ok(DaemonResponse::Status(st)) => Some(st),
                _ => None,
            };
            let log_path = daemon_status
                .as_ref()
                .and_then(|st| st.daemon_log_path.as_deref())
                .map(PathBuf::from)
                .unwrap_or_else(|| workspace::daemon_log_path(&ws_dir));
            if json_out {
                let info = format_doctor_json(
                    &rustc_ver,
                    &driver_bin,
                    &driver_status,
                    daemon_status.as_ref(),
                    &ws_dir,
                    &log_path,
                );
                println!("{}", serde_json::to_string(&info).unwrap());
            } else {
                print!(
                    "{}",
                    format_doctor_output(
                        &rustc_ver,
                        &driver_status,
                        daemon_status.as_ref(),
                        &ws_dir,
                        &log_path,
                    )
                );
            }
            ExitCode::SUCCESS
        }
        Some(Subcommand::Daemon) => match daemon::serve(&ws_dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("carnage daemon error: {e}");
                ExitCode::from(1)
            }
        },
        Some(Subcommand::Stop) => match daemon::send_request(&ws_dir, &DaemonRequest::Shutdown) {
            Ok(DaemonResponse::Ack(msg)) => {
                if !json_out {
                    println!("carnage daemon: {msg}");
                }
                ExitCode::SUCCESS
            }
            Ok(other) => {
                eprintln!("unexpected response: {other:?}");
                ExitCode::from(1)
            }
            Err(e) => {
                eprintln!("carnage stop error: {e}");
                ExitCode::from(1)
            }
        },
        Some(Subcommand::Check) => {
            let is_tty = std::io::stderr().is_terminal();
            let color = !json_out && is_tty;
            let req = match &pkg {
                Some(p) => DaemonRequest::CheckScoped {
                    package: p.clone(),
                    color,
                    client_env: client_env.clone(),
                },
                None => DaemonRequest::Check {
                    color,
                    client_env: client_env.clone(),
                },
            };
            let (report_res, driver_health) = match daemon::send_request(&ws_dir, &req) {
                Ok(resp) => match resp.into_check() {
                    Ok((rep, health)) => (Ok(rep), health),
                    Err(Some(e)) => (Err(e), DaemonDriverHealth::Unknown),
                    Err(None) => (
                        check::run_check_scoped_with_color(&ws_dir, pkg.as_deref(), color),
                        DaemonDriverHealth::Unknown,
                    ),
                },
                Err(_) => (
                    check::run_check_scoped_with_color(&ws_dir, pkg.as_deref(), color),
                    DaemonDriverHealth::Unknown,
                ),
            };
            let (ok, mode, reason) = report_res.as_ref().map_or((false, "", None), |r| {
                (r.ok, r.mode.as_str(), r.fallback_reason.as_deref())
            });
            warn_driver(&ws_dir, json_out, ok, mode, reason, &driver_health);
            match report_res {
                Ok(report) => {
                    if json_out {
                        println!("{}", serde_json::to_string(&report).unwrap());
                    } else {
                        let out = format_check_output_with_driver(&report, color, verbose, false);
                        if !out.is_empty() {
                            eprint!("{out}");
                        }
                    }
                    if report.ok {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("carnage check error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some(Subcommand::Test) => {
            if let Err(e) = ensure_daemon(&ws_dir) {
                warn_driver(
                    &ws_dir,
                    json_out,
                    false,
                    "",
                    None,
                    &DaemonDriverHealth::Unknown,
                );
                eprintln!("carnage test error: {e}");
                return ExitCode::from(1);
            }
            let is_tty = std::io::stdout().is_terminal();
            let stream = !json_out;
            let color = !json_out && is_tty;
            let req = match &pkg {
                Some(p) => DaemonRequest::TestScoped {
                    package: p.clone(),
                    test_args,
                    stream,
                    color,
                    client_env: client_env.clone(),
                },
                None => DaemonRequest::Test {
                    test_args,
                    stream,
                    color,
                    client_env: client_env.clone(),
                },
            };
            let mut streamed_any = false;
            let resp = if stream {
                daemon::send_request_streaming(&ws_dir, &req, |is_stderr, data| {
                    streamed_any = true;
                    if is_stderr {
                        let mut err = std::io::stderr().lock();
                        let _ = err.write_all(data.as_bytes());
                        let _ = err.flush();
                    } else {
                        let mut out = std::io::stdout().lock();
                        let _ = out.write_all(data.as_bytes());
                        let _ = out.flush();
                    }
                })
            } else {
                daemon::send_request(&ws_dir, &req)
            };
            let (resp_report, driver_health) = match resp {
                Ok(r) => match r.into_test() {
                    Ok((rep, health)) => (Ok(Ok(rep)), health),
                    Err(Some(e)) => (Ok(Err(e)), DaemonDriverHealth::Unknown),
                    Err(None) => (
                        Ok(Err("unexpected daemon response".into())),
                        DaemonDriverHealth::Unknown,
                    ),
                },
                Err(e) => (Err(e), DaemonDriverHealth::Unknown),
            };
            let (ok, mode, reason) = match &resp_report {
                Ok(Ok(r)) => (r.ok, r.mode.as_str(), r.fallback_reason.as_deref()),
                _ => (false, "", None),
            };
            warn_driver(&ws_dir, json_out, ok, mode, reason, &driver_health);
            match resp_report {
                Ok(Ok(report)) => {
                    if json_out {
                        println!("{}", serde_json::to_string(&report).unwrap());
                    } else {
                        let log_path = workspace::daemon_log_path(&ws_dir);
                        let out = format_fast_path_test_output_with_log(
                            &report,
                            color,
                            verbose,
                            Some(&log_path),
                        );
                        if !out.is_empty() {
                            print!("{out}");
                        }
                        if !report.ok && !streamed_any {
                            if !report.tests_failed.is_empty() {
                                eprintln!("FAILED tests: {:?}", report.tests_failed);
                            }
                            if !report.stderr.is_empty() {
                                eprint!("{}", report.stderr);
                            }
                        }
                    }
                    if report.ok {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(report.exit_code.clamp(1, 255) as u8)
                    }
                }
                Ok(Err(e)) => {
                    eprintln!("carnage test error: {e}");
                    ExitCode::from(1)
                }
                Err(e) => {
                    eprintln!(
                        "carnage test requires running daemon (`carnage daemon -w <dir>`): {e}"
                    );
                    ExitCode::from(1)
                }
            }
        }
        Some(Subcommand::Run) => {
            let target_bin = bin_name.clone().or_else(|| pkg.clone());
            let bypass_debug_shortcut = cargo_extra_args.iter().any(|a| {
                a == "--release"
                    || a == "-r"
                    || a == "--profile"
                    || a.starts_with("--profile=")
                    || a == "--example"
                    || a.starts_with("--example=")
                    || a == "--features"
                    || a.starts_with("--features=")
                    || a == "-F"
                    || a == "--all-features"
                    || a == "--no-default-features"
                    || a == "--target"
                    || a.starts_with("--target=")
            });
            // Fast path when daemon is already warm: fail fast in 12-60ms on compile errors,
            // or execute the cached debug binary directly on no-change (~2-5ms, zero cargo overhead).
            let color = std::io::stderr().is_terminal();
            let req = match &pkg {
                Some(p) => DaemonRequest::CheckScoped {
                    package: p.clone(),
                    color,
                    client_env: client_env.clone(),
                },
                None => DaemonRequest::Check {
                    color,
                    client_env: client_env.clone(),
                },
            };
            if !bypass_debug_shortcut
                && let Ok(resp) = daemon::send_request(&ws_dir, &req)
                && let Ok((res, _)) = resp.into_check()
            {
                if !res.ok {
                    eprintln!("carnage run [{}] FAIL ({:.2}ms)", res.mode, res.elapsed_ms);
                    if !res.stderr.is_empty() {
                        eprintln!("{}", res.stderr);
                    }
                    return ExitCode::from(1);
                }
                if res.mode == "daemon-no-change"
                    && let Some(ref bname) = target_bin
                {
                    let bin_path = ws_dir.join("target").join("debug").join(bname);
                    if bin_path.is_file() {
                        let status = Command::new(&bin_path)
                            .args(&passthrough_args)
                            .current_dir(&ws_dir)
                            .status();
                        return match status {
                            Ok(s) => ExitCode::from(s.code().unwrap_or(1) as u8),
                            Err(e) => {
                                eprintln!("carnage run exec error: {e}");
                                ExitCode::from(1)
                            }
                        };
                    }
                }
            }
            // Fallback / rebuild path: invoke `cargo run` with all forwarded flags and inherited stdio.
            let mut cmd = Command::new("cargo");
            cmd.arg("run").current_dir(&ws_dir);
            if let Some(ref p) = pkg {
                cmd.arg("-p").arg(p);
            }
            if let Some(ref b) = bin_name {
                cmd.arg("--bin").arg(b);
            }
            cmd.args(&cargo_extra_args);
            if !passthrough_args.is_empty() {
                cmd.arg("--").args(&passthrough_args);
            }
            match cmd.status() {
                Ok(s) => ExitCode::from(s.code().unwrap_or(1) as u8),
                Err(e) => {
                    eprintln!("carnage run cargo error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some(Subcommand::Clippy) => {
            let mut cmd = Command::new("cargo");
            cmd.arg("clippy").current_dir(&ws_dir);
            if let Some(ref p) = pkg {
                cmd.arg("-p").arg(p);
            }
            if cargo_extra_args.is_empty() {
                cmd.arg("--all-targets");
            } else {
                cmd.args(&cargo_extra_args);
            }
            if passthrough_args.is_empty() {
                cmd.args(["--", "-D", "warnings"]);
            } else {
                cmd.arg("--").args(&passthrough_args);
            }
            match cmd.status() {
                Ok(s) => ExitCode::from(s.code().unwrap_or(1) as u8),
                Err(e) => {
                    eprintln!("carnage clippy error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some(Subcommand::ClassifyDiff) => {
            if !old_files.is_empty() || !new_files.is_empty() {
                if old_files.len() != new_files.len() {
                    eprintln!("--old and --new must be passed in matching pairs");
                    return ExitCode::from(2);
                }
                let mut is_body_only = true;
                for (old_p, new_p) in old_files.iter().zip(new_files.iter()) {
                    let (Ok(old_src), Ok(new_src)) = (
                        std::fs::read_to_string(old_p),
                        std::fs::read_to_string(new_p),
                    ) else {
                        is_body_only = false;
                        break;
                    };
                    let (Some(old_hdr), Some(new_hdr)) = (
                        crate::header::strip_concrete_bodies(&old_src),
                        crate::header::strip_concrete_bodies(&new_src),
                    ) else {
                        is_body_only = false;
                        break;
                    };
                    if old_hdr != new_hdr {
                        is_body_only = false;
                        break;
                    }
                }
                let blast_radius = if is_body_only {
                    "isolated"
                } else {
                    "pub-interface"
                };
                if json_out {
                    println!(
                        "{{\"blast_radius\":\"{blast_radius}\",\"files\":{}}}",
                        old_files.len()
                    );
                } else {
                    println!("{blast_radius}");
                }
                return ExitCode::SUCCESS;
            }
            let out = Command::new("git")
                .args(["diff", "--name-only", &format!("{base_ref}..{head_ref}")])
                .current_dir(&ws_dir)
                .output();
            let Ok(out) = out else {
                println!("pub-interface");
                return ExitCode::SUCCESS;
            };
            if !out.status.success() {
                println!("pub-interface");
                return ExitCode::SUCCESS;
            }
            let files: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect();
            let mut is_body_only = !files.is_empty();
            for f in &files {
                // Docs-only `.md` files never affect `.rmeta`.
                if f.ends_with(".md") {
                    continue;
                }
                // Fail closed on any other non-.rs file (C, Python, Bazel, Cargo.toml, etc.).
                if !f.ends_with(".rs") {
                    is_body_only = false;
                    break;
                }
                // Separate test files (tests/*.rs, src/**/tests/**, **/tests.rs, *_test.rs)
                // are never part of a library's `.rmeta` interface.
                if f.starts_with("tests/")
                    || f.contains("/tests/")
                    || f.ends_with("/tests.rs")
                    || f.ends_with("_test.rs")
                    || f.ends_with("_tests.rs")
                {
                    continue;
                }
                let old_out = Command::new("git")
                    .args(["show", &format!("{base_ref}:{f}")])
                    .current_dir(&ws_dir)
                    .output();
                let new_out = Command::new("git")
                    .args(["show", &format!("{head_ref}:{f}")])
                    .current_dir(&ws_dir)
                    .output();
                let (Ok(old_out), Ok(new_out)) = (old_out, new_out) else {
                    is_body_only = false;
                    break;
                };
                if !old_out.status.success() || !new_out.status.success() {
                    is_body_only = false;
                    break;
                }
                let old_src = String::from_utf8_lossy(&old_out.stdout);
                let new_src = String::from_utf8_lossy(&new_out.stdout);
                let (Some(old_hdr), Some(new_hdr)) = (
                    crate::header::strip_concrete_bodies(&old_src),
                    crate::header::strip_concrete_bodies(&new_src),
                ) else {
                    is_body_only = false;
                    break;
                };
                if old_hdr != new_hdr {
                    is_body_only = false;
                    break;
                }
            }
            let blast_radius = if is_body_only {
                "isolated"
            } else {
                "pub-interface"
            };
            if json_out {
                println!(
                    "{{\"blast_radius\":\"{blast_radius}\",\"files\":{}}}",
                    files.len()
                );
            } else {
                println!("{blast_radius}");
            }
            ExitCode::SUCCESS
        }
        Some(Subcommand::Status) => {
            let fallback_log_path = workspace::daemon_log_path(&ws_dir);
            if let Ok(DaemonResponse::Status(mut st)) =
                daemon::send_request(&ws_dir, &DaemonRequest::Status)
            {
                let health = match st.driver_path.as_deref() {
                    Some(path) => {
                        driver_client::probe_driver_at(&ws_dir, Some(std::path::Path::new(path)))
                    }
                    None => driver_client::probe_driver_health(&ws_dir),
                };
                let driver_hint = st
                    .driver_issue
                    .clone()
                    .unwrap_or_else(|| driver_client::format_driver_health_status(&health));
                st.driver_ready &= matches!(health, driver_client::DriverHealth::Ready { .. });
                if json_out {
                    let mut info = serde_json::to_value(&st).unwrap_or(serde_json::Value::Null);
                    info["driver_status"] = driver_hint.into();
                    if info["daemon_log_path"].is_null() {
                        info["daemon_log_path"] =
                            fallback_log_path.display().to_string().into();
                    }
                    println!("{info}");
                } else {
                    let driver_state = match health {
                        _ if st.driver_issue.is_some() => "abi-mismatch",
                        driver_client::DriverHealth::Ready { .. } if st.driver_ready => "ready",
                        driver_client::DriverHealth::Ready { .. } => "inactive",
                        driver_client::DriverHealth::Missing => "missing",
                        driver_client::DriverHealth::AbiMismatch { .. } => "abi-mismatch",
                    };
                    print!(
                        "{}",
                        format_status_output(&st, driver_state, &driver_hint, &fallback_log_path)
                    );
                }
                return ExitCode::SUCCESS;
            }
            let driver_hint = driver_client::format_driver_health_status(
                &driver_client::probe_driver_health(&ws_dir),
            );
            if json_out {
                let mut m = serde_json::Map::new();
                m.insert("daemon_running".into(), serde_json::Value::Bool(false));
                m.insert("driver_ready".into(), serde_json::Value::Bool(false));
                m.insert("driver_status".into(), serde_json::Value::String(driver_hint));
                m.insert(
                    "daemon_log_path".into(),
                    serde_json::Value::String(fallback_log_path.display().to_string()),
                );
                println!("{}", serde_json::Value::Object(m));
                return ExitCode::SUCCESS;
            }
            match workspace::WorkspaceState::load_cached(&ws_dir) {
                Some(st) => {
                    println!(
                        "carnage state: {} crates, {} tracked files (daemon stopped)",
                        st.crates.len(),
                        st.fingerprints.len()
                    );
                    println!("{driver_hint}");
                    ExitCode::SUCCESS
                }
                None => {
                    println!("carnage state: cold (run `carnage check` or `carnage daemon` first)");
                    println!("{driver_hint}");
                    ExitCode::SUCCESS
                }
            }
        }
        Some(Subcommand::Impact) => {
            let color = match impact::format::ColorMode::parse(&color_mode) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("carnage impact error: {e}");
                    return ExitCode::from(2);
                }
            };
            let impact_opts = impact::ImpactCliOptions {
                workspace_dir: ws_dir,
                base_ref: ci_base_sha.or(Some(base_ref)),
                head_ref,
                force_full: ci_force_full,
                explain,
                json_out,
                format_git_mq,
                color,
            };
            impact::run_impact_cli(&impact_opts)
        }
        Some(Subcommand::Ci) => {
            let color = match impact::format::ColorMode::parse(&color_mode) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("carnage ci error: {e}");
                    return ExitCode::from(2);
                }
            };
            let d = ci::CiOptions::from_env();
            let ci_opts = ci::CiOptions {
                workspace_dir: ws_dir,
                event: ci_event.unwrap_or(d.event),
                base_sha: ci_base_sha.or(d.base_sha),
                head_sha: head_ref,
                profile: seed_profile,
                extra_rustflags: ci_rustflags.or(d.extra_rustflags),
                force_full: ci_force_full || d.force_full,
                skip_clippy: ci_skip_clippy || d.skip_clippy,
                skip_ratchet: ci_skip_ratchet || d.skip_ratchet,
                dogfood_check: ci_dogfood_check || d.dogfood_check,
                save_seed: ci_save_seed || d.save_seed,
                save_ws_seed: d.save_ws_seed,
                cache_hit: ci_cache_hit.unwrap_or(d.cache_hit),
                explain: explain || d.explain,
                color,
                json_out,
                quiet: false,
            };
            ci::run_cli(ci_action.as_deref(), &ci_opts)
        }
        Some(Subcommand::Seed | Subcommand::InternalSeed) => {
            let targets = if ws_dirs.is_empty() {
                vec![ws_dir]
            } else {
                ws_dirs
            };
            if targets.len() > 1 && (into_target.is_some() || from_profile.is_some()) {
                eprintln!("carnage {cmd} error: --into/--from cannot be combined with multiple -w paths");
                return ExitCode::from(2);
            }
            let mut reports = Vec::with_capacity(targets.len());
            for target in &targets {
                let result = match seed_action.as_deref() {
                    Some("restore") => {
                        seed::restore_seed(target, into_target.as_deref(), &seed_profile)
                    }
                    Some("save") => seed::save_seed(target, from_profile.as_deref(), &seed_profile),
                    _ => seed::run_seed(target, into_target.as_deref(), &seed_profile),
                };
                match result {
                    Ok(report) => reports.push(report),
                    Err(e) => {
                        eprintln!("carnage {cmd} error ({}): {e}", target.display());
                        return ExitCode::from(1);
                    }
                }
            }
            if json_out {
                let out = if reports.len() == 1 {
                    serde_json::to_string_pretty(&reports[0]).unwrap_or_default()
                } else {
                    serde_json::to_string_pretty(&reports).unwrap_or_default()
                };
                println!("{out}");
            } else {
                for report in &reports {
                    println!("{}", seed::format_seed_card(report));
                }
            }
            if reports.iter().all(|r| r.ok) {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        None => {
            eprintln!("unknown command: {cmd}");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::should_skip_driver_health_probe;
    use crate::daemon::DaemonDriverHealth;

    #[test]
    fn driver_health_probe_skips_when_driver_or_daemon_health_verified() {
        assert!(should_skip_driver_health_probe(
            true,
            "daemon-driver-targeted",
            &DaemonDriverHealth::Unknown
        ));
        assert!(should_skip_driver_health_probe(
            true,
            "daemon-no-change",
            &DaemonDriverHealth::Ready
        ));
        assert!(should_skip_driver_health_probe(
            true,
            "daemon-body-only",
            &DaemonDriverHealth::Warning("WARNING: driver: abi-mismatch".into())
        ));
        assert!(!should_skip_driver_health_probe(
            false,
            "daemon-driver-error",
            &DaemonDriverHealth::Unknown
        ));
        assert!(!should_skip_driver_health_probe(
            false,
            "daemon-driver-targeted",
            &DaemonDriverHealth::Unknown
        ));
        assert!(!should_skip_driver_health_probe(
            true,
            "daemon-body-only",
            &DaemonDriverHealth::Unknown
        ));
        assert!(!should_skip_driver_health_probe(
            true,
            "fallback-full",
            &DaemonDriverHealth::Unknown
        ));
    }
}
