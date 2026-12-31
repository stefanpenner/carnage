//! Argument parsing and text rendering without terminal or filesystem access.
use crate::{analyze, check, daemon, rules_tiered};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subcommand {
    Check,
    Test,
    Run,
    Clippy,
    Status,
    Doctor,
    Daemon,
    Stop,
    Init,
    InstallDriver,
    Compare,
    ClassifyDiff,
    Impact,
    Seed,
    Ci,
    Analyze,
    Profile,
    Ratchet,
    InternalSeed,
    InternalBacktest,
}

impl Subcommand {
    pub const ALL: &'static [Self] = &[
        Self::Check,
        Self::Test,
        Self::Run,
        Self::Clippy,
        Self::Status,
        Self::Doctor,
        Self::Daemon,
        Self::Stop,
        Self::Init,
        Self::InstallDriver,
        Self::Compare,
        Self::ClassifyDiff,
        Self::Impact,
        Self::Seed,
        Self::Ci,
        Self::Analyze,
        Self::Profile,
        Self::Ratchet,
        Self::InternalSeed,
        Self::InternalBacktest,
    ];

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "check" => Some(Self::Check),
            "test" => Some(Self::Test),
            "run" => Some(Self::Run),
            "clippy" => Some(Self::Clippy),
            "status" => Some(Self::Status),
            "doctor" => Some(Self::Doctor),
            "daemon" => Some(Self::Daemon),
            "stop" => Some(Self::Stop),
            "init" => Some(Self::Init),
            "install-driver" => Some(Self::InstallDriver),
            "compare" => Some(Self::Compare),
            "classify-diff" => Some(Self::ClassifyDiff),
            "impact" => Some(Self::Impact),
            "seed" => Some(Self::Seed),
            "ci" => Some(Self::Ci),
            "analyze" => Some(Self::Analyze),
            "profile" => Some(Self::Profile),
            "ratchet" => Some(Self::Ratchet),
            "_seed" => Some(Self::InternalSeed),
            "_backtest" => Some(Self::InternalBacktest),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Test => "test",
            Self::Run => "run",
            Self::Clippy => "clippy",
            Self::Status => "status",
            Self::Doctor => "doctor",
            Self::Daemon => "daemon",
            Self::Stop => "stop",
            Self::Init => "init",
            Self::InstallDriver => "install-driver",
            Self::Compare => "compare",
            Self::ClassifyDiff => "classify-diff",
            Self::Impact => "impact",
            Self::Seed => "seed",
            Self::Ci => "ci",
            Self::Analyze => "analyze",
            Self::Profile => "profile",
            Self::Ratchet => "ratchet",
            Self::InternalSeed => "_seed",
            Self::InternalBacktest => "_backtest",
        }
    }

    pub const fn is_public(self) -> bool {
        match self {
            Self::Check
            | Self::Test
            | Self::Run
            | Self::Clippy
            | Self::Status
            | Self::Doctor
            | Self::Daemon
            | Self::Stop
            | Self::Init
            | Self::InstallDriver
            | Self::Compare
            | Self::ClassifyDiff
            | Self::Impact
            | Self::Seed
            | Self::Ci
            | Self::Analyze
            | Self::Profile
            | Self::Ratchet => true,
            Self::InternalSeed | Self::InternalBacktest => false,
        }
    }
}

pub const USAGE: &str = "carnage — sub-second Rust check, hot-patched test, and velocity ratchet

Usage: carnage <command> [-w <dir>] [-p <pkg>] [-v|--verbose] [--json] [-- <test_args>...]

Commands:
  check          Fast concrete-body check (auto-uses daemon if running)
  test           Hot-patched, call-graph-scoped tests (auto-starts daemon)
  run            Fast fail-fast / cached dev binary runner (falls back to cargo run)
  clippy         Run cargo clippy with workspace sans-IO clippy.toml (-D warnings)
  status         Show daemon cache stats, hot_runner diagnostics, and driver status
  doctor         Inspect rustc, carnage-driver, daemon, hot_runner, and daemon.log
  daemon         Start the resident workspace daemon in the foreground
  stop           Shut down the running workspace daemon
  init           Initialize workspace carnage config and sans-IO clippy.toml
  install-driver Install nightly carnage-driver (15-30 ms RAM checks + call graph)
  compare        Benchmark cargo vs carnage side-by-side on this workspace
  classify-diff  Classify git diff blast_radius as `isolated` or `pub-interface`
  impact         Compute fail-closed file/symbol impact (`--explain`, `--json`, `--format=git-mq`)
  seed           Restore or save immutable Registry-Only CoW Seed (`restore` | `save`)
  ci             Fail-closed diff-scoped CI runner (`plan` | `run`)
  analyze        Report workspace findings (--card, --json) or list core crates (--core-crates)
  profile        Sample a workload, rank >=5% hot crates, optionally --apply [--prune]
  ratchet        Rank hotspots, lock/tighten .carnage/ratchet.txt (--init, --update [--unlock], --check [--categories <csv>])";

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn stderr_ends_with_error_summary(stderr: &str) -> bool {
    stderr
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .is_some_and(|line| {
            let clean = if line.as_bytes().contains(&0x1b) {
                strip_ansi(line)
            } else {
                line.to_string()
            };
            let trimmed = clean.trim();
            trimmed.starts_with("error: could not compile")
                || trimmed.starts_with("error: aborting due to")
        })
}

pub fn should_warn_driver(json: bool, mode: &str) -> bool {
    !json && (mode.starts_with("fallback-") || !mode.split('-').any(|part| part == "driver"))
}

fn format_check_verbose_footer(report: &check::CheckReport, driver_missing: bool) -> String {
    let mut line = format!(
        "carnage check [{}] {:.2} ms (gate {:.2} ms, rustc {:.2} ms) ok={} skipped_rdeps={}",
        report.mode,
        report.elapsed_ms,
        report.gate_ms,
        report.rustc_ms,
        report.ok,
        report.skipped_rdeps.len()
    );
    if driver_missing && !report.mode.contains("driver") {
        line.push_str(" driver=missing (run 'carnage install-driver')");
    }
    line
}

pub fn format_check_output_with_driver(
    report: &check::CheckReport,
    color: bool,
    verbose: bool,
    driver_missing: bool,
) -> String {
    let mut out = String::new();
    if report.mode == "fallback-full" || report.mode == "daemon-symbol-scoped" {
        out.push_str(&report.stderr);
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
    } else {
        let checking_verb = if color {
            "\x1b[1;32m    Checking\x1b[0m"
        } else {
            "    Checking"
        };
        let finished_verb = if color {
            "\x1b[1;32m    Finished\x1b[0m"
        } else {
            "    Finished"
        };
        let error_prefix = if color {
            "\x1b[1;31merror\x1b[0m"
        } else {
            "error"
        };

        for crate_name in &report.edited_crates {
            let _ = writeln!(out, "{checking_verb} {crate_name}");
        }
        if !report.stderr.is_empty() {
            out.push_str(&report.stderr);
            if !report.stderr.ends_with('\n') {
                out.push('\n');
            }
        }
        if report.ok {
            let secs = report.elapsed_ms / 1000.0;
            let _ = writeln!(
                out,
                "{finished_verb} `dev` profile [unoptimized + debuginfo] target(s) in {secs:.2}s"
            );
        } else if !stderr_ends_with_error_summary(&report.stderr) {
            if report.edited_crates.len() == 1 {
                let _ = writeln!(
                    out,
                    "{error_prefix}: could not compile `{}`",
                    report.edited_crates[0]
                );
            } else if !report.edited_crates.is_empty() {
                let _ = writeln!(
                    out,
                    "{error_prefix}: could not compile {}",
                    report.edited_crates.join(", ")
                );
            } else {
                let _ = writeln!(out, "{error_prefix}: check failed");
            }
        }
    }

    if verbose {
        let _ = writeln!(
            out,
            "{}",
            format_check_verbose_footer(report, driver_missing)
        );
    }
    out
}

pub fn format_test_verbose_footer(
    report: &daemon::TestReport,
    daemon_log_path: Option<&Path>,
) -> String {
    let mut line = format!(
        "carnage test [{}] {:.2} ms (gate {:.2}, rustc {:.2}, clif {:.2}, patch {:.3}, run {:.2}) ok={} run={} pass={} fail={} skip={}",
        report.mode,
        report.elapsed_ms,
        report.gate_ms,
        report.rustc_ms,
        report.cranelift_ms,
        report.patch_ms,
        report.run_ms,
        report.ok,
        report.tests_run.len(),
        report.tests_passed.len(),
        report.tests_failed.len(),
        report.tests_skipped.len(),
    );
    if let Some(reason) = report.fallback_reason.as_deref() {
        let _ = write!(line, " reason=\"{reason}\"");
        if reason.contains("hot_runner")
            && let Some(log_path) = daemon_log_path
        {
            let _ = write!(line, " daemon_log={}", log_path.display());
        }
    }
    line
}

pub fn format_fast_path_test_output_with_log(
    report: &daemon::TestReport,
    color: bool,
    verbose: bool,
    daemon_log_path: Option<&Path>,
) -> String {
    let mut out = daemon::format_fast_path_test_output(report, color).unwrap_or_default();
    if verbose {
        let _ = writeln!(out, "{}", format_test_verbose_footer(report, daemon_log_path));
    }
    out
}

pub fn format_fast_path_test_output(
    report: &daemon::TestReport,
    color: bool,
    verbose: bool,
) -> String {
    format_fast_path_test_output_with_log(report, color, verbose, None)
}

pub fn format_status_output(
    st: &daemon::DaemonStatus,
    driver_state: &str,
    driver_hint: &str,
    fallback_log_path: &Path,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "carnage daemon pid={} up={:.1}s edits={} clif_cache={} (hits={} miss={}) hot_runner={} driver={} rss={:.2} MB",
        st.pid,
        st.uptime_secs,
        st.edits_handled,
        st.clif_cache_entries,
        st.clif_cache_hits,
        st.clif_cache_misses,
        st.hot_runner_ready,
        driver_state,
        st.rss_mb
    );
    let _ = writeln!(out, "{driver_hint}");
    if !st.hot_runner_ready {
        if let Some(err) = st.hot_runner_error.as_deref() {
            let _ = writeln!(out, "hot_runner_error: {err}");
        } else {
            let _ = writeln!(out, "hot_runner: pending (builds on first `carnage test`)");
        }
        let log_path = st
            .daemon_log_path
            .as_deref()
            .unwrap_or_else(|| fallback_log_path.to_str().unwrap_or("daemon.log"));
        let _ = writeln!(out, "daemon_log: {log_path}");
    }
    out
}

pub fn format_doctor_output(
    rustc_ver: &str,
    driver_status: &str,
    daemon_status: Option<&daemon::DaemonStatus>,
    ws_dir: &Path,
    log_path: &Path,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "rustc:          {rustc_ver}");
    let _ = writeln!(out, "{driver_status}");
    let _ = writeln!(out, "daemon_running: {}", daemon_status.is_some());
    if let Some(st) = daemon_status {
        let _ = writeln!(out, "hot_runner:     {}", st.hot_runner_ready);
        if let Some(err) = st.hot_runner_error.as_deref() {
            let _ = writeln!(out, "hot_runner_err: {err}");
        }
    }
    let _ = writeln!(out, "daemon_log:     {}", log_path.display());
    let _ = writeln!(out, "workspace:      {}", ws_dir.display());
    out
}

pub fn format_doctor_json(
    rustc_ver: &str,
    driver_bin: &str,
    driver_status: &str,
    daemon_status: Option<&daemon::DaemonStatus>,
    ws_dir: &Path,
    log_path: &Path,
) -> serde_json::Value {
    serde_json::json!({
        "rustc": rustc_ver,
        "carnage_driver": driver_bin,
        "driver_status": driver_status,
        "daemon_running": daemon_status.is_some(),
        "hot_runner_ready": daemon_status.map(|st| st.hot_runner_ready),
        "hot_runner_error": daemon_status.and_then(|st| st.hot_runner_error.as_deref()),
        "daemon_log": log_path.display().to_string(),
        "workspace": ws_dir,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParsedCli {
    Version,
    Help { exit_code: u8 },
    Header(Vec<String>),
    Command(Box<CliOptions>),
}

#[derive(Debug, PartialEq, Eq)]
pub struct CliOptions {
    pub cmd: String,
    pub ws_dir: PathBuf,
    pub ws_dirs: Vec<PathBuf>,
    pub package: Option<String>,
    pub json_out: bool,
    pub card_out: bool,
    pub tcb_crates: bool,
    pub apply_hot: bool,
    pub prune: bool,
    pub unlock: bool,
    pub ratchet_categories: std::collections::BTreeSet<String>,
    pub from_profile: Option<PathBuf>,
    pub profile_secs: u64,
    pub verbose: bool,
    pub force: bool,
    pub do_init: bool,
    pub do_update: bool,
    pub check_only: bool,
    pub test_args: Vec<String>,
    pub bin_name: Option<String>,
    pub base_ref: String,
    pub head_ref: String,
    pub old_files: Vec<PathBuf>,
    pub new_files: Vec<PathBuf>,
    pub passthrough_args: Vec<String>,
    pub cargo_extra_args: Vec<String>,
    pub into_target: Option<PathBuf>,
    pub seed_action: Option<String>,
    pub seed_profile: String,
    pub max_commits: usize,
    pub seed_test: bool,
    pub live_check: bool,
    pub ci_action: Option<String>,
    pub ci_event: Option<String>,
    pub ci_base_sha: Option<String>,
    pub ci_rustflags: Option<String>,
    pub ci_force_full: bool,
    pub ci_skip_clippy: bool,
    pub ci_skip_ratchet: bool,
    pub ci_dogfood_check: bool,
    pub ci_save_seed: bool,
    pub ci_cache_hit: Option<bool>,
    pub explain: bool,
    pub format_git_mq: bool,
    pub color_mode: String,
}

pub fn parse_cli_args(
    raw_args: &[String],
    default_ws_dir: PathBuf,
    default_verbose: bool,
) -> Result<ParsedCli, String> {
    let mut args: Vec<String> = raw_args.to_vec();
    // Support `cargo carnage <subcommand>` invocation seamlessly.
    if args.get(1).map(String::as_str) == Some("carnage") {
        args.remove(1);
    }
    if args.len() >= 2 && (args[1] == "--version" || args[1] == "-V") {
        return Ok(ParsedCli::Version);
    }
    if args.len() >= 2 && args[1] == "header" {
        return Ok(ParsedCli::Header(args[2..].to_vec()));
    }
    if args.len() < 2 || args[1] == "-h" || args[1] == "--help" {
        return Ok(ParsedCli::Help {
            exit_code: if args.len() < 2 { 2 } else { 0 },
        });
    }

    let cmd = args[1].clone();
    let mut opts = CliOptions {
        cmd: cmd.clone(),
        ws_dir: default_ws_dir,
        ws_dirs: Vec::new(),
        package: None,
        json_out: false,
        card_out: false,
        tcb_crates: false,
        apply_hot: false,
        prune: false,
        unlock: false,
        ratchet_categories: std::collections::BTreeSet::new(),
        from_profile: None,
        profile_secs: 5,
        verbose: default_verbose,
        force: false,
        do_init: false,
        do_update: false,
        check_only: false,
        test_args: Vec::new(),
        bin_name: None,
        base_ref: String::from("HEAD~1"),
        head_ref: String::from("HEAD"),
        old_files: Vec::new(),
        new_files: Vec::new(),
        passthrough_args: Vec::new(),
        cargo_extra_args: Vec::new(),
        into_target: None,
        seed_action: None,
        seed_profile: String::from("debug"),
        max_commits: 50,
        seed_test: false,
        live_check: false,
        ci_action: None,
        ci_event: None,
        ci_base_sha: None,
        ci_rustflags: None,
        ci_force_full: false,
        ci_skip_clippy: false,
        ci_skip_ratchet: false,
        ci_dogfood_check: false,
        ci_save_seed: false,
        ci_cache_hit: None,
        explain: false,
        format_git_mq: false,
        color_mode: String::from("auto"),
    };

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                opts.test_args.extend(args[i + 1..].iter().cloned());
                opts.passthrough_args.extend_from_slice(&args[i + 1..]);
                break;
            }
            "--old" => {
                if let Some(p) = args.get(i + 1) {
                    opts.old_files.push(PathBuf::from(p));
                    i += 2;
                } else {
                    return Err("missing path for --old".into());
                }
            }
            "--new" => {
                if let Some(p) = args.get(i + 1) {
                    opts.new_files.push(PathBuf::from(p));
                    i += 2;
                } else {
                    return Err("missing path for --new".into());
                }
            }
            "--head" => {
                if let Some(h) = args.get(i + 1) {
                    opts.head_ref = h.clone();
                    i += 2;
                } else {
                    return Err("missing git ref for --head".into());
                }
            }
            "--base" => {
                if let Some(b) = args.get(i + 1) {
                    opts.base_ref = b.clone();
                    opts.ci_base_sha = Some(b.clone());
                    i += 2;
                } else {
                    return Err("missing git ref for --base".into());
                }
            }
            "--bin" => {
                if let Some(b) = args.get(i + 1) {
                    opts.bin_name = Some(b.clone());
                    i += 2;
                } else {
                    return Err("missing name for --bin".into());
                }
            }
            "--workspace" | "-w" => {
                if let Some(p) = args.get(i + 1) {
                    let path = PathBuf::from(p);
                    opts.ws_dir = path.clone();
                    opts.ws_dirs.push(path);
                    i += 2;
                } else {
                    return Err("missing path for --workspace".into());
                }
            }
            "--package" | "-p" => {
                if let Some(pkg) = args.get(i + 1) {
                    opts.package = Some(pkg.clone());
                    i += 2;
                } else {
                    return Err("missing crate name for --package".into());
                }
            }
            "--json" => {
                opts.json_out = true;
                i += 1;
            }
            "--core-crates" | "--tcb-crates" if cmd == "analyze" => {
                opts.tcb_crates = true;
                i += 1;
            }
            "--card" => {
                opts.card_out = true;
                i += 1;
            }
            "--unlock" if cmd == "ratchet" => {
                opts.unlock = true;
                i += 1;
            }
            "--categories" if cmd == "ratchet" => {
                if let Some(csv) = args.get(i + 1) {
                    let parsed: Vec<String> = csv
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect();
                    if parsed.is_empty() {
                        return Err("empty category list for --categories".into());
                    }
                    opts.ratchet_categories.extend(parsed);
                    i += 2;
                } else {
                    return Err("missing category list for --categories".into());
                }
            }
            arg if cmd == "ratchet" && arg.starts_with("--categories=") => {
                let csv = &arg["--categories=".len()..];
                let parsed: Vec<String> = csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                if parsed.is_empty() {
                    return Err("empty category list for --categories".into());
                }
                opts.ratchet_categories.extend(parsed);
                i += 1;
            }
            "--prune" if cmd == "profile" => {
                opts.prune = true;
                i += 1;
            }
            "--apply" => {
                opts.apply_hot = true;
                i += 1;
            }
            "--from" => {
                if let Some(p) = args.get(i + 1) {
                    opts.from_profile = Some(PathBuf::from(p));
                    i += 2;
                } else {
                    return Err("missing path for --from".into());
                }
            }
            "--duration" => {
                if let Some(s) = args.get(i + 1) {
                    opts.profile_secs = s
                        .parse::<u64>()
                        .map_err(|_| format!("invalid --duration: {s}"))?;
                    i += 2;
                } else {
                    return Err("missing seconds for --duration".into());
                }
            }
            "-v" | "--verbose" => {
                opts.verbose = true;
                i += 1;
            }
            "--force" => {
                opts.force = true;
                i += 1;
            }
            "--update" => {
                opts.do_update = true;
                i += 1;
            }
            "--init" => {
                opts.do_init = true;
                i += 1;
            }
            "--check" => {
                opts.check_only = true;
                i += 1;
            }
            "--into" => {
                if let Some(p) = args.get(i + 1) {
                    opts.into_target = Some(PathBuf::from(p));
                    i += 2;
                } else {
                    return Err("missing path for --into".into());
                }
            }
            "--profile" => {
                if let Some(p) = args.get(i + 1) {
                    opts.seed_profile = p.clone();
                    i += 2;
                } else {
                    return Err("missing profile name for --profile".into());
                }
            }
            "--commits" => {
                if let Some(n) = args.get(i + 1) {
                    opts.max_commits = n
                        .parse::<usize>()
                        .map_err(|_| format!("invalid --commits: {n}"))?;
                    i += 2;
                } else {
                    return Err("missing count for --commits".into());
                }
            }
            "--seed-test" => {
                opts.seed_test = true;
                i += 1;
            }
            "--live" => {
                opts.live_check = true;
                i += 1;
            }
            "--event" if cmd == "ci" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("missing value for --event".into());
                };
                opts.ci_event = Some(v.clone());
                i += 2;
            }
            "--rustflags" if cmd == "ci" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("missing value for --rustflags".into());
                };
                opts.ci_rustflags = Some(v.clone());
                i += 2;
            }
            "--full" if cmd == "ci" || cmd == "impact" => {
                opts.ci_force_full = true;
                i += 1;
            }
            "--explain" if cmd == "ci" || cmd == "impact" => {
                opts.explain = true;
                i += 1;
            }
            "--format=git-mq" if cmd == "impact" => {
                opts.format_git_mq = true;
                i += 1;
            }
            "--format" if cmd == "impact" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("missing value for --format".into());
                };
                if v == "git-mq" {
                    opts.format_git_mq = true;
                } else if v == "json" {
                    opts.json_out = true;
                } else if v != "text" {
                    return Err(format!("unknown --format value: {v} (expected text, json, git-mq)"));
                }
                i += 2;
            }
            "--color" if cmd == "ci" || cmd == "impact" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("missing value for --color".into());
                };
                opts.color_mode = v.clone();
                i += 2;
            }
            arg if (cmd == "ci" || cmd == "impact") && arg.starts_with("--color=") => {
                opts.color_mode = arg.trim_start_matches("--color=").to_string();
                i += 1;
            }
            "--skip-clippy" if cmd == "ci" => {
                opts.ci_skip_clippy = true;
                i += 1;
            }
            "--skip-ratchet" if cmd == "ci" => {
                opts.ci_skip_ratchet = true;
                i += 1;
            }
            "--dogfood-check" if cmd == "ci" => {
                opts.ci_dogfood_check = true;
                i += 1;
            }
            "--save-seed" if cmd == "ci" => {
                opts.ci_save_seed = true;
                i += 1;
            }
            "--cache-hit" if cmd == "ci" => {
                let Some(v) = args.get(i + 1) else {
                    return Err("missing value for --cache-hit".into());
                };
                opts.ci_cache_hit = Some(v == "true");
                i += 2;
            }
            "-h" | "--help" => {
                return Ok(ParsedCli::Help { exit_code: 0 });
            }
            other => {
                if cmd == "run" || cmd == "clippy" {
                    opts.cargo_extra_args.push(other.to_string());
                    i += 1;
                } else if cmd == "seed"
                    && opts.seed_action.is_none()
                    && (other == "restore" || other == "save")
                {
                    opts.seed_action = Some(other.to_string());
                    i += 1;
                } else if cmd == "ci"
                    && opts.ci_action.is_none()
                    && matches!(other, "plan" | "run")
                {
                    opts.ci_action = Some(other.to_string());
                    i += 1;
                } else {
                    return Err(format!("unknown arg: {other}"));
                }
            }
        }
    }

    Ok(ParsedCli::Command(Box::new(opts)))
}

pub fn format_ratchet_output(res: &analyze::RatchetResult, read_only: bool) -> String {
    if !res.ok {
        let mut out = format!(
            "carnage ratchet: REGRESSION ({} new)",
            res.regressions.len()
        );
        for r in &res.regressions {
            let _ = write!(out, "\n  + {r}");
            if let Some(hint) = crate::test_purity::remediation_hint_for_key(r)
                .or_else(|| crate::os_seam::remediation_hint_for_key(r))
            {
                let _ = write!(out, "\n      hint: {hint}");
            }
        }
        return out;
    }
    let breakdown = analyze::format_category_breakdown(&res.category_counts);
    let suffix = if breakdown.is_empty() {
        String::new()
    } else {
        format!(": {breakdown}")
    };
    if !res.tightened {
        return format!(
            "carnage ratchet: OK ({} entries{suffix})",
            res.current_count
        );
    }
    let (status, mode) = if read_only {
        ("OK", "; --check read-only")
    } else {
        ("TIGHTENED", "")
    };
    format!(
        "carnage ratchet: {status} ({} -> {}, {} fixed{mode}{suffix})",
        res.baseline_count,
        res.current_count,
        res.fixed.len()
    )
}

pub fn format_analyze_output(
    report: &analyze::AnalyzeReport,
    card: bool,
    driver_missing: bool,
) -> String {
    if card {
        let top_vel: Vec<(String, usize, String, usize, String)> = report
            .velocity_hotspots
            .iter()
            .take(6)
            .map(|h| {
                (
                    h.file.clone(),
                    h.start_line,
                    h.fn_name.clone(),
                    h.score,
                    h.verify_cmd.clone(),
                )
            })
            .collect();
        return rules_tiered::format_dispatch_card(
            report.workspace_crates,
            &report.hot_findings,
            &top_vel,
            &report.tiered_safe_keys,
        );
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Workspace: {} crates, {} isolated concrete fns, {} deps ({} proc-macro), {} unsafe, {} panic sites, {} hot findings",
        report.workspace_crates,
        report.isolated_fns,
        report.dep_count,
        report.proc_macro_deps,
        report.unsafe_blocks,
        report.panic_sites,
        report.hot_findings.len()
    );
    if driver_missing {
        let _ = writeln!(out, "Driver: missing -> run `carnage install-driver`");
    }
    if !report.hot_findings.is_empty() {
        let _ = writeln!(
            out,
            "\nTop Hot-Crate Hardware-Floor Findings (`hot = true`):"
        );
        for h in report.hot_findings.iter().take(15) {
            let _ = writeln!(
                out,
                "  [L{}] {}:{} `{}` ({}) -> {}",
                h.layer, h.file, h.line, h.item, h.rule, h.suggestion
            );
        }
    }
    for h in &report.velocity_hotspots {
        if h.blast_radius == "pub-fanout" {
            let _ = writeln!(
                out,
                "pub_fanout {} ({} pub items x {} rdeps = {})",
                h.crate_name, h.body_lines, h.rdeps, h.score
            );
        }
    }
    let mut hotspots = report
        .velocity_hotspots
        .iter()
        .filter(|h| h.blast_radius != "pub-fanout")
        .peekable();
    if hotspots.peek().is_some() {
        let _ = writeln!(out, "\nTop Velocity Refactoring Hotspots (.rmeta leaks):");
        for h in hotspots.take(15) {
            let _ = writeln!(
                out,
                "  [score {:>3}] {}:{}-{} [{}] `{}` ({}, {} rdeps, {} stmts) -> {}",
                h.score,
                h.file,
                h.start_line,
                h.end_line,
                h.blast_radius,
                h.fn_name,
                h.reason,
                h.rdeps,
                h.body_lines,
                h.suggestion
            );
        }
    }
    if !report.sans_io_hotspots.is_empty() {
        let _ = writeln!(out, "\nTop Correctness / Sans-IO Hotspots:");
        for h in report.sans_io_hotspots.iter().take(15) {
            let _ = writeln!(
                out,
                "  [{}x] {}:{}-{} `{}` -> {}",
                h.count, h.file, h.start_line, h.end_line, h.pattern, h.suggestion
            );
        }
    }
    let mut impure_tests = report
        .tiered_safe_keys
        .iter()
        .filter_map(|k| k.strip_prefix("test_impure ").map(|rest| (k, rest)))
        .peekable();
    if impure_tests.peek().is_some() {
        let _ = writeln!(out, "\nImpure Unit Tests (HotRunner slow-path):");
        for (full_key, rest) in impure_tests.take(15) {
            if let Some(hint) = crate::test_purity::remediation_hint_for_key(full_key) {
                let _ = writeln!(out, "  {rest} -> {hint}");
            } else {
                let _ = writeln!(out, "  {rest}");
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn format_check_output(report: &check::CheckReport, color: bool, verbose: bool) -> String {
        format_check_output_with_driver(report, color, verbose, false)
    }

    #[test]
    fn destructive_flags_are_opt_in() {
        for (cmd, flag) in [("profile", "--prune"), ("ratchet", "--unlock")] {
            for enabled in [false, true] {
                let mut args = vec!["carnage".into(), cmd.into()];
                if enabled {
                    args.push(flag.into());
                }
                let ParsedCli::Command(opts) =
                    parse_cli_args(&args, PathBuf::new(), false).unwrap()
                else {
                    panic!()
                };
                assert_eq!(opts.prune, enabled && cmd == "profile");
                assert_eq!(opts.unlock, enabled && cmd == "ratchet");
            }
        }
    }

    fn sample_check_report(mode: &str) -> check::CheckReport {
        check::CheckReport {
            mode: mode.into(),
            elapsed_ms: 42.0,
            gate_ms: 1.5,
            rustc_ms: 40.5,
            edited_crates: Vec::new(),
            skipped_rdeps: Vec::new(),
            changed_fns: Vec::new(),
            fallback_reason: None,
            ok: true,
            stderr: String::new(),
        }
    }

    fn sample_test_report(mode: &str) -> daemon::TestReport {
        daemon::TestReport {
            mode: mode.into(),
            elapsed_ms: 12.34,
            gate_ms: 1.0,
            rustc_ms: 5.0,
            cranelift_ms: 0.5,
            patch_ms: 0.01,
            run_ms: 10.0,
            cache_hits: 1,
            cache_misses: 0,
            edited_crates: vec!["demo".into()],
            changed_fns: vec!["demo::f".into()],
            tests_run: vec!["demo::tests::t1".into()],
            tests_passed: vec!["demo::tests::t1".into()],
            tests_failed: Vec::new(),
            tests_skipped: vec!["demo::tests::t2".into()],
            fallback_reason: None,
            ok: true,
            exit_code: 0,
            stderr: String::new(),
        }
    }

    #[test]
    fn format_check_output_no_change_plain_and_colored() {
        let rep = sample_check_report("daemon-no-change");
        assert_eq!(
            format_check_output(&rep, false, false),
            "    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.04s\n"
        );
        assert_eq!(
            format_check_output(&rep, true, false),
            "\x1b[1;32m    Finished\x1b[0m `dev` profile [unoptimized + debuginfo] target(s) in 0.04s\n"
        );
        let verbose_out = format_check_output(&rep, false, true);
        assert!(verbose_out.contains("Finished `dev` profile"));
        assert!(verbose_out.contains("carnage check [daemon-no-change] 42.00 ms"));
    }

    #[test]
    fn format_check_output_body_only_with_warnings() {
        let mut rep = sample_check_report("daemon-body-only");
        rep.edited_crates = vec!["spacetime".into()];
        rep.stderr = "warning: unused variable: `x`\n".into();

        assert_eq!(
            format_check_output(&rep, false, false),
            "    Checking spacetime\n\
             warning: unused variable: `x`\n\
             \x20   Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.04s\n"
        );
        assert_eq!(
            format_check_output(&rep, true, false),
            "\x1b[1;32m    Checking\x1b[0m spacetime\n\
             warning: unused variable: `x`\n\
             \x1b[1;32m    Finished\x1b[0m `dev` profile [unoptimized + debuginfo] target(s) in 0.04s\n"
        );
    }

    #[test]
    fn format_check_output_error_appends_summary_only_when_missing() {
        let mut rep = sample_check_report("daemon-body-only-error");
        rep.edited_crates = vec!["spacetime".into()];
        rep.ok = false;
        rep.stderr = "error[E0308]: mismatched types\n".into();

        assert_eq!(
            format_check_output(&rep, false, false),
            "    Checking spacetime\n\
             error[E0308]: mismatched types\n\
             error: could not compile `spacetime`\n"
        );
        assert_eq!(
            format_check_output(&rep, true, false),
            "\x1b[1;32m    Checking\x1b[0m spacetime\n\
             error[E0308]: mismatched types\n\
             \x1b[1;31merror\x1b[0m: could not compile `spacetime`\n"
        );

        rep.stderr =
            "error[E0308]: mismatched types\nerror: aborting due to 1 previous error\n".into();
        assert_eq!(
            format_check_output(&rep, false, false),
            "    Checking spacetime\n\
             error[E0308]: mismatched types\n\
             error: aborting due to 1 previous error\n"
        );
    }

    #[test]
    fn format_check_output_fallback_full_passes_through_cargo_stderr() {
        let mut rep = sample_check_report("fallback-full");
        rep.stderr =
            "    Checking demo v0.1.0\n    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.15s\n"
                .into();

        assert_eq!(format_check_output(&rep, false, false), rep.stderr);
        let verbose_out = format_check_output(&rep, false, true);
        assert!(verbose_out.starts_with(&rep.stderr));
        assert!(verbose_out.contains("carnage check [fallback-full]"));
    }

    #[test]
    fn format_fast_path_test_output_gates_footer_behind_verbose() {
        let hot_patch = sample_test_report("daemon-hot-patch");
        let default_out = format_fast_path_test_output(&hot_patch, false, false);
        assert_eq!(
            default_out,
            "test demo::tests::t1 ... ok\n\
             \n\
             test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.01s\n"
        );
        assert!(!default_out.contains("carnage test ["));

        let verbose_out = format_fast_path_test_output(&hot_patch, false, true);
        assert!(verbose_out.starts_with(&default_out));
        assert!(verbose_out.contains("carnage test [daemon-hot-patch] 12.34 ms"));

        let cargo_mode = sample_test_report("fallback-full-test");
        assert_eq!(format_fast_path_test_output(&cargo_mode, false, false), "");
        assert!(
            format_fast_path_test_output(&cargo_mode, false, true)
                .contains("carnage test [fallback-full-test]")
        );
    }

    #[test]
    fn driver_warning_needs_no_verbose_flag() {
        assert!(should_warn_driver(false, "fallback-full"));
        assert!(should_warn_driver(false, "fallback-driver-missing"));
        assert!(should_warn_driver(false, "daemon-no-change"));
        assert!(!should_warn_driver(true, "fallback-full"));
        assert!(!should_warn_driver(false, "daemon-driver-targeted"));
    }

    #[test]
    fn format_check_verbose_appends_missing_driver_hint_only_when_missing() {
        let rep = sample_check_report("daemon-body-only");
        // Default non-verbose output stays Cargo-parity even when driver is missing.
        let quiet = format_check_output_with_driver(&rep, false, false, true);
        assert!(!quiet.contains("driver=missing"));

        // Verbose output appends missing-driver hint when driver was not used.
        let verbose_missing = format_check_output_with_driver(&rep, false, true, true);
        assert!(verbose_missing.contains("driver=missing (run 'carnage install-driver')"));

        // Verbose output omits missing-driver hint when driver is installed.
        let verbose_present = format_check_output_with_driver(&rep, false, true, false);
        assert!(!verbose_present.contains("driver=missing"));

        // Driver mode never prints driver=missing.
        let drv_rep = sample_check_report("daemon-driver-targeted");
        let verbose_drv = format_check_output_with_driver(&drv_rep, false, true, true);
        assert!(!verbose_drv.contains("driver=missing"));
    }

    #[test]
    fn parse_analyze_core_crates() {
        assert!(USAGE.contains("--core-crates"));
        for flag in ["--core-crates", "--tcb-crates"] {
            let args = ["carnage", "analyze", flag, "--json"].map(String::from);
            let Ok(ParsedCli::Command(opts)) = parse_cli_args(&args, PathBuf::new(), false) else {
                panic!("expected analyze command");
            };
            assert_eq!(opts.cmd, "analyze");
            assert!(opts.tcb_crates && opts.json_out);
        }
    }

    #[test]
    fn parse_cli_args_supports_install_driver() {
        let default_ws = PathBuf::from("/tmp/ws");

        let args = vec!["carnage".into(), "install-driver".into()];
        match parse_cli_args(&args, default_ws.clone(), false).unwrap() {
            ParsedCli::Command(opts) => {
                assert_eq!(opts.cmd, "install-driver");
                assert!(!opts.json_out);
            }
            other => panic!("unexpected parse result: {other:?}"),
        }

        // Also supports `cargo carnage install-driver --json`.
        let cargo_args = vec![
            "cargo-carnage".into(),
            "carnage".into(),
            "install-driver".into(),
            "--json".into(),
        ];
        match parse_cli_args(&cargo_args, default_ws, false).unwrap() {
            ParsedCli::Command(opts) => {
                assert_eq!(opts.cmd, "install-driver");
                assert!(opts.json_out);
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn parse_cli_args_supports_seed_restore_and_save() {
        let ws = PathBuf::from("/tmp/ws");
        let restore = [
            "carnage",
            "seed",
            "restore",
            "-w",
            ".",
            "--profile",
            "release",
            "--into",
            "out-target",
        ]
        .map(String::from);
        let ParsedCli::Command(opts) = parse_cli_args(&restore, ws.clone(), false).unwrap() else {
            panic!("expected seed restore command");
        };
        assert_eq!(opts.cmd, "seed");
        assert_eq!(opts.seed_action.as_deref(), Some("restore"));
        assert_eq!(opts.seed_profile, "release");
        assert_eq!(opts.into_target, Some(PathBuf::from("out-target")));

        let save = [
            "carnage",
            "seed",
            "save",
            "-w",
            ".",
            "--from",
            "custom-target",
            "--json",
        ]
        .map(String::from);
        let ParsedCli::Command(opts) = parse_cli_args(&save, ws.clone(), false).unwrap() else {
            panic!("expected seed save command");
        };
        assert_eq!(opts.cmd, "seed");
        assert_eq!(opts.seed_action.as_deref(), Some("save"));
        assert_eq!(opts.from_profile, Some(PathBuf::from("custom-target")));
        assert!(opts.json_out);

        let multi = [
            "carnage",
            "seed",
            "restore",
            "-w",
            ".",
            "-w",
            "benchmarks/blood/1brc",
            "--profile",
            "debug",
        ]
        .map(String::from);
        let ParsedCli::Command(opts) = parse_cli_args(&multi, ws, false).unwrap() else {
            panic!("expected multi-workspace seed restore command");
        };
        assert_eq!(
            opts.ws_dirs,
            vec![PathBuf::from("."), PathBuf::from("benchmarks/blood/1brc")]
        );
    }

    #[test]
    fn ratchet_and_analyze_output_include_test_impure_hints() {
        let key = "test_impure crates/foo/src/lib.rs::tests::reads_file::process_or_io".to_string();
        let res = analyze::RatchetResult {
            ok: false,
            tightened: false,
            baseline_count: 0,
            current_count: 1,
            regressions: vec![key.clone()],
            fixed: Vec::new(),
            category_counts: std::collections::BTreeMap::from([("test_impure".to_string(), 1)]),
        };
        let ratchet_out = format_ratchet_output(&res, true);
        assert!(ratchet_out.contains(&key));
        assert!(ratchet_out.contains("hint: inject Fs, Clock, or Net traits"));

        let mut report = analyze::AnalyzeReport::default();
        report.tiered_safe_keys.insert(key);
        let analyze_out = format_analyze_output(&report, false, false);
        assert!(analyze_out.contains("Impure Unit Tests (HotRunner slow-path):"));
        assert!(analyze_out.contains("crates/foo/src/lib.rs::tests::reads_file::process_or_io ->"));
    }

    fn sample_daemon_status(
        hot_runner_ready: bool,
        hot_runner_error: Option<&str>,
    ) -> daemon::DaemonStatus {
        daemon::DaemonStatus {
            pid: 4242,
            uptime_secs: 12.3,
            edits_handled: 5,
            clif_cache_entries: 2,
            clif_cache_hits: 3,
            clif_cache_misses: 1,
            hot_runner_ready,
            hot_runner_error: hot_runner_error.map(str::to_string),
            daemon_log_path: Some("/tmp/carnage-cache/abc/daemon.log".into()),
            driver_ready: true,
            driver_issue: None,
            driver_path: Some("/usr/local/bin/carnage-driver".into()),
            rss_mb: 48.5,
            crates: 3,
            tracked_files: 12,
            binary_id: "123:456".into(),
        }
    }

    #[test]
    fn usage_lists_all_public_subcommands_structural_lock() {
        for &cmd in Subcommand::ALL {
            assert_eq!(
                Subcommand::parse(cmd.as_str()),
                Some(cmd),
                "Subcommand::parse must round-trip `{}`",
                cmd.as_str()
            );
            let name = cmd.as_str();
            let listed = USAGE.lines().any(|line| {
                line.strip_prefix("  ")
                    .and_then(|rest| rest.split_whitespace().next())
                    == Some(name)
            });
            if cmd.is_public() {
                assert!(listed, "USAGE missing public subcommand `{name}`");
            } else {
                assert!(!listed, "USAGE should not list hidden subcommand `{name}`");
            }
        }
        assert!(Subcommand::parse("doctor").is_some_and(Subcommand::is_public));
        assert!(Subcommand::parse("stop").is_some_and(Subcommand::is_public));
    }

    #[test]
    fn test_verbose_footer_includes_fallback_reason_and_daemon_log() {
        let mut rep = sample_test_report("fallback-full-test");
        rep.fallback_reason =
            Some("hot_runner disabled: cdylib link failed; ran package cargo test".into());
        let log_path = Path::new("/tmp/carnage-cache/abc/daemon.log");
        let out = format_fast_path_test_output_with_log(&rep, false, true, Some(log_path));
        assert!(
            out.contains("reason=\"hot_runner disabled: cdylib link failed; ran package cargo test\""),
            "verbose test footer must include fallback_reason, got: {out}"
        );
        assert!(
            out.contains("daemon_log=/tmp/carnage-cache/abc/daemon.log"),
            "verbose test footer must include daemon_log path when hot_runner fails, got: {out}"
        );
    }

    #[test]
    fn status_text_output_includes_hot_runner_error_and_daemon_log() {
        let fallback_log = Path::new("/fallback/daemon.log");
        let err_st = sample_daemon_status(false, Some("cdylib link failed: missing -lfoo"));
        let err_out = format_status_output(&err_st, "ready", "driver: ready", fallback_log);
        assert!(err_out.contains("hot_runner=false"), "got: {err_out}");
        assert!(
            err_out.contains("hot_runner_error: cdylib link failed: missing -lfoo"),
            "status text must print hot_runner_error, got: {err_out}"
        );
        assert!(
            err_out.contains("daemon_log: /tmp/carnage-cache/abc/daemon.log"),
            "status text must print daemon.log path, got: {err_out}"
        );

        let pending_st = sample_daemon_status(false, None);
        let pending_out = format_status_output(&pending_st, "ready", "driver: ready", fallback_log);
        assert!(pending_out.contains("hot_runner: pending"), "got: {pending_out}");
        assert!(
            pending_out.contains("daemon_log: /tmp/carnage-cache/abc/daemon.log"),
            "got: {pending_out}"
        );

        let ready_st = sample_daemon_status(true, None);
        let ready_out = format_status_output(&ready_st, "ready", "driver: ready", fallback_log);
        assert!(!ready_out.contains("hot_runner_error"), "got: {ready_out}");
        assert!(!ready_out.contains("hot_runner: pending"), "got: {ready_out}");
    }

    #[test]
    fn doctor_reports_hot_runner_error_and_daemon_log_in_text_and_json() {
        let ws = Path::new("/tmp/ws");
        let log_path = Path::new("/tmp/carnage-cache/abc/daemon.log");
        let st = sample_daemon_status(false, Some("cdylib build failed"));

        let text = format_doctor_output("rustc 1.88.0", "driver: ready", Some(&st), ws, log_path);
        assert!(text.contains("daemon_running: true"), "got: {text}");
        assert!(text.contains("hot_runner:     false"), "got: {text}");
        assert!(
            text.contains("hot_runner_err: cdylib build failed"),
            "doctor text must include hot_runner_error, got: {text}"
        );
        assert!(
            text.contains("daemon_log:     /tmp/carnage-cache/abc/daemon.log"),
            "doctor text must include daemon.log path, got: {text}"
        );

        let json = format_doctor_json(
            "rustc 1.88.0",
            "/usr/local/bin/carnage-driver",
            "driver: ready",
            Some(&st),
            ws,
            log_path,
        );
        assert_eq!(json["daemon_running"], true);
        assert_eq!(json["hot_runner_ready"], false);
        assert_eq!(json["hot_runner_error"], "cdylib build failed");
        assert_eq!(json["daemon_log"], "/tmp/carnage-cache/abc/daemon.log");
    }

    #[test]
    fn parse_cli_ratchet_categories_flag_supports_both_forms_and_rejects_empty() {
        let args = vec![
            "carnage".into(),
            "ratchet".into(),
            "--check".into(),
            "--categories".into(),
            "pub_fanout, monolith".into(),
        ];
        let ParsedCli::Command(opts) = parse_cli_args(&args, PathBuf::from("."), false).unwrap()
        else {
            panic!("expected command");
        };
        assert_eq!(
            opts.ratchet_categories,
            std::collections::BTreeSet::from(["pub_fanout".to_string(), "monolith".to_string()])
        );

        let eq_args = vec![
            "carnage".into(),
            "ratchet".into(),
            "--check".into(),
            "--categories=velocity,panic".into(),
        ];
        let ParsedCli::Command(eq_opts) =
            parse_cli_args(&eq_args, PathBuf::from("."), false).unwrap()
        else {
            panic!("expected command");
        };
        assert_eq!(
            eq_opts.ratchet_categories,
            std::collections::BTreeSet::from(["velocity".to_string(), "panic".to_string()])
        );

        let bad_args = vec![
            "carnage".into(),
            "ratchet".into(),
            "--check".into(),
            "--categories= , ".into(),
        ];
        assert!(parse_cli_args(&bad_args, PathBuf::from("."), false).is_err());
    }
}
