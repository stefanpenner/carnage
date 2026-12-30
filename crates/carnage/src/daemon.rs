use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::{Instant, SystemTime};

use serde::{Deserialize, Serialize};

use crate::build_inputs::{EmittedDepInfo, ParsedDepInfo, diff_build_inputs};
use crate::callgraph::{
    CallGraph, SymbolIndex, TestId, TestTarget, collect_unresolved_test_macro_crates,
    file_mod_prefix, has_opaque_symbol_change, impacted_crates_for_symbol_diff,
};
use crate::check::{
    CheckReport, DirectCheckOutput, run_cargo_check_with_capture,
    run_cargo_check_with_capture_opts, run_direct_rustc_check_with_dep_info,
};
use crate::cranelift_cache::CraneliftCache;
use crate::driver_client::DriverClient;
use crate::gate::{GateDecision, evaluate_gate, fingerprint_source};
use crate::hot_runner::{HotRunner, find_item_fn_in_file};
use crate::workspace::{
    WorkspaceState, merge_dep_info_into_build_inputs, merge_emitted_dep_infos_into_build_inputs,
    merge_target_dep_info_into_build_inputs,
};

#[derive(Debug, Serialize, Deserialize)]
pub enum DaemonRequest {
    Check {
        #[serde(default)]
        color: bool,
        #[serde(default)]
        client_env: Option<BTreeMap<String, String>>,
    },
    CheckScoped {
        package: String,
        #[serde(default)]
        color: bool,
        #[serde(default)]
        client_env: Option<BTreeMap<String, String>>,
    },
    Test {
        #[serde(default)]
        test_args: Vec<String>,
        #[serde(default)]
        stream: bool,
        #[serde(default)]
        color: bool,
        #[serde(default)]
        client_env: Option<BTreeMap<String, String>>,
    },
    TestScoped {
        package: String,
        #[serde(default)]
        test_args: Vec<String>,
        #[serde(default)]
        stream: bool,
        #[serde(default)]
        color: bool,
        #[serde(default)]
        client_env: Option<BTreeMap<String, String>>,
    },
    Status,
    Shutdown,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TestReport {
    pub mode: String,
    pub elapsed_ms: f64,
    pub gate_ms: f64,
    pub rustc_ms: f64,
    pub cranelift_ms: f64,
    pub patch_ms: f64,
    pub run_ms: f64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub edited_crates: Vec<String>,
    pub changed_fns: Vec<String>,
    pub tests_run: Vec<String>,
    pub tests_passed: Vec<String>,
    pub tests_failed: Vec<String>,
    pub tests_skipped: Vec<String>,
    pub fallback_reason: Option<String>,
    pub ok: bool,
    pub exit_code: i32,
    pub stderr: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub pid: u32,
    pub uptime_secs: f64,
    pub edits_handled: u64,
    pub clif_cache_entries: usize,
    pub clif_cache_hits: u64,
    pub clif_cache_misses: u64,
    pub hot_runner_ready: bool,
    pub hot_runner_error: Option<String>,
    #[serde(default)]
    pub daemon_log_path: Option<String>,
    pub driver_ready: bool,
    #[serde(default)]
    pub driver_issue: Option<String>,
    #[serde(default)]
    pub driver_path: Option<String>,
    pub rss_mb: f64,
    pub crates: usize,
    pub tracked_files: usize,
    #[serde(default)]
    pub binary_id: String,
}

/// Lightweight identity of the current `carnage` binary (`<len>:<mtime_secs>`) used by
/// `ensure_daemon` to auto-restart stale daemons after `cargo install`.
#[allow(clippy::disallowed_types)]
pub fn current_binary_id() -> String {
    let Ok(exe) = std::env::current_exe() else {
        return String::new();
    };
    let Ok(meta) = fs::metadata(exe) else {
        return String::new();
    };
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{}:{mtime}", meta.len())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaemonDriverHealth {
    Ready,
    Warning(String),
    #[default]
    Unknown,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum DaemonResponse {
    Check(CheckReport),
    CheckWithHealth {
        report: CheckReport,
        #[serde(default)]
        driver_health: DaemonDriverHealth,
    },
    Test(TestReport),
    TestWithHealth {
        report: TestReport,
        #[serde(default)]
        driver_health: DaemonDriverHealth,
    },
    StreamChunk { is_stderr: bool, data: String },
    Status(DaemonStatus),
    Ack(String),
    Error(String),
}

impl DaemonResponse {
    pub fn into_check(self) -> Result<(CheckReport, DaemonDriverHealth), Option<String>> {
        match self {
            Self::Check(report) => Ok((report, DaemonDriverHealth::Unknown)),
            Self::CheckWithHealth {
                report,
                driver_health,
            } => Ok((report, driver_health)),
            Self::Error(err) => Err(Some(err)),
            _ => Err(None),
        }
    }

    pub fn into_test(self) -> Result<(TestReport, DaemonDriverHealth), Option<String>> {
        match self {
            Self::Test(report) => Ok((report, DaemonDriverHealth::Unknown)),
            Self::TestWithHealth {
                report,
                driver_health,
            } => Ok((report, driver_health)),
            Self::Error(err) => Err(Some(err)),
            _ => Err(None),
        }
    }
}

pub fn socket_path(workspace_dir: &Path) -> PathBuf {
    let short = crate::workspace::workspace_hash(workspace_dir);
    std::env::temp_dir().join(format!("carnage-{short}.sock"))
}

pub fn send_request(workspace_dir: &Path, req: &DaemonRequest) -> Result<DaemonResponse, String> {
    send_request_streaming(workspace_dir, req, |_, _| {})
}

pub fn send_request_streaming<F>(
    workspace_dir: &Path,
    req: &DaemonRequest,
    mut on_chunk: F,
) -> Result<DaemonResponse, String>
where
    F: FnMut(bool, &str),
{
    let sock = socket_path(workspace_dir);
    let mut stream =
        UnixStream::connect(&sock).map_err(|e| format!("connect {}: {e}", sock.display()))?;
    let line = serde_json::to_string(req).map_err(|e| format!("encode req: {e}"))?;
    stream
        .write_all(line.as_bytes())
        .and_then(|_| stream.write_all(b"\n"))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("write req: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    loop {
        resp_line.clear();
        let n = reader
            .read_line(&mut resp_line)
            .map_err(|e| format!("read resp: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF from daemon before final response".into());
        }
        let resp: DaemonResponse =
            serde_json::from_str(&resp_line).map_err(|e| format!("decode resp: {e}"))?;
        match resp {
            DaemonResponse::StreamChunk { is_stderr, data } => {
                on_chunk(is_stderr, &data);
            }
            final_resp => return Ok(final_resp),
        }
    }
}

/// Format Cargo/libtest-like output for fast-path test modes (`daemon-hot-patch` and
/// `daemon-no-change`). Returns `None` for Cargo-backed modes that stream their own output.
pub fn format_fast_path_test_output(report: &TestReport, color: bool) -> Option<String> {
    let ok_word = if color { "\x1b[32mok\x1b[0m" } else { "ok" };
    let fail_word = if color {
        "\x1b[31mFAILED\x1b[0m"
    } else {
        "FAILED"
    };
    match report.mode.as_str() {
        "daemon-hot-patch" => {
            let mut out = String::new();
            for name in &report.tests_run {
                let status = if report.tests_failed.iter().any(|f| f == name) {
                    fail_word
                } else {
                    ok_word
                };
                let _ = writeln!(out, "test {name} ... {status}");
            }
            if !report.tests_run.is_empty() {
                out.push('\n');
            }
            let result_word = if report.ok { ok_word } else { fail_word };
            let secs = report.run_ms / 1000.0;
            let _ = writeln!(
                out,
                "test result: {result_word}. {} passed; {} failed; 0 ignored; 0 measured; {} filtered out; finished in {secs:.2}s",
                report.tests_passed.len(),
                report.tests_failed.len(),
                report.tests_skipped.len(),
            );
            Some(out)
        }
        "daemon-no-change" => {
            let cached = report.tests_skipped.len();
            Some(format!(
                "test result: {ok_word}. 0 run ({cached} cached); 0 failed; 0 ignored; finished in 0.00s\n"
            ))
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Default)]
struct StreamOptions<'a> {
    sink: Option<&'a Mutex<UnixStream>>,
    color: bool,
    client_env: Option<&'a BTreeMap<String, String>>,
}

fn write_stream_chunk(sink: &Mutex<UnixStream>, is_stderr: bool, data: &str) {
    if data.is_empty() {
        return;
    }
    let chunk = DaemonResponse::StreamChunk {
        is_stderr,
        data: data.to_string(),
    };
    if let Ok(encoded) = serde_json::to_string(&chunk)
        && let Ok(mut sock) = sink.lock()
    {
        let _ = writeln!(sock, "{encoded}");
        let _ = sock.flush();
    }
}

fn has_color_arg(args: &[String]) -> bool {
    args.iter()
        .any(|a| a == "--color" || a.starts_with("--color="))
}

fn run_command_capturing(
    cmd: &mut Command,
    sink: Option<&Mutex<UnixStream>>,
    context: &str,
) -> Result<(ExitStatus, String, String), String> {
    let Some(sink) = sink else {
        let out = cmd.output().map_err(|e| format!("{context}: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        return Ok((out.status, stdout, stderr));
    };

    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("{context}: {e}"))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("{context}: missing piped stdout"))?;
    let child_stderr = child
        .stderr
        .take()
        .ok_or_else(|| format!("{context}: missing piped stderr"))?;

    let (stdout, stderr) = std::thread::scope(|s| {
        let t_out = s.spawn(move || {
            let mut reader = BufReader::new(child_stdout);
            let mut acc = String::new();
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&buf);
                        acc.push_str(&line);
                        write_stream_chunk(sink, false, &line);
                    }
                }
            }
            acc
        });

        let t_err = s.spawn(move || {
            let mut reader = BufReader::new(child_stderr);
            let mut acc = String::new();
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&buf);
                        acc.push_str(&line);
                        write_stream_chunk(sink, true, &line);
                    }
                }
            }
            acc
        });

        (
            t_out.join().unwrap_or_default(),
            t_err.join().unwrap_or_default(),
        )
    });

    let status = child.wait().map_err(|e| format!("{context}: {e}"))?;
    Ok((status, stdout, stderr))
}

fn strip_ansi_codes(s: &str) -> String {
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

#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(clippy::disallowed_types)]
struct FileStamp {
    mtime: SystemTime,
    len: u64,
}

struct ScanChanges {
    updated_fps: Vec<(PathBuf, String, crate::gate::FileFingerprint)>,
    edited_crates: Vec<String>,
    /// (qual_fn_name, file_path, new_body_hash)
    changed_fn_details: Vec<(String, PathBuf, String)>,
    /// (crate_name, target, libtest_path, callgraph_qualified)
    changed_tests: Vec<(String, TestTarget, String, String)>,
    fallback: Option<String>,
    /// Crates whose `.rs` files triggered a pure interface-gate fallback.
    fallback_crates: Vec<String>,
    /// Parsed fingerprints for `.rs` files that triggered an interface-gate fallback.
    fallback_fps: Vec<(PathBuf, String, crate::gate::FileFingerprint)>,
    /// True only when EVERY dirty path in scope was a clean `.rs` file (no build-input/env
    /// change, no missing/included/`#[path]`/non-`.rs`/parse-error file, no build-dep edit).
    symbol_cutoff_eligible: bool,
    /// True if any edited `.rs` file changed its `external_refs_hash` (requiring `collect_extras`).
    external_refs_changed: bool,
}

/// Compute the exact `libtest` filter path for a `#[test]` inside `path` of `cinfo`.
fn libtest_path_for_file(
    cinfo: Option<&crate::workspace::CrateInfo>,
    path: &Path,
    test_name: &str,
) -> String {
    let prefix = file_mod_prefix(cinfo, path);
    if prefix.is_empty() {
        test_name.to_string()
    } else {
        format!("{prefix}::{test_name}")
    }
}

fn read_stamp(p: &Path) -> Option<FileStamp> {
    let m = fs::metadata(p).ok()?;
    Some(FileStamp {
        mtime: m.modified().ok()?,
        len: m.len(),
    })
}

/// Parse standard Rust `libtest` stdout lines (`test <name> ... ok` / `FAILED`),
/// tolerating ANSI color escape codes emitted under `--color always`.
pub fn parse_libtest_output(stdout: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut run = Vec::new();
    let mut passed = Vec::new();
    let mut failed = Vec::new();
    for line in stdout.lines() {
        let clean = if line.as_bytes().contains(&0x1b) {
            strip_ansi_codes(line)
        } else {
            line.to_string()
        };
        let trimmed = clean.trim();
        if let Some(rest) = trimmed.strip_prefix("test ")
            && let Some((name, status)) = rest.rsplit_once(" ... ") {
                let name = name.trim().to_string();
                match status.trim() {
                    "ok" => {
                        run.push(name.clone());
                        passed.push(name);
                    }
                    "FAILED" => {
                        run.push(name.clone());
                        failed.push(name);
                    }
                    _ => {}
                }
            }
    }
    (run, passed, failed)
}

fn current_rss_mb() -> f64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    if rc != 0 {
        return 0.0;
    }
    // On macOS ru_maxrss is in bytes; on Linux it's in kilobytes.
    if cfg!(target_os = "macos") {
        (usage.ru_maxrss as f64) / (1024.0 * 1024.0)
    } else {
        (usage.ru_maxrss as f64) / 1024.0
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TestScope {
    pub package: Option<String>,
    pub test_args: Vec<String>,
}

impl TestScope {
    pub fn workspace() -> Self {
        Self {
            package: None,
            test_args: Vec::new(),
        }
    }

    pub fn new(package: Option<String>, test_args: Vec<String>) -> Self {
        Self { package, test_args }
    }
}

/// Parsed subset of Rust `libtest` CLI arguments passed after `--`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestFilter {
    pub include: Vec<String>,
    pub skip: Vec<String>,
    pub exact: bool,
    /// Non-filter `libtest` flags (e.g. `--nocapture`, `--test-threads=4`, `--color always`)
    /// preserved when invoking `cargo test -- --exact <tests...>`.
    pub passthrough_flags: Vec<String>,
    /// Flags that alter test discovery/execution semantics (e.g. `--ignored`, `--include-ignored`,
    /// `--list`, `--bench`) and must fail closed to `cargo test`.
    pub force_full: bool,
}

impl TestFilter {
    pub fn parse(args: &[String]) -> Self {
        let mut filter = Self::default();
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            match arg {
                "--skip" => {
                    if let Some(pat) = args.get(i + 1) {
                        filter.skip.push(pat.clone());
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                "--exact" => {
                    filter.exact = true;
                    i += 1;
                }
                "--ignored" | "--include-ignored" | "--list" | "--bench" => {
                    filter.force_full = true;
                    i += 1;
                }
                "--test-threads" | "--color" | "--format" | "--logfile" | "--shuffle-seed"
                | "--report-time" | "-Z" => {
                    filter.passthrough_flags.push(arg.to_string());
                    if let Some(val) = args.get(i + 1) {
                        filter.passthrough_flags.push(val.clone());
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                _ if arg.starts_with("--skip=") => {
                    if let Some(pat) = arg.strip_prefix("--skip=") {
                        filter.skip.push(pat.to_string());
                    }
                    i += 1;
                }
                _ if arg.starts_with('-') => {
                    filter.passthrough_flags.push(arg.to_string());
                    i += 1;
                }
                _ => {
                    filter.include.push(arg.to_string());
                    i += 1;
                }
            }
        }
        filter
    }

    /// Check whether a `libtest` test name (e.g. `gpu::render_ok`) is selected by this filter.
    pub fn matches(&self, libtest_name: &str) -> bool {
        let matched_include = if self.include.is_empty() {
            true
        } else if self.exact {
            self.include.iter().any(|pat| libtest_name == pat)
        } else {
            self.include.iter().any(|pat| libtest_name.contains(pat))
        };
        if !matched_include {
            return false;
        }
        let skipped = if self.exact {
            self.skip.iter().any(|pat| libtest_name == pat)
        } else {
            self.skip.iter().any(|pat| libtest_name.contains(pat))
        };
        !skipped
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TestBaselineState {
    /// No full test pass has been recorded for this scope since daemon start or demotion.
    #[default]
    Unverified,
    /// The last test run for this scope failed; cannot return `daemon-no-change` until it passes.
    Failed,
    /// A full test pass was recorded for this scope and all subsequent edits have been verified.
    Verified,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeBaseline {
    pub state: TestBaselineState,
    pub failed_tests: BTreeSet<String>,
    pub known_tests: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoChangeTestAction {
    ReuseGreen,
    FullScope(&'static str),
}

/// Pure, fail-closed per-scope state machine exhaustively verified in `nemesis_tests.rs`.
///
/// No separate `pending` queue is needed: absorbing edits into `state.json` demotes every
/// other `Verified` scope whose dependency closure intersects the absorbed crates back to
/// `Unverified`, while preserving `Failed` scopes so open failures are never forgotten.
#[derive(Debug, Clone, Default)]
pub struct TestSession {
    pub baselines: BTreeMap<TestScope, ScopeBaseline>,
}

impl TestSession {
    pub fn state_for(&self, scope: &TestScope) -> TestBaselineState {
        self.baselines
            .get(scope)
            .map(|b| b.state)
            .unwrap_or(TestBaselineState::Unverified)
    }

    pub fn failed_tests_for(&self, scope: &TestScope) -> BTreeSet<String> {
        self.baselines
            .get(scope)
            .map(|b| b.failed_tests.clone())
            .unwrap_or_default()
    }

    pub fn known_tests_for(&self, scope: &TestScope) -> BTreeSet<String> {
        self.baselines
            .get(scope)
            .map(|b| b.known_tests.clone())
            .unwrap_or_default()
    }

    /// Demote every `Verified` scope (except `keep_scope`) whose package is `None` (workspace)
    /// or in `affected_crates` (`absorbed ∪ transitive_rdeps(absorbed)`).
    pub fn demote_affected(
        &mut self,
        affected_crates: &BTreeSet<String>,
        keep_scope: Option<&TestScope>,
    ) {
        if affected_crates.is_empty() {
            return;
        }
        for (scope, entry) in &mut self.baselines {
            if keep_scope == Some(scope) {
                continue;
            }
            if entry.state != TestBaselineState::Verified {
                continue;
            }
            let is_affected = match &scope.package {
                None => true,
                Some(pkg) => affected_crates.contains(pkg),
            };
            if is_affected {
                entry.state = TestBaselineState::Unverified;
            }
        }
    }

    /// Demote every `Verified` scope to `Unverified` (e.g. after a full workspace check fallback).
    pub fn demote_all_verified(&mut self) {
        for entry in self.baselines.values_mut() {
            if entry.state == TestBaselineState::Verified {
                entry.state = TestBaselineState::Unverified;
            }
        }
    }

    pub fn no_change_action(&self, scope: &TestScope) -> NoChangeTestAction {
        match self.baselines.get(scope) {
            None => NoChangeTestAction::FullScope("initial test baseline not verified"),
            Some(entry) => match entry.state {
                TestBaselineState::Unverified => {
                    NoChangeTestAction::FullScope("initial test baseline not verified")
                }
                TestBaselineState::Failed => {
                    NoChangeTestAction::FullScope("previous test run failed")
                }
                TestBaselineState::Verified => {
                    if !entry.failed_tests.is_empty() {
                        NoChangeTestAction::FullScope("previous test failures still open")
                    } else {
                        NoChangeTestAction::ReuseGreen
                    }
                }
            },
        }
    }

    pub fn can_hot_patch(&self, scope: &TestScope) -> bool {
        match self.baselines.get(scope) {
            Some(entry) => match entry.state {
                TestBaselineState::Verified => true,
                TestBaselineState::Failed => !entry.failed_tests.is_empty(),
                TestBaselineState::Unverified => false,
            },
            None => false,
        }
    }

    pub fn can_test_only(&self, scope: &TestScope) -> bool {
        match self.baselines.get(scope) {
            Some(entry) => {
                entry.state == TestBaselineState::Verified && entry.failed_tests.is_empty()
            }
            None => false,
        }
    }

    pub fn record_full_test(
        &mut self,
        scope: &TestScope,
        ok: bool,
        is_full_for_scope: bool,
        tests_run: &[String],
        failed: &[String],
        affected_crates: &BTreeSet<String>,
    ) {
        self.demote_affected(affected_crates, Some(scope));
        let entry = self.baselines.entry(scope.clone()).or_default();
        if ok {
            if is_full_for_scope || entry.state == TestBaselineState::Verified {
                entry.state = TestBaselineState::Verified;
                entry.failed_tests.clear();
                if is_full_for_scope {
                    entry.known_tests = tests_run.iter().cloned().collect();
                } else {
                    entry.known_tests.extend(tests_run.iter().cloned());
                }
            }
        } else {
            entry.state = TestBaselineState::Failed;
            for f in failed {
                entry.failed_tests.insert(f.clone());
            }
        }
    }

    pub fn record_hot_patch_test(
        &mut self,
        scope: &TestScope,
        ok: bool,
        passed: &[String],
        failed: &[String],
        affected_crates: &BTreeSet<String>,
    ) {
        self.demote_affected(affected_crates, Some(scope));
        let entry = self.baselines.entry(scope.clone()).or_default();
        for p in passed {
            entry.failed_tests.remove(p);
        }
        for f in failed {
            entry.failed_tests.insert(f.clone());
        }
        if !ok {
            entry.state = TestBaselineState::Failed;
        } else if entry.state == TestBaselineState::Failed && entry.failed_tests.is_empty() {
            entry.state = TestBaselineState::Verified;
        }
    }
}

struct ResidentWorker {
    root: PathBuf,
    started_at: Instant,
    state: WorkspaceState,
    stamps: BTreeMap<PathBuf, FileStamp>,
    cargo_config_hashes: BTreeMap<PathBuf, [u8; 32]>,
    callgraph: CallGraph,
    file_to_crates: BTreeMap<PathBuf, BTreeSet<String>>,
    included_files: BTreeSet<PathBuf>,
    path_attr_files: BTreeSet<PathBuf>,
    dynamic_include_crates: BTreeSet<String>,
    unresolved_path_crates: BTreeSet<String>,
    ambiguous_test_target_crates: BTreeSet<String>,
    unresolved_test_macro_crates: BTreeSet<String>,
    /// True when edits or fallback refreshes require rebuilding `callgraph` and
    /// `unresolved_test_macro_crates` before the next `handle_test`.
    test_analysis_dirty: bool,
    /// Exported symbol hashes + reverse crate refs for Salsa-style early cutoff on signature edits.
    symbols: SymbolIndex,
    clif: CraneliftCache,
    hot_runner: Option<HotRunner>,
    hot_runner_error: Option<String>,
    hot_runner_failed_gen: Option<u64>,
    hot_runner_rx: Option<std::sync::mpsc::Receiver<(u64, Result<HotRunner, String>)>>,
    hot_runner_thread: Option<std::thread::JoinHandle<()>>,
    hot_runner_gen: u64,
    hot_runner_dirty: bool,
    driver: Option<DriverClient>,
    driver_issue: Option<String>,
    driver_bin_stamp: Option<(PathBuf, FileStamp)>,
    driver_warning_cache: Option<String>,
    edits_handled: u64,
    extras_rebuilds: u64,
    capture_enabled: bool,
    /// Fail-closed per-scope test baseline and failure tracker.
    test_session: TestSession,
}

impl ResidentWorker {
    fn new(workspace_dir: &Path) -> Result<Self, String> {
        let root = fs::canonicalize(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf());
        let scratch_dir = crate::workspace::ensure_cache_dir(&root)?.join("scratch");
        fs::create_dir_all(&scratch_dir).map_err(|e| format!("create scratch dir: {e}"))?;

        // Ensure baseline workspace is compiled once with RUSTC_WORKSPACE_WRAPPER capture
        let (ok, stderr) = run_cargo_check_with_capture(&root)?;
        if !ok {
            return Err(format!("initial cargo check failed:\n{stderr}"));
        }

        let mut state = WorkspaceState::discover(&root)?;
        state.record_captured_interface_hashes(None);
        state.save()?;
        let extras = state.collect_extras();
        let stamps = collect_stamps(&state, &extras.file_to_crates);
        let cargo_config_hashes =
            crate::workspace::snapshot_cargo_configs(&root, &state.crates);
        let callgraph = CallGraph::default();
        let unresolved_test_macro_crates = BTreeSet::new();
        let symbols = if state.crates.len() > 1 {
            SymbolIndex::build(&state)
        } else {
            SymbolIndex::default()
        };
        let clif = CraneliftCache::new()?;
        let (driver, driver_issue) = match DriverClient::spawn(&root, &scratch_dir) {
            Ok(driver) => (driver, None),
            Err(issue) => (None, Some(issue)),
        };

        let mut worker = Self {
            root,
            started_at: Instant::now(),
            state,
            stamps,
            cargo_config_hashes,
            callgraph,
            file_to_crates: extras.file_to_crates,
            included_files: extras.included_files,
            path_attr_files: extras.path_attr_files,
            dynamic_include_crates: extras.dynamic_include_crates,
            unresolved_path_crates: extras.unresolved_path_crates,
            ambiguous_test_target_crates: extras.ambiguous_test_target_crates,
            unresolved_test_macro_crates,
            test_analysis_dirty: true,
            symbols,
            clif,
            hot_runner: None,
            hot_runner_error: None,
            hot_runner_failed_gen: None,
            hot_runner_rx: None,
            hot_runner_thread: None,
            hot_runner_gen: 0,
            hot_runner_dirty: true,
            driver,
            driver_issue,
            driver_bin_stamp: None,
            driver_warning_cache: None,
            edits_handled: 0,
            extras_rebuilds: 0,
            capture_enabled: true,
            test_session: TestSession::default(),
        };
        worker.refresh_driver_health_cache();
        Ok(worker)
    }

    fn verify_driver_compilers(&mut self) {
        let Some(drv) = self.driver.as_mut() else {
            return;
        };
        for cinfo in self.state.crates.values() {
            if let Some(cap) = self.state.captured_rustc_for(cinfo) {
                let _ = drv.is_compatible(cap);
            }
        }
    }

    fn refresh_driver_health_cache(&mut self) {
        self.verify_driver_compilers();
        self.driver_bin_stamp = crate::driver_client::locate_driver_binary()
            .and_then(|p| read_stamp(&p).map(|st| (p, st)));
        if self
            .driver
            .as_ref()
            .is_some_and(DriverClient::is_verified_ready)
        {
            self.driver_warning_cache = None;
        } else {
            self.driver_warning_cache = crate::driver_client::format_driver_warning(
                &crate::driver_client::probe_driver_health(&self.root),
            );
        }
    }

    fn verified_driver_health(&self) -> DaemonDriverHealth {
        if self.build_input_change(None).is_some() {
            return DaemonDriverHealth::Unknown;
        }
        let current_stamp = crate::driver_client::locate_driver_binary()
            .and_then(|p| read_stamp(&p).map(|st| (p, st)));
        if current_stamp != self.driver_bin_stamp {
            return DaemonDriverHealth::Unknown;
        }
        if self
            .driver
            .as_ref()
            .is_some_and(DriverClient::is_verified_ready)
        {
            DaemonDriverHealth::Ready
        } else if let Some(warning) = &self.driver_warning_cache {
            DaemonDriverHealth::Warning(warning.clone())
        } else {
            DaemonDriverHealth::Unknown
        }
    }

    /// Enrich `self.callgraph` with compiler-resolved edges from `carnage-driver` for every
    /// compatible nightly crate. Fails open silently on any driver error.
    fn enrich_callgraph_from_driver(&mut self) {
        let Some(drv) = self.driver.as_mut() else {
            return;
        };
        let scratch_dir = crate::workspace::cache_dir(&self.root).join("scratch");
        let _ = fs::create_dir_all(&scratch_dir);
        for (crate_name, cinfo) in &self.state.crates {
            if self.state.stale_extern_dep_for_crate(crate_name).is_some() {
                continue;
            }
            let Some(cap) = self.state.captured_rustc_for(cinfo) else {
                continue;
            };
            if !drv.is_compatible(cap) {
                continue;
            }
            if let Ok(resp) = drv.query_crate_graph(cap, &cinfo.lib_name, &scratch_dir)
                && resp.ok
                && !resp.call_edges.is_empty()
            {
                self.callgraph
                    .merge_driver_edges(crate_name, &resp.call_edges);
            }
        }
    }

    /// Invalidate any loaded or in-flight `HotRunner` harness so stale compiled test or
    /// production bodies can never execute on a subsequent hot-patch run.
    ///
    /// Preserves `self.hot_runner_error` until a rebuild succeeds so `status`, `doctor`, and
    /// `test -v` never lose the failure diagnostic after a source edit.
    fn invalidate_hot_runner(&mut self) {
        self.hot_runner_gen = self.hot_runner_gen.wrapping_add(1);
        self.hot_runner = None;
        self.hot_runner_failed_gen = None;
        self.hot_runner_rx = None;
        self.hot_runner_dirty = true;
    }

    /// Spawn a background thread to compile & load `HotRunner` lazily for `handle_test`
    /// without ever blocking the request path on an in-flight build.
    fn start_hot_runner_build(&mut self) {
        if let Some(handle) = self.hot_runner_thread.as_ref() {
            if !handle.is_finished() {
                return;
            }
            if let Some(finished) = self.hot_runner_thread.take() {
                let _ = finished.join();
            }
        }
        let build_gen = self.hot_runner_gen;
        let state_clone = self.state.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.hot_runner_rx = Some(rx);
        self.hot_runner_dirty = false;
        self.hot_runner_thread = Some(std::thread::spawn(move || {
            let res = HotRunner::build_and_load(&state_clone);
            let _ = tx.send((build_gen, res));
        }));
    }

    /// Start background `HotRunner` compilation only when `handle_test` actually needs it.
    fn ensure_hot_runner_warming(&mut self) {
        self.poll_hot_runner();
        if self.hot_runner.is_none()
            && self.hot_runner_failed_gen != Some(self.hot_runner_gen)
            && self.hot_runner_rx.is_none()
            && self.hot_runner_dirty
        {
            self.start_hot_runner_build();
        }
    }

    fn apply_hot_runner_result(&mut self, build_gen: u64, res: Result<HotRunner, String>) {
        if let Some(handle) = self.hot_runner_thread.take() {
            let _ = handle.join();
        }
        if build_gen != self.hot_runner_gen || self.build_input_change(None).is_some() {
            return;
        }
        match res {
            Ok(hr) => {
                eprintln!(
                    "carnage daemon: hot_runner ready (patchable={}, tests={})",
                    hr.patchable_fns.len(),
                    hr.registered_tests.len()
                );
                self.hot_runner = Some(hr);
                self.hot_runner_error = None;
                self.hot_runner_failed_gen = None;
            }
            Err(e) => {
                eprintln!("carnage daemon: hot_runner disabled: {e}");
                self.hot_runner = None;
                self.hot_runner_error = Some(e);
                self.hot_runner_failed_gen = Some(build_gen);
            }
        }
    }

    fn handle_hot_runner_disconnect(&mut self) {
        if let Some(handle) = self.hot_runner_thread.take() {
            let _ = handle.join();
        }
        self.hot_runner = None;
        self.hot_runner_error = Some("hot_runner builder thread terminated unexpectedly".into());
        self.hot_runner_failed_gen = Some(self.hot_runner_gen);
    }

    fn hot_runner_fallback_reason(&self, action: &str) -> String {
        if self.hot_runner.is_none() {
            if self.hot_runner_rx.is_some() {
                if let Some(err) = &self.hot_runner_error {
                    return format!("hot_runner warming (previous error: {err}); {action}");
                }
                return format!("hot_runner warming; {action}");
            }
            if let Some(err) = &self.hot_runner_error {
                return format!("hot_runner disabled: {err}; {action}");
            }
        }
        format!("fn body outside cranelift fast-path; {action}")
    }

    /// Non-blocking poll for background `HotRunner` build completion.
    fn poll_hot_runner(&mut self) {
        let Some(rx) = self.hot_runner_rx.take() else {
            return;
        };
        match rx.try_recv() {
            Ok((build_gen, res)) => self.apply_hot_runner_result(build_gen, res),
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                self.hot_runner_rx = Some(rx);
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.handle_hot_runner_disconnect();
            }
        }
    }

    /// Optionally wait for an in-flight background `HotRunner` build after verifying a baseline.
    /// Defaults to 0s (non-blocking) so large workspaces never stall after `cargo test`;
    /// callers can opt into bounded synchronous waiting via `CARNAGE_HOT_RUNNER_WAIT_SECS`.
    fn wait_hot_runner(&mut self) {
        let timeout_secs: u64 = std::env::var("CARNAGE_HOT_RUNNER_WAIT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if timeout_secs == 0 {
            self.poll_hot_runner();
            return;
        }
        let Some(rx) = self.hot_runner_rx.take() else {
            return;
        };
        match rx.recv_timeout(std::time::Duration::from_secs(timeout_secs)) {
            Ok((build_gen, res)) => self.apply_hot_runner_result(build_gen, res),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                self.hot_runner_rx = Some(rx);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                self.handle_hot_runner_disconnect();
            }
        }
    }

    fn affected_crates(&self, absorbed: &[String]) -> BTreeSet<String> {
        let mut affected = BTreeSet::new();
        for c in absorbed {
            affected.insert(c.clone());
            for rdep in self.state.transitive_rdeps(c) {
                affected.insert(rdep);
            }
        }
        affected
    }

    fn stale_extern_dep_for_crates(&self, crates: &[String]) -> Option<(String, String)> {
        self.state.stale_extern_dep_for_crates(crates)
    }

    /// Write-ahead invalidation wrapper around `run_cargo_check_with_capture_opts`:
    /// invalidates `captured_interface_hashes` in memory and on disk BEFORE Cargo mutates
    /// `<cache_dir>/capture-target`, so failing, partial, or `-p <pkg>` builds can never
    /// leave newer `.rmeta` artifacts in `capture-target` than `state.json` claims.
    fn run_capture_check(
        &mut self,
        package: Option<&str>,
        scope_closure: Option<&BTreeSet<String>>,
        color: bool,
        client_env: Option<&BTreeMap<String, String>>,
    ) -> Result<(bool, String), String> {
        if self.state.invalidate_captured_interface_hashes(scope_closure) {
            let _ = self.state.save();
        }
        run_cargo_check_with_capture_opts(&self.root, package, color, client_env)
    }

    fn package_closure(&self, pkg: &str) -> Option<BTreeSet<String>> {
        if !self.state.crates.contains_key(pkg) {
            return None;
        }
        let mut closure = BTreeSet::new();
        closure.insert(pkg.to_string());
        for dep in self.state.transitive_deps(pkg) {
            closure.insert(dep);
        }
        Some(closure)
    }

    /// Transitive dependency closure of `scope` (`{pkg} ∪ transitive_deps(pkg)`),
    /// or `None` for workspace scope (or an unknown package).
    fn scope_closure(&self, scope: &TestScope) -> Option<BTreeSet<String>> {
        let pkg = scope.package.as_ref()?;
        self.package_closure(pkg)
    }

    /// True if any crate inside `scope` (or any workspace crate for workspace scope) belongs
    /// to `crates`.
    fn scope_intersects(&self, scope: &TestScope, crates: &BTreeSet<String>) -> bool {
        if crates.is_empty() {
            return false;
        }
        match self.scope_closure(scope) {
            Some(closure) => closure.iter().any(|c| crates.contains(c)),
            None => true,
        }
    }

    fn cargo_config_changed(&self) -> bool {
        crate::workspace::snapshot_cargo_configs(&self.root, &self.state.crates)
            != self.cargo_config_hashes
    }

    fn build_input_change(
        &self,
        client_env: Option<&BTreeMap<String, String>>,
    ) -> Option<String> {
        if self.cargo_config_changed() {
            return Some("Cargo config (.cargo/config.toml) changed".into());
        }
        let mut curr = self.state.current_build_inputs();
        if let Some(env_map) = client_env {
            curr.env = crate::build_inputs::filter_build_env(
                env_map.iter().map(|(k, v)| (k.clone(), v.clone())),
            );
            for var in self.state.build_inputs.watched_env.keys() {
                curr.watched_env
                    .insert(var.clone(), env_map.get(var).cloned());
            }
        }
        diff_build_inputs(&self.state.build_inputs, &curr)
    }

    fn closure_has_external_rdeps(&self, closure: &BTreeSet<String>) -> bool {
        closure.iter().any(|c| {
            self.state
                .transitive_rdeps(c)
                .iter()
                .any(|r| !closure.contains(r))
        })
    }

    /// True if any tracked generator input (`included_files` or non-`.rs` file) in `scope_crates`
    /// is missing or has drifted from `self.stamps`.
    fn generator_inputs_drifted(&self, scope_crates: Option<&BTreeSet<String>>) -> bool {
        for (path, owners) in &self.file_to_crates {
            if let Some(allowed) = scope_crates
                && !owners.iter().any(|c| allowed.contains(c))
            {
                continue;
            }
            let is_gen = path.extension().and_then(|s| s.to_str()) != Some("rs")
                || self.included_files.contains(path);
            if !is_gen {
                continue;
            }
            match read_stamp(path) {
                Some(st) if self.stamps.get(path) == Some(&st) => {}
                _ => return true,
            }
        }
        false
    }

    /// Refresh workspace extras after absorbing body-only or test-only edits.
    /// When `external_refs_changed` is false (all edited files kept identical `external_refs_hash`),
    /// skip re-parsing unchanged workspace files completely (0 files parsed) and mark test
    /// analysis dirty for lazy rebuild on the next `handle_test`.
    fn refresh_analysis_after_edit(&mut self, external_refs_changed: bool) {
        if external_refs_changed {
            let extras = self.state.collect_extras();
            self.extras_rebuilds += 1;
            for p in extras.file_to_crates.keys() {
                if !self.stamps.contains_key(p)
                    && let Some(st) = read_stamp(p)
                {
                    self.stamps.insert(p.clone(), st);
                }
            }
            self.file_to_crates = extras.file_to_crates;
            self.included_files = extras.included_files;
            self.path_attr_files = extras.path_attr_files;
            self.dynamic_include_crates = extras.dynamic_include_crates;
            self.unresolved_path_crates = extras.unresolved_path_crates;
            self.ambiguous_test_target_crates = extras.ambiguous_test_target_crates;
        }
        self.test_analysis_dirty = true;
    }

    /// Refresh stamps and fingerprints ONLY for files owned exclusively by crates in `scope_closure`
    /// so a package-scoped fallback never absorbs unverified dirty edits in unrelated crates.
    fn refresh_scoped_after_fallback(
        &mut self,
        scope_closure: &BTreeSet<String>,
        client_env: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<String>, String> {
        let mut changed_crates = Vec::new();
        let mut external_refs_changed = false;
        let scoped_paths: Vec<(PathBuf, BTreeSet<String>)> = self
            .file_to_crates
            .iter()
            .filter(|(_, owners)| {
                !owners.is_empty() && owners.iter().all(|c| scope_closure.contains(c))
            })
            .map(|(p, o)| (p.clone(), o.clone()))
            .collect();
        for (path, owners) in scoped_paths {
            let Some(new_stamp) = read_stamp(&path) else {
                continue;
            };
            if self.stamps.get(&path) == Some(&new_stamp) {
                continue;
            }
            if path.extension().and_then(|s| s.to_str()) == Some("rs")
                && let Ok(src) = fs::read_to_string(&path)
                && let Ok(fp) = fingerprint_source(&src)
            {
                if self
                    .state
                    .fingerprints
                    .get(&path)
                    .is_none_or(|prev| {
                        prev.external_refs_hash.is_empty()
                            || prev.external_refs_hash != fp.external_refs_hash
                    })
                {
                    external_refs_changed = true;
                }
                self.state.fingerprints.insert(path.clone(), fp);
            }
            self.stamps.insert(path, new_stamp);
            for c in owners {
                if !changed_crates.contains(&c) {
                    changed_crates.push(c);
                }
            }
        }
        // Reload captured rustc invocations and merge `.d` dep-info so newly added
        // `include_bytes!`/`include_str!`/`env!`/`option_env!` dependencies in scoped
        // packages are immediately tracked.
        self.state.rustc_invocations = WorkspaceState::load_captured_invocations(&self.root);
        merge_dep_info_into_build_inputs(
            &self.state.crates,
            &self.state.file_to_crate,
            &self.state.rustc_invocations,
            &mut self.state.build_inputs,
            client_env,
        );
        if !changed_crates.is_empty() {
            self.refresh_analysis_after_edit(external_refs_changed);
            if self.state.crates.len() > 1 {
                self.symbols = SymbolIndex::build(&self.state);
            }
            self.invalidate_hot_runner();
        }
        Ok(changed_crates)
    }

    fn ensure_test_analysis_fresh(&mut self) {
        if !self.test_analysis_dirty {
            return;
        }
        self.unresolved_test_macro_crates = collect_unresolved_test_macro_crates(&self.state);
        self.callgraph = CallGraph::build(&self.state);
        self.enrich_callgraph_from_driver();
        self.test_analysis_dirty = false;
    }

    /// Fast synchronous refresh after a fallback check/test when no files were
    /// added/deleted and Cargo manifests did not change: only re-fingerprints
    /// the files whose `(mtime, len)` actually changed, skipping `cargo metadata`
    /// and re-parsing all unchanged workspace files. Falls back to `refresh_full()`
    /// if any manifest changed, any file disappeared, or any parse fails.
    fn refresh_after_fallback(
        &mut self,
        client_env: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<String>, String> {
        if self.build_input_change(client_env).is_some() {
            return self.refresh_full(client_env);
        }
        let mut changed_files: Vec<(PathBuf, BTreeSet<String>)> = Vec::new();
        for (path, owners) in &self.file_to_crates {
            let Some(new_stamp) = read_stamp(path) else {
                return self.refresh_full(client_env);
            };
            if self.stamps.get(path) != Some(&new_stamp) {
                changed_files.push((path.clone(), owners.clone()));
            }
        }
        // If no tracked .rs file changed (e.g. Cargo.toml edit or new file), or if any
        // non-.rs / `include!`-referenced / `#[path]` / multi-crate shared file changed,
        // do a full discovery so included file graphs and stamps stay exact.
        if changed_files.is_empty()
            || changed_files.iter().any(|(p, owners)| {
                owners.len() > 1
                    || p.extension().and_then(|s| s.to_str()) != Some("rs")
                    || self.included_files.contains(p)
                    || self.path_attr_files.contains(p)
            })
        {
            return self.refresh_full(client_env);
        }
        let mut changed_crates: Vec<String> = Vec::new();
        let mut external_refs_changed = false;
        for (path, owners) in &changed_files {
            let Ok(src) = fs::read_to_string(path) else {
                return self.refresh_full(client_env);
            };
            let Ok(fp) = fingerprint_source(&src) else {
                return self.refresh_full(client_env);
            };
            let Some(stamp) = read_stamp(path) else {
                return self.refresh_full(client_env);
            };
            if self.state.fingerprints.get(path).is_none_or(|prev| {
                prev.external_refs_hash.is_empty()
                    || prev.external_refs_hash != fp.external_refs_hash
            }) {
                external_refs_changed = true;
            }
            self.state.fingerprints.insert(path.clone(), fp);
            self.stamps.insert(path.clone(), stamp);
            for crate_name in owners {
                if !changed_crates.contains(crate_name) {
                    changed_crates.push(crate_name.clone());
                }
            }
        }
        // Refresh captured rustc invocations and merge `.d` dep-info so newly added
        // `include_bytes!`/`include_str!`/`env!`/`option_env!` dependencies are tracked.
        self.state.rustc_invocations = WorkspaceState::load_captured_invocations(&self.root);
        merge_dep_info_into_build_inputs(
            &self.state.crates,
            &self.state.file_to_crate,
            &self.state.rustc_invocations,
            &mut self.state.build_inputs,
            client_env,
        );
        // Rebuild extras only when external refs changed; callgraph/test-macro refresh stays lazy.
        self.refresh_analysis_after_edit(external_refs_changed);
        if self.state.crates.len() > 1 {
            self.symbols = SymbolIndex::build(&self.state);
        }
        self.invalidate_hot_runner();
        Ok(changed_crates)
    }

    fn refresh_full(
        &mut self,
        client_env: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<String>, String> {
        let mut state = WorkspaceState::discover(&self.root)?;
        if let Some(env_map) = client_env {
            state.build_inputs.env = crate::build_inputs::filter_build_env(
                env_map.iter().map(|(k, v)| (k.clone(), v.clone())),
            );
            let watched_keys: Vec<String> =
                state.build_inputs.watched_env.keys().cloned().collect();
            for var in watched_keys {
                state
                    .build_inputs
                    .watched_env
                    .insert(var.clone(), env_map.get(&var).cloned());
            }
        }
        let extras = state.collect_extras();
        self.extras_rebuilds += 1;
        let changed_crates = diff_changed_crates(
            &self.state,
            &self.file_to_crates,
            &state,
            &extras.file_to_crates,
        );
        // Preserve capture-target interface hashes from the last actual capture build;
        // callers that actually rebuilt `capture-target` update them explicitly afterward.
        state.captured_interface_hashes = self
            .state
            .captured_interface_hashes
            .iter()
            .filter(|(cname, _)| state.crates.contains_key(cname.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        state.save()?;
        self.stamps = collect_stamps(&state, &extras.file_to_crates);
        self.cargo_config_hashes =
            crate::workspace::snapshot_cargo_configs(&self.root, &state.crates);
        self.file_to_crates = extras.file_to_crates;
        self.included_files = extras.included_files;
        self.path_attr_files = extras.path_attr_files;
        self.dynamic_include_crates = extras.dynamic_include_crates;
        self.unresolved_path_crates = extras.unresolved_path_crates;
        self.ambiguous_test_target_crates = extras.ambiguous_test_target_crates;
        self.test_analysis_dirty = true;
        self.symbols = if state.crates.len() > 1 {
            SymbolIndex::build(&state)
        } else {
            SymbolIndex::default()
        };
        self.invalidate_hot_runner();
        self.state = state;
        self.refresh_driver_health_cache();
        Ok(changed_crates)
    }

    /// Scan ONLY files whose mtime/len changed since last check, then run T1 gate.
    /// When `scope_crates` is `Some`, only files belonging to crates in that closure are scanned
    /// so unrelated crates keep their unabsorbed disk edits intact.
    /// Never returns early on an interface-gate fallback before verifying all remaining files in scope.
    fn scan_changes_for(
        &self,
        scope_crates: Option<&BTreeSet<String>>,
        client_env: Option<&BTreeMap<String, String>>,
    ) -> Result<ScanChanges, String> {
        let ineligible_fallback = |reason: String| ScanChanges {
            updated_fps: Vec::new(),
            edited_crates: Vec::new(),
            changed_fn_details: Vec::new(),
            changed_tests: Vec::new(),
            fallback: Some(reason),
            fallback_crates: Vec::new(),
            fallback_fps: Vec::new(),
            symbol_cutoff_eligible: false,
            external_refs_changed: true,
        };
        if let Some(reason) = self.build_input_change(client_env) {
            return Ok(ineligible_fallback(reason));
        }
        let mut updated_fps = Vec::new();
        let mut edited_crates = Vec::new();
        let mut changed_fn_details = Vec::new();
        let mut changed_tests = Vec::new();
        let mut first_fallback: Option<String> = None;
        let mut fallback_crates = Vec::new();
        let mut fallback_fps = Vec::new();
        let mut symbol_cutoff_eligible = true;
        let mut external_refs_changed = false;

        for (path, owners) in &self.file_to_crates {
            if let Some(allowed) = scope_crates
                && !owners.iter().any(|c| allowed.contains(c))
            {
                continue;
            }
            let Some(new_stamp) = read_stamp(path) else {
                return Ok(ineligible_fallback(format!("file missing: {}", path.display())));
            };
            if self.stamps.get(path) == Some(&new_stamp) {
                continue;
            }
            if owners.len() > 1 {
                return Ok(ineligible_fallback(format!(
                    "shared included file changed: {}",
                    path.display()
                )));
            }
            if path.extension().and_then(|s| s.to_str()) != Some("rs")
                || self.included_files.contains(path)
            {
                return Ok(ineligible_fallback(format!(
                    "included file changed: {}",
                    path.display()
                )));
            }
            if self.path_attr_files.contains(path) {
                return Ok(ineligible_fallback(format!(
                    "#[path] module file changed: {}",
                    path.display()
                )));
            }
            let Some(crate_name) = owners.iter().next() else {
                continue;
            };
            let src = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let curr_fp = match fingerprint_source(&src) {
                Ok(fp) => fp,
                Err(e) => {
                    return Ok(ineligible_fallback(format!(
                        "parse error in {}: {e}",
                        path.display()
                    )));
                }
            };
            let Some(prev_fp) = self.state.fingerprints.get(path) else {
                return Ok(ineligible_fallback("missing fingerprint".into()));
            };
            if prev_fp.external_refs_hash.is_empty()
                || prev_fp.external_refs_hash != curr_fp.external_refs_hash
            {
                external_refs_changed = true;
            }
            match evaluate_gate(prev_fp, &curr_fp) {
                GateDecision::NoChange => {
                    updated_fps.push((path.clone(), crate_name.clone(), curr_fp));
                }
                GateDecision::BodyOnly { changed_fns } => {
                    if self.state.has_build_rdeps(crate_name) {
                        return Ok(ineligible_fallback(format!(
                            "build-dependency crate `{crate_name}` edited"
                        )));
                    }
                    if !edited_crates.contains(crate_name) {
                        edited_crates.push(crate_name.clone());
                    }
                    for f in changed_fns {
                        let qual = format!("{crate_name}::{f}");
                        let body_hash = curr_fp
                            .private_bodies
                            .get(&f)
                            .cloned()
                            .unwrap_or_default();
                        changed_fn_details.push((qual, path.clone(), body_hash));
                    }
                    updated_fps.push((path.clone(), crate_name.clone(), curr_fp));
                }
                GateDecision::TestOnly {
                    changed_tests: tests,
                } => {
                    if !edited_crates.contains(crate_name) {
                        edited_crates.push(crate_name.clone());
                    }
                    let cinfo = self.state.crates.get(crate_name);
                    if let Some(c) = cinfo
                        && c.is_integration_test_file(path)
                    {
                        let Some((target, mod_prefix)) = c.integration_test_target_and_prefix(path)
                        else {
                            return Ok(ineligible_fallback(format!(
                                "test edit in integration helper module: {}",
                                path.display()
                            )));
                        };
                        let test_target = TestTarget::Integration(target);
                        for t in tests {
                            let libtest_path = if mod_prefix.is_empty() {
                                t
                            } else {
                                format!("{mod_prefix}::{t}")
                            };
                            let cg_qual = test_target.qualified(crate_name, "", &libtest_path);
                            changed_tests.push((
                                crate_name.clone(),
                                test_target.clone(),
                                libtest_path,
                                cg_qual,
                            ));
                        }
                    } else if let Some(c) = cinfo
                        && !c.bin_targets_for_file(path).is_empty()
                    {
                        let bins = c.bin_targets_for_file(path);
                        for (bin_name, mod_prefix) in bins {
                            let test_target = TestTarget::Bin(bin_name);
                            for t in &tests {
                                let libtest_path = if mod_prefix.is_empty() {
                                    t.clone()
                                } else {
                                    format!("{mod_prefix}::{t}")
                                };
                                let cg_qual = test_target.qualified(crate_name, "", &libtest_path);
                                changed_tests.push((
                                    crate_name.clone(),
                                    test_target.clone(),
                                    libtest_path,
                                    cg_qual,
                                ));
                            }
                        }
                    } else {
                        for t in tests {
                            let libtest_path = libtest_path_for_file(cinfo, path, &t);
                            let cg_qual = TestTarget::Lib.qualified(crate_name, "", &libtest_path);
                            changed_tests.push((
                                crate_name.clone(),
                                TestTarget::Lib,
                                libtest_path,
                                cg_qual,
                            ));
                        }
                    }
                    updated_fps.push((path.clone(), crate_name.clone(), curr_fp));
                }
                GateDecision::Fallback { reason } => {
                    if self.state.has_build_rdeps(crate_name)
                        || self
                            .state
                            .crates
                            .get(crate_name)
                            .is_some_and(|c| c.is_integration_test_file(path))
                    {
                        symbol_cutoff_eligible = false;
                    }
                    if first_fallback.is_none() {
                        first_fallback = Some(reason);
                    }
                    if !fallback_crates.contains(crate_name) {
                        fallback_crates.push(crate_name.clone());
                    }
                    fallback_fps.push((path.clone(), crate_name.clone(), curr_fp));
                }
            }
        }
        Ok(ScanChanges {
            updated_fps,
            edited_crates,
            changed_fn_details,
            changed_tests,
            fallback: first_fallback,
            fallback_crates,
            fallback_fps,
            symbol_cutoff_eligible,
            external_refs_changed,
        })
    }

    fn handle_check(
        &mut self,
        package: Option<&str>,
        color: bool,
        client_env: Option<&BTreeMap<String, String>>,
    ) -> Result<CheckReport, String> {
        let total_t0 = Instant::now();
        let gate_t0 = Instant::now();
        let scope_closure = match package {
            Some(pkg) => match self.package_closure(pkg) {
                Some(c) => Some(c),
                None => {
                    let gate_ms = gate_t0.elapsed().as_secs_f64() * 1000.0;
                    let rustc_t0 = Instant::now();
                    let (ok, stderr) = self.run_capture_check(Some(pkg), None, color, client_env)?;
                    let rustc_ms = rustc_t0.elapsed().as_secs_f64() * 1000.0;
                    return Ok(CheckReport {
                        mode: "fallback-full".into(),
                        elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                        gate_ms,
                        rustc_ms,
                        edited_crates: Vec::new(),
                        skipped_rdeps: Vec::new(),
                        changed_fns: Vec::new(),
                        fallback_reason: Some(format!("unknown package: {pkg}")),
                        ok,
                        stderr,
                    });
                }
            },
            None => None,
        };
        let ScanChanges {
            updated_fps,
            edited_crates,
            changed_fn_details,
            changed_tests,
            fallback,
            fallback_crates,
            fallback_fps,
            symbol_cutoff_eligible,
            external_refs_changed,
        } = self.scan_changes_for(scope_closure.as_ref(), client_env)?;
        let gate_ms = gate_t0.elapsed().as_secs_f64() * 1000.0;
        let is_test_only = !changed_tests.is_empty() && changed_fn_details.is_empty();
        let has_dynamic_in_scope = match &scope_closure {
            Some(closure) => closure
                .iter()
                .any(|c| self.dynamic_include_crates.contains(c)),
            None => !self.dynamic_include_crates.is_empty(),
        };
        let has_unresolved_path_in_scope = match &scope_closure {
            Some(closure) => closure
                .iter()
                .any(|c| self.unresolved_path_crates.contains(c)),
            None => !self.unresolved_path_crates.is_empty(),
        };
        let fallback = fallback.or_else(|| {
            if has_dynamic_in_scope {
                Some("workspace uses dynamic or missing include!(...)".into())
            } else if has_unresolved_path_in_scope {
                Some("workspace uses unresolved #[path = ...]".into())
            } else {
                None
            }
        });

        if let Some(reason) = fallback {
            // Salsa-style early cutoff (credit: https://salsa-rs.github.io/salsa/):
            // ONLY permitted on full workspace checks when EVERY dirty file was a clean `.rs`
            // interface-gate edit, NO dynamic includes or unresolved `#[path]` crates exist,
            // NO opaque interface changed, and NO edited crate is a build-dependency.
            let can_try_symbol_cutoff = package.is_none()
                && symbol_cutoff_eligible
                && self.state.crates.len() > 1
                && !has_dynamic_in_scope
                && !has_unresolved_path_in_scope
                && !fallback_crates.is_empty()
                && !external_refs_changed;
            let (new_symbols, scoped) = if can_try_symbol_cutoff {
                let ns = SymbolIndex::build(&self.state);
                if has_opaque_symbol_change(&self.symbols, &ns) {
                    (None, Vec::new())
                } else {
                    let impacted = impacted_crates_for_symbol_diff(&self.symbols, &ns);
                    let mut all_dirty: BTreeSet<String> = edited_crates.iter().cloned().collect();
                    all_dirty.extend(fallback_crates.iter().cloned());
                    // Every fallback crate MUST be explained by the exported symbol diff;
                    // otherwise an untracked interface surface changed -> fail closed.
                    let all_explained = fallback_crates.iter().all(|c| impacted.contains(c));
                    if !all_explained || impacted.is_empty() {
                        (None, Vec::new())
                    } else {
                        let mut sc_set: BTreeSet<String> = all_dirty.clone();
                        for c in &impacted {
                            sc_set.insert(c.clone());
                            // Propagate transitive rdeps of impacted downstream crates
                            // (e.g. re-export chains) while keeping 0-ref defining crates isolated.
                            if !fallback_crates.contains(c) {
                                sc_set.extend(self.state.transitive_rdeps(c));
                            }
                        }
                        if sc_set.iter().any(|c| self.state.has_build_rdeps(c)) {
                            (None, Vec::new())
                        } else {
                            (Some(ns), sc_set.into_iter().collect())
                        }
                    }
                }
            } else {
                (None, Vec::new())
            };
            if let Some(new_symbols) = new_symbols
                && !scoped.is_empty()
                && scoped.len() < self.state.crates.len()
                && self.stale_extern_dep_for_crates(&scoped).is_none()
            {
                let rustc_t0 = Instant::now();
                let mut symbol_dep_infos = Vec::new();
                let mut symbol_used_cargo_capture = false;
                let mut symbol_capture_closure: Option<BTreeSet<String>> = None;
                let (ok, stderr, mode) = if scoped.len() == 1
                    && let Some(cinfo) = self.state.crates.get(&scoped[0])
                    && self.state.captured_rustc_for(cinfo).is_some()
                {
                    let scratch_dir = crate::workspace::cache_dir(&self.root).join("scratch");
                    let _ = fs::create_dir_all(&scratch_dir);
                    let direct = run_direct_rustc_check_with_dep_info(
                        &self.state,
                        cinfo,
                        &[],
                        &scratch_dir,
                        color,
                        client_env,
                    )?;
                    if direct.ok {
                        symbol_dep_infos = direct.dep_infos;
                    }
                    (direct.ok, direct.stderr, "daemon-symbol-direct")
                } else {
                    let mut scoped_closure = BTreeSet::new();
                    for c in &scoped {
                        scoped_closure.insert(c.clone());
                        scoped_closure.extend(self.state.transitive_deps(c));
                    }
                    // Write-ahead invalidation BEFORE Cargo mutates `capture-target`.
                    if self
                        .state
                        .invalidate_captured_interface_hashes(Some(&scoped_closure))
                    {
                        let _ = self.state.save();
                    }
                    let cache = crate::workspace::ensure_cache_dir(&self.root)?;
                    let cap_dir = WorkspaceState::capture_dir(&self.root);
                    let _ = fs::create_dir_all(&cap_dir);
                    let capture_target = cache.join("capture-target");
                    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
                    let mut cmd = Command::new("cargo");
                    cmd.args(["check", "--keep-going"]);
                    for c in &scoped {
                        cmd.args(["-p", c]);
                    }
                    for flag in crate::check::cargo_lock_offline_flags(&self.root) {
                        cmd.arg(flag);
                    }
                    if color {
                        cmd.arg("--color=always");
                    }
                    if let Some(env_map) = client_env {
                        crate::check::apply_build_env(&mut cmd, env_map);
                    }
                    crate::check::apply_cached_macos_sdkroot(&mut cmd);
                    let out = cmd
                        .current_dir(&self.root)
                        .env("CARGO_TARGET_DIR", &capture_target)
                        .env("RUSTC_WRAPPER", "")
                        .env("CARGO_BUILD_RUSTC_WRAPPER", "")
                        .env("RUSTC_WORKSPACE_WRAPPER", &exe)
                        .env("CARNAGE_CAPTURE_DIR", &cap_dir)
                        .output()
                        .map_err(|e| format!("scoped cargo check: {e}"))?;
                    symbol_used_cargo_capture = true;
                    symbol_capture_closure = Some(scoped_closure);
                    (
                        out.status.success(),
                        String::from_utf8_lossy(&out.stderr).into_owned(),
                        "daemon-symbol-scoped",
                    )
                };
                let rustc_ms = rustc_t0.elapsed().as_secs_f64() * 1000.0;
                if ok {
                    let dep_changed = if symbol_used_cargo_capture {
                        self.state.rustc_invocations =
                            WorkspaceState::load_captured_invocations(&self.root);
                        merge_dep_info_into_build_inputs(
                            &self.state.crates,
                            &self.state.file_to_crate,
                            &self.state.rustc_invocations,
                            &mut self.state.build_inputs,
                            client_env,
                        )
                    } else {
                        merge_emitted_dep_infos_into_build_inputs(
                            &self.state.crates,
                            &self.state.file_to_crate,
                            &symbol_dep_infos,
                            &mut self.state.build_inputs,
                            client_env,
                        )
                    };
                    self.symbols = new_symbols;
                    // Commit ONLY stamps & fingerprints for files verified in `scoped` —
                    // never absorb unverified files from skipped crates.
                    for (p, cname, fp) in updated_fps.into_iter().chain(fallback_fps) {
                        if scoped.contains(&cname) {
                            if let Some(st) = read_stamp(&p) {
                                self.stamps.insert(p.clone(), st);
                            }
                            if let Some(ws_st) = crate::workspace::read_file_stamp(&p) {
                                self.state.stamps.insert(p.clone(), ws_st);
                            }
                            self.state.fingerprints.insert(p, fp);
                        }
                    }
                    if let Some(ref closure) = symbol_capture_closure {
                        self.state.record_captured_interface_hashes(Some(closure));
                    }
                    if dep_changed || symbol_used_cargo_capture {
                        let _ = self.state.save();
                    }
                    self.test_analysis_dirty = true;
                    self.invalidate_hot_runner();
                    let affected = self.affected_crates(&scoped);
                    self.test_session.demote_affected(&affected, None);
                }
                let skipped_rdeps: Vec<String> = self
                    .state
                    .crates
                    .keys()
                    .filter(|k| !scoped.contains(k))
                    .cloned()
                    .collect();
                return Ok(CheckReport {
                    mode: mode.into(),
                    elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                    gate_ms,
                    rustc_ms,
                    edited_crates: scoped,
                    skipped_rdeps,
                    changed_fns: Vec::new(),
                    fallback_reason: Some(reason),
                    ok,
                    stderr,
                });
            }

            return self.run_check_fallback_full(
                package,
                scope_closure.as_ref(),
                color,
                client_env,
                reason,
                total_t0,
                gate_ms,
            );
        }

        if edited_crates.is_empty() {
            for (p, _, fp) in updated_fps {
                if let Some(st) = read_stamp(&p) {
                    self.stamps.insert(p.clone(), st);
                }
                self.state.fingerprints.insert(p, fp);
            }
            return Ok(CheckReport {
                mode: "daemon-no-change".into(),
                elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                gate_ms,
                rustc_ms: 0.0,
                edited_crates,
                skipped_rdeps: Vec::new(),
                changed_fns: Vec::new(),
                fallback_reason: None,
                ok: true,
                stderr: String::new(),
            });
        }

        if let Some((cname, stale_dep)) = self.stale_extern_dep_for_crates(&edited_crates) {
            return self.run_check_fallback_full(
                package,
                scope_closure.as_ref(),
                color,
                client_env,
                format!("stale extern metadata for dependency `{stale_dep}` of `{cname}`"),
                total_t0,
                gate_ms,
            );
        }

        let rustc_t0 = Instant::now();
        let scratch_dir = crate::workspace::ensure_cache_dir(&self.root)?.join("scratch");
        fs::create_dir_all(&scratch_dir).map_err(|e| format!("scratch dir: {e}"))?;

        let mut skipped_rdeps = Vec::new();
        let mut all_used_driver = !edited_crates.is_empty();
        let mut combined_stderr = String::new();
        let mut emitted_dep_infos = Vec::new();
        for cname in &edited_crates {
            let cinfo = self
                .state
                .crates
                .get(cname)
                .cloned()
                .ok_or_else(|| format!("unknown crate {cname}"))?;
            for rdep in self.state.transitive_rdeps(cname) {
                if !edited_crates.contains(&rdep) && !skipped_rdeps.contains(&rdep) {
                    skipped_rdeps.push(rdep);
                }
            }
            let crate_files: Vec<PathBuf> = updated_fps
                .iter()
                .filter(|(p, c, _)| c == cname && !cinfo.is_integration_test_file(p))
                .map(|(p, _, _)| p.clone())
                .collect();
            let crate_fns: Vec<String> = changed_fn_details
                .iter()
                .filter(|(_, p, _)| !cinfo.is_integration_test_file(p))
                .filter_map(|(q, _, _)| q.strip_prefix(&format!("{cname}::")).map(str::to_string))
                .collect();

            let mut crate_used_driver = false;
            let direct = self.check_single_crate(
                &cinfo,
                &scratch_dir,
                &crate_fns,
                &crate_files,
                &mut crate_used_driver,
                color,
                client_env,
            )?;
            all_used_driver &= crate_used_driver;
            combined_stderr.push_str(&direct.stderr);
            if !direct.ok {
                let mut report_fns: Vec<String> =
                    changed_fn_details.into_iter().map(|(q, _, _)| q).collect();
                report_fns.extend(changed_tests.into_iter().map(|(_, _, _, q)| q));
                return Ok(CheckReport {
                    mode: if is_test_only {
                        "daemon-test-only-error".into()
                    } else if crate_used_driver {
                        "daemon-driver-error".into()
                    } else {
                        "daemon-body-only-error".into()
                    },
                    elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                    gate_ms,
                    rustc_ms: rustc_t0.elapsed().as_secs_f64() * 1000.0,
                    edited_crates,
                    skipped_rdeps,
                    changed_fns: report_fns,
                    fallback_reason: None,
                    ok: false,
                    stderr: combined_stderr,
                });
            }
            emitted_dep_infos.extend(direct.dep_infos);
        }
        let rustc_ms = rustc_t0.elapsed().as_secs_f64() * 1000.0;

        let dep_changed = merge_emitted_dep_infos_into_build_inputs(
            &self.state.crates,
            &self.state.file_to_crate,
            &emitted_dep_infos,
            &mut self.state.build_inputs,
            client_env,
        );
        for (p, _, fp) in updated_fps {
            if let Some(st) = read_stamp(&p) {
                self.stamps.insert(p.clone(), st);
            }
            if let Some(ws_st) = crate::workspace::read_file_stamp(&p) {
                self.state.stamps.insert(p.clone(), ws_st);
            }
            self.state.fingerprints.insert(p, fp);
        }
        if dep_changed && package.is_none() {
            let _ = self.state.save();
        }
        // Refresh workspace extras only when external refs changed; test analysis stays lazy.
        self.refresh_analysis_after_edit(external_refs_changed);
        // Disk source changed without patching HotRunner; evict so next test run never uses stale code.
        self.invalidate_hot_runner();
        self.edits_handled += 1;
        let affected = self.affected_crates(&edited_crates);
        self.test_session.demote_affected(&affected, None);

        let mut report_fns: Vec<String> =
            changed_fn_details.into_iter().map(|(q, _, _)| q).collect();
        report_fns.extend(changed_tests.into_iter().map(|(_, _, _, q)| q));

        Ok(CheckReport {
            mode: if is_test_only {
                "daemon-test-only".into()
            } else if all_used_driver {
                "daemon-driver-targeted".into()
            } else {
                "daemon-body-only".into()
            },
            elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            gate_ms,
            rustc_ms,
            edited_crates,
            skipped_rdeps,
            changed_fns: report_fns,
            fallback_reason: None,
            ok: true,
            stderr: combined_stderr,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn run_check_fallback_full(
        &mut self,
        package: Option<&str>,
        scope_closure: Option<&BTreeSet<String>>,
        color: bool,
        client_env: Option<&BTreeMap<String, String>>,
        reason: String,
        total_t0: Instant,
        gate_ms: f64,
    ) -> Result<CheckReport, String> {
        let rustc_t0 = Instant::now();
        let (ok, stderr) = self.run_capture_check(package, scope_closure, color, client_env)?;
        let rustc_ms = rustc_t0.elapsed().as_secs_f64() * 1000.0;
        if ok {
            if let Some(closure) = scope_closure {
                // Only commit interface-changed stamps on `-p <pkg>` fallback when no
                // workspace crate outside `closure` depends on any crate in `closure`;
                // otherwise leave `closure` unabsorbed (and invalidated) so the next workspace
                // check validates downstream consumers.
                if !self.closure_has_external_rdeps(closure)
                    && self.build_input_change(client_env).is_none()
                {
                    let changed = self.refresh_scoped_after_fallback(closure, client_env)?;
                    self.state.record_captured_interface_hashes(Some(closure));
                    let _ = self.state.save();
                    let affected = if changed.is_empty() {
                        closure.clone()
                    } else {
                        self.affected_crates(&changed)
                    };
                    self.test_session.demote_affected(&affected, None);
                } else {
                    self.test_session.demote_affected(closure, None);
                }
            } else {
                let _ = self.refresh_after_fallback(client_env)?;
                self.state.record_captured_interface_hashes(None);
                let _ = self.state.save();
                self.test_session.demote_all_verified();
            }
        }
        Ok(CheckReport {
            mode: "fallback-full".into(),
            elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            gate_ms,
            rustc_ms,
            edited_crates: Vec::new(),
            skipped_rdeps: Vec::new(),
            changed_fns: Vec::new(),
            fallback_reason: Some(reason),
            ok,
            stderr,
        })
    }

    fn handle_test(&mut self, scope: TestScope, stream_opts: StreamOptions<'_>) -> Result<TestReport, String> {
        let total_t0 = Instant::now();
        let gate_t0 = Instant::now();
        self.poll_hot_runner();
        let filter = TestFilter::parse(&scope.test_args);
        let scope_closure = self.scope_closure(&scope);
        let ScanChanges {
            updated_fps,
            edited_crates,
            changed_fn_details,
            changed_tests,
            fallback,
            external_refs_changed,
            ..
        } = self.scan_changes_for(scope_closure.as_ref(), stream_opts.client_env)?;
        let gate_ms = gate_t0.elapsed().as_secs_f64() * 1000.0;

        if let Some(reason) = fallback {
            return self.full_cargo_test(
                &scope,
                reason,
                &[],
                true,
                true,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        // Soundness guard (P0 #5 & #6): dynamic/missing `include!(...)` or unresolved `#[path]`
        // files escape stamp tracking, so fail closed even when no tracked file changed.
        if self.scope_intersects(&scope, &self.dynamic_include_crates) {
            return self.full_cargo_test(
                &scope,
                "crate contains dynamic or missing include!(...)".into(),
                &[],
                true,
                true,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }
        if self.scope_intersects(&scope, &self.unresolved_path_crates) {
            return self.full_cargo_test(
                &scope,
                "crate contains unresolved #[path = ...]".into(),
                &[],
                true,
                true,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }
        if self.scope_intersects(&scope, &self.ambiguous_test_target_crates) {
            return self.full_cargo_test(
                &scope,
                "crate has multiple [[test]] targets sharing one source file".into(),
                &[],
                true,
                true,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        // Materialize callgraph and test-macro analysis before any test decision reads them.
        self.ensure_test_analysis_fresh();

        // Soundness guard (P0 #4): unresolved custom macros in `#[cfg(test)]` / `proptest!`
        // strategy positions hide callees from static call-graph analysis -> fail closed on edits.
        if (!edited_crates.is_empty() || !changed_tests.is_empty())
            && self.scope_intersects(&scope, &self.unresolved_test_macro_crates)
        {
            return self.full_cargo_test(
                &scope,
                "crate contains unresolved custom macro in test/proptest scope".into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        if !changed_tests.is_empty() && !changed_fn_details.is_empty() {
            return self.full_cargo_test(
                &scope,
                "both production and test bodies changed".into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        if !changed_tests.is_empty() {
            if filter.force_full || !self.test_session.can_test_only(&scope) {
                let reason = if filter.force_full {
                    "test args require full cargo test"
                } else {
                    match self.test_session.state_for(&scope) {
                        TestBaselineState::Unverified => "initial test baseline not verified",
                        TestBaselineState::Failed => "previous test run failed",
                        TestBaselineState::Verified => "previous test failures still open",
                    }
                };
                let rep = self.full_cargo_test(
                    &scope,
                    reason.into(),
                    &[],
                    true,
                    false,
                    total_t0,
                    gate_ms,
                    stream_opts,
                )?;
                if rep.ok {
                    self.ensure_hot_runner_warming();
                    self.wait_hot_runner();
                }
                return Ok(rep);
            }
            return self.run_test_only(
                &scope,
                &filter,
                updated_fps,
                edited_crates,
                changed_tests,
                external_refs_changed,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        if edited_crates.is_empty() {
            match self.test_session.no_change_action(&scope) {
                NoChangeTestAction::FullScope(reason) => {
                    let rep = self.full_cargo_test(
                        &scope,
                        reason.into(),
                        &[],
                        false,
                        false,
                        total_t0,
                        gate_ms,
                        stream_opts,
                    )?;
                    if rep.ok {
                        self.ensure_hot_runner_warming();
                        self.wait_hot_runner();
                    }
                    return Ok(rep);
                }
                NoChangeTestAction::ReuseGreen => {
                    self.ensure_hot_runner_warming();
                    let tests_skipped = self
                        .callgraph
                        .tests
                        .iter()
                        .filter(|t| {
                            scope
                                .package
                                .as_ref()
                                .is_none_or(|pkg| pkg == &t.crate_name)
                                && filter.matches(&t.test_name)
                        })
                        .map(|t| t.qualified.clone())
                        .collect();
                    return Ok(TestReport {
                        mode: "daemon-no-change".into(),
                        elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                        gate_ms,
                        rustc_ms: 0.0,
                        cranelift_ms: 0.0,
                        patch_ms: 0.0,
                        run_ms: 0.0,
                        cache_hits: self.clif.hits,
                        cache_misses: self.clif.misses,
                        edited_crates,
                        changed_fns: Vec::new(),
                        tests_run: Vec::new(),
                        tests_passed: Vec::new(),
                        tests_failed: Vec::new(),
                        tests_skipped,
                        fallback_reason: None,
                        ok: true,
                        exit_code: 0,
                        stderr: String::new(),
                    });
                }
            }
        }

        if self.has_integration_test_edit(&updated_fps) {
            return self.full_cargo_test(
                &scope,
                "helper body changed in integration test".into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        if filter.force_full || !self.test_session.can_hot_patch(&scope) {
            let reason = if filter.force_full {
                "test args require full cargo test"
            } else {
                "initial test baseline not verified"
            };
            let rep = self.full_cargo_test(
                &scope,
                reason.into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            )?;
            if rep.ok {
                self.ensure_hot_runner_warming();
                self.wait_hot_runner();
            }
            return Ok(rep);
        }

        if let Some((cname, stale_dep)) = self.stale_extern_dep_for_crates(&edited_crates) {
            return self.full_cargo_test(
                &scope,
                format!("stale extern metadata for dependency `{stale_dep}` of `{cname}`"),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        // Step 1: Real rustc --emit=metadata (or resident carnage-driver) type/borrow check on ONLY the edited crate(s).
        let rustc_t0 = Instant::now();
        let scratch_dir = crate::workspace::ensure_cache_dir(&self.root)?.join("scratch");
        fs::create_dir_all(&scratch_dir).map_err(|e| format!("scratch dir: {e}"))?;
        let changed_fn_names: Vec<String> =
            changed_fn_details.iter().map(|(q, _, _)| q.clone()).collect();

        let mut emitted_dep_infos = Vec::new();
        for cname in &edited_crates {
            let cinfo = self
                .state
                .crates
                .get(cname)
                .cloned()
                .ok_or_else(|| format!("unknown crate {cname}"))?;
            let crate_fns: Vec<String> = changed_fn_details
                .iter()
                .filter_map(|(q, _, _)| q.strip_prefix(&format!("{cname}::")).map(str::to_string))
                .collect();
            let crate_files: Vec<PathBuf> = updated_fps
                .iter()
                .filter(|(_, c, _)| c == cname)
                .map(|(p, _, _)| p.clone())
                .collect();
            let mut crate_used_driver = false;
            let direct = self.check_single_crate(
                &cinfo,
                &scratch_dir,
                &crate_fns,
                &crate_files,
                &mut crate_used_driver,
                stream_opts.color,
                stream_opts.client_env,
            )?;
            if !direct.ok {
                return Ok(TestReport {
                    mode: if crate_used_driver {
                        "daemon-driver-error".into()
                    } else {
                        "daemon-rustc-error".into()
                    },
                    elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                    gate_ms,
                    rustc_ms: rustc_t0.elapsed().as_secs_f64() * 1000.0,
                    cranelift_ms: 0.0,
                    patch_ms: 0.0,
                    run_ms: 0.0,
                    cache_hits: self.clif.hits,
                    cache_misses: self.clif.misses,
                    edited_crates,
                    changed_fns: changed_fn_names,
                    tests_run: Vec::new(),
                    tests_passed: Vec::new(),
                    tests_failed: Vec::new(),
                    tests_skipped: Vec::new(),
                    fallback_reason: None,
                    ok: false,
                    exit_code: 101,
                    stderr: direct.stderr,
                });
            }
            emitted_dep_infos.extend(direct.dep_infos);
        }
        let rustc_ms = rustc_t0.elapsed().as_secs_f64() * 1000.0;
        merge_emitted_dep_infos_into_build_inputs(
            &self.state.crates,
            &self.state.file_to_crate,
            &emitted_dep_infos,
            &mut self.state.build_inputs,
            stream_opts.client_env,
        );

        // Soundness guard (P0 #3): if any compiled baseline test is absent from the static
        // call graph (e.g. macro-generated tests, dynamic `include!`, `#[path]`), fail closed
        // to full `cargo test` BEFORE hot patching, scoped execution, or zero-test success.
        if self.has_unmapped_baseline_tests(&scope) {
            return self.full_cargo_test(
                &scope,
                "baseline contains tests absent from static call graph".into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        // Compute the call-graph-impacted tests for this scope & filter using typed TestId identity.
        let plan = self.callgraph.impacted_tests(&changed_fn_names);
        let mut scoped_test_ids: Vec<TestId> = Vec::new();
        for t in &plan.impacted_tests {
            if scope
                .package
                .as_ref()
                .is_none_or(|pkg| pkg == &t.crate_name)
                && filter.matches(&t.test_name)
            {
                let id = t.id();
                if !scoped_test_ids.contains(&id) {
                    scoped_test_ids.push(id);
                }
            }
        }
        let open_failed = self.test_session.failed_tests_for(&scope);

        // Step 2: Check if all changed functions are patchable and every impacted/open test in
        // this scope is registered in HotRunner (fail closed to cargo test otherwise).
        // HotRunner only executes `--lib` unit tests, so any impacted bin/integration test disables it.
        let has_non_lib_test = scoped_test_ids
            .iter()
            .any(|id| id.target != TestTarget::Lib)
            || open_failed
                .iter()
                .any(|f| f.contains("#test:") || f.contains("#bin:"));
        let can_hot_patch = !has_non_lib_test
            && self.hot_runner.as_ref().is_some_and(|hr| {
                changed_fn_details
                    .iter()
                    .all(|(q, _, _)| hr.patchable_fns.contains(q))
                    && scoped_test_ids.iter().all(|id| {
                        id.target == TestTarget::Lib
                            && hr.registered_tests.contains(&id.edge_key())
                    })
                    && open_failed.iter().all(|f| hr.registered_tests.contains(f))
            });

        if can_hot_patch {
            let clif_t0 = Instant::now();
            let mut compiled_patches = Vec::new();
            let mut clif_ok = true;
            for (qual, path, body_hash) in &changed_fn_details {
                // Tier 1 (0.41 ms): in-process Cranelift scalar JIT.
                let tier1 = find_item_fn_in_file(path, qual)
                    .and_then(|item_fn| self.clif.compile_or_get(qual, body_hash, &item_fn))
                    .map(|o| o.entry.ptr);
                let ptr_res = match tier1 {
                    Ok(ptr) => Ok(ptr),
                    Err(_) => {
                        // Tier 2 (Path B): real rustc / rustc_codegen_cranelift single-crate dylib.
                        let cname = self
                            .state
                            .file_to_crate
                            .get(path)
                            .cloned()
                            .unwrap_or_default();
                        self.hot_runner
                            .as_mut()
                            .ok_or_else(|| "hot_runner unavailable".to_string())
                            .and_then(|hr| hr.compile_rustc_patch(&self.state, &cname, qual))
                    }
                };
                match ptr_res {
                    Ok(ptr) => compiled_patches.push((qual.clone(), ptr)),
                    Err(_) => {
                        clif_ok = false;
                        break;
                    }
                }
            }
            let cranelift_ms = clif_t0.elapsed().as_secs_f64() * 1000.0;

            if clif_ok {
                // Fail closed for bin files (`main.rs` or `src/bin/*`) inside mixed lib+bin crates:
                // `--lib` would skip bin tests and could false-green if lib.rs defines a same-named test.
                if self.has_mixed_bin_edit(&updated_fps) {
                    return self.full_cargo_test(
                        &scope,
                        "edit in bin target of mixed lib+bin crate".into(),
                        &[],
                        true,
                        false,
                        total_t0,
                        gate_ms,
                        stream_opts,
                    );
                }

                let patch_t0 = Instant::now();
                let hr = self.hot_runner.as_ref().unwrap();
                for (qual, ptr) in &compiled_patches {
                    hr.patch(qual, *ptr)?;
                }
                let patch_ms = patch_t0.elapsed().as_secs_f64() * 1000.0;

                // Step 3: Call-graph-scoped, filter-respecting test execution in warm runner.
                let run_t0 = Instant::now();
                let mut hot_tests_to_run: Vec<String> = scoped_test_ids
                    .iter()
                    .map(TestId::edge_key)
                    .collect();
                for f in &open_failed {
                    if !hot_tests_to_run.contains(f) {
                        hot_tests_to_run.push(f.clone());
                    }
                }
                let scoped_id_set: BTreeSet<&TestId> = scoped_test_ids.iter().collect();
                let mut tests_run = Vec::new();
                let mut tests_passed = Vec::new();
                let mut tests_failed = Vec::new();
                let tests_skipped: Vec<String> = self
                    .callgraph
                    .tests
                    .iter()
                    .filter(|t| {
                        scope
                            .package
                            .as_ref()
                            .is_none_or(|pkg| pkg == &t.crate_name)
                            && !scoped_id_set.contains(&t.id())
                            && !open_failed.contains(&t.edge_key())
                    })
                    .map(|t| t.qualified.clone())
                    .collect();

                for qualified in &hot_tests_to_run {
                    tests_run.push(qualified.clone());
                    match hr.run_test(qualified)? {
                        true => tests_passed.push(qualified.clone()),
                        false => tests_failed.push(qualified.clone()),
                    }
                }
                let run_ms = run_t0.elapsed().as_secs_f64() * 1000.0;
                let ok = tests_failed.is_empty();

                // Update stamps/fingerprints and refresh callgraph so subsequent edits diff cleanly
                for (p, _, fp) in updated_fps {
                    if let Some(st) = read_stamp(&p) {
                        self.stamps.insert(p.clone(), st);
                    }
                    self.state.fingerprints.insert(p, fp);
                }
                self.refresh_analysis_after_edit(external_refs_changed);
                self.edits_handled += 1;
                let affected = self.affected_crates(&edited_crates);
                self.test_session.record_hot_patch_test(
                    &scope,
                    ok,
                    &tests_passed,
                    &tests_failed,
                    &affected,
                );

                return Ok(TestReport {
                    mode: "daemon-hot-patch".into(),
                    elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                    gate_ms,
                    rustc_ms,
                    cranelift_ms,
                    patch_ms,
                    run_ms,
                    cache_hits: self.clif.hits,
                    cache_misses: self.clif.misses,
                    edited_crates,
                    changed_fns: changed_fn_names,
                    tests_run,
                    tests_passed,
                    tests_failed,
                    tests_skipped,
                    fallback_reason: None,
                    ok,
                    exit_code: if ok { 0 } else { 101 },
                    stderr: String::new(),
                });
            }
        }

        // Path B: Categorical, zero-AST-rewriting call-graph test scoping.
        // When `scope` has a verified (or failed-with-open-tests) baseline and changed functions
        // were isolated, run only the call-graph-impacted + open failed tests via `cargo test -- --exact`.
        if self.test_session.can_hot_patch(&scope) && !changed_fn_names.is_empty() {
            let had_impacted_in_scope = plan.impacted_tests.iter().any(|t| {
                scope
                    .package
                    .as_ref()
                    .is_none_or(|pkg| pkg == &t.crate_name)
            });
            if let Some(report) = self.try_run_callgraph_scoped(
                &scope,
                &filter,
                &updated_fps,
                &edited_crates,
                &changed_fn_names,
                &scoped_test_ids,
                had_impacted_in_scope,
                external_refs_changed,
                total_t0,
                gate_ms,
                rustc_ms,
                stream_opts,
            )? {
                return Ok(report);
            }
        }

        // Fail-closed fallback: package or symbol-scoped full cargo test.
        if scope.package.is_some() {
            let reason = self.hot_runner_fallback_reason("ran package cargo test");
            return self.full_cargo_test(
                &scope,
                reason,
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        let mut scoped = edited_crates.clone();
        for t in &plan.impacted_tests {
            if !scoped.contains(&t.crate_name) {
                scoped.push(t.crate_name.clone());
            }
        }
        // Fail-fast: if there are downstream crates too, run `edited_crates` first (~1-2s)
        // so local test failures report immediately without compiling/linking rdeps.
        if scoped.len() > edited_crates.len() {
            let local_reason = self.hot_runner_fallback_reason("fail-fast local crate test");
            let local_res = self.full_cargo_test(
                &scope,
                local_reason,
                &edited_crates,
                false,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            )?;
            if !local_res.ok {
                return Ok(local_res);
            }
        }
        let scoped_reason = self.hot_runner_fallback_reason("ran symbol-scoped cargo test");
        self.full_cargo_test(
            &scope,
            scoped_reason,
            &scoped,
            true,
            false,
            total_t0,
            gate_ms,
            stream_opts,
        )
    }

    /// True if any edited file belongs to `<manifest_dir>/tests/`.
    fn has_integration_test_edit(
        &self,
        updated_fps: &[(PathBuf, String, crate::gate::FileFingerprint)],
    ) -> bool {
        updated_fps.iter().any(|(path, cname, _)| {
            self.state
                .crates
                .get(cname)
                .is_some_and(|cinfo| cinfo.is_integration_test_file(path))
        })
    }

    /// True if any edited file belongs to a `main.rs` or `src/bin/*` target of a mixed lib+bin crate.
    fn has_mixed_bin_edit(
        &self,
        updated_fps: &[(PathBuf, String, crate::gate::FileFingerprint)],
    ) -> bool {
        for (path, cname, _) in updated_fps {
            if let Some(cinfo) = self.state.crates.get(cname)
                && !cinfo.is_bin_only
                && !cinfo.is_integration_test_file(path)
            {
                let rel = path.strip_prefix(&cinfo.manifest_dir).unwrap_or(path);
                let is_bin_file = rel.file_name().and_then(|s| s.to_str()) == Some("main.rs")
                    || rel.components().any(|c| c.as_os_str() == "bin");
                if is_bin_file {
                    return true;
                }
            }
        }
        false
    }

    /// True if any compiled test in `scope`'s verified baseline is absent from the static
    /// call graph (e.g. macro-generated tests, dynamic `include!`, `#[path = ...]`, or
    /// incomplete target attribution). Compares target-qualified `edge_key` identities so a
    /// visible integration/bin test can never mask a same-named generated library test.
    fn has_unmapped_baseline_tests(&self, scope: &TestScope) -> bool {
        let baseline_known_tests = self.test_session.known_tests_for(scope);
        if baseline_known_tests.is_empty() {
            return false;
        }
        let cg_known_keys: BTreeSet<String> = self
            .callgraph
            .tests
            .iter()
            .filter(|t| {
                scope
                    .package
                    .as_ref()
                    .is_none_or(|pkg| pkg == &t.crate_name)
            })
            .map(|t| t.edge_key())
            .collect();
        baseline_known_tests
            .iter()
            .any(|bt| !cg_known_keys.contains(bt))
    }

    /// Parse Cargo `stderr` target headers (`Running unittests ...`, `Running tests/...`,
    /// `Doc-tests ...`) alongside `libtest` `stdout` sections (`running N test(s)`) into
    /// target-qualified `TestId::edge_key()` identities. Fails closed with an unattributed
    /// sentinel whenever section counts mismatch or any non-doctest target cannot be resolved.
    fn attribute_cargo_test_output(
        &self,
        scope: &TestScope,
        stdout: &str,
        stderr: &str,
    ) -> (Vec<String>, Vec<String>) {
        enum ParsedTarget {
            Crate(String, TestTarget),
            DocTests,
            Unknown,
        }

        let extract_exe_stem = |exe_path: &str| -> String {
            let base = Path::new(exe_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let no_ext = base.strip_suffix(".exe").unwrap_or(base);
            if let Some((prefix, suffix)) = no_ext.rsplit_once('-')
                && suffix.len() >= 8
                && suffix.chars().all(|c| c.is_ascii_hexdigit())
            {
                return prefix.to_string();
            }
            no_ext.to_string()
        };

        let candidate_crates: Vec<&crate::workspace::CrateInfo> = match &scope.package {
            Some(pkg) => self.state.crates.get(pkg).into_iter().collect(),
            None => self.state.crates.values().collect(),
        };

        let resolve_running_header =
            |is_unittests: bool, rel_src: &str, exe_stem: &str| -> ParsedTarget {
                let mut matches: Vec<(String, TestTarget)> = Vec::new();
                // 1. Try resolving `rel_src` directly from workspace root (`crates/foo/src/lib.rs`).
                let ws_abs = self.root.join(rel_src);
                if ws_abs.is_file() {
                    let canon = fs::canonicalize(&ws_abs).unwrap_or_else(|_| ws_abs.clone());
                    let cinfo_opt = self
                        .state
                        .file_to_crate
                        .get(&canon)
                        .and_then(|c| self.state.crates.get(c))
                        .or_else(|| {
                            candidate_crates
                                .iter()
                                .copied()
                                .filter(|c| {
                                    let canon_dir = fs::canonicalize(&c.manifest_dir)
                                        .unwrap_or_else(|_| c.manifest_dir.clone());
                                    canon.starts_with(&canon_dir)
                                        || ws_abs.starts_with(&c.manifest_dir)
                                })
                                .max_by_key(|c| c.manifest_dir.components().count())
                        });
                    if let Some(cinfo) = cinfo_opt {
                        if is_unittests {
                            if let Some(bin_name) =
                                cinfo.resolve_bin_name_for_exe(&canon, exe_stem)
                            {
                                matches.push((cinfo.name.clone(), TestTarget::Bin(bin_name)));
                            } else if !cinfo.is_bin_only {
                                matches.push((cinfo.name.clone(), TestTarget::Lib));
                            }
                        } else if let Some((target, _)) =
                            cinfo.integration_test_target_and_prefix(&canon)
                        {
                            matches.push((cinfo.name.clone(), TestTarget::Integration(target)));
                        }
                    }
                }

                // 2. Cargo prints paths relative to each package's `manifest_dir`
                //    (e.g. `Running unittests src/lib.rs (target/debug/deps/foo-xxxx)`).
                if matches.is_empty() {
                    for &cinfo in &candidate_crates {
                        let pkg_abs = cinfo.manifest_dir.join(rel_src);
                        if !pkg_abs.is_file() {
                            continue;
                        }
                        let canon = fs::canonicalize(&pkg_abs).unwrap_or(pkg_abs);
                        if is_unittests {
                            if let Some(bin_name) =
                                cinfo.resolve_bin_name_for_exe(&canon, exe_stem)
                            {
                                if bin_name.replace('-', "_") == exe_stem
                                    || bin_name == exe_stem
                                    || candidate_crates.len() == 1
                                {
                                    matches.push((cinfo.name.clone(), TestTarget::Bin(bin_name)));
                                }
                            } else if !cinfo.is_bin_only
                                && (cinfo.lib_name == exe_stem
                                    || cinfo.name.replace('-', "_") == exe_stem
                                    || candidate_crates.len() == 1)
                            {
                                matches.push((cinfo.name.clone(), TestTarget::Lib));
                            }
                        } else if let Some((target, _)) =
                            cinfo.integration_test_target_and_prefix(&canon)
                            && (target.replace('-', "_") == exe_stem
                                || target == exe_stem
                                || candidate_crates.len() == 1)
                        {
                            matches.push((cinfo.name.clone(), TestTarget::Integration(target)));
                        }
                    }
                }

                if matches.len() == 1
                    && let Some((cname, target)) = matches.pop()
                {
                    ParsedTarget::Crate(cname, target)
                } else {
                    ParsedTarget::Unknown
                }
            };

        let push_prefixed = |out: &mut Vec<String>, prefix: &str, name: &str| {
            let mut s = String::with_capacity(prefix.len() + name.len());
            s.push_str(prefix);
            s.push_str(name);
            out.push(s);
        };

        let mut headers = Vec::new();
        for line in stderr.lines() {
            let clean: std::borrow::Cow<'_, str> = if line.as_bytes().contains(&0x1b) {
                std::borrow::Cow::Owned(strip_ansi_codes(line))
            } else {
                std::borrow::Cow::Borrowed(line)
            };
            let trimmed = clean.trim();
            if trimmed.starts_with("Doc-tests ") {
                headers.push(ParsedTarget::DocTests);
                continue;
            }
            let Some(rest) = trimmed.strip_prefix("Running ") else {
                continue;
            };
            let (is_unittests, body) = if let Some(u) = rest.strip_prefix("unittests ") {
                (true, u)
            } else {
                (false, rest)
            };
            let Some((rel_src, paren_rest)) = body.rsplit_once(" (") else {
                headers.push(ParsedTarget::Unknown);
                continue;
            };
            let exe_path = paren_rest.trim_end_matches(')');
            let exe_stem = extract_exe_stem(exe_path);
            headers.push(resolve_running_header(
                is_unittests,
                rel_src.trim(),
                &exe_stem,
            ));
        }

        #[derive(Default)]
        struct Section {
            run: Vec<String>,
            failed: Vec<String>,
        }
        let mut sections: Vec<Section> = Vec::new();
        let mut in_section = false;
        let mut seen_result = false;
        for line in stdout.lines() {
            let clean: std::borrow::Cow<'_, str> = if line.as_bytes().contains(&0x1b) {
                std::borrow::Cow::Owned(strip_ansi_codes(line))
            } else {
                std::borrow::Cow::Borrowed(line)
            };
            let trimmed = clean.trim();
            if let Some(rest) = trimmed.strip_prefix("running ")
                && let Some(num) = rest
                    .strip_suffix(" tests")
                    .or_else(|| rest.strip_suffix(" test"))
                && num.trim().parse::<usize>().is_ok()
            {
                sections.push(Section::default());
                in_section = true;
                seen_result = false;
                continue;
            }
            if !in_section || seen_result {
                continue;
            }
            if trimmed.starts_with("test result:") {
                seen_result = true;
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("test ")
                && let Some((name, status)) = rest.rsplit_once(" ... ")
                && let Some(sec) = sections.last_mut()
            {
                let trimmed_name = name.trim();
                match status.trim() {
                    "ok" => push_prefixed(&mut sec.run, "", trimmed_name),
                    "FAILED" => {
                        push_prefixed(&mut sec.run, "", trimmed_name);
                        push_prefixed(&mut sec.failed, "", trimmed_name);
                    }
                    _ => {}
                }
            }
        }

        let mut attributed_run = Vec::new();
        let mut attributed_failed = Vec::new();
        if headers.len() != sections.len() {
            let (raw_run, _, raw_failed) = parse_libtest_output(stdout);
            attributed_run.push("__unattributed_baseline__".to_string());
            for name in &raw_run {
                push_prefixed(&mut attributed_run, "__unattributed__::", name);
            }
            attributed_failed.extend(raw_failed);
            return (attributed_run, attributed_failed);
        }

        for (header, section) in headers.into_iter().zip(sections) {
            match header {
                ParsedTarget::Crate(crate_name, target) => {
                    for name in section.run {
                        attributed_run.push(
                            TestId {
                                crate_name: crate_name.clone(),
                                target: target.clone(),
                                test_name: name,
                            }
                            .edge_key(),
                        );
                    }
                    for name in section.failed {
                        attributed_failed.push(
                            TestId {
                                crate_name: crate_name.clone(),
                                target: target.clone(),
                                test_name: name,
                            }
                            .edge_key(),
                        );
                    }
                }
                ParsedTarget::DocTests => {
                    for name in &section.run {
                        push_prefixed(&mut attributed_run, "__doctest__::", name);
                    }
                    for name in &section.failed {
                        push_prefixed(&mut attributed_failed, "__doctest__::", name);
                    }
                }
                ParsedTarget::Unknown => {
                    push_prefixed(&mut attributed_run, "__unattributed_baseline__", "");
                    for name in &section.run {
                        push_prefixed(&mut attributed_run, "__unattributed__::", name);
                    }
                    attributed_failed.extend(section.failed);
                }
            }
        }

        (attributed_run, attributed_failed)
    }

    /// True if any edited file is loaded via a `#[path = "..."]` module attribute.
    fn has_path_attr_edit(
        &self,
        updated_fps: &[(PathBuf, String, crate::gate::FileFingerprint)],
    ) -> bool {
        updated_fps.iter().any(|(path, _, _)| {
            self.path_attr_files.contains(path)
                || fs::canonicalize(path)
                    .ok()
                    .is_some_and(|c| self.path_attr_files.contains(&c))
        })
    }

    /// Resolve every impacted `TestId` and open failed test entry to
    /// `((crate_name, target) -> BTreeSet<libtest_path>, resolved_ids)`.
    /// Returns `None` if any open failed entry cannot be resolved cleanly, so callers fail closed.
    #[allow(clippy::type_complexity)]
    fn resolve_scoped_tests(
        &self,
        scope: &TestScope,
        scoped_test_ids: &[TestId],
        open_failed: &BTreeSet<String>,
    ) -> Option<(
        BTreeMap<(String, TestTarget), BTreeSet<String>>,
        BTreeSet<TestId>,
    )> {
        let mut by_target: BTreeMap<(String, TestTarget), BTreeSet<String>> = BTreeMap::new();
        let mut resolved_ids = BTreeSet::new();

        for id in scoped_test_ids {
            by_target
                .entry((id.crate_name.clone(), id.target.clone()))
                .or_default()
                .insert(id.test_name.clone());
            resolved_ids.insert(id.clone());
        }

        for entry in open_failed {
            let mut matched = false;
            for t in &self.callgraph.tests {
                if scope
                    .package
                    .as_ref()
                    .is_some_and(|pkg| pkg != &t.crate_name)
                {
                    continue;
                }
                if t.edge_key() == *entry {
                    by_target
                        .entry((t.crate_name.clone(), t.target()))
                        .or_default()
                        .insert(t.test_name.clone());
                    resolved_ids.insert(t.id());
                    matched = true;
                }
            }
            if matched {
                continue;
            }
            for t in &self.callgraph.tests {
                if scope
                    .package
                    .as_ref()
                    .is_some_and(|pkg| pkg != &t.crate_name)
                {
                    continue;
                }
                if t.test_name == *entry {
                    by_target
                        .entry((t.crate_name.clone(), t.target()))
                        .or_default()
                        .insert(t.test_name.clone());
                    resolved_ids.insert(t.id());
                    matched = true;
                }
            }
            if !matched {
                return None;
            }
        }

        Some((by_target, resolved_ids))
    }

    /// Attempt Path B call-graph-scoped test execution via `cargo test -p <crate> -- --exact ...`.
    /// Returns `Ok(Some(report))` when handled soundly, or `Ok(None)` to fail closed to `full_cargo_test`.
    #[allow(clippy::too_many_arguments)]
    fn try_run_callgraph_scoped(
        &mut self,
        scope: &TestScope,
        filter: &TestFilter,
        updated_fps: &[(PathBuf, String, crate::gate::FileFingerprint)],
        edited_crates: &[String],
        changed_fn_names: &[String],
        scoped_test_ids: &[TestId],
        had_impacted_in_scope: bool,
        external_refs_changed: bool,
        total_t0: Instant,
        gate_ms: f64,
        rustc_ms: f64,
        stream_opts: StreamOptions<'_>,
    ) -> Result<Option<TestReport>, String> {
        if self.has_mixed_bin_edit(updated_fps) || self.has_unmapped_baseline_tests(scope) {
            return Ok(None);
        }

        let open_failed = self.test_session.failed_tests_for(scope);
        let baseline_known_tests = self.test_session.known_tests_for(scope);

        let finish_zero_run = |worker: &mut Self| -> TestReport {
            for (p, _, fp) in updated_fps {
                if let Some(st) = read_stamp(p) {
                    worker.stamps.insert(p.clone(), st);
                }
                worker.state.fingerprints.insert(p.clone(), fp.clone());
            }
            worker.refresh_analysis_after_edit(external_refs_changed);
            let fallback_reason = (worker.hot_runner.is_none()
                && worker.hot_runner_error.is_some())
            .then(|| worker.hot_runner_fallback_reason("ran call-graph-scoped cargo test"));
            worker.invalidate_hot_runner();
            worker.ensure_hot_runner_warming();
            let _ = worker.state.save();
            worker.edits_handled += 1;
            let affected = worker.affected_crates(edited_crates);
            worker
                .test_session
                .record_hot_patch_test(scope, true, &[], &[], &affected);
            let tests_skipped: Vec<String> = worker
                .callgraph
                .tests
                .iter()
                .filter(|t| {
                    scope
                        .package
                        .as_ref()
                        .is_none_or(|pkg| pkg == &t.crate_name)
                })
                .map(|t| t.qualified.clone())
                .collect();
            TestReport {
                mode: "daemon-callgraph-scoped".into(),
                elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                gate_ms,
                rustc_ms,
                cranelift_ms: 0.0,
                patch_ms: 0.0,
                run_ms: 0.0,
                cache_hits: worker.clif.hits,
                cache_misses: worker.clif.misses,
                edited_crates: edited_crates.to_vec(),
                changed_fns: changed_fn_names.to_vec(),
                tests_run: Vec::new(),
                tests_passed: Vec::new(),
                tests_failed: Vec::new(),
                tests_skipped,
                fallback_reason,
                ok: true,
                exit_code: 0,
                stderr: String::new(),
            }
        };

        // Case 2: Every impacted test in this scope was excluded by the user's filter (e.g. `--skip`),
        // and there are no open failed tests for this scope. If `plan.impacted_tests` had zero tests
        // in scope even before filtering, fail closed (0 false greens for macro/trait callers).
        if scoped_test_ids.is_empty() && open_failed.is_empty() {
            if !had_impacted_in_scope {
                return Ok(None);
            }
            return Ok(Some(finish_zero_run(self)));
        }

        // Case 1: Resolve every entry in `scoped_test_ids` + `open_failed` to typed targets.
        let Some((mut by_target, mut resolved_ids)) =
            self.resolve_scoped_tests(scope, scoped_test_ids, &open_failed)
        else {
            return Ok(None);
        };

        // Exclude `#[cfg]`-disabled tests not present in the verified baseline's compiled test set.
        // We already checked `!has_unmapped_baseline_tests(scope)` above, so every compiled test
        // in the baseline is represented in the static call graph with target identity.
        if !baseline_known_tests.is_empty() {
            for ((cname, target), libtest_paths) in &mut by_target {
                libtest_paths.retain(|p| {
                    let id = TestId {
                        crate_name: cname.clone(),
                        target: target.clone(),
                        test_name: p.clone(),
                    };
                    let key = id.edge_key();
                    let keep = baseline_known_tests.contains(&key)
                        || open_failed.contains(p)
                        || open_failed.contains(&key);
                    if !keep {
                        resolved_ids.remove(&id);
                    }
                    keep
                });
            }
            by_target.retain(|_, paths| !paths.is_empty());
        }

        if by_target.is_empty() {
            if !open_failed.is_empty() || !had_impacted_in_scope {
                return Ok(None);
            }
            return Ok(Some(finish_zero_run(self)));
        }

        // Order edited crates first for fail-fast feedback before downstream crates.
        let mut ordered_targets: Vec<(String, TestTarget)> =
            Vec::with_capacity(by_target.len());
        for c in edited_crates {
            for key in by_target.keys() {
                if &key.0 == c && !ordered_targets.contains(key) {
                    ordered_targets.push(key.clone());
                }
            }
        }
        for key in by_target.keys() {
            if !ordered_targets.contains(key) {
                ordered_targets.push(key.clone());
            }
        }

        let run_t0 = Instant::now();
        let mut tests_run = Vec::new();
        let mut tests_passed = Vec::new();
        let mut tests_failed = Vec::new();
        let mut session_passed = Vec::new();
        let mut session_failed = Vec::new();
        let mut combined_out = Vec::new();
        let mut all_ok = true;
        let mut exit_code = 0;

        for (cname, target) in &ordered_targets {
            let libtest_paths = &by_target[&(cname.clone(), target.clone())];
            let mut cmd = Command::new("cargo");
            cmd.arg("test").args(["-p", cname]);
            match target {
                TestTarget::Integration(t) => {
                    cmd.args(["--test", t]);
                }
                TestTarget::Bin(b) => {
                    cmd.args(["--bin", b]);
                }
                TestTarget::Lib => {
                    if self
                        .state
                        .crates
                        .get(cname)
                        .is_some_and(|c| c.is_bin_only)
                    {
                        cmd.arg("--bins");
                    } else {
                        cmd.arg("--lib");
                    }
                }
            }
            for flag in crate::check::cargo_lock_offline_flags(&self.root) {
                cmd.arg(flag);
            }
            if let Some(env_map) = stream_opts.client_env {
                crate::check::apply_build_env(&mut cmd, env_map);
            }
            crate::check::apply_cached_macos_sdkroot(&mut cmd);
            if stream_opts.color {
                cmd.arg("--color=always");
            }
            cmd.arg("--").arg("--exact");
            if stream_opts.color && !has_color_arg(&filter.passthrough_flags) {
                cmd.args(["--color", "always"]);
            }
            for flag in &filter.passthrough_flags {
                cmd.arg(flag);
            }
            for p in libtest_paths {
                cmd.arg(p);
            }
            cmd.current_dir(&self.root);
            let (status, stdout, stderr_raw) =
                run_command_capturing(&mut cmd, stream_opts.sink, "cargo test (callgraph-scoped)")?;
            let ok = status.success();
            let (run, passed, failed) = parse_libtest_output(&stdout);

            // Case 3: Fail closed on compile/link failure (no tests executed) or if `libtest`
            // exited 0 while executing fewer tests than requested (e.g. `#[path = ...]` mismatch).
            if !ok && run.is_empty() && failed.is_empty() {
                return Ok(None);
            }
            if ok && run.len() < libtest_paths.len() {
                return Ok(None);
            }

            if !ok {
                all_ok = false;
                exit_code = status.code().unwrap_or(101);
            }
            for p in &passed {
                session_passed.push(p.clone());
                session_passed.push(
                    TestId {
                        crate_name: cname.clone(),
                        target: target.clone(),
                        test_name: p.clone(),
                    }
                    .edge_key(),
                );
            }
            for f in &failed {
                session_failed.push(
                    TestId {
                        crate_name: cname.clone(),
                        target: target.clone(),
                        test_name: f.clone(),
                    }
                    .edge_key(),
                );
            }
            tests_run.extend(run);
            tests_passed.extend(passed);
            tests_failed.extend(failed);
            if !stdout.is_empty() {
                combined_out.push(stdout);
            }
            if !stderr_raw.is_empty() {
                combined_out.push(stderr_raw);
            }
        }

        let run_ms = run_t0.elapsed().as_secs_f64() * 1000.0;
        let tests_skipped: Vec<String> = self
            .callgraph
            .tests
            .iter()
            .filter(|t| {
                scope
                    .package
                    .as_ref()
                    .is_none_or(|pkg| pkg == &t.crate_name)
                    && !resolved_ids.contains(&t.id())
            })
            .map(|t| t.qualified.clone())
            .collect();

        let tested_crates: Vec<String> = ordered_targets
            .iter()
            .map(|(c, _)| c.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        merge_target_dep_info_into_build_inputs(
            &self.root,
            &self.state.target_dir,
            &self.state.crates,
            &self.state.file_to_crate,
            &tested_crates,
            &mut self.state.build_inputs,
            stream_opts.client_env,
        );

        for (p, _, fp) in updated_fps {
            if let Some(st) = read_stamp(p) {
                self.stamps.insert(p.clone(), st);
            }
            if let Some(ws_st) = crate::workspace::read_file_stamp(p) {
                self.state.stamps.insert(p.clone(), ws_st);
            }
            self.state.fingerprints.insert(p.clone(), fp.clone());
        }
        self.refresh_analysis_after_edit(external_refs_changed);
        // Disk source changed without patching HotRunner; evict so next edit never uses stale bodies.
        let fallback_reason = (self.hot_runner.is_none() && self.hot_runner_error.is_some())
            .then(|| self.hot_runner_fallback_reason("ran call-graph-scoped cargo test"));
        self.invalidate_hot_runner();
        if all_ok {
            self.ensure_hot_runner_warming();
        }
        let _ = self.state.save();
        self.edits_handled += 1;
        let affected = self.affected_crates(edited_crates);
        self.test_session.record_hot_patch_test(
            scope,
            all_ok,
            &session_passed,
            &session_failed,
            &affected,
        );

        Ok(Some(TestReport {
            mode: "daemon-callgraph-scoped".into(),
            elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            gate_ms,
            rustc_ms,
            cranelift_ms: 0.0,
            patch_ms: 0.0,
            run_ms,
            cache_hits: self.clif.hits,
            cache_misses: self.clif.misses,
            edited_crates: edited_crates.to_vec(),
            changed_fns: changed_fn_names.to_vec(),
            tests_run,
            tests_passed,
            tests_failed,
            tests_skipped,
            fallback_reason,
            ok: all_ok,
            exit_code,
            stderr: combined_out.join("\n"),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn run_test_only(
        &mut self,
        scope: &TestScope,
        filter: &TestFilter,
        updated_fps: Vec<(PathBuf, String, crate::gate::FileFingerprint)>,
        edited_crates: Vec<String>,
        changed_tests: Vec<(String, TestTarget, String, String)>,
        external_refs_changed: bool,
        total_t0: Instant,
        gate_ms: f64,
        stream_opts: StreamOptions<'_>,
    ) -> Result<TestReport, String> {
        // Fail closed for bin files (`main.rs` or `src/bin/*`) inside mixed lib+bin crates:
        // `--lib` would skip bin tests and could false-green if lib.rs defines a same-named test.
        if self.has_mixed_bin_edit(&updated_fps) {
            return self.full_cargo_test(
                scope,
                "test-only edit in bin target of mixed lib+bin crate".into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }
        // Fail closed when editing a file loaded via `#[path = ...]` or when the compiled
        // baseline contains tests absent from the static call graph (e.g. `--exact suite::t`
        // where filename-derived `case::t` would be filtered out and falsely absorbed).
        if self.has_path_attr_edit(&updated_fps) || self.has_unmapped_baseline_tests(scope) {
            return self.full_cargo_test(
                scope,
                "test-only edit requires compiled module resolution (#[path] or unmapped baseline)"
                    .into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        let run_t0 = Instant::now();
        let mut by_target: BTreeMap<(String, TestTarget), Vec<String>> = BTreeMap::new();
        let mut changed_ids = BTreeSet::new();
        let mut changed_names = Vec::new();
        let mut skipped_unmapped_test = false;
        for (cname, test_target, libtest_path, cg_qual) in &changed_tests {
            if scope.package.as_ref().is_some_and(|pkg| pkg != cname) {
                continue;
            }
            let id = TestId {
                crate_name: cname.clone(),
                target: test_target.clone(),
                test_name: libtest_path.clone(),
            };
            if !filter.matches(libtest_path) {
                if !self.callgraph.tests.iter().any(|t| t.id() == id) {
                    skipped_unmapped_test = true;
                }
                continue;
            }
            by_target
                .entry((cname.clone(), test_target.clone()))
                .or_default()
                .push(libtest_path.clone());
            changed_ids.insert(id);
            changed_names.push(cg_qual.clone());
        }
        if by_target.is_empty() && skipped_unmapped_test {
            return self.full_cargo_test(
                scope,
                "test-only edit did not match known callgraph test under active filter".into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        let mut tests_run = Vec::new();
        let mut tests_passed = Vec::new();
        let mut tests_failed = Vec::new();
        let mut session_passed = Vec::new();
        let mut session_failed = Vec::new();
        let mut combined_out = Vec::new();
        let mut all_ok = true;
        let mut exit_code = 0;

        for ((cname, target), libtest_paths) in &by_target {
            let mut cmd = Command::new("cargo");
            cmd.arg("test").args(["-p", cname]);
            match target {
                TestTarget::Integration(t) => {
                    cmd.args(["--test", t]);
                }
                TestTarget::Bin(b) => {
                    cmd.args(["--bin", b]);
                }
                TestTarget::Lib => {
                    if self
                        .state
                        .crates
                        .get(cname)
                        .is_some_and(|c| c.is_bin_only)
                    {
                        cmd.arg("--bins");
                    } else {
                        cmd.arg("--lib");
                    }
                }
            }
            for flag in crate::check::cargo_lock_offline_flags(&self.root) {
                cmd.arg(flag);
            }
            if let Some(env_map) = stream_opts.client_env {
                crate::check::apply_build_env(&mut cmd, env_map);
            }
            crate::check::apply_cached_macos_sdkroot(&mut cmd);
            if stream_opts.color {
                cmd.arg("--color=always");
            }
            cmd.arg("--").arg("--exact");
            if stream_opts.color && !has_color_arg(&filter.passthrough_flags) {
                cmd.args(["--color", "always"]);
            }
            for flag in &filter.passthrough_flags {
                cmd.arg(flag);
            }
            for p in libtest_paths {
                cmd.arg(p);
            }
            cmd.current_dir(&self.root);
            let (status, stdout, stderr_raw) =
                run_command_capturing(&mut cmd, stream_opts.sink, "cargo test (test-only)")?;
            let ok = status.success();
            let (run, passed, failed) = parse_libtest_output(&stdout);

            // Fail closed if `libtest` exited 0 while executing fewer tests than edited
            // (e.g., `#[path = ...]` module layout mismatch).
            if ok && run.len() < libtest_paths.len() {
                return self.full_cargo_test(
                    scope,
                    "test-only filter matched fewer tests than edited".into(),
                    &[],
                    true,
                    false,
                    total_t0,
                    gate_ms,
                    stream_opts,
                );
            }

            if !ok {
                all_ok = false;
                exit_code = status.code().unwrap_or(101);
            }
            for p in &passed {
                session_passed.push(p.clone());
                session_passed.push(
                    TestId {
                        crate_name: cname.clone(),
                        target: target.clone(),
                        test_name: p.clone(),
                    }
                    .edge_key(),
                );
            }
            for f in &failed {
                session_failed.push(
                    TestId {
                        crate_name: cname.clone(),
                        target: target.clone(),
                        test_name: f.clone(),
                    }
                    .edge_key(),
                );
            }
            tests_run.extend(run);
            tests_passed.extend(passed);
            tests_failed.extend(failed);
            if !stdout.is_empty() {
                combined_out.push(stdout);
            }
            if !stderr_raw.is_empty() {
                combined_out.push(stderr_raw);
            }
        }

        let run_ms = run_t0.elapsed().as_secs_f64() * 1000.0;
        let tests_skipped: Vec<String> = self
            .callgraph
            .tests
            .iter()
            .filter(|t| {
                scope
                    .package
                    .as_ref()
                    .is_none_or(|pkg| pkg == &t.crate_name)
                    && !changed_ids.contains(&t.id())
            })
            .map(|t| t.qualified.clone())
            .collect();

        // Soundness guard (NEW P0): a test-only edit changes compiled test bodies on disk;
        // always evict HotRunner so a subsequent production edit NEVER runs a stale test body.
        self.invalidate_hot_runner();

        let absorbed = if all_ok || !tests_failed.is_empty() {
            let tested_crates: Vec<String> = by_target
                .keys()
                .map(|(c, _)| c.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let dep_changed = merge_target_dep_info_into_build_inputs(
                &self.root,
                &self.state.target_dir,
                &self.state.crates,
                &self.state.file_to_crate,
                &tested_crates,
                &mut self.state.build_inputs,
                stream_opts.client_env,
            );
            for (p, _, fp) in updated_fps {
                if let Some(st) = read_stamp(&p) {
                    self.stamps.insert(p.clone(), st);
                }
                if let Some(ws_st) = crate::workspace::read_file_stamp(&p) {
                    self.state.stamps.insert(p.clone(), ws_st);
                }
                self.state.fingerprints.insert(p, fp);
            }
            if dep_changed && all_ok && scope.package.is_none() {
                let _ = self.state.save();
            }
            self.refresh_analysis_after_edit(external_refs_changed);
            self.edits_handled += 1;
            self.affected_crates(&edited_crates)
        } else {
            BTreeSet::new()
        };
        self.test_session.record_hot_patch_test(
            scope,
            all_ok,
            &session_passed,
            &session_failed,
            &absorbed,
        );
        if all_ok {
            self.ensure_hot_runner_warming();
        }

        Ok(TestReport {
            mode: "daemon-test-only".into(),
            elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            gate_ms,
            rustc_ms: 0.0,
            cranelift_ms: 0.0,
            patch_ms: 0.0,
            run_ms,
            cache_hits: self.clif.hits,
            cache_misses: self.clif.misses,
            edited_crates,
            changed_fns: changed_names,
            tests_run,
            tests_passed,
            tests_failed,
            tests_skipped,
            fallback_reason: None,
            ok: all_ok,
            exit_code,
            stderr: combined_out.join("\n"),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn full_cargo_test(
        &mut self,
        scope: &TestScope,
        reason: String,
        scoped_crates: &[String],
        refresh_state: bool,
        was_fallback: bool,
        total_t0: Instant,
        gate_ms: f64,
        stream_opts: StreamOptions<'_>,
    ) -> Result<TestReport, String> {
        let rustc_t0 = Instant::now();
        let mut cmd = Command::new("cargo");
        cmd.arg("test");
        if let Some(pkg) = &scope.package {
            cmd.args(["-p", pkg, "--tests"]);
        } else if scoped_crates.is_empty() {
            cmd.arg("--workspace");
        } else {
            for c in scoped_crates {
                cmd.args(["-p", c]);
            }
            cmd.arg("--tests");
        }
        for flag in crate::check::cargo_lock_offline_flags(&self.root) {
            cmd.arg(flag);
        }
        if stream_opts.color {
            cmd.arg("--color=always");
        }
        let add_libtest_color = stream_opts.color && !has_color_arg(&scope.test_args);
        if !scope.test_args.is_empty() || add_libtest_color {
            cmd.arg("--");
            if add_libtest_color {
                cmd.args(["--color", "always"]);
            }
            cmd.args(&scope.test_args);
        }
        cmd.current_dir(&self.root);
        if let Some(env_map) = stream_opts.client_env {
            crate::check::apply_build_env(&mut cmd, env_map);
        }
        crate::check::apply_cached_macos_sdkroot(&mut cmd);
        let scope_closure = self.scope_closure(scope);
        let config_changed = self.build_input_change(stream_opts.client_env).is_some();
        let gen_inputs_drifted = self.generator_inputs_drifted(scope_closure.as_ref());
        let (status, stdout, stderr_raw) =
            run_command_capturing(&mut cmd, stream_opts.sink, "cargo test")?;
        let rustc_ms = rustc_t0.elapsed().as_secs_f64() * 1000.0;
        let ok = status.success();
        let exit_code = if ok {
            0
        } else {
            status.code().unwrap_or(101)
        };
        let (tests_run, tests_passed, tests_failed) = parse_libtest_output(&stdout);
        let (attributed_run, attributed_failed) =
            self.attribute_cargo_test_output(scope, &stdout, &stderr_raw);
        let combined = if stdout.is_empty() {
            stderr_raw
        } else if stderr_raw.is_empty() {
            stdout
        } else {
            format!("{stdout}\n{stderr_raw}")
        };
        let target_dep_crates: Vec<String> = if let Some(ref closure) = scope_closure {
            closure.iter().cloned().collect()
        } else if !scoped_crates.is_empty() {
            scoped_crates.to_vec()
        } else {
            self.state.crates.keys().cloned().collect()
        };
        let affected = if ok && refresh_state {
            if let Some(ref closure) = scope_closure {
                // Scoped `test -p <pkg>` NEVER runs workspace-wide `refresh_full()` (which could
                // absorb unrelated dirty/broken edits outside `closure`) and NEVER commits an
                // interface change when downstream rdeps exist outside `closure`.
                if config_changed || gen_inputs_drifted {
                    self.state.rustc_invocations.clear();
                    self.state.crates.keys().cloned().collect()
                } else {
                    let mut did_scoped_recapture = false;
                    if self.capture_enabled
                        && self.state.has_stale_captured_crate_in(closure)
                        && matches!(
                            self.run_capture_check(
                                scope.package.as_deref(),
                                Some(closure),
                                stream_opts.color,
                                stream_opts.client_env,
                            ),
                            Ok((true, _))
                        )
                    {
                        did_scoped_recapture = true;
                    }
                    if !self.closure_has_external_rdeps(closure) {
                        let changed =
                            self.refresh_scoped_after_fallback(closure, stream_opts.client_env)?;
                        merge_target_dep_info_into_build_inputs(
                            &self.root,
                            &self.state.target_dir,
                            &self.state.crates,
                            &self.state.file_to_crate,
                            &target_dep_crates,
                            &mut self.state.build_inputs,
                            stream_opts.client_env,
                        );
                        if did_scoped_recapture {
                            self.state.record_captured_interface_hashes(Some(closure));
                            let _ = self.state.save();
                        }
                        if was_fallback && changed.is_empty() {
                            closure.clone()
                        } else {
                            self.affected_crates(&changed)
                        }
                    } else {
                        closure.clone()
                    }
                }
            } else {
                let needs_recapture = config_changed
                    || gen_inputs_drifted
                    || self.state.has_any_stale_captured_crate();
                let mut did_recapture = false;
                let mut recapture_ok = true;
                if needs_recapture && self.capture_enabled {
                    did_recapture = true;
                    recapture_ok = matches!(
                        self.run_capture_check(
                            None,
                            None,
                            stream_opts.color,
                            stream_opts.client_env,
                        ),
                        Ok((true, _))
                    );
                }
                if !recapture_ok {
                    // Fail closed: do NOT run `refresh_full()` (which would reload stale captures
                    // from disk and commit unverified stamps).
                    self.state.rustc_invocations.clear();
                    self.state.crates.keys().cloned().collect()
                } else {
                    let changed = self.refresh_after_fallback(stream_opts.client_env)?;
                    let dep_changed = merge_target_dep_info_into_build_inputs(
                        &self.root,
                        &self.state.target_dir,
                        &self.state.crates,
                        &self.state.file_to_crate,
                        &target_dep_crates,
                        &mut self.state.build_inputs,
                        stream_opts.client_env,
                    );
                    if did_recapture {
                        self.state.record_captured_interface_hashes(None);
                    }
                    if dep_changed || did_recapture {
                        let _ = self.state.save();
                    }
                    if config_changed || gen_inputs_drifted || (was_fallback && changed.is_empty())
                    {
                        self.state.crates.keys().cloned().collect()
                    } else {
                        self.affected_crates(&changed)
                    }
                }
            }
        } else {
            if ok {
                // Baseline `cargo test` may generate `Cargo.lock`; sync build inputs
                // with the workspace state that `cargo test` just verified as green.
                let mut synced = self.state.current_build_inputs();
                if let Some(env_map) = stream_opts.client_env {
                    synced.env = crate::build_inputs::filter_build_env(
                        env_map.iter().map(|(k, v)| (k.clone(), v.clone())),
                    );
                    let watched_keys: Vec<String> =
                        synced.watched_env.keys().cloned().collect();
                    for var in watched_keys {
                        synced
                            .watched_env
                            .insert(var.clone(), env_map.get(&var).cloned());
                    }
                }
                let dep_changed = merge_target_dep_info_into_build_inputs(
                    &self.root,
                    &self.state.target_dir,
                    &self.state.crates,
                    &self.state.file_to_crate,
                    &target_dep_crates,
                    &mut synced,
                    stream_opts.client_env,
                );
                self.state.build_inputs = synced;
                if dep_changed && scope.package.is_none() {
                    let _ = self.state.save();
                }
            }
            BTreeSet::new()
        };
        let is_full_for_scope = scope.package.is_some() || scoped_crates.is_empty();
        self.test_session.record_full_test(
            scope,
            ok,
            is_full_for_scope,
            &attributed_run,
            &attributed_failed,
            &affected,
        );
        if ok {
            self.ensure_hot_runner_warming();
        }
        Ok(TestReport {
            mode: if scoped_crates.is_empty() {
                "fallback-full-test".into()
            } else {
                "fallback-scoped-test".into()
            },
            elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            gate_ms,
            rustc_ms,
            cranelift_ms: 0.0,
            patch_ms: 0.0,
            run_ms: 0.0,
            cache_hits: self.clif.hits,
            cache_misses: self.clif.misses,
            edited_crates: scoped_crates.to_vec(),
            changed_fns: Vec::new(),
            tests_run,
            tests_passed,
            tests_failed,
            tests_skipped: Vec::new(),
            fallback_reason: Some(reason),
            ok,
            exit_code,
            stderr: combined,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn check_single_crate(
        &mut self,
        cinfo: &crate::workspace::CrateInfo,
        scratch_dir: &Path,
        target_fns: &[String],
        edited_files: &[PathBuf],
        used_driver: &mut bool,
        color: bool,
        client_env: Option<&BTreeMap<String, String>>,
    ) -> Result<DirectCheckOutput, String> {
        debug_assert!(
            self.state.stale_extern_dep_for_crate(&cinfo.name).is_none(),
            "invariant violation: check_single_crate invoked for `{}` with stale --extern dependency",
            cinfo.name
        );
        let caps = self
            .state
            .captured_rustc_for_edited_files(cinfo, edited_files);
        if let Some(drv) = self.driver.as_mut()
            && caps.len() == 1
            && !target_fns.is_empty()
            && drv.is_compatible(caps[0])
            && let Ok((resp, stderr)) = drv.check_targeted(
                caps[0],
                &cinfo.lib_name,
                scratch_dir,
                target_fns,
                edited_files,
                client_env,
            )
            && resp.targeted
        {
            if !resp.ok && (resp.dep_info_reported || client_env.is_none()) {
                *used_driver = true;
                let err_msg = if stderr.is_empty() {
                    resp.error
                        .unwrap_or_else(|| "carnage-driver reported error".into())
                } else {
                    stderr
                };
                return Ok(DirectCheckOutput {
                    ok: false,
                    stderr: err_msg,
                    dep_infos: Vec::new(),
                });
            }
            if resp.ok && resp.dep_info_reported {
                *used_driver = true;
                return Ok(DirectCheckOutput {
                    ok: true,
                    stderr,
                    dep_infos: vec![EmittedDepInfo {
                        cwd: caps[0].cwd.clone(),
                        parsed: Ok(ParsedDepInfo {
                            files: resp.dep_files,
                            env_deps: resp.env_deps,
                        }),
                    }],
                });
            }
        }
        run_direct_rustc_check_with_dep_info(
            &self.state,
            cinfo,
            edited_files,
            scratch_dir,
            color,
            client_env,
        )
    }

    fn status(&self) -> DaemonStatus {
        DaemonStatus {
            pid: std::process::id(),
            uptime_secs: self.started_at.elapsed().as_secs_f64(),
            edits_handled: self.edits_handled,
            clif_cache_entries: self.clif.len(),
            clif_cache_hits: self.clif.hits,
            clif_cache_misses: self.clif.misses,
            hot_runner_ready: self.hot_runner.is_some(),
            hot_runner_error: self.hot_runner_error.clone(),
            daemon_log_path: Some(
                crate::workspace::daemon_log_path(&self.root)
                    .display()
                    .to_string(),
            ),
            driver_ready: self.driver.as_ref().is_some_and(|drv| !drv.has_incompatible_compiler()),
            driver_issue: self.driver_issue.clone(),
            driver_path: self
                .driver
                .as_ref()
                .map(|d| d.binary_path().display().to_string()),
            rss_mb: current_rss_mb(),
            crates: self.state.crates.len(),
            tracked_files: self.state.fingerprints.len(),
            binary_id: current_binary_id(),
        }
    }
}

fn diff_changed_crates(
    old: &WorkspaceState,
    old_owners: &BTreeMap<PathBuf, BTreeSet<String>>,
    new: &WorkspaceState,
    new_owners: &BTreeMap<PathBuf, BTreeSet<String>>,
) -> Vec<String> {
    let mut changed = BTreeSet::new();
    for (path, new_fp) in &new.fingerprints {
        if old.fingerprints.get(path) != Some(new_fp) {
            if let Some(owners) = new_owners.get(path) {
                changed.extend(owners.iter().cloned());
            } else if let Some(cname) = new.file_to_crate.get(path) {
                changed.insert(cname.clone());
            }
        }
    }
    for (path, owners) in new_owners {
        if old.stamps.get(path) != new.stamps.get(path) || old_owners.get(path) != Some(owners) {
            changed.extend(owners.iter().cloned());
        }
    }
    for (path, owners) in old_owners {
        if !new_owners.contains_key(path) {
            changed.extend(owners.iter().cloned());
        }
    }
    changed.into_iter().collect()
}

fn collect_stamps(
    state: &WorkspaceState,
    file_to_crates: &BTreeMap<PathBuf, BTreeSet<String>>,
) -> BTreeMap<PathBuf, FileStamp> {
    let mut map = BTreeMap::new();
    for p in state.file_to_crate.keys().chain(file_to_crates.keys()) {
        if !map.contains_key(p)
            && let Some(st) = read_stamp(p)
        {
            map.insert(p.clone(), st);
        }
    }
    map
}

pub fn serve(workspace_dir: &Path) -> Result<(), String> {
    let mut worker = ResidentWorker::new(workspace_dir)?;
    let sock = socket_path(workspace_dir);
    if sock.exists() {
        let _ = fs::remove_file(&sock);
    }
    let listener = UnixListener::bind(&sock).map_err(|e| format!("bind {}: {e}", sock.display()))?;
    eprintln!(
        "carnage daemon listening on {} (pid={}, hot_runner=lazy)",
        sock.display(),
        std::process::id(),
    );

    for stream_res in listener.incoming() {
        worker.poll_hot_runner();
        let Ok(mut stream) = stream_res else {
            continue;
        };
        let mut reader = BufReader::new(stream.try_clone().map_err(|e| format!("clone sock: {e}"))?);
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            continue;
        }
        let req: DaemonRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let resp = DaemonResponse::Error(format!("bad request: {e}"));
                let _ = writeln!(stream, "{}", serde_json::to_string(&resp).unwrap());
                continue;
            }
        };

        let sock_writer = stream.try_clone().map_err(|e| format!("clone sock: {e}"))?;
        let sink_mutex = Mutex::new(sock_writer);

        let mut should_shutdown = false;
        let resp = match req {
            DaemonRequest::Check { color, client_env } => {
                match worker.handle_check(None, color, client_env.as_ref()) {
                    Ok(report) => DaemonResponse::CheckWithHealth {
                        report,
                        driver_health: worker.verified_driver_health(),
                    },
                    Err(e) => DaemonResponse::Error(e),
                }
            }
            DaemonRequest::CheckScoped {
                package,
                color,
                client_env,
            } => match worker.handle_check(Some(&package), color, client_env.as_ref()) {
                Ok(report) => DaemonResponse::CheckWithHealth {
                    report,
                    driver_health: worker.verified_driver_health(),
                },
                Err(e) => DaemonResponse::Error(e),
            },
            DaemonRequest::Test {
                test_args,
                stream: do_stream,
                color,
                client_env,
            } => {
                let opts = StreamOptions {
                    sink: do_stream.then_some(&sink_mutex),
                    color,
                    client_env: client_env.as_ref(),
                };
                match worker.handle_test(TestScope::new(None, test_args), opts) {
                    Ok(report) => DaemonResponse::TestWithHealth {
                        report,
                        driver_health: worker.verified_driver_health(),
                    },
                    Err(e) => DaemonResponse::Error(e),
                }
            }
            DaemonRequest::TestScoped {
                package,
                test_args,
                stream: do_stream,
                color,
                client_env,
            } => {
                let opts = StreamOptions {
                    sink: do_stream.then_some(&sink_mutex),
                    color,
                    client_env: client_env.as_ref(),
                };
                match worker.handle_test(TestScope::new(Some(package), test_args), opts) {
                    Ok(report) => DaemonResponse::TestWithHealth {
                        report,
                        driver_health: worker.verified_driver_health(),
                    },
                    Err(e) => DaemonResponse::Error(e),
                }
            }
            DaemonRequest::Status => {
                worker.poll_hot_runner();
                DaemonResponse::Status(worker.status())
            }
            DaemonRequest::Shutdown => {
                should_shutdown = true;
                DaemonResponse::Ack("shutting down".into())
            }
        };

        let encoded = serde_json::to_string(&resp).unwrap();
        let _ = writeln!(stream, "{encoded}");
        let _ = stream.flush();

        if should_shutdown {
            let _ = fs::remove_file(&sock);
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) struct TestDaemonHarness(ResidentWorker);

#[cfg(test)]
impl TestDaemonHarness {
    pub(crate) fn new(workspace_dir: &Path) -> Result<Self, String> {
        let root = fs::canonicalize(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf());
        let mut state = WorkspaceState::discover(&root)?;
        state.record_captured_interface_hashes(None);
        let extras = state.collect_extras();
        let stamps = collect_stamps(&state, &extras.file_to_crates);
        let cargo_config_hashes =
            crate::workspace::snapshot_cargo_configs(&root, &state.crates);
        let callgraph = CallGraph::build(&state);
        let unresolved_test_macro_crates = collect_unresolved_test_macro_crates(&state);
        let symbols = SymbolIndex::build(&state);
        let clif = CraneliftCache::new()?;
        Ok(Self(ResidentWorker {
            root,
            started_at: Instant::now(),
            state,
            stamps,
            cargo_config_hashes,
            callgraph,
            file_to_crates: extras.file_to_crates,
            included_files: extras.included_files,
            path_attr_files: extras.path_attr_files,
            dynamic_include_crates: extras.dynamic_include_crates,
            unresolved_path_crates: extras.unresolved_path_crates,
            ambiguous_test_target_crates: extras.ambiguous_test_target_crates,
            unresolved_test_macro_crates,
            test_analysis_dirty: false,
            symbols,
            clif,
            hot_runner: None,
            hot_runner_error: None,
            hot_runner_failed_gen: None,
            hot_runner_rx: None,
            hot_runner_thread: None,
            hot_runner_gen: 0,
            hot_runner_dirty: false,
            driver: None,
            driver_issue: None,
            driver_bin_stamp: None,
            driver_warning_cache: None,
            edits_handled: 0,
            extras_rebuilds: 0,
            capture_enabled: false,
            test_session: TestSession::default(),
        }))
    }

    pub(crate) fn check(&mut self) -> Result<CheckReport, String> {
        self.0.handle_check(None, false, None)
    }

    pub(crate) fn check_scoped(&mut self, package: &str) -> Result<CheckReport, String> {
        self.0.handle_check(Some(package), false, None)
    }

    pub(crate) fn check_with_env(
        &mut self,
        client_env: &BTreeMap<String, String>,
    ) -> Result<CheckReport, String> {
        self.0.handle_check(None, false, Some(client_env))
    }

    pub(crate) fn extras_rebuilds(&self) -> u64 {
        self.0.extras_rebuilds
    }

    pub(crate) fn test(&mut self) -> Result<TestReport, String> {
        self.0
            .handle_test(TestScope::workspace(), StreamOptions::default())
    }

    pub(crate) fn test_scoped(
        &mut self,
        package: Option<&str>,
        test_args: &[&str],
    ) -> Result<TestReport, String> {
        self.0.handle_test(
            TestScope::new(
                package.map(str::to_string),
                test_args.iter().map(|s| (*s).to_string()).collect(),
            ),
            StreamOptions::default(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(pkg: Option<&str>, args: &[&str]) -> TestScope {
        TestScope::new(
            pkg.map(str::to_string),
            args.iter().map(|s| (*s).to_string()).collect(),
        )
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| (*s).to_string()).collect()
    }

    /// TLA+ Hazard (a): Per-crate baseline (`-p A` verifies `A` independently of `B`).
    #[test]
    fn per_crate_baseline_verifies_a_independently_of_b() {
        let mut session = TestSession::default();
        let scope_a = scope(Some("A"), &[]);
        let scope_b = scope(Some("B"), &[]);
        let scope_ws = scope(None, &[]);

        session.record_full_test(&scope_a, true, true, &[], &[], &set(&[]));

        assert_eq!(session.state_for(&scope_a), TestBaselineState::Verified);
        assert_eq!(
            session.no_change_action(&scope_a),
            NoChangeTestAction::ReuseGreen
        );
        assert!(session.can_hot_patch(&scope_a));

        // B and workspace remain Unverified (no false-green).
        assert_eq!(session.state_for(&scope_b), TestBaselineState::Unverified);
        assert!(matches!(
            session.no_change_action(&scope_b),
            NoChangeTestAction::FullScope(_)
        ));
        assert_eq!(session.state_for(&scope_ws), TestBaselineState::Unverified);
        assert!(matches!(
            session.no_change_action(&scope_ws),
            NoChangeTestAction::FullScope(_)
        ));
    }

    /// TLA+ Hazard (b): Cross-filter isolation (`(A, --skip slow)` pass does not verify `(A, [])`
    /// and demotes `(A, [])` when `A` was edited).
    #[test]
    fn cross_filter_isolation_does_not_verify_and_demotes_on_edit() {
        let mut session = TestSession::default();
        let a_all = scope(Some("A"), &[]);
        let a_fast = scope(Some("A"), &["--skip", "slow"]);

        // Passing (A, --skip slow) does NOT verify (A, []).
        session.record_full_test(&a_fast, true, true, &[], &[], &set(&[]));
        assert_eq!(session.state_for(&a_fast), TestBaselineState::Verified);
        assert_eq!(session.state_for(&a_all), TestBaselineState::Unverified);

        // Now verify (A, []) as well.
        session.record_full_test(&a_all, true, true, &[], &[], &set(&[]));
        assert_eq!(session.state_for(&a_all), TestBaselineState::Verified);

        // Edit A and pass (A, --skip slow), absorbing A -> (A, []) MUST be demoted to Unverified!
        session.record_full_test(&a_fast, true, true, &[], &[], &set(&["A"]));
        assert_eq!(session.state_for(&a_fast), TestBaselineState::Verified);
        assert_eq!(session.state_for(&a_all), TestBaselineState::Unverified);
        assert!(matches!(
            session.no_change_action(&a_all),
            NoChangeTestAction::FullScope(_)
        ));
    }

    /// TLA+ Hazard (c): Transitive rdep demotion (`A -> B`: verifying `B`, then editing `A`
    /// and running `check` or `test -p A`, demotes `B` to `Unverified`).
    #[test]
    fn transitive_rdep_demotion_demotes_b_when_a_is_absorbed() {
        let mut session = TestSession::default();
        let scope_a = scope(Some("A"), &[]);
        let scope_b = scope(Some("B"), &[]);
        let scope_c = scope(Some("C"), &[]); // independent crate
        let scope_ws = scope(None, &[]);

        for s in [&scope_a, &scope_b, &scope_c, &scope_ws] {
            session.record_full_test(s, true, true, &[], &[], &set(&[]));
            assert_eq!(session.state_for(s), TestBaselineState::Verified);
        }

        // Case 1: `carnage test -p A` absorbs A (affected = {A, B}).
        session.record_full_test(&scope_a, true, true, &[], &[], &set(&["A", "B"]));
        assert_eq!(session.state_for(&scope_a), TestBaselineState::Verified);
        assert_eq!(session.state_for(&scope_b), TestBaselineState::Unverified);
        assert_eq!(session.state_for(&scope_ws), TestBaselineState::Unverified);
        assert_eq!(session.state_for(&scope_c), TestBaselineState::Verified);

        // Re-verify B and workspace, then run `carnage check` absorbing A (affected = {A, B}).
        session.record_full_test(&scope_b, true, true, &[], &[], &set(&[]));
        session.record_full_test(&scope_ws, true, true, &[], &[], &set(&[]));
        session.demote_affected(&set(&["A", "B"]), None);
        assert_eq!(session.state_for(&scope_a), TestBaselineState::Unverified);
        assert_eq!(session.state_for(&scope_b), TestBaselineState::Unverified);
        assert_eq!(session.state_for(&scope_ws), TestBaselineState::Unverified);
        assert_eq!(session.state_for(&scope_c), TestBaselineState::Verified);
    }

    /// TLA+ Hazard (d): Cross-filter failure preservation (`(A, [])` failure is not cleared
    /// by `(A, --skip slow)` pass).
    #[test]
    fn cross_filter_failure_preservation() {
        let mut session = TestSession::default();
        let a_all = scope(Some("A"), &[]);
        let a_fast = scope(Some("A"), &["--skip", "slow"]);

        // (A, []) fails on slow_test.
        session.record_full_test(
            &a_all,
            false,
            true,
            &[],
            &["A::tests::slow_test".into()],
            &set(&[]),
        );
        assert_eq!(session.state_for(&a_all), TestBaselineState::Failed);
        assert!(session.failed_tests_for(&a_all).contains("A::tests::slow_test"));

        // (A, --skip slow) passes (even absorbing edits to A) -> (A, []) MUST stay Failed!
        session.record_full_test(&a_fast, true, true, &[], &[], &set(&["A"]));
        assert_eq!(session.state_for(&a_fast), TestBaselineState::Verified);
        assert_eq!(session.state_for(&a_all), TestBaselineState::Failed);
        assert!(session.failed_tests_for(&a_all).contains("A::tests::slow_test"));
        assert!(matches!(
            session.no_change_action(&a_all),
            NoChangeTestAction::FullScope(_)
        ));
    }

    #[test]
    fn test_filter_parses_skip_positional_exact_and_force_full() {
        let args: Vec<String> = ["--skip", "gpu::", "--skip=bench::", "frame::"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let f = TestFilter::parse(&args);
        assert!(!f.force_full);
        assert!(f.matches("frame::tests::step_ok"));
        assert!(!f.matches("gpu::frame::render"));
        assert!(!f.matches("bench::frame::perf"));
        assert!(!f.matches("look::tests::retone"));

        let exact_args: Vec<String> = ["--exact", "tests::t_one"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let ef = TestFilter::parse(&exact_args);
        assert!(ef.matches("tests::t_one"));
        assert!(!ef.matches("tests::t_one_extra"));

        let ignored_args: Vec<String> = ["--ignored"].iter().map(|s| (*s).to_string()).collect();
        assert!(TestFilter::parse(&ignored_args).force_full);
    }

    #[test]
    fn daemon_request_check_deserializes_with_default_color() {
        let req: DaemonRequest = serde_json::from_str(r#"{"Check":{}}"#).unwrap();
        assert!(matches!(
            req,
            DaemonRequest::Check {
                color: false,
                client_env: None,
            }
        ));

        let req_colored: DaemonRequest =
            serde_json::from_str(r#"{"Check":{"color":true}}"#).unwrap();
        assert!(matches!(
            req_colored,
            DaemonRequest::Check {
                color: true,
                client_env: None,
            }
        ));

        let scoped: DaemonRequest =
            serde_json::from_str(r#"{"CheckScoped":{"package":"spacetime"}}"#).unwrap();
        assert!(matches!(
            scoped,
            DaemonRequest::CheckScoped {
                package,
                color: false,
                client_env: None,
            } if package == "spacetime"
        ));
    }

    #[test]
    fn daemon_request_test_deserializes_with_default_test_args() {
        let req: DaemonRequest = serde_json::from_str(r#"{"Test":{}}"#).unwrap();
        assert!(matches!(
            req,
            DaemonRequest::Test {
                test_args,
                stream: false,
                color: false,
                client_env: None,
            } if test_args.is_empty()
        ));

        let scoped: DaemonRequest =
            serde_json::from_str(r#"{"TestScoped":{"package":"spacetime"}}"#).unwrap();
        assert!(matches!(
            scoped,
            DaemonRequest::TestScoped {
                package,
                test_args,
                stream: false,
                color: false,
                client_env: None,
            } if package == "spacetime" && test_args.is_empty()
        ));

        let with_args: DaemonRequest = serde_json::from_str(
            r#"{"TestScoped":{"package":"spacetime","test_args":["--skip","gpu::"],"stream":true,"color":true}}"#,
        )
        .unwrap();
        assert!(matches!(
            with_args,
            DaemonRequest::TestScoped {
                package,
                test_args,
                stream: true,
                color: true,
                client_env: None,
            } if package == "spacetime" && test_args == vec!["--skip", "gpu::"]
        ));
    }

    #[test]
    fn stream_chunk_serde_roundtrip() {
        let out_chunk = DaemonResponse::StreamChunk {
            is_stderr: false,
            data: "test a::b ... \x1b[32mok\x1b[0m\n".into(),
        };
        let encoded = serde_json::to_string(&out_chunk).unwrap();
        let decoded: DaemonResponse = serde_json::from_str(&encoded).unwrap();
        assert!(matches!(
            decoded,
            DaemonResponse::StreamChunk {
                is_stderr: false,
                data,
            } if data == "test a::b ... \x1b[32mok\x1b[0m\n"
        ));

        let err_chunk = DaemonResponse::StreamChunk {
            is_stderr: true,
            data: "   Compiling app v0.1.0\n".into(),
        };
        let encoded_err = serde_json::to_string(&err_chunk).unwrap();
        let decoded_err: DaemonResponse = serde_json::from_str(&encoded_err).unwrap();
        assert!(matches!(
            decoded_err,
            DaemonResponse::StreamChunk {
                is_stderr: true,
                data,
            } if data == "   Compiling app v0.1.0\n"
        ));
    }

    #[test]
    fn send_request_streaming_receives_chunks_then_final_response() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_stream_sock_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(&ws).unwrap();
        let sock = socket_path(&ws);
        let _ = fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let req: DaemonRequest = serde_json::from_str(&req_line).unwrap();
            assert!(matches!(
                req,
                DaemonRequest::Test {
                    stream: true,
                    color: true,
                    ..
                }
            ));

            let chunks = [
                DaemonResponse::StreamChunk {
                    is_stderr: true,
                    data: "   Compiling demo v0.1.0\n".into(),
                },
                DaemonResponse::StreamChunk {
                    is_stderr: false,
                    data: "test demo::ok ... ok\n".into(),
                },
                DaemonResponse::Ack("done".into()),
            ];
            for msg in &chunks {
                writeln!(conn, "{}", serde_json::to_string(msg).unwrap()).unwrap();
                conn.flush().unwrap();
            }
        });

        let mut received: Vec<(bool, String)> = Vec::new();
        let final_resp = send_request_streaming(
            &ws,
            &DaemonRequest::Test {
                test_args: Vec::new(),
                stream: true,
                color: true,
                client_env: None,
            },
            |is_stderr, data| {
                received.push((is_stderr, data.to_string()));
            },
        )
        .unwrap();

        server.join().unwrap();
        assert_eq!(
            received,
            vec![
                (true, "   Compiling demo v0.1.0\n".to_string()),
                (false, "test demo::ok ... ok\n".to_string()),
            ]
        );
        assert!(matches!(final_resp, DaemonResponse::Ack(msg) if msg == "done"));

        let _ = fs::remove_file(&sock);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn parse_libtest_output_strips_ansi_colors() {
        let stdout = "\
running 2 tests
test sub::tests::alpha ... \x1b[32mok\x1b[0m
test sub::tests::beta ... \x1b[31mFAILED\x1b[0m
";
        let (run, passed, failed) = parse_libtest_output(stdout);
        assert_eq!(run, vec!["sub::tests::alpha", "sub::tests::beta"]);
        assert_eq!(passed, vec!["sub::tests::alpha"]);
        assert_eq!(failed, vec!["sub::tests::beta"]);
    }

    #[test]
    fn format_fast_path_output_no_change_and_hot_patch() {
        let no_change = TestReport {
            mode: "daemon-no-change".into(),
            elapsed_ms: 1.2,
            gate_ms: 1.0,
            rustc_ms: 0.0,
            cranelift_ms: 0.0,
            patch_ms: 0.0,
            run_ms: 0.0,
            cache_hits: 0,
            cache_misses: 0,
            edited_crates: Vec::new(),
            changed_fns: Vec::new(),
            tests_run: Vec::new(),
            tests_passed: Vec::new(),
            tests_failed: Vec::new(),
            tests_skipped: vec!["a::t1".into(), "a::t2".into(), "a::t3".into()],
            fallback_reason: None,
            ok: true,
            exit_code: 0,
            stderr: String::new(),
        };
        assert_eq!(
            format_fast_path_test_output(&no_change, false).as_deref(),
            Some("test result: ok. 0 run (3 cached); 0 failed; 0 ignored; finished in 0.00s\n")
        );
        assert_eq!(
            format_fast_path_test_output(&no_change, true).as_deref(),
            Some("test result: \x1b[32mok\x1b[0m. 0 run (3 cached); 0 failed; 0 ignored; finished in 0.00s\n")
        );

        let hot_patch_ok = TestReport {
            mode: "daemon-hot-patch".into(),
            elapsed_ms: 48.0,
            gate_ms: 2.0,
            rustc_ms: 35.0,
            cranelift_ms: 0.5,
            patch_ms: 0.01,
            run_ms: 10.0,
            cache_hits: 1,
            cache_misses: 0,
            edited_crates: vec!["a".into()],
            changed_fns: vec!["a::f".into()],
            tests_run: vec!["a::tests::t1".into(), "a::tests::t2".into()],
            tests_passed: vec!["a::tests::t1".into(), "a::tests::t2".into()],
            tests_failed: Vec::new(),
            tests_skipped: vec!["a::tests::t3".into(), "a::tests::t4".into()],
            fallback_reason: None,
            ok: true,
            exit_code: 0,
            stderr: String::new(),
        };
        assert_eq!(
            format_fast_path_test_output(&hot_patch_ok, false).as_deref(),
            Some(
                "test a::tests::t1 ... ok\n\
                 test a::tests::t2 ... ok\n\
                 \n\
                 test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.01s\n"
            )
        );
        assert_eq!(
            format_fast_path_test_output(&hot_patch_ok, true).as_deref(),
            Some(
                "test a::tests::t1 ... \x1b[32mok\x1b[0m\n\
                 test a::tests::t2 ... \x1b[32mok\x1b[0m\n\
                 \n\
                 test result: \x1b[32mok\x1b[0m. 2 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.01s\n"
            )
        );

        let hot_patch_fail = TestReport {
            tests_passed: vec!["a::tests::t1".into()],
            tests_failed: vec!["a::tests::t2".into()],
            ok: false,
            exit_code: 101,
            ..hot_patch_ok
        };
        assert_eq!(
            format_fast_path_test_output(&hot_patch_fail, true).as_deref(),
            Some(
                "test a::tests::t1 ... \x1b[32mok\x1b[0m\n\
                 test a::tests::t2 ... \x1b[31mFAILED\x1b[0m\n\
                 \n\
                 test result: \x1b[31mFAILED\x1b[0m. 1 passed; 1 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.01s\n"
            )
        );

        let cargo_mode = TestReport {
            mode: "fallback-full-test".into(),
            ..no_change
        };
        assert!(format_fast_path_test_output(&cargo_mode, false).is_none());
    }

    #[test]
    fn e2e_per_scope_test_args_forwarding_and_demotion() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_e2e_per_scope_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("crate_a/src")).unwrap();
        fs::create_dir_all(ws.join("crate_b/src")).unwrap();

        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crate_a\", \"crate_b\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("crate_a/Cargo.toml"),
            "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("crate_b/Cargo.toml"),
            "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncrate_a = { path = \"../crate_a\" }\n",
        )
        .unwrap();

        let a_lib = ws.join("crate_a/src/lib.rs");
        let a_src = r#"pub fn val() -> i64 { 1 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fast_ok() { assert_eq!(val(), 1); }
    #[test]
    fn slow_ok() { assert_eq!(val(), 1); }
}
"#;
        fs::write(&a_lib, a_src).unwrap();
        fs::write(
            ws.join("crate_b/src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn b_uses_a() { assert_eq!(crate_a::val(), 1); }\n}\n",
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();

        // 1. `-p crate_a -- --skip slow_` runs only `fast_ok` and verifies that scope.
        let r1 = daemon
            .test_scoped(Some("crate_a"), &["--skip", "slow_"])
            .unwrap();
        assert!(r1.ok, "r1 failed: {}", r1.stderr);
        assert_eq!(r1.tests_run, vec!["tests::fast_ok"]);

        // 2. Repeating the same scope with no edits returns ReuseGreen (`daemon-no-change`).
        let r2 = daemon
            .test_scoped(Some("crate_a"), &["--skip", "slow_"])
            .unwrap();
        assert!(r2.ok);
        assert_eq!(r2.mode, "daemon-no-change");

        // 3. Running `-p crate_a` (unfiltered) does NOT reuse green — runs both tests.
        let r3 = daemon.test_scoped(Some("crate_a"), &[]).unwrap();
        assert!(r3.ok, "r3 failed: {}", r3.stderr);
        assert_eq!(r3.mode, "fallback-full-test");
        assert_eq!(r3.tests_run.len(), 2);

        // 4. Verify `crate_b`, then edit `crate_a` and run `check` -> `crate_b` is demoted.
        let rb = daemon.test_scoped(Some("crate_b"), &[]).unwrap();
        assert!(rb.ok, "rb failed: {}", rb.stderr);
        assert_eq!(
            daemon.test_scoped(Some("crate_b"), &[]).unwrap().mode,
            "daemon-no-change"
        );

        let a_edited = a_src.replace("pub fn val() -> i64 { 1 }", "pub fn val() -> i64 { 2 }");
        fs::write(&a_lib, &a_edited).unwrap();
        // `test -p crate_b` must NOT return ReuseGreen (sees unabsorbed edit in dep crate_a).
        let rb_after = daemon.test_scoped(Some("crate_b"), &[]).unwrap();
        assert!(!rb_after.ok, "crate_b must fail when crate_a::val() changed to 2");
        assert_ne!(rb_after.mode, "daemon-no-change");

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn test_filter_preserves_passthrough_flags() {
        let args: Vec<String> = [
            "--skip",
            "gpu::",
            "--nocapture",
            "--test-threads",
            "1",
            "--color=never",
            "sub::",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        let f = TestFilter::parse(&args);
        assert!(!f.force_full);
        assert_eq!(f.include, vec!["sub::"]);
        assert_eq!(f.skip, vec!["gpu::"]);
        assert_eq!(
            f.passthrough_flags,
            vec!["--nocapture", "--test-threads", "1", "--color=never"]
        );
    }

    #[test]
    fn e2e_path_b_callgraph_scoped_submodule_pass_fail_and_skip_demotion() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_e2e_path_b_scoped_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("app/src")).unwrap();

        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"app\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();

        fs::write(
            ws.join("app/src/lib.rs"),
            r#"pub mod sub;

pub fn unrelated_val() -> i64 { 7 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unrelated_ok() { assert_eq!(unrelated_val(), 7); }
}
"#,
        )
        .unwrap();

        let sub_rs = ws.join("app/src/sub.rs");
        let sub_src = r#"pub struct Foo {
    pub x: i64,
}

impl Foo {
    pub fn bar(&self) -> i64 {
        self.x + 1
    }

    pub fn gpu_only(&self) -> i64 {
        self.x * 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bar_works() {
        let f = Foo { x: 41 };
        assert_eq!(f.bar(), 42);
    }

    #[test]
    fn gpu_render_works() {
        let f = Foo { x: 21 };
        assert_eq!(f.gpu_only(), 42);
    }
}
"#;
        fs::write(&sub_rs, sub_src).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();

        // 1. Establish Verified baseline for unfiltered `-p app` (runs all 3 tests).
        let base = daemon.test_scoped(Some("app"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.mode, "fallback-full-test");
        assert_eq!(base.tests_run.len(), 3);

        // 2. Submodule production body edit (`impl Foo { pub fn bar() }` in `src/sub.rs`)
        //    must run ONLY `sub::tests::bar_works` via `daemon-callgraph-scoped`, skipping
        //    `tests::unrelated_ok` and `sub::tests::gpu_render_works`.
        let sub_pass_edit = sub_src.replace("self.x + 1", "self.x + (2 - 1)");
        fs::write(&sub_rs, &sub_pass_edit).unwrap();
        let r_pass = daemon.test_scoped(Some("app"), &[]).unwrap();
        assert!(r_pass.ok, "scoped pass failed: {}", r_pass.stderr);
        assert_eq!(r_pass.mode, "daemon-callgraph-scoped");
        assert_eq!(r_pass.tests_run, vec!["sub::tests::bar_works"]);
        assert_eq!(r_pass.tests_passed, vec!["sub::tests::bar_works"]);
        assert!(r_pass.tests_failed.is_empty());
        assert!(r_pass
            .tests_skipped
            .iter()
            .any(|t| t == "app::tests::unrelated_ok"));
        assert!(r_pass
            .tests_skipped
            .iter()
            .any(|t| t == "app::sub::tests::gpu_render_works"));

        // 3. Breaking `Foo::bar()` must fail in `daemon-callgraph-scoped` with 0 false greens.
        let sub_break_edit = sub_src.replace("self.x + 1", "self.x + 9999");
        fs::write(&sub_rs, &sub_break_edit).unwrap();
        let r_fail = daemon.test_scoped(Some("app"), &[]).unwrap();
        assert!(!r_fail.ok, "broken Foo::bar() must fail");
        assert_eq!(r_fail.mode, "daemon-callgraph-scoped");
        assert_eq!(r_fail.tests_failed, vec!["sub::tests::bar_works"]);

        // Fixing `Foo::bar()` re-runs the open failed test via `daemon-callgraph-scoped` and
        // transitions the scope back to Verified.
        let sub_fix_edit = sub_src.replace("self.x + 1", "self.x + (3 - 2)");
        fs::write(&sub_rs, &sub_fix_edit).unwrap();
        let r_fix = daemon.test_scoped(Some("app"), &[]).unwrap();
        assert!(r_fix.ok, "fixed Foo::bar() failed: {}", r_fix.stderr);
        assert_eq!(r_fix.mode, "daemon-callgraph-scoped");
        assert_eq!(r_fix.tests_passed, vec!["sub::tests::bar_works"]);

        // 4. Verify `--skip gpu_` scope as well, then edit `Foo::gpu_only()` (only called by
        //    the skipped test `sub::tests::gpu_render_works`).
        let skip_base = daemon
            .test_scoped(Some("app"), &["--skip", "gpu_"])
            .unwrap();
        assert!(skip_base.ok, "skip_base failed: {}", skip_base.stderr);
        assert_eq!(skip_base.tests_run.len(), 2);

        let sub_gpu_edit = sub_fix_edit.replace("self.x * 2", "self.x * 999");
        fs::write(&sub_rs, &sub_gpu_edit).unwrap();

        // Under `--skip gpu_`, `daemon-callgraph-scoped` runs 0 tests and succeeds,
        // while demoting the unfiltered `(app, [])` scope to Unverified!
        let r_skip = daemon
            .test_scoped(Some("app"), &["--skip", "gpu_"])
            .unwrap();
        assert!(r_skip.ok, "r_skip failed: {}", r_skip.stderr);
        assert_eq!(r_skip.mode, "daemon-callgraph-scoped");
        assert!(r_skip.tests_run.is_empty());

        // Unfiltered `(app, [])` MUST be demoted to Unverified and catch the broken `gpu_only()`!
        let r_unfiltered = daemon.test_scoped(Some("app"), &[]).unwrap();
        assert!(
            !r_unfiltered.ok,
            "unfiltered scope must fail on broken gpu_only()"
        );
        assert_eq!(r_unfiltered.mode, "fallback-full-test");
        assert_eq!(r_unfiltered.tests_failed, vec!["sub::tests::gpu_render_works"]);

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_path_b_skips_cfg_disabled_phantom_tests_without_double_run() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_e2e_path_b_cfg_phantom_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("phantom_app/src")).unwrap();

        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"phantom_app\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("phantom_app/Cargo.toml"),
            "[package]\nname = \"phantom_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();

        fs::write(
            ws.join("phantom_app/src/lib.rs"),
            r#"pub mod sub;

pub fn unrelated_val() -> i64 { 7 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unrelated_ok() { assert_eq!(unrelated_val(), 7); }
}
"#,
        )
        .unwrap();

        let sub_rs = ws.join("phantom_app/src/sub.rs");
        let sub_src = r#"pub struct Calc {
    pub x: i64,
}

impl Calc {
    pub fn compute(&self) -> i64 {
        self.x + 1
    }

    pub fn phantom_only(&self) -> i64 {
        self.x * 3
    }
}

#[cfg(test)]
#[allow(unexpected_cfgs)]
mod tests {
    use super::*;

    #[test]
    fn real_test() {
        let c = Calc { x: 41 };
        assert_eq!(c.compute(), 42);
    }

    #[allow(unexpected_cfgs)]
    #[cfg(never_enabled)]
    #[test]
    fn phantom_test() {
        let c = Calc { x: 41 };
        assert_eq!(c.compute(), 42);
    }

    #[allow(unexpected_cfgs)]
    #[cfg(never_enabled)]
    #[test]
    fn phantom_only_test() {
        let c = Calc { x: 14 };
        assert_eq!(c.phantom_only(), 42);
    }
}
"#;
        fs::write(&sub_rs, sub_src).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();

        // 1. Establish Verified baseline: only the 2 compiled tests (`unrelated_ok`, `real_test`) run.
        let base = daemon.test_scoped(Some("phantom_app"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.mode, "fallback-full-test");
        assert_eq!(base.tests_run.len(), 2);

        // 2. Edit `Calc::compute()`, which is called by both compiled `real_test` and
        //    `#[cfg(never_enabled)] phantom_test`. Path B must filter out `phantom_test`
        //    using `baseline_known_tests` and succeed in `daemon-callgraph-scoped` without
        //    falling back to `full_cargo_test`.
        let sub_edit = sub_src.replace("self.x + 1", "self.x + (2 - 1)");
        fs::write(&sub_rs, &sub_edit).unwrap();
        let r = daemon.test_scoped(Some("phantom_app"), &[]).unwrap();
        assert!(r.ok, "scoped run failed: {}", r.stderr);
        assert_eq!(r.mode, "daemon-callgraph-scoped");
        assert!(r.fallback_reason.is_none());
        assert_eq!(r.tests_run, vec!["sub::tests::real_test"]);
        assert_eq!(r.tests_passed, vec!["sub::tests::real_test"]);
        assert!(r.tests_failed.is_empty());

        // 3. Edit `Calc::phantom_only()`, which is called ONLY by `#[cfg(never_enabled)] phantom_only_test`.
        //    Filtering removes all tests from `by_crate`; with no open failures and an impacted test
        //    in scope, Path B returns a 0-run `daemon-callgraph-scoped` pass.
        let sub_edit2 = sub_edit.replace("self.x * 3", "self.x * (6 / 2)");
        fs::write(&sub_rs, &sub_edit2).unwrap();
        let r2 = daemon.test_scoped(Some("phantom_app"), &[]).unwrap();
        assert!(r2.ok, "phantom-only scoped run failed: {}", r2.stderr);
        assert_eq!(r2.mode, "daemon-callgraph-scoped");
        assert!(r2.fallback_reason.is_none());
        assert!(r2.tests_run.is_empty());

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_include_macro_tests_run_and_catch_injected_bug() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage-include-bug-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"inc_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let orig = "pub fn compute(x: u64) -> u64 { x + 1 }\n#[cfg(test)]\nmod tests { include!(\"cases.rs\"); }\n";
        fs::write(&lib_rs, orig).unwrap();
        fs::write(
            ws.join("src/cases.rs"),
            "use super::*;\n#[test]\nfn case_01() { assert_eq!(compute(41), 42); }\n",
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("inc_app"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run, vec!["tests::case_01"]);

        // Breaking `compute()` MUST fail `tests::case_01` (zero false greens on `include!`).
        fs::write(&lib_rs, orig.replace("x + 1", "x.wrapping_mul(0)")).unwrap();
        let r_fail = daemon.test_scoped(Some("inc_app"), &[]).unwrap();
        assert!(!r_fail.ok, "broken compute() behind include!() must fail!");
        assert_eq!(r_fail.tests_failed, vec!["tests::case_01"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn check_and_test_write_zero_files_to_workspace_dot_carnage() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage-no-repo-cache-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        let crate_dir = ws.join("sample");
        fs::create_dir_all(crate_dir.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"sample\"]\n",
        )
        .unwrap();
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = crate_dir.join("src/lib.rs");
        let orig = r#"pub fn add_one(x: i32) -> i32 {
    x + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn works() {
        assert_eq!(add_one(41), 42);
    }
}
"#;
        fs::write(&lib_rs, orig).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();

        // 1. Baseline test run.
        let t0 = daemon.test().unwrap();
        assert!(t0.ok, "baseline test failed: {}", t0.stderr);
        assert!(
            !ws.join(".carnage").exists(),
            "daemon test must not create ws/.carnage"
        );

        // 2. Concrete body edit -> daemon check + daemon test.
        let edit1 = orig.replace("x + 1", "x + (2 - 1)");
        fs::write(&lib_rs, &edit1).unwrap();
        let c1 = daemon.check().unwrap();
        assert!(c1.ok, "daemon check failed: {}", c1.stderr);
        assert!(
            !ws.join(".carnage").exists(),
            "daemon check must not create ws/.carnage"
        );

        let edit2 = orig.replace("x + 1", "x + (3 - 2)");
        fs::write(&lib_rs, &edit2).unwrap();
        let t1 = daemon.test().unwrap();
        assert!(t1.ok, "daemon scoped test failed: {}", t1.stderr);
        assert!(
            !ws.join(".carnage").exists(),
            "daemon scoped test must not create ws/.carnage"
        );

        // 3. Direct `check::run_check` warm fast-path (writes state.json + scratch/ into cache_dir).
        let state = WorkspaceState::discover(&ws).unwrap();
        state.save().unwrap();
        let edit3 = orig.replace("x + 1", "x + (4 - 3)");
        fs::write(&lib_rs, &edit3).unwrap();
        let c2 = crate::check::run_check(&ws).unwrap();
        assert!(c2.ok, "run_check failed: {}", c2.stderr);
        assert_eq!(c2.mode, "body-only");

        // Zero files in ws/.carnage/; cache artifacts live strictly under cache_dir(&ws).
        assert!(
            !ws.join(".carnage").exists(),
            "ws/.carnage must not exist after check and test"
        );
        let cache = crate::workspace::cache_dir(&ws);
        assert!(cache.join("state.json").is_file());
        assert!(cache.join("scratch").is_dir());

        let _ = fs::remove_dir_all(&cache);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_integration_tests_discovered_scoped_and_never_false_green() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_integration_tests_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("calc_crate/src")).unwrap();
        fs::create_dir_all(ws.join("calc_crate/tests")).unwrap();

        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"calc_crate\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("calc_crate/Cargo.toml"),
            "[package]\nname = \"calc_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();

        let lib_rs = ws.join("calc_crate/src/lib.rs");
        let lib_src = r#"pub fn calc(x: i64) -> i64 {
    x + 1
}

pub fn unrelated() -> i64 {
    7
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_unrelated_ok() {
        assert_eq!(unrelated(), 7);
    }
}
"#;
        fs::write(&lib_rs, lib_src).unwrap();

        let integ_rs = ws.join("calc_crate/tests/integration.rs");
        let integ_src = r#"#[test]
fn integration_calc_works() {
    assert_eq!(calc_crate::calc(41), 42);
}
"#;
        fs::write(&integ_rs, integ_src).unwrap();

        let other_rs = ws.join("calc_crate/tests/other.rs");
        fs::write(
            &other_rs,
            r#"#[test]
fn other_unrelated_works() {
    assert_eq!(calc_crate::unrelated(), 7);
}
"#,
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();

        // (a) Baseline `carnage test -p calc_crate` runs unit tests + tests/integration.rs + tests/other.rs.
        let base = daemon.test_scoped(Some("calc_crate"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.mode, "fallback-full-test");
        assert!(
            base.tests_run.iter().any(|t| t == "tests::unit_unrelated_ok"),
            "missing unit test in baseline: {:?}",
            base.tests_run
        );
        assert!(
            base.tests_run.iter().any(|t| t == "integration_calc_works"),
            "missing integration.rs test in baseline: {:?}",
            base.tests_run
        );
        assert!(
            base.tests_run.iter().any(|t| t == "other_unrelated_works"),
            "missing other.rs test in baseline: {:?}",
            base.tests_run
        );
        assert_eq!(base.tests_run.len(), 3);

        // (b) Breaking `calc()` in `src/lib.rs` MUST FAIL and report `integration_calc_works`
        //     (0 false greens!), while callgraph-scoping skips `tests/other.rs`.
        let lib_broken = lib_src.replace("x + 1", "x + 999");
        fs::write(&lib_rs, &lib_broken).unwrap();
        let r_fail = daemon.test_scoped(Some("calc_crate"), &[]).unwrap();
        assert!(!r_fail.ok, "broken calc() must fail integration test!");
        assert_eq!(r_fail.mode, "daemon-callgraph-scoped");
        assert_eq!(r_fail.tests_failed, vec!["integration_calc_works"]);
        assert!(
            !r_fail
                .tests_run
                .iter()
                .any(|t| t == "other_unrelated_works"),
            "unrelated tests/other.rs should be skipped, ran: {:?}",
            r_fail.tests_run
        );
        assert!(
            r_fail
                .tests_skipped
                .iter()
                .any(|t| t == "calc_crate::test::other::other_unrelated_works"),
            "tests/other.rs should be in tests_skipped: {:?}",
            r_fail.tests_skipped
        );

        // (c) Fixing `calc()` recovers green and enables ReuseGreen.
        let lib_fixed = lib_src.replace("x + 1", "x + (2 - 1)");
        fs::write(&lib_rs, &lib_fixed).unwrap();
        let r_fix = daemon.test_scoped(Some("calc_crate"), &[]).unwrap();
        assert!(r_fix.ok, "fixed calc() failed: {}", r_fix.stderr);
        assert_eq!(r_fix.mode, "daemon-callgraph-scoped");
        assert_eq!(r_fix.tests_passed, vec!["integration_calc_works"]);

        let r_reuse = daemon.test_scoped(Some("calc_crate"), &[]).unwrap();
        assert!(r_reuse.ok);
        assert_eq!(r_reuse.mode, "daemon-no-change");

        // (d) Breaking an assertion inside `tests/integration.rs` invalidates ReuseGreen
        //     and fails `carnage test`.
        let integ_broken = integ_src.replace("42", "999");
        fs::write(&integ_rs, &integ_broken).unwrap();
        let r_integ_fail = daemon.test_scoped(Some("calc_crate"), &[]).unwrap();
        assert!(
            !r_integ_fail.ok,
            "broken assertion in tests/integration.rs must fail!"
        );
        assert_ne!(r_integ_fail.mode, "daemon-no-change");
        assert_eq!(r_integ_fail.tests_failed, vec!["integration_calc_works"]);

        // Re-running with no further edits must NOT return ReuseGreen while failed.
        let r_still_fail = daemon.test_scoped(Some("calc_crate"), &[]).unwrap();
        assert!(!r_still_fail.ok);
        assert_ne!(r_still_fail.mode, "daemon-no-change");

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_integration_test_never_collides_with_mod_test_unit_test() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_integ_collision_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join("tests")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let lib_src = r#"pub fn f() -> u64 { 1 }

#[cfg(test)]
mod test {
    mod api {
        #[test]
        fn works() {}
    }
}
"#;
        fs::write(&lib_rs, lib_src).unwrap();
        fs::write(
            ws.join("tests/api.rs"),
            "#[test]\nfn works() {\n    assert_eq!(demo::f(), 1);\n}\n",
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("demo"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run.len(), 2);

        fs::write(&lib_rs, lib_src.replace("{ 1 }", "{ 2 }")).unwrap();
        let res = daemon.test_scoped(Some("demo"), &[]).unwrap();
        assert!(!res.ok, "breaking f() must fail tests/api.rs::works");
        assert_eq!(res.tests_failed, vec!["works"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_macro_generated_hidden_test_fails_closed_even_when_smoke_passes() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_macro_hidden_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"macro_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let lib_src = r#"pub fn f() -> u64 { 1 }

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! cases {
        () => {
            #[test]
            fn hidden() {
                assert_eq!(f(), 1);
            }
        };
    }

    cases!();

    #[test]
    fn smoke() {
        let _ = f();
    }
}
"#;
        fs::write(&lib_rs, lib_src).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("macro_app"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run.len(), 2);

        fs::write(&lib_rs, lib_src.replace("{ 1 }", "{ 2 }")).unwrap();
        let res = daemon.test_scoped(Some("macro_app"), &[]).unwrap();
        assert!(
            !res.ok,
            "macro-generated hidden() test must fail closed even when visible smoke() passes"
        );
        assert_eq!(res.mode, "fallback-full-test");
        assert_eq!(res.tests_failed, vec!["tests::hidden"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_non_rs_include_file_edit_invalidates_green_reuse() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_non_rs_inc_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"inc_ext\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    include!(\"case.inc\");\n}\n",
        )
        .unwrap();
        let inc_path = ws.join("src/case.inc");
        fs::write(&inc_path, "#[test]\nfn from_inc() { assert_eq!(1, 1); }\n").unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("inc_ext"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run, vec!["tests::from_inc"]);

        let reuse = daemon.test_scoped(Some("inc_ext"), &[]).unwrap();
        assert!(reuse.ok);
        assert_eq!(reuse.mode, "daemon-no-change");

        fs::write(
            &inc_path,
            "#[test]\nfn from_inc() { assert_eq!(1, 999); }\n",
        )
        .unwrap();
        let broken = daemon.test_scoped(Some("inc_ext"), &[]).unwrap();
        assert!(
            !broken.ok,
            "editing included case.inc must invalidate green reuse and fail"
        );
        assert_ne!(broken.mode, "daemon-no-change");
        assert_eq!(broken.tests_failed, vec!["tests::from_inc"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_exact_filter_with_path_attr_fails_closed_on_test_only_edit() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_exact_path_attr_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"path_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "#[cfg(test)]\n#[path = \"case.rs\"]\nmod suite;\n",
        )
        .unwrap();
        let case_rs = ws.join("src/case.rs");
        fs::write(&case_rs, "#[test]\nfn t() { assert_eq!(1, 1); }\n").unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon
            .test_scoped(Some("path_app"), &["--exact", "suite::t"])
            .unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run, vec!["suite::t"]);

        fs::write(&case_rs, "#[test]\nfn t() { assert_eq!(1, 200); }\n").unwrap();
        let broken = daemon
            .test_scoped(Some("path_app"), &["--exact", "suite::t"])
            .unwrap();
        assert!(
            !broken.ok,
            "test-only edit in #[path = \"case.rs\"] mod suite under --exact must fail closed"
        );
        assert_eq!(broken.tests_failed, vec!["suite::t"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_stale_hot_runner_evicted_after_test_only_edit() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_stale_hr_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"stale_hr\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let v1 = r#"pub fn f() -> i64 { 1 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_f() {
        assert!(f() > 0);
    }
}
"#;
        fs::write(&lib_rs, v1).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        // Preload HotRunner built against the initial test body (`assert!(f() > 0)`).
        let hr = HotRunner::build_and_load(&daemon.0.state).unwrap();
        daemon.0.hot_runner = Some(hr);

        let base = daemon.test_scoped(Some("stale_hr"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);

        // Test-only edit tightens assertion to `assert_eq!(f(), 1)` and passes.
        let v2 = v1.replace("assert!(f() > 0);", "assert_eq!(f(), 1);");
        fs::write(&lib_rs, &v2).unwrap();
        let test_edit = daemon.test_scoped(Some("stale_hr"), &[]).unwrap();
        assert!(test_edit.ok, "test-only edit failed: {}", test_edit.stderr);
        assert_eq!(test_edit.mode, "daemon-test-only");
        assert!(
            daemon.0.hot_runner.is_none(),
            "HotRunner must be evicted after test-only edit"
        );

        // Production edit changes `f()` to `2`: old HotRunner body (`f() > 0`) would have
        // falsely passed; the new test body (`f() == 1`) MUST fail!
        let v3 = v2.replace("{ 1 }", "{ 2 }");
        fs::write(&lib_rs, &v3).unwrap();
        let prod_edit = daemon.test_scoped(Some("stale_hr"), &[]).unwrap();
        assert!(
            !prod_edit.ok,
            "subsequent production edit must run NEW test body and fail (never stale HotRunner)"
        );
        assert_eq!(prod_edit.tests_failed, vec!["tests::check_f"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_issue5_workspace_lints_forbid_unsafe_runs_daemon_hot_patch() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_issue5_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("crates/core_lib/src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            r#"[workspace]
resolver = "3"
members = ["crates/core_lib"]

[workspace.lints.rust]
unsafe_code = "forbid"
"#,
        )
        .unwrap();
        fs::write(
            ws.join("crates/core_lib/Cargo.toml"),
            r#"[package]
name = "core_lib"
version = "0.1.0"
edition = "2024"

[lints]
workspace = true
"#,
        )
        .unwrap();
        let lib_rs = ws.join("crates/core_lib/src/lib.rs");
        let v1 = r#"pub fn add_one(x: i64) -> i64 {
    x + 1
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_add_one() {
        assert_eq!(add_one(41), 42);
    }
}
"#;
        fs::write(&lib_rs, v1).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        daemon.0.hot_runner_dirty = true;
        let base = daemon.test_scoped(Some("core_lib"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);

        // Wait deterministically for the background HotRunner build triggered by baseline test.
        if let Some(rx) = daemon.0.hot_runner_rx.take() {
            let (build_gen, res) = rx.recv().expect("hot_runner builder thread disconnected");
            daemon.0.apply_hot_runner_result(build_gen, res);
        }
        assert!(
            daemon.0.hot_runner.is_some(),
            "HotRunner failed to build on workspace with [workspace.lints.rust] unsafe_code = forbid: {:?}",
            daemon.0.hot_runner_error
        );

        // Body edit must execute on the fast `daemon-hot-patch` path and catch the failure!
        let v2 = v1.replace("x + 1", "x + 2");
        fs::write(&lib_rs, &v2).unwrap();
        let fail_run = daemon.test_scoped(Some("core_lib"), &[]).unwrap();
        assert_eq!(fail_run.mode, "daemon-hot-patch");
        assert!(!fail_run.ok, "broken body must fail test");
        assert_eq!(fail_run.tests_failed, vec!["core_lib::tests::check_add_one"]);

        // Fixing the body must pass via `daemon-hot-patch`.
        fs::write(&lib_rs, v1).unwrap();
        let pass_run = daemon.test_scoped(Some("core_lib"), &[]).unwrap();
        assert_eq!(pass_run.mode, "daemon-hot-patch");
        assert!(pass_run.ok, "fixed body must pass: {}", pass_run.stderr);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_lib_and_bin_same_named_test_never_false_greens() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_lib_bin_collision_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"dual_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let lib_src = "pub fn f() -> u64 { 1 }\n\n#[test]\nfn same_name() {}\n";
        fs::write(&lib_rs, lib_src).unwrap();
        fs::write(
            ws.join("src/main.rs"),
            "fn main() {}\n\n#[test]\nfn same_name() { assert_eq!(dual_bin::f(), 1); }\n",
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("dual_bin"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run.len(), 2);

        fs::write(&lib_rs, lib_src.replace("{ 1 }", "{ 2 }")).unwrap();
        let res = daemon.test_scoped(Some("dual_bin"), &[]).unwrap();
        assert!(
            !res.ok,
            "breaking lib fn called only by main.rs::same_name must fail bin test, never silently run only --lib"
        );
        assert_eq!(res.tests_failed, vec!["same_name"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_visible_integration_test_never_masks_same_named_macro_lib_test() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_target_baseline_mask_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join("tests")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"mask_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let lib_src = r#"pub fn f() -> u64 { 1 }

#[cfg(test)]
macro_rules! gen_test {
    () => {
        #[test]
        fn works() {
            assert_eq!(f(), 1);
        }
    };
}

#[cfg(test)]
gen_test!();
"#;
        fs::write(&lib_rs, lib_src).unwrap();
        fs::write(
            ws.join("tests/api.rs"),
            "#[test]\nfn works() { assert_eq!(1, 1); }\n",
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("mask_app"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run.len(), 2);

        // Even though `tests/api.rs::works` has the same bare name `works`, the baseline
        // tracks target-qualified identities (`mask_app::works` vs `mask_app#test:api::works`)
        // and must fail closed to full cargo test when `f()` changes.
        assert!(daemon
            .0
            .has_unmapped_baseline_tests(&TestScope::new(Some("mask_app".into()), vec![])));

        fs::write(&lib_rs, lib_src.replace("{ 1 }", "{ 2 }")).unwrap();
        let res = daemon.test_scoped(Some("mask_app"), &[]).unwrap();
        assert!(
            !res.ok,
            "macro-generated lib test `works` must fail closed even when tests/api.rs also has `works`"
        );
        assert_eq!(res.mode, "fallback-full-test");
        assert_eq!(res.tests_failed, vec!["works"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_dynamic_include_concat_fails_closed_on_included_file_edit() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_dyn_include_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"dyn_inc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    include!(concat!(\"case\", \".inc\"));\n}\n",
        )
        .unwrap();
        let inc_path = ws.join("src/case.inc");
        fs::write(&inc_path, "#[test]\nfn from_dyn() { assert_eq!(1, 1); }\n").unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("dyn_inc"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);

        // Edit the dynamically included file without touching src/lib.rs.
        fs::write(
            &inc_path,
            "#[test]\nfn from_dyn() { assert_eq!(1, 999); }\n",
        )
        .unwrap();
        let broken = daemon.test_scoped(Some("dyn_inc"), &[]).unwrap();
        assert!(
            !broken.ok,
            "include!(concat!(...)) must fail closed and catch edits to case.inc"
        );
        assert_eq!(broken.mode, "fallback-full-test");
        assert_eq!(broken.tests_failed, vec!["tests::from_dyn"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_shared_include_across_two_crates_invalidates_both() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_shared_inc_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("a/src")).unwrap();
        fs::create_dir_all(ws.join("b/src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"a\", \"b\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        for name in ["a", "b"] {
            fs::write(
                ws.join(name).join("Cargo.toml"),
                format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
            )
            .unwrap();
            fs::write(
                ws.join(name).join("src/lib.rs"),
                "#[cfg(test)]\nmod tests {\n    include!(\"../../shared.inc\");\n}\n",
            )
            .unwrap();
        }
        let shared = ws.join("shared.inc");
        fs::write(&shared, "#[test]\nfn shared_case() { assert_eq!(1, 1); }\n").unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        assert!(daemon.test_scoped(Some("a"), &[]).unwrap().ok);
        assert!(daemon.test_scoped(Some("b"), &[]).unwrap().ok);

        // Verify both scopes can reuse green before editing shared.inc.
        assert_eq!(
            daemon.test_scoped(Some("b"), &[]).unwrap().mode,
            "daemon-no-change"
        );

        // Break shared.inc -> crate `b` (discovered second!) MUST fail, never reuse green.
        fs::write(
            &shared,
            "#[test]\nfn shared_case() { assert_eq!(1, 777); }\n",
        )
        .unwrap();
        let b_res = daemon.test_scoped(Some("b"), &[]).unwrap();
        assert!(
            !b_res.ok,
            "editing shared.inc must invalidate crate b as well as crate a"
        );
        assert_eq!(b_res.tests_failed, vec!["tests::shared_case"]);

        let a_res = daemon.test_scoped(Some("a"), &[]).unwrap();
        assert!(
            !a_res.ok,
            "editing shared.inc must also fail crate a"
        );
        assert_eq!(a_res.tests_failed, vec!["tests::shared_case"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_external_path_attr_outside_src_invalidates_green_reuse() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_ext_path_attr_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join("fixtures")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"ext_path\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "#[cfg(test)]\n#[path = \"../fixtures/case.rs\"]\nmod ext;\n",
        )
        .unwrap();
        let ext_case = ws.join("fixtures/case.rs");
        fs::write(&ext_case, "#[test]\nfn ext_case() { assert_eq!(1, 1); }\n").unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("ext_path"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run, vec!["ext::ext_case"]);

        let reuse = daemon.test_scoped(Some("ext_path"), &[]).unwrap();
        assert!(reuse.ok);
        assert_eq!(reuse.mode, "daemon-no-change");

        fs::write(
            &ext_case,
            "#[test]\nfn ext_case() { assert_eq!(1, 999); }\n",
        )
        .unwrap();
        let broken = daemon.test_scoped(Some("ext_path"), &[]).unwrap();
        assert!(
            !broken.ok,
            "editing external #[path = \"../fixtures/case.rs\"] must invalidate green reuse and fail"
        );
        assert_eq!(broken.mode, "fallback-full-test");
        assert_eq!(broken.tests_failed, vec!["ext::ext_case"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_proptest_strategy_macro_fails_closed_to_cargo_test() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_proptest_strat_macro_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"prop_strat\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let lib_src = r#"pub fn f() -> u64 { 1 }

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! my_strat {
        () => { f() };
    }

    macro_rules! proptest {
        (#[test] fn $name:ident ($arg:ident in $strat:expr) $body:block) => {
            #[test]
            fn $name() {
                let $arg = $strat;
                $body
            }
        };
    }

    proptest! {
        #[test]
        fn law(x in my_strat!()) {
            assert_eq!(x, 1);
        }
    }
}
"#;
        fs::write(&lib_rs, lib_src).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("prop_strat"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);

        fs::write(&lib_rs, lib_src.replace("{ 1 }", "{ 2 }")).unwrap();
        let res = daemon.test_scoped(Some("prop_strat"), &[]).unwrap();
        assert!(
            !res.ok,
            "proptest strategy macro expanding to f() must fail closed and catch broken f()"
        );
        assert_eq!(res.mode, "fallback-full-test");
        assert_eq!(res.tests_failed, vec!["tests::law"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_stale_callgraph_refreshed_after_test_only_edit() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_stale_cg_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"stale_cg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let v1 = r#"pub fn f() -> i64 { 1 }
pub fn g() -> i64 { 1 }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_a() {
        assert_eq!(f(), 1);
    }

    #[test]
    fn test_b() {
        assert!(g() > 0);
    }
}
"#;
        fs::write(&lib_rs, v1).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("stale_cg"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);

        // Edit test_a to call `g()` instead of `f()` (passes via daemon-test-only).
        let v2 = v1.replace("assert_eq!(f(), 1);", "assert_eq!(g(), 1);");
        fs::write(&lib_rs, &v2).unwrap();
        let test_edit = daemon.test_scoped(Some("stale_cg"), &[]).unwrap();
        assert!(test_edit.ok, "test-only edit failed: {}", test_edit.stderr);
        assert_eq!(test_edit.mode, "daemon-test-only");

        // Now edit `g()` to return `2`: test_a MUST be selected via refreshed callgraph and FAIL!
        let v3 = v2.replace("pub fn g() -> i64 { 1 }", "pub fn g() -> i64 { 2 }");
        fs::write(&lib_rs, &v3).unwrap();
        let prod_edit = daemon.test_scoped(Some("stale_cg"), &[]).unwrap();
        assert!(
            !prod_edit.ok,
            "editing g() after test_a switched from f() to g() MUST fail (never stale callgraph)"
        );
        assert!(
            prod_edit.tests_failed.iter().any(|t| t == "tests::test_a"),
            "expected tests::test_a to fail, got {:?}",
            prod_edit.tests_failed
        );

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_assert_eq_include_in_macro_tokens_fails_closed() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_macro_arg_inc_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"mac_inc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let inc_path = ws.join("src/n.inc");
        fs::write(&inc_path, "1u64\n").unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn check_inc() {\n        assert_eq!(include!(\"n.inc\"), 1);\n    }\n}\n",
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("mac_inc"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);

        // Edit `n.inc` without touching `src/lib.rs`: must fail closed and catch the failure!
        fs::write(&inc_path, "2u64\n").unwrap();
        let broken = daemon.test_scoped(Some("mac_inc"), &[]).unwrap();
        assert!(
            !broken.ok,
            "assert_eq!(include!(\"n.inc\"), 1) must fail closed on n.inc edit"
        );
        assert_eq!(broken.mode, "fallback-full-test");
        assert_eq!(broken.tests_failed, vec!["tests::check_inc"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_cargo_config_toml_invalidates_cached_green() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_cargo_cfg_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"cfg_audit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "#[test]\nfn audit_flag_off() {\n    assert!(option_env!(\"CARNAGE_AUDIT_CFG\").is_none(), \"audit cfg enabled\");\n}\n",
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("cfg_audit"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run, vec!["audit_flag_off"]);

        // Confirm cached green reuse works before `.cargo/config.toml` changes.
        let reuse = daemon.test_scoped(Some("cfg_audit"), &[]).unwrap();
        assert!(reuse.ok);
        assert_eq!(reuse.mode, "daemon-no-change");

        // Writing `.cargo/config.toml` with `[env]` must invalidate cached green and fail!
        fs::create_dir_all(ws.join(".cargo")).unwrap();
        fs::write(
            ws.join(".cargo/config.toml"),
            "[env]\nCARNAGE_AUDIT_CFG = \"1\"\n",
        )
        .unwrap();
        let broken = daemon.test_scoped(Some("cfg_audit"), &[]).unwrap();
        assert!(
            !broken.ok,
            ".cargo/config.toml adding [env] must invalidate cached green and fail"
        );
        assert_eq!(broken.mode, "fallback-full-test");
        assert_eq!(broken.tests_failed, vec!["audit_flag_off"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_use_as_alias_call_marks_test_impacted_after_edit() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_use_alias_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"alias_e2e\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let v1 = r#"pub fn g() -> i64 { 1 }

#[cfg(test)]
mod tests {
    use super::g as alias;

    #[test]
    fn test_a() {
        assert_eq!(alias(), 1);
    }
}
"#;
        fs::write(&lib_rs, v1).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("alias_e2e"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);

        // Edit `g()` -> `test_a` calls `g` via `use super::g as alias;` and MUST fail!
        fs::write(&lib_rs, v1.replace("{ 1 }", "{ 2 }")).unwrap();
        let res = daemon.test_scoped(Some("alias_e2e"), &[]).unwrap();
        assert!(!res.ok, "editing g() must fail test_a even when called through `as alias`");
        assert!(
            res.tests_failed.iter().any(|t| t == "tests::test_a"),
            "expected tests::test_a to fail, got {:?}",
            res.tests_failed
        );

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn daemon_fails_closed_on_cargo_toml_build_rs_and_new_target_dirs() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage-daemon-build-inputs-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        let manifest = "[package]\nname = \"demo_d\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
        fs::write(ws.join("Cargo.toml"), manifest).unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "pub fn answer() -> i32 { let unused = 1; 42 }\n",
        )
        .unwrap();

        let mut harness = TestDaemonHarness::new(&ws).unwrap();
        let warm = harness.check().unwrap();
        assert!(warm.ok);
        assert_eq!(warm.mode, "daemon-no-change");

        fs::write(
            ws.join("Cargo.toml"),
            format!("{manifest}\n[lints.rust]\nunused_variables = \"deny\"\n"),
        )
        .unwrap();
        let scan_manifest = harness.0.scan_changes_for(None, None).unwrap();
        assert!(
            scan_manifest
                .fallback
                .as_deref()
                .is_some_and(|r| r.contains("Cargo.toml")),
            "expected Cargo.toml fallback, got {:?}",
            scan_manifest.fallback
        );
        fs::write(ws.join("Cargo.toml"), manifest).unwrap();
        harness.0.state.build_inputs = harness.0.state.current_build_inputs();
        assert_eq!(harness.check().unwrap().mode, "daemon-no-change");

        fs::write(ws.join("build.rs"), "fn main() {}\n").unwrap();
        let scan_build = harness.0.scan_changes_for(None, None).unwrap();
        assert!(
            scan_build
                .fallback
                .as_deref()
                .is_some_and(|r| r.contains("build.rs")),
            "expected build.rs fallback, got {:?}",
            scan_build.fallback
        );
        fs::remove_file(ws.join("build.rs")).unwrap();
        harness.0.state.build_inputs = harness.0.state.current_build_inputs();

        fs::create_dir_all(ws.join("tests")).unwrap();
        fs::write(ws.join("tests/new_broken.rs"), "#[test] fn t() {}\n").unwrap();
        let scan_test = harness.0.scan_changes_for(None, None).unwrap();
        assert!(
            scan_test
                .fallback
                .as_deref()
                .is_some_and(|r| r.contains("tests")),
            "expected tests/ fallback, got {:?}",
            scan_test.fallback
        );

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn body_edit_skips_workspace_extras_rebuild_and_client_env_fails_closed() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_extras_env_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"fast_ref\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib = ws.join("src/lib.rs");
        fs::write(&lib, "pub fn calc(x: i32) -> i32 {\n    x + 1\n}\n").unwrap();

        let mut harness = TestDaemonHarness::new(&ws).unwrap();
        assert_eq!(harness.extras_rebuilds(), 0);
        assert_eq!(harness.check().unwrap().mode, "daemon-no-change");

        // Ordinary body edit MUST NOT rebuild workspace extras (0 unchanged files parsed).
        fs::write(&lib, "pub fn calc(x: i32) -> i32 {\n    x + 2\n}\n").unwrap();
        let rep = harness.check().unwrap();
        assert!(rep.ok && rep.mode == "daemon-body-only", "got {rep:?}");
        assert_eq!(
            harness.extras_rebuilds(),
            0,
            "ordinary body edit must skip collect_extras() completely"
        );

        // Changing client RUSTFLAGS env MUST invalidate build inputs (fail closed).
        let mut custom_env = harness.0.state.build_inputs.env.clone();
        let prev = custom_env.get("RUSTFLAGS").cloned().unwrap_or_default();
        custom_env.insert("RUSTFLAGS".into(), format!("{prev} -C debug-assertions=on"));
        let env_scan = harness.0.scan_changes_for(None, Some(&custom_env)).unwrap();
        assert!(
            env_scan
                .fallback
                .as_deref()
                .is_some_and(|r| r.contains("RUSTFLAGS")),
            "changed client RUSTFLAGS must trigger fallback, got {:?}",
            env_scan.fallback
        );
        assert!(
            !env_scan.symbol_cutoff_eligible,
            "env drift must disable symbol cutoff"
        );

        // Package-scoped check on clean crate succeeds via check_scoped and check_with_env.
        let scoped = harness.check_scoped("fast_ref").unwrap();
        assert!(scoped.ok && scoped.mode == "daemon-no-change", "got {scoped:?}");
        let same_env = harness.0.state.build_inputs.env.clone();
        let env_ok = harness.check_with_env(&same_env).unwrap();
        assert!(env_ok.ok && env_ok.mode == "daemon-no-change", "got {env_ok:?}");

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn hot_runner_disconnect_sets_error_and_ignores_stale_gen() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_hr_lifecycle_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"hr_life\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();
        let mut harness = TestDaemonHarness::new(&ws).unwrap();

        // Simulate worker thread panic / channel disconnect.
        let (tx, rx) = std::sync::mpsc::sync_channel::<(u64, Result<HotRunner, String>)>(1);
        drop(tx);
        harness.0.hot_runner_rx = Some(rx);
        harness.0.poll_hot_runner();
        assert!(
            harness.0.hot_runner_error.is_some(),
            "disconnected hot_runner builder must record explicit error"
        );

        // Simulate late result from stale generation after invalidation.
        harness.0.invalidate_hot_runner();
        let stale_gen = harness.0.hot_runner_gen.wrapping_sub(1);
        let (tx2, rx2) = std::sync::mpsc::sync_channel::<(u64, Result<HotRunner, String>)>(1);
        tx2.send((stale_gen, Err("stale error".into()))).unwrap();
        harness.0.hot_runner_rx = Some(rx2);
        harness.0.poll_hot_runner();
        assert_eq!(
            harness.0.hot_runner_error.as_deref(),
            Some("hot_runner builder thread terminated unexpectedly"),
            "stale hot_runner generation result must be ignored while preserving prior error"
        );

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn invalidate_hot_runner_preserves_error_until_rebuild_succeeds() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_hr_err_persist_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"hr_err_persist\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();
        let mut harness = TestDaemonHarness::new(&ws).unwrap();

        let cur_gen = harness.0.hot_runner_gen;
        harness
            .0
            .apply_hot_runner_result(cur_gen, Err("cdylib link failed: missing -lfoo".into()));
        assert_eq!(
            harness.0.hot_runner_error.as_deref(),
            Some("cdylib link failed: missing -lfoo")
        );

        // Editing a file invalidates the runner for retry, but must NOT wipe the diagnostic.
        assert_eq!(harness.0.hot_runner_failed_gen, Some(cur_gen));
        harness.0.invalidate_hot_runner();
        assert_eq!(
            harness.0.hot_runner_error.as_deref(),
            Some("cdylib link failed: missing -lfoo"),
            "invalidate_hot_runner must preserve hot_runner_error until a rebuild succeeds"
        );
        assert_eq!(
            harness.0.hot_runner_failed_gen, None,
            "invalidate_hot_runner must clear failed_gen so the next test retries"
        );
        assert!(
            harness.0.hot_runner_dirty,
            "invalidate_hot_runner must still mark hot_runner dirty for retry"
        );

        let fallback = harness
            .0
            .hot_runner_fallback_reason("ran package cargo test");
        assert!(
            fallback.contains("hot_runner disabled: cdylib link failed: missing -lfoo"),
            "fallback reason must surface hot_runner_error, got: {fallback}"
        );

        let st = harness.0.status();
        assert!(!st.hot_runner_ready);
        assert_eq!(
            st.hot_runner_error.as_deref(),
            Some("cdylib link failed: missing -lfoo")
        );
        assert!(
            st.daemon_log_path
                .as_deref()
                .is_some_and(|p| p.ends_with("daemon.log")),
            "status must report daemon_log_path, got: {:?}",
            st.daemon_log_path
        );

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn hot_runner_recovers_after_fix_without_daemon_restart() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_hr_recover_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"hr_recover\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        fs::write(
            &lib_rs,
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn adds() { assert_eq!(add(1, 2), 3); }\n}\n",
        )
        .unwrap();

        let mut harness = TestDaemonHarness::new(&ws).unwrap();

        // 1. Initial `carnage test` passes via cargo test; simulate a HotRunner build failure.
        let r1 = harness.test().unwrap();
        assert!(r1.ok, "initial test must pass: {r1:?}");
        let cur_gen = harness.0.hot_runner_gen;
        let initial_err = "cdylib link failed: missing -lfoo";
        harness
            .0
            .apply_hot_runner_result(cur_gen, Err(initial_err.into()));
        let st1 = harness.0.status();
        assert!(!st1.hot_runner_ready);
        assert_eq!(st1.hot_runner_error.as_deref(), Some(initial_err));
        assert_eq!(harness.0.hot_runner_failed_gen, Some(cur_gen));

        // 2. User makes a structural/signature fix and runs `carnage test`.
        // `handle_test` hits `full_cargo_test` -> `refresh_after_fallback` -> `invalidate_hot_runner()`
        // and MUST automatically start a background HotRunner rebuild while preserving the prior
        // error until the rebuild finishes.
        fs::write(
            &lib_rs,
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\npub fn sub(a: i32, b: i32) -> i32 { a - b }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn adds() { assert_eq!(add(1, 2), 3); }\n}\n",
        )
        .unwrap();
        let r2 = harness.test().unwrap();
        assert!(r2.ok, "test after fix must pass: {r2:?}");
        assert!(
            harness.0.hot_runner.is_some() || harness.0.hot_runner_rx.is_some(),
            "successful full_cargo_test after fix must trigger HotRunner rebuild"
        );
        if harness.0.hot_runner.is_none() {
            // While warming, previous error is preserved and fallback reason reports warming.
            assert_eq!(harness.0.hot_runner_error.as_deref(), Some(initial_err));
            let warming_reason = harness
                .0
                .hot_runner_fallback_reason("ran package cargo test");
            assert!(
                warming_reason.contains("hot_runner warming (previous error:"),
                "got: {warming_reason}"
            );
            let rx = harness.0.hot_runner_rx.take().expect("hot_runner_rx active");
            let (g, res) = rx
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("recovery hot_runner build should finish");
            harness.0.apply_hot_runner_result(g, res);
        }

        // 3. Once the automatic rebuild completes, hot_runner is ready and error clears to None
        // without restarting the daemon!
        let st2 = harness.0.status();
        assert!(
            st2.hot_runner_ready,
            "hot_runner must recover to ready after fix without daemon restart; err={:?}",
            st2.hot_runner_error
        );
        assert!(
            st2.hot_runner_error.is_none(),
            "hot_runner_error must clear once rebuild succeeds, got: {:?}",
            st2.hot_runner_error
        );

        // 4. Verify `ReuseGreen` also kicks off background warming when hot_runner is dirty.
        harness.0.invalidate_hot_runner();
        let r3 = harness.test().unwrap();
        assert!(r3.ok && r3.mode == "daemon-no-change", "expected ReuseGreen, got {r3:?}");
        assert!(
            harness.0.hot_runner.is_some() || harness.0.hot_runner_rx.is_some(),
            "ReuseGreen must trigger HotRunner warming when dirty"
        );
        if let Some(rx) = harness.0.hot_runner_rx.take() {
            let (g, res) = rx
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("ReuseGreen hot_runner build should finish");
            harness.0.apply_hot_runner_result(g, res);
        }
        assert!(harness.0.status().hot_runner_ready);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn captured_interface_hashes_track_transitive_staleness_auto_heal_and_recapture() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_extern_stale_unit_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("a/src")).unwrap();
        fs::create_dir_all(ws.join("b/src")).unwrap();
        fs::create_dir_all(ws.join("c/src")).unwrap();
        fs::create_dir_all(ws.join("d/src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\", \"c\", \"d\"]\n",
        )
        .unwrap();
        fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let a_lib = ws.join("a/src/lib.rs");
        fs::write(&a_lib, "pub fn v() -> u8 { 1 }\n").unwrap();
        fs::write(
            ws.join("b/Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\na = { path = \"../a\" }\n",
        )
        .unwrap();
        fs::write(ws.join("b/src/lib.rs"), "pub fn f() -> u8 { a::v() }\n").unwrap();
        fs::write(
            ws.join("c/Cargo.toml"),
            "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nb = { path = \"../b\" }\n",
        )
        .unwrap();
        fs::write(ws.join("c/src/lib.rs"), "pub fn g() -> u8 { b::f() }\n").unwrap();
        fs::write(
            ws.join("d/Cargo.toml"),
            "[package]\nname = \"d\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let d_lib = ws.join("d/src/lib.rs");
        fs::write(&d_lib, "pub fn u() -> u8 { 1 }\n").unwrap();

        let mut harness = TestDaemonHarness::new(&ws).unwrap();
        assert!(!harness.0.state.has_any_stale_captured_crate());
        assert_eq!(harness.0.stale_extern_dep_for_crates(&["c".into()]), None);

        // Changing `a`'s absorbed interface fingerprint without rebuilding capture-target
        // declaratively flags direct (`b`) and transitive (`c`) dependents, while leaving
        // `a` itself and unrelated `d` clear for fast paths.
        let a_canon = fs::canonicalize(&a_lib).unwrap();
        let d_canon = fs::canonicalize(&d_lib).unwrap();
        let orig_a_fp = harness.0.state.fingerprints[&a_canon].clone();
        harness.0.state.fingerprints.insert(
            a_canon.clone(),
            fingerprint_source("pub fn v() -> bool { true }\n").unwrap(),
        );
        assert!(harness.0.state.is_crate_capture_stale("a"));
        assert_eq!(harness.0.stale_extern_dep_for_crates(&["a".into()]), None);
        assert_eq!(harness.0.stale_extern_dep_for_crates(&["d".into()]), None);
        assert_eq!(
            harness.0.stale_extern_dep_for_crates(&["b".into()]),
            Some(("b".into(), "a".into()))
        );
        assert_eq!(
            harness.0.stale_extern_dep_for_crates(&["c".into()]),
            Some(("c".into(), "a".into()))
        );

        // Reverting `a` back to its original interface auto-heals WITHOUT any recapture!
        harness.0.state.fingerprints.insert(a_canon.clone(), orig_a_fp);
        assert!(!harness.0.state.is_crate_capture_stale("a"));
        assert_eq!(harness.0.stale_extern_dep_for_crates(&["c".into()]), None);

        // Mutate both `a` and `d`; scoped capture recording updates only `closure_b` (`a`, `b`),
        // leaving `d` stale until a full workspace capture is recorded.
        harness.0.state.fingerprints.insert(
            a_canon,
            fingerprint_source("pub fn v() -> u16 { 7 }\n").unwrap(),
        );
        harness.0.state.fingerprints.insert(
            d_canon,
            fingerprint_source("pub fn u() -> u16 { 7 }\n").unwrap(),
        );
        let closure_b = harness.0.package_closure("b").unwrap();
        harness
            .0
            .state
            .record_captured_interface_hashes(Some(&closure_b));
        assert_eq!(harness.0.stale_extern_dep_for_crates(&["c".into()]), None);
        assert!(harness.0.state.is_crate_capture_stale("d"));

        // Full workspace capture recording brings all crates back in sync.
        harness.0.state.record_captured_interface_hashes(None);
        assert!(!harness.0.state.has_any_stale_captured_crate());

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }
}
