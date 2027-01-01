use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;


use super::*;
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
pub(super) struct StreamOptions<'a> {
    pub(super) sink: Option<&'a Mutex<UnixStream>>,
    pub(super) color: bool,
    pub(super) client_env: Option<&'a BTreeMap<String, String>>,
}

pub(super) fn write_stream_chunk(sink: &Mutex<UnixStream>, is_stderr: bool, data: &str) {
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

pub(super) fn has_color_arg(args: &[String]) -> bool {
    args.iter()
        .any(|a| a == "--color" || a.starts_with("--color="))
}

pub(super) fn run_command_capturing(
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

pub(super) fn strip_ansi_codes(s: &str) -> String {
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
pub(super) struct FileStamp {
    pub(super) mtime: SystemTime,
    pub(super) len: u64,
}

pub(super) struct ScanChanges {
    pub(super) updated_fps: Vec<(PathBuf, String, crate::gate::FileFingerprint)>,
    pub(super) edited_crates: Vec<String>,
    /// (qual_fn_name, file_path, new_body_hash)
    pub(super) changed_fn_details: Vec<(String, PathBuf, String)>,
    /// (crate_name, target, libtest_path, callgraph_qualified)
    pub(super) changed_tests: Vec<(String, TestTarget, String, String)>,
    pub(super) fallback: Option<String>,
    /// Crates whose `.rs` files triggered a pure interface-gate fallback.
    pub(super) fallback_crates: Vec<String>,
    /// Parsed fingerprints for `.rs` files that triggered an interface-gate fallback.
    pub(super) fallback_fps: Vec<(PathBuf, String, crate::gate::FileFingerprint)>,
    /// True only when EVERY dirty path in scope was a clean `.rs` file (no build-input/env
    /// change, no missing/included/`#[path]`/non-`.rs`/parse-error file, no build-dep edit).
    pub(super) symbol_cutoff_eligible: bool,
    /// True if any edited `.rs` file changed its `external_refs_hash` (requiring `collect_extras`).
    pub(super) external_refs_changed: bool,
}

/// Compute the exact `libtest` filter path for a `#[test]` inside `path` of `cinfo`.
pub(super) fn libtest_path_for_file(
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

pub(super) fn read_stamp(p: &Path) -> Option<FileStamp> {
    let m = fs::metadata(p).ok()?;
    Some(FileStamp {
        mtime: m.modified().ok()?,
        len: m.len(),
    })
}

pub(super) fn normalize_libtest_test_name(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed.strip_suffix(" - should panic").unwrap_or(trimmed)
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
                let name = normalize_libtest_test_name(name).to_string();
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

