use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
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
use crate::driver_client::DriverClient;
use crate::gate::{GateDecision, evaluate_gate, fingerprint_source};
use crate::hot_runner::{BatchOutcome, HotRunner, TestRunResult};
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
mod check;
mod scope;
mod test_exec;
mod test_fallback;
#[cfg(test)]
mod tests;

pub use scope::{
    NoChangeTestAction, ScopeBaseline, TestBaselineState, TestFilter, TestScope, TestSession,
    format_fast_path_test_output, parse_libtest_output,
};
use scope::*;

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
    clif_hits: u64,
    clif_misses: u64,
    hot_runner: Option<HotRunner>,
    hot_runner_error: Option<String>,
    hot_runner_failed_gen: Option<u64>,
    hot_runner_rx: Option<std::sync::mpsc::Receiver<(u64, Result<HotRunner, String>)>>,
    hot_runner_thread: Option<std::thread::JoinHandle<()>>,
    hot_runner_gen: u64,
    hot_runner_dirty: bool,
    /// Tests evicted after triggering a CoW sandbox violation or crash; re-applied when
    /// `HotRunner` rebuilds and cleared when workspace build inputs change.
    sandbox_evicted_tests: BTreeSet<String>,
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

        let state = WorkspaceState::discover(&root)?;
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
            clif_hits: 0,
            clif_misses: 0,
            hot_runner: None,
            hot_runner_error: None,
            hot_runner_failed_gen: None,
            hot_runner_rx: None,
            hot_runner_thread: None,
            hot_runner_gen: 0,
            hot_runner_dirty: true,
            sandbox_evicted_tests: BTreeSet::new(),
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
            Ok(mut hr) => {
                for evicted in &self.sandbox_evicted_tests {
                    hr.registered_tests.remove(evicted);
                }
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
    fn status(&self) -> DaemonStatus {
        DaemonStatus {
            pid: std::process::id(),
            uptime_secs: self.started_at.elapsed().as_secs_f64(),
            edits_handled: self.edits_handled,
            clif_cache_entries: 0,
            clif_cache_hits: self.clif_hits,
            clif_cache_misses: self.clif_misses,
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
pub(crate) use tests::TestDaemonHarness;
