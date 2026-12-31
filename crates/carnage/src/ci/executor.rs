//! Target-plan executor for `carnage ci run` and `git-mq` (`scope = "impact"`).
//!
//! Executes canonical target labels (`clippy:`, `test:`, `doc:`, or `full`) with:
//! 1. `cargo test --no-run --message-format=json` to compile only selected test binaries.
//! 2. Parallel overlap of compiled test binaries + `cargo clippy` + `carnage ratchet --check`.
//! 3. `cargo test --doc` after clippy releases Cargo's `target/` lock.
//! 4. Native `MQ_VERIFY_MODE`, `MQ_VERIFY_TARGETS_FILE`, and `MQ_SUMMARY_JSON` support.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use super::CiStageResult;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetPlan {
    pub full: bool,
    /// When true, `cargo test --no-run`, `clippy`, and `doctests` pass `--workspace` to preserve
    /// exact workspace-unified features while test execution still runs ONLY selected targets.
    pub compile_workspace_for_features: bool,
    pub clippy_all: BTreeSet<String>,
    pub clippy_lib: BTreeSet<String>,
    pub clippy_test: BTreeSet<(String, String)>,
    pub test_all: BTreeSet<String>,
    pub test_lib_all: BTreeSet<String>,
    pub test_lib_exact: BTreeMap<String, BTreeSet<String>>,
    pub test_integ_all: BTreeSet<(String, String)>,
    pub test_integ_exact: BTreeMap<(String, String), BTreeSet<String>>,
    pub doc_crates: BTreeSet<String>,
    pub ratchet: bool,
}

impl TargetPlan {
    pub fn parse(labels: &[String]) -> Self {
        let mut plan = Self::default();
        for raw in labels {
            let s = raw.trim();
            if s.is_empty() {
                continue;
            }
            if s == "full" {
                plan.full = true;
                return plan;
            }
            if s == "ratchet" {
                plan.ratchet = true;
                continue;
            }
            if let Some(rest) = s.strip_prefix("clippy:") {
                if let Some((pkg, tail)) = rest.split_once(':') {
                    if tail == "lib" {
                        plan.clippy_lib.insert(pkg.to_string());
                    } else if let Some(tname) = tail.strip_prefix("test:") {
                        plan.clippy_test.insert((pkg.to_string(), tname.to_string()));
                    } else {
                        plan.clippy_all.insert(pkg.to_string());
                    }
                } else {
                    plan.clippy_all.insert(rest.to_string());
                }
            } else if let Some(rest) = s.strip_prefix("doc:") {
                plan.doc_crates.insert(rest.to_string());
            } else if let Some(rest) = s.strip_prefix("test:") {
                plan.insert_test_label(rest);
            } else if let Some(pkg) = s.strip_prefix("pkg:") {
                plan.clippy_all.insert(pkg.to_string());
                plan.test_all.insert(pkg.to_string());
                plan.doc_crates.insert(pkg.to_string());
            } else {
                // Unknown target label fails closed to full workspace.
                plan.full = true;
                return plan;
            }
        }
        plan
    }

    fn insert_test_label(&mut self, rest: &str) {
        let Some((pkg, after_pkg)) = rest.split_once(':') else {
            self.full = true;
            return;
        };
        if after_pkg == "all" {
            self.test_all.insert(pkg.to_string());
            return;
        }
        if after_pkg == "lib" {
            self.test_lib_all.insert(pkg.to_string());
            return;
        }
        if let Some(exact) = after_pkg.strip_prefix("lib::") {
            self.test_lib_exact
                .entry(pkg.to_string())
                .or_default()
                .insert(exact.to_string());
            return;
        }
        if let Some((target, exact)) = after_pkg.split_once("::") {
            self.test_integ_exact
                .entry((pkg.to_string(), target.to_string()))
                .or_default()
                .insert(exact.to_string());
            return;
        }
        self.test_integ_all.insert((pkg.to_string(), after_pkg.to_string()));
    }

    pub fn is_empty(&self) -> bool {
        !self.full
            && !self.ratchet
            && self.clippy_all.is_empty()
            && self.clippy_lib.is_empty()
            && self.clippy_test.is_empty()
            && self.test_all.is_empty()
            && self.test_lib_all.is_empty()
            && self.test_lib_exact.is_empty()
            && self.test_integ_all.is_empty()
            && self.test_integ_exact.is_empty()
            && self.doc_crates.is_empty()
    }

    pub fn is_ratchet_only(&self) -> bool {
        self.ratchet
            && !self.full
            && !self.has_tests()
            && !self.has_clippy()
            && self.doc_crates.is_empty()
    }

    pub fn has_tests(&self) -> bool {
        self.full
            || !self.test_all.is_empty()
            || !self.test_lib_all.is_empty()
            || !self.test_lib_exact.is_empty()
            || !self.test_integ_all.is_empty()
            || !self.test_integ_exact.is_empty()
    }

    pub fn has_clippy(&self) -> bool {
        self.full
            || !self.clippy_all.is_empty()
            || !self.clippy_lib.is_empty()
            || !self.clippy_test.is_empty()
    }

    pub fn test_crates(&self) -> BTreeSet<String> {
        let mut crates = BTreeSet::new();
        crates.extend(self.test_all.iter().cloned());
        crates.extend(self.test_lib_all.iter().cloned());
        crates.extend(self.test_lib_exact.keys().cloned());
        crates.extend(self.test_integ_all.iter().map(|(c, _)| c.clone()));
        crates.extend(self.test_integ_exact.keys().map(|(c, _)| c.clone()));
        crates
    }
}

/// Reads `git-mq` gate override env vars (`MQ_VERIFY_MODE` / `MQ_VERIFY_TARGETS_FILE`).
/// Returns `Some(labels)` when invoked inside `git-mq` with `scope = "impact"`.
pub fn read_mq_verify_targets() -> Option<Vec<String>> {
    let mode = env::var("MQ_VERIFY_MODE").ok();
    let file = env::var("MQ_VERIFY_TARGETS_FILE").ok().filter(|s| !s.is_empty());
    if mode.is_none() && file.is_none() {
        return None;
    }
    if mode.as_deref() == Some("full") {
        return Some(vec!["full".into()]);
    }
    if let Some(path) = file {
        match fs::read_to_string(&path) {
            Ok(raw) => {
                let labels: Vec<String> = raw
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect();
                if labels.is_empty() {
                    return Some(vec!["full".into()]);
                }
                return Some(labels);
            }
            Err(_) => return Some(vec!["full".into()]),
        }
    }
    Some(vec!["full".into()])
}

#[derive(Debug, Default, Serialize)]
pub struct MqSummaryJson {
    pub passed_targets: Vec<String>,
    pub failed_targets: Vec<String>,
}

pub fn write_mq_summary_if_requested(summary: &MqSummaryJson) {
    let Ok(path) = env::var("MQ_SUMMARY_JSON") else {
        return;
    };
    if path.is_empty() {
        return;
    }
    if let Ok(json) = serde_json::to_string(summary) {
        let _ = fs::write(&path, json);
    }
}

#[derive(Deserialize, Default)]
struct CargoMsgProfile {
    #[serde(default)]
    test: bool,
}

#[derive(Deserialize)]
struct CargoDiagnostic {
    #[serde(default)]
    level: String,
    #[serde(default)]
    rendered: Option<String>,
}

#[derive(Deserialize)]
struct CargoMsg {
    reason: String,
    #[serde(default)]
    package_id: String,
    #[serde(default)]
    target: Option<CargoMsgTarget>,
    #[serde(default)]
    profile: CargoMsgProfile,
    #[serde(default)]
    executable: Option<PathBuf>,
    #[serde(default)]
    message: Option<CargoDiagnostic>,
}

#[derive(Deserialize)]
struct CargoMsgTarget {
    name: String,
    #[serde(default)]
    kind: Vec<String>,
    #[serde(default)]
    src_path: PathBuf,
}

#[derive(Debug, Clone)]
struct CompiledTestBin {
    crate_name: String,
    target_name: String,
    is_lib: bool,
    exe: PathBuf,
    manifest_dir: PathBuf,
    exact_filters: Vec<String>,
    labels: Vec<String>,
}

fn pkg_name_from_id(package_id: &str) -> String {
    // Cargo 1.77+ URL pkgid:
    //   `path+file:///.../examples#blood-examples@0.1.0` -> `blood-examples`
    //   `path+file:///.../crates/carnage#0.3.2`          -> `carnage` (dir name before `#`)
    // Legacy format:
    //   `carnage 0.3.2 (path+file://...)`                -> `carnage`
    if let Some((before_hash, after_hash)) = package_id.rsplit_once('#') {
        if let Some((name, _ver)) = after_hash.split_once('@') {
            return name.to_string();
        }
        let path_part = before_hash.split('?').next().unwrap_or(before_hash).trim_end_matches('/');
        if let Some(dir_name) = path_part.rsplit('/').next().filter(|s| !s.is_empty()) {
            return dir_name.to_string();
        }
        return after_hash.to_string();
    }
    package_id.split_whitespace().next().unwrap_or(package_id).to_string()
}

fn manifest_dir_from_src(src_path: &Path, fallback: &Path) -> PathBuf {
    let mut cur = src_path.parent();
    while let Some(dir) = cur {
        if dir.join("Cargo.toml").is_file() {
            return dir.to_path_buf();
        }
        cur = dir.parent();
    }
    fallback.to_path_buf()
}

fn build_no_run_invocations(plan: &TargetPlan, is_release: bool) -> Vec<Vec<String>> {
    let base = |extra: &[String]| {
        let mut args = vec!["test".to_string(), "--no-run".to_string(), "--message-format=json".to_string()];
        if is_release {
            args.push("--release".into());
        }
        args.extend(extra.iter().cloned());
        args
    };
    if plan.full || plan.compile_workspace_for_features {
        return vec![base(&["--workspace".into()])];
    }
    let mut crates: BTreeSet<&String> = BTreeSet::new();
    crates.extend(&plan.test_all);
    crates.extend(&plan.test_lib_all);
    crates.extend(plan.test_lib_exact.keys());
    crates.extend(plan.test_integ_all.iter().map(|(c, _)| c));
    crates.extend(plan.test_integ_exact.keys().map(|(c, _)| c));

    let mut invs = Vec::new();
    // Combine all whole-crate (`test:<pkg>:all`) packages into 1 Cargo invocation to preserve feature unification.
    if !plan.test_all.is_empty() {
        let mut extra = Vec::with_capacity(plan.test_all.len() * 2);
        for c in &plan.test_all {
            extra.push("-p".into());
            extra.push(c.clone());
        }
        invs.push(base(&extra));
    }
    for c in crates {
        if plan.test_all.contains(c) {
            continue;
        }
        let mut extra = vec!["-p".into(), c.clone()];
        if plan.test_lib_all.contains(c) || plan.test_lib_exact.contains_key(c) {
            extra.push("--lib".into());
        }
        let mut integs = BTreeSet::new();
        for (pkg, t) in &plan.test_integ_all {
            if pkg == c {
                integs.insert(t.clone());
            }
        }
        for (pkg, t) in plan.test_integ_exact.keys() {
            if pkg == c {
                integs.insert(t.clone());
            }
        }
        for t in integs {
            extra.push("--test".into());
            extra.push(t);
        }
        invs.push(base(&extra));
    }
    invs
}

fn filters_and_labels_for_artifact(
    plan: &TargetPlan,
    crate_name: &str,
    target_name: &str,
    is_lib: bool,
    is_integ: bool,
) -> Option<(Vec<String>, Vec<String>)> {
    if plan.full || plan.test_all.contains(crate_name) {
        let lbl = if is_lib {
            format!("test:{crate_name}:lib")
        } else if is_integ {
            format!("test:{crate_name}:{target_name}")
        } else {
            format!("test:{crate_name}:bin:{target_name}")
        };
        return Some((Vec::new(), vec![lbl]));
    }
    if is_lib {
        if plan.test_lib_all.contains(crate_name) {
            return Some((Vec::new(), vec![format!("test:{crate_name}:lib")]));
        }
        if let Some(fns) = plan.test_lib_exact.get(crate_name) {
            let filters: Vec<String> = fns.iter().cloned().collect();
            let labels: Vec<String> = filters.iter().map(|f| format!("test:{crate_name}:lib::{f}")).collect();
            return Some((filters, labels));
        }
        return None;
    }
    if is_integ {
        let key = (crate_name.to_string(), target_name.to_string());
        if plan.test_integ_all.contains(&key) {
            return Some((Vec::new(), vec![format!("test:{crate_name}:{target_name}")]));
        }
        if let Some(fns) = plan.test_integ_exact.get(&key) {
            let filters: Vec<String> = fns.iter().cloned().collect();
            let labels: Vec<String> = filters
                .iter()
                .map(|f| format!("test:{crate_name}:{target_name}::{f}"))
                .collect();
            return Some((filters, labels));
        }
    }
    None
}

type CrateBinMap = BTreeMap<String, Vec<(String, PathBuf)>>;

struct TestBinOutcome {
    title: String,
    ok: bool,
    code: i32,
    log: String,
    passed: Vec<String>,
    failed: Vec<String>,
}

struct ClippyOutcome {
    stage: CiStageResult,
    passed: Vec<String>,
    failed: Vec<String>,
    logs: String,
}

struct CompileState {
    compiled: Vec<CompiledTestBin>,
    seen_exes: BTreeSet<PathBuf>,
    crate_bins: CrateBinMap,
    stderr_log: String,
}

fn compile_one_invocation(
    cfg: &OverlapRunConfig<'_>,
    args: &[String],
    state: &mut CompileState,
) -> Result<(), i32> {
    let mut cmd = Command::new("cargo");
    cmd.args(args).current_dir(cfg.root);
    if !cfg.rustflags.is_empty() {
        cmd.env("RUSTFLAGS", cfg.rustflags);
    }
    if let Some((rustc_shim, link_shim, cap_dir, target_prefix)) = cfg.cgr1_capture {
        cmd.env("RUSTC_WORKSPACE_WRAPPER", rustc_shim)
            .env("CARNAGE_LINK_SHIM", link_shim)
            .env("CARNAGE_LINK_CAPTURE_DIR", cap_dir)
            .env("CARNAGE_LINK_TARGET_PREFIX", target_prefix);
    }
    if cfg.disable_incr {
        cmd.env("CARGO_INCREMENTAL", "0");
    }
    cmd.stdout(Stdio::piped());
    if cfg.silent {
        cmd.stderr(Stdio::null());
    } else if cfg.gha {
        cmd.stderr(Stdio::piped());
    } else {
        cmd.stderr(Stdio::inherit());
    }
    match cmd.output() {
        Ok(out) => {
            if let Some(buf) = cfg.cgr1_json_out
                && let Ok(mut g) = buf.lock()
            {
                g.extend_from_slice(&out.stdout);
                g.push(b'\n');
            }
            if cfg.gha && !cfg.silent {
                state.stderr_log.push_str(&String::from_utf8_lossy(&out.stderr));
            }
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let Ok(msg) = serde_json::from_str::<CargoMsg>(line) else {
                    continue;
                };
                if msg.reason == "compiler-message" {
                    if let Some(diag) = msg.message
                        && matches!(diag.level.as_str(), "error" | "error: internal compiler error")
                        && let Some(rendered) = diag.rendered
                    {
                        state.stderr_log.push_str(&rendered);
                        if !rendered.ends_with('\n') {
                            state.stderr_log.push('\n');
                        }
                    }
                    continue;
                }
                if msg.reason != "compiler-artifact" {
                    continue;
                }
                let (Some(exe), Some(target)) = (msg.executable, msg.target) else {
                    continue;
                };
                let cname = pkg_name_from_id(&msg.package_id);
                if !msg.profile.test {
                    if target.kind.iter().any(|k| k == "bin") {
                        state.crate_bins.entry(cname).or_default().push((target.name, exe));
                    }
                    continue;
                }
                let is_lib = target.kind.iter().any(|k| k == "lib" || k == "rlib");
                let is_integ = target.kind.iter().any(|k| k == "test");
                if let Some((filters, labels)) =
                    filters_and_labels_for_artifact(cfg.plan, &cname, &target.name, is_lib, is_integ)
                    && state.seen_exes.insert(exe.clone())
                {
                    let manifest_dir = manifest_dir_from_src(&target.src_path, cfg.root);
                    state.compiled.push(CompiledTestBin {
                        crate_name: cname,
                        target_name: target.name,
                        is_lib,
                        exe,
                        manifest_dir,
                        exact_filters: filters,
                        labels,
                    });
                }
            }
            if out.status.success() { Ok(()) } else { Err(out.status.code().unwrap_or(1)) }
        }
        Err(e) => {
            if !cfg.silent {
                eprintln!("✗ cargo test --no-run spawn failed: {e}");
            }
            Err(1)
        }
    }
}

fn compile_test_binaries(
    cfg: &OverlapRunConfig<'_>,
) -> (CiStageResult, Vec<CompiledTestBin>, CrateBinMap) {
    let t0 = Instant::now();
    let invs = build_no_run_invocations(cfg.plan, cfg.is_release);
    let mut state = CompileState {
        compiled: Vec::new(),
        seen_exes: BTreeSet::new(),
        crate_bins: BTreeMap::new(),
        stderr_log: String::new(),
    };
    let mut ok = true;
    let mut exit_code = 0;

    for args in &invs {
        if let Err(code) = compile_one_invocation(cfg, args, &mut state) {
            ok = false;
            exit_code = code;
            break;
        }
    }
    if cfg.gha && !cfg.silent && !state.stderr_log.trim().is_empty() {
        println!("::group::Compile test binaries (--no-run)");
        print!("{}", state.stderr_log);
        println!("::endgroup::");
    }
    // Fail-closed invariant: if tests were planned and cargo succeeded, at least one test binary must match.
    if ok && cfg.plan.has_tests() && state.compiled.is_empty() {
        ok = false;
        exit_code = 1;
        if !cfg.silent {
            eprintln!("✗ Compile test binaries matched 0 executables for planned test targets; failing closed");
        }
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    if !cfg.silent {
        let mark = status_mark(ok, cfg.gha);
        if ok {
            println!("{mark} Compile test binaries ({} target(s), {:.2}s)", state.compiled.len(), elapsed_ms / 1000.0);
        } else {
            if cfg.gha {
                println!("::error title=Compile test binaries failed::Exit {exit_code}");
            }
            eprintln!("{mark} Compile test binaries failed (exit {exit_code}, {:.2}s)", elapsed_ms / 1000.0);
        }
    }
    let stage = CiStageResult {
        label: "Compile tests (--no-run)".into(),
        ok,
        exit_code,
        elapsed_ms,
    };
    (stage, state.compiled, state.crate_bins)
}

fn build_clippy_invocations(plan: &TargetPlan, is_release: bool) -> Vec<(Vec<String>, Vec<String>)> {
    let make = |extra: &[String]| {
        let mut args = vec!["clippy".to_string()];
        if is_release {
            args.push("--release".into());
        }
        args.extend(extra.iter().cloned());
        args.extend(["--".into(), "-D".into(), "warnings".into()]);
        args
    };
    if plan.full || plan.compile_workspace_for_features {
        return vec![(vec!["full".into()], make(&["--workspace".into(), "--all-targets".into()]))];
    }
    let mut invs: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    // Combine all whole-crate (`clippy:<pkg>`) packages into 1 Cargo invocation.
    if !plan.clippy_all.is_empty() {
        let labels: Vec<String> = plan.clippy_all.iter().map(|pkg| format!("clippy:{pkg}")).collect();
        let mut extra = Vec::with_capacity(plan.clippy_all.len() * 2 + 1);
        for pkg in &plan.clippy_all {
            extra.push("-p".into());
            extra.push(pkg.clone());
        }
        extra.push("--all-targets".into());
        invs.push((labels, make(&extra)));
    }
    invs.extend(
        plan.clippy_lib
            .iter()
            .filter(|pkg| !plan.clippy_all.contains(*pkg))
            .map(|pkg| {
                (
                    vec![format!("clippy:{pkg}:lib")],
                    make(&["-p".into(), pkg.clone(), "--lib".into(), "--tests".into()]),
                )
            }),
    );
    invs.extend(
        plan.clippy_test
            .iter()
            .filter(|(pkg, _)| !plan.clippy_all.contains(pkg))
            .map(|(pkg, t)| {
                (
                    vec![format!("clippy:{pkg}:test:{t}")],
                    make(&["-p".into(), pkg.clone(), "--test".into(), t.clone()]),
                )
            }),
    );
    invs
}

fn parse_failed_test_labels(bin: &CompiledTestBin, combined: &str) -> Vec<String> {
    let failed: Vec<String> = combined
        .lines()
        .filter_map(|line| line.strip_prefix("test ")?.strip_suffix(" ... FAILED"))
        .map(|tname| {
            if bin.is_lib {
                format!("test:{}:lib::{tname}", bin.crate_name)
            } else {
                format!("test:{}:{}::{tname}", bin.crate_name, bin.target_name)
            }
        })
        .collect();
    if failed.is_empty() { bin.labels.clone() } else { failed }
}

fn parse_libtest_list_names(stdout: &str) -> BTreeSet<String> {
    stdout
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            trimmed
                .strip_suffix(": test")
                .or_else(|| trimmed.strip_suffix(": benchmark"))
                .map(str::to_string)
        })
        .collect()
}

fn parse_libtest_summary_executed(combined: &str) -> Option<usize> {
    let mut total = 0usize;
    let mut found = false;
    for line in combined.lines() {
        let Some(rest) = line.trim().strip_prefix("test result:") else {
            continue;
        };
        let mut line_total = 0usize;
        let mut matched_field = false;
        for part in rest.split(';') {
            let toks: Vec<&str> = part.split_whitespace().collect();
            if toks.len() >= 2 {
                let kind = toks[toks.len() - 1];
                if matches!(kind, "passed" | "failed" | "ignored")
                    && let Ok(n) = toks[toks.len() - 2].parse::<usize>()
                {
                    line_total += n;
                    matched_field = true;
                }
            }
        }
        if matched_field {
            total += line_total;
            found = true;
        }
    }
    found.then_some(total)
}

fn build_test_bin_cmd(bin: &CompiledTestBin, crate_bins: &CrateBinMap) -> Command {
    let mut cmd = Command::new(&bin.exe);
    cmd.current_dir(&bin.manifest_dir)
        .env("CARGO_MANIFEST_DIR", &bin.manifest_dir)
        .env("CARGO_PKG_NAME", &bin.crate_name);
    if let Some(exes) = crate_bins.get(&bin.crate_name) {
        let envs: Vec<(String, &PathBuf)> = exes
            .iter()
            .map(|(bname, path)| (format!("CARGO_BIN_EXE_{bname}"), path))
            .collect();
        cmd.envs(envs);
    }
    cmd
}

fn run_unfiltered_test_bin(
    bin: &CompiledTestBin,
    crate_bins: &CrateBinMap,
    prefix_note: &str,
) -> (bool, i32, String, Vec<String>, Vec<String>) {
    let mut cmd = build_test_bin_cmd(bin, crate_bins);
    match cmd.output() {
        Ok(out) => {
            let mut combined = String::from(prefix_note);
            combined.push_str(&String::from_utf8_lossy(&out.stdout));
            let err = String::from_utf8_lossy(&out.stderr);
            if !err.is_empty() {
                combined.push_str(&err);
            }
            if out.status.success() {
                (true, 0, combined, bin.labels.clone(), Vec::new())
            } else {
                let failed = parse_failed_test_labels(bin, &combined);
                (false, out.status.code().unwrap_or(1), combined, Vec::new(), failed)
            }
        }
        Err(e) => (
            false,
            1,
            format!("{prefix_note}spawn {} failed: {e}\n", bin.exe.display()),
            Vec::new(),
            bin.labels.clone(),
        ),
    }
}

fn run_one_test_bin(
    bin: &CompiledTestBin,
    crate_bins: &CrateBinMap,
) -> (bool, i32, String, Vec<String>, Vec<String>) {
    if bin.exact_filters.is_empty() {
        return run_unfiltered_test_bin(bin, crate_bins, "");
    }

    // Fail-closed pre-check: verify every requested `--exact` filter exists in the binary's
    // actual `--list --format terse` inventory so drifted filter names can never false-green.
    let list_out = build_test_bin_cmd(bin, crate_bins)
        .args(["--list", "--format", "terse"])
        .output();
    match list_out {
        Ok(out) if out.status.success() => {
            let listed = parse_libtest_list_names(&String::from_utf8_lossy(&out.stdout));
            let missing: Vec<&str> = bin
                .exact_filters
                .iter()
                .filter(|f| !listed.contains(f.as_str()))
                .map(String::as_str)
                .collect();
            if !missing.is_empty() {
                let note = format!(
                    "⚠ exact filter(s) [{}] missing from `--list`; failing closed to full binary\n",
                    missing.join(", ")
                );
                return run_unfiltered_test_bin(bin, crate_bins, &note);
            }
        }
        _ => {
            return run_unfiltered_test_bin(
                bin,
                crate_bins,
                "⚠ `--list --format terse` failed; failing closed to full binary\n",
            );
        }
    }

    let mut cmd = build_test_bin_cmd(bin, crate_bins);
    cmd.arg("--exact").args(&bin.exact_filters);
    match cmd.output() {
        Ok(out) => {
            let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
            let err = String::from_utf8_lossy(&out.stderr);
            if !err.is_empty() {
                combined.push_str(&err);
            }
            if out.status.success() {
                let executed = parse_libtest_summary_executed(&combined).unwrap_or(0);
                if executed < bin.exact_filters.len() {
                    let note = format!(
                        "⚠ exact filters executed {executed}/{} tests; failing closed to full binary\n",
                        bin.exact_filters.len()
                    );
                    return run_unfiltered_test_bin(bin, crate_bins, &note);
                }
                (true, 0, combined, bin.labels.clone(), Vec::new())
            } else {
                let failed = parse_failed_test_labels(bin, &combined);
                (false, out.status.code().unwrap_or(1), combined, Vec::new(), failed)
            }
        }
        Err(e) => (
            false,
            1,
            format!("spawn {} failed: {e}\n", bin.exe.display()),
            Vec::new(),
            bin.labels.clone(),
        ),
    }
}

pub struct OverlapRunConfig<'a> {
    pub root: &'a Path,
    pub plan: &'a TargetPlan,
    pub is_release: bool,
    pub rustflags: &'a str,
    pub disable_incr: bool,
    pub skip_clippy: bool,
    pub run_ratchet_bin: Option<&'a str>,
    pub silent: bool,
    pub gha: bool,
    pub cgr1_capture: Option<(&'a Path, &'a Path, &'a Path, &'a str)>,
    pub cgr1_json_out: Option<&'a Mutex<Vec<u8>>>,
}

fn run_one_clippy(
    root: &Path,
    lbl: &str,
    args: &[String],
    rustflags: &str,
    disable_incr: bool,
    logs: &mut String,
) -> Result<(), i32> {
    let mut cmd = Command::new("cargo");
    cmd.args(args).current_dir(root);
    if !rustflags.is_empty() {
        cmd.env("RUSTFLAGS", rustflags);
    }
    if disable_incr {
        cmd.env("CARGO_INCREMENTAL", "0");
    }
    match cmd.output() {
        Ok(out) => {
            logs.push_str(&String::from_utf8_lossy(&out.stdout));
            logs.push_str(&String::from_utf8_lossy(&out.stderr));
            if out.status.success() { Ok(()) } else { Err(out.status.code().unwrap_or(1)) }
        }
        Err(e) => {
            logs.push_str(&format!("clippy ({lbl}) spawn error: {e}\n"));
            Err(1)
        }
    }
}

fn run_clippy_batch(
    root: &Path,
    invs: &[(Vec<String>, Vec<String>)],
    rustflags: &str,
    disable_incr: bool,
) -> ClippyOutcome {
    let t0 = Instant::now();
    let (mut ok, mut code) = (true, 0);
    let (mut passed, mut failed) = (Vec::new(), Vec::new());
    let mut logs = String::new();
    for (lbls, args) in invs {
        let first_lbl = lbls.first().map_or("clippy", String::as_str);
        match run_one_clippy(root, first_lbl, args, rustflags, disable_incr, &mut logs) {
            Ok(()) => passed.extend(lbls.iter().cloned()),
            Err(c) => {
                ok = false;
                code = c;
                failed.extend(lbls.iter().cloned());
            }
        }
    }
    let stage = CiStageResult {
        label: "Clippy (-D warnings)".into(),
        ok,
        exit_code: code,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    };
    ClippyOutcome { stage, passed, failed, logs }
}

fn run_ratchet_check(root: &Path, bin_str: &str) -> (CiStageResult, String) {
    let t0 = Instant::now();
    let out = Command::new(bin_str)
        .args(["ratchet", "-w", ".", "--check"])
        .current_dir(root)
        .output();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    match out {
        Ok(o) => {
            let mut log = String::from_utf8_lossy(&o.stdout).into_owned();
            log.push_str(&String::from_utf8_lossy(&o.stderr));
            let ok = o.status.success();
            let code = o.status.code().unwrap_or(1);
            (
                CiStageResult { label: "Carnage ratchet (--check)".into(), ok, exit_code: code, elapsed_ms },
                log,
            )
        }
        Err(e) => (
            CiStageResult { label: "Carnage ratchet (--check)".into(), ok: false, exit_code: 1, elapsed_ms },
            format!("ratchet spawn failed: {e}\n"),
        ),
    }
}

fn status_mark(ok: bool, color: bool) -> &'static str {
    match (ok, color) {
        (true, true) => "\x1b[1;32m✓\x1b[0m",
        (true, false) => "✓",
        (false, true) => "\x1b[1;31m✗\x1b[0m",
        (false, false) => "✗",
    }
}

fn parse_passed_count(log: &str) -> usize {
    log.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("test result: ")?;
            let after_status = rest.split_once(". ")?.1;
            after_status.split_whitespace().next()?.parse::<usize>().ok()
        })
        .sum()
}

fn run_doctests(cfg: &OverlapRunConfig<'_>, summary: &mut MqSummaryJson) -> CiStageResult {
    let t0 = Instant::now();
    let mut args = vec!["test".to_string()];
    if cfg.is_release {
        args.push("--release".into());
    }
    if cfg.plan.full || cfg.plan.compile_workspace_for_features {
        args.push("--workspace".into());
    } else {
        for c in &cfg.plan.doc_crates {
            args.push("-p".into());
            args.push(c.clone());
        }
    }
    args.push("--doc".into());
    let mut cmd = Command::new("cargo");
    cmd.args(&args).current_dir(cfg.root);
    if !cfg.rustflags.is_empty() {
        cmd.env("RUSTFLAGS", cfg.rustflags);
    }
    if cfg.disable_incr {
        cmd.env("CARGO_INCREMENTAL", "0");
    }
    let (ok, code, captured) = if cfg.silent {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        let st = cmd.status();
        (st.as_ref().is_ok_and(|s| s.success()), st.ok().and_then(|s| s.code()).unwrap_or(1), String::new())
    } else if cfg.gha {
        match cmd.output() {
            Ok(out) => {
                let mut buf = String::from_utf8_lossy(&out.stderr).into_owned();
                buf.push_str(&String::from_utf8_lossy(&out.stdout));
                (out.status.success(), out.status.code().unwrap_or(1), buf)
            }
            Err(e) => (false, 1, format!("doctests spawn failed: {e}\n")),
        }
    } else {
        let st = cmd.status();
        (st.as_ref().is_ok_and(|s| s.success()), st.ok().and_then(|s| s.code()).unwrap_or(1), String::new())
    };
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let dest = if ok { &mut summary.passed_targets } else { &mut summary.failed_targets };
    if cfg.plan.full {
        dest.push("full".into());
    } else {
        dest.extend(cfg.plan.doc_crates.iter().map(|c| format!("doc:{c}")));
    }
    if !cfg.silent {
        if cfg.gha && !captured.trim().is_empty() {
            println!("::group::Doctests (--doc)");
            print!("{captured}");
            println!("::endgroup::");
        }
        let mark = status_mark(ok, cfg.gha);
        if ok {
            println!("{mark} Doctests ({:.2}s)", elapsed_ms / 1000.0);
        } else {
            if cfg.gha {
                println!("::error title=Doctests failed::Exit {code}");
            }
            eprintln!("{mark} Doctests failed (exit {code}, {:.2}s)", elapsed_ms / 1000.0);
        }
    }
    CiStageResult { label: "Doctests (--doc)".into(), ok, exit_code: if ok { 0 } else { code }, elapsed_ms }
}

/// Runs compile (`--no-run`), then overlaps compiled test binaries + `cargo clippy` + `ratchet`
/// concurrently, followed by `--doc` tests. Returns `(stages, summary, all_ok)`.
pub fn execute_overlapped_plan(cfg: &OverlapRunConfig<'_>) -> (Vec<CiStageResult>, MqSummaryJson, bool) {
    let mut stages = Vec::new();
    let mut summary = MqSummaryJson::default();

    if cfg.plan.ratchet && cfg.run_ratchet_bin.is_none() {
        let st = CiStageResult {
            label: "Carnage ratchet (--check)".into(),
            ok: false,
            exit_code: 1,
            elapsed_ms: 0.0,
        };
        if !cfg.silent {
            if cfg.gha {
                println!("::error title=Carnage ratchet failed::ratchet target requested but ratchet is disabled or .carnage/ratchet.txt is missing");
            }
            eprintln!("{} Carnage ratchet (--check) failed (explicit ratchet target cannot be skipped)", status_mark(false, cfg.gha));
        }
        summary.failed_targets.push("ratchet".into());
        stages.push(st);
        return (stages, summary, false);
    }

    let (compiled_bins, crate_bins) = if cfg.plan.has_tests() {
        let (st, bins, cbins) = compile_test_binaries(cfg);
        let compile_ok = st.ok;
        stages.push(st);
        if !compile_ok {
            if cfg.plan.full {
                summary.failed_targets.push("full".into());
            } else {
                summary
                    .failed_targets
                    .extend(cfg.plan.test_all.iter().map(|p| format!("test:{p}:all")));
            }
            return (stages, summary, false);
        }
        (bins, cbins)
    } else {
        (Vec::new(), BTreeMap::new())
    };

    let clippy_invs = if !cfg.skip_clippy && cfg.plan.has_clippy() {
        build_clippy_invocations(cfg.plan, cfg.is_release)
    } else {
        Vec::new()
    };

    let test_results: Mutex<Vec<TestBinOutcome>> = Mutex::new(Vec::new());
    let next_idx = AtomicUsize::new(0);
    let mut clippy_stage: Option<ClippyOutcome> = None;
    let mut ratchet_stage = None;

    let tests_t0 = Instant::now();
    let mut tests_elapsed_ms = 0.0;
    std::thread::scope(|s| {
        let mut test_handles = Vec::new();
        for _ in 0..compiled_bins.len().min(4) {
            let (bins_ref, cbins_ref, idx_ref, out_ref) = (&compiled_bins, &crate_bins, &next_idx, &test_results);
            test_handles.push(s.spawn(move || loop {
                let i = idx_ref.fetch_add(1, Ordering::Relaxed);
                if i >= bins_ref.len() {
                    break;
                }
                let bin = &bins_ref[i];
                let (ok, code, log, passed, failed) = run_one_test_bin(bin, cbins_ref);
                let title = bin_display_title(bin);
                out_ref
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(TestBinOutcome { title, ok, code, log, passed, failed });
            }));
        }
        let ch = (!clippy_invs.is_empty()).then(|| {
            let invs_ref = &clippy_invs;
            s.spawn(move || run_clippy_batch(cfg.root, invs_ref, cfg.rustflags, cfg.disable_incr))
        });
        let rh = cfg.run_ratchet_bin.map(|b| s.spawn(move || run_ratchet_check(cfg.root, b)));
        for h in test_handles {
            let _ = h.join();
        }
        tests_elapsed_ms = tests_t0.elapsed().as_secs_f64() * 1000.0;
        if let Some(h) = ch {
            clippy_stage = h.join().ok();
        }
        if let Some(h) = rh {
            ratchet_stage = h.join().ok();
        }
    });

    let mut all_ok = finish_parallel_stages(
        cfg,
        test_results.into_inner().unwrap_or_else(|e| e.into_inner()),
        tests_elapsed_ms,
        clippy_stage,
        ratchet_stage,
        &mut stages,
        &mut summary,
    );

    if all_ok && (cfg.plan.full || !cfg.plan.doc_crates.is_empty()) {
        let doc_st = run_doctests(cfg, &mut summary);
        all_ok &= doc_st.ok;
        stages.push(doc_st);
    }

    summary.passed_targets.sort();
    summary.passed_targets.dedup();
    summary.failed_targets.sort();
    summary.failed_targets.dedup();
    (stages, summary, all_ok)
}

fn bin_display_title(bin: &CompiledTestBin) -> String {
    if bin.is_lib {
        format!("{} (--lib)", bin.crate_name)
    } else {
        format!("{} ({})", bin.crate_name, bin.target_name)
    }
}

fn finish_parallel_stages(
    cfg: &OverlapRunConfig<'_>,
    mut results: Vec<TestBinOutcome>,
    tests_elapsed_ms: f64,
    clippy_stage: Option<ClippyOutcome>,
    ratchet_stage: Option<(CiStageResult, String)>,
    stages: &mut Vec<CiStageResult>,
    summary: &mut MqSummaryJson,
) -> bool {
    let mut all_ok = true;
    results.sort_by(|a, b| a.title.cmp(&b.title));
    if !results.is_empty() {
        let (mut tests_ok, mut first_fail_code, mut passed_count) = (true, 0, 0usize);
        if cfg.gha {
            println!("::group::Run test binaries (parallel)");
        }
        for r in results {
            passed_count += parse_passed_count(&r.log);
            summary.passed_targets.extend(r.passed);
            summary.failed_targets.extend(r.failed);
            if !r.ok {
                tests_ok = false;
                if first_fail_code == 0 {
                    first_fail_code = r.code;
                }
            }
            if !cfg.silent {
                if !r.ok || !cfg.gha {
                    println!("--- {} ---\n{}", r.title, r.log);
                } else if let Some(line) = r.log.lines().rfind(|l| l.starts_with("test result:")) {
                    println!("  {}: {line}", r.title);
                }
            }
        }
        if cfg.gha {
            println!("::endgroup::");
        }
        if !cfg.silent {
            let mark = status_mark(tests_ok, cfg.gha);
            if tests_ok {
                println!("{mark} Run test binaries ({passed_count} passed, {:.2}s)", tests_elapsed_ms / 1000.0);
            } else {
                if cfg.gha {
                    println!("::error title=Test binaries failed::Exit {first_fail_code}");
                }
                eprintln!("{mark} Run test binaries failed (exit {first_fail_code}, {:.2}s)", tests_elapsed_ms / 1000.0);
            }
        }
        all_ok &= tests_ok;
        stages.push(CiStageResult {
            label: "Run tests (parallel)".into(),
            ok: tests_ok,
            exit_code: first_fail_code,
            elapsed_ms: tests_elapsed_ms,
        });
    }
    if let Some(co) = clippy_stage {
        summary.passed_targets.extend(co.passed);
        summary.failed_targets.extend(co.failed);
        emit_captured_stage(&co.stage, &co.logs, cfg.silent, cfg.gha);
        all_ok &= co.stage.ok;
        stages.push(co.stage);
    }
    if let Some((st, log)) = ratchet_stage {
        if cfg.plan.ratchet {
            if st.ok {
                summary.passed_targets.push("ratchet".into());
            } else {
                summary.failed_targets.push("ratchet".into());
            }
        }
        emit_captured_stage(&st, &log, cfg.silent, cfg.gha);
        all_ok &= st.ok;
        stages.push(st);
    }
    all_ok
}

fn emit_captured_stage(st: &CiStageResult, logs: &str, silent: bool, gha: bool) {
    if silent {
        return;
    }
    if !st.ok || !logs.trim().is_empty() {
        if gha {
            println!("::group::{}", st.label);
        }
        print!("{logs}");
        if gha {
            println!("::endgroup::");
        }
    }
    let mark = status_mark(st.ok, gha);
    if st.ok {
        println!("{mark} {} ({:.2}s)", st.label, st.elapsed_ms / 1000.0);
    } else {
        if gha {
            println!("::error title={} failed::Exit {}", st.label, st.exit_code);
        }
        eprintln!("{mark} {} failed (exit {}, {:.2}s)", st.label, st.exit_code, st.elapsed_ms / 1000.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_canonical_target_labels() {
        let labels = vec![
            "clippy:carnage:lib".into(),
            "clippy:carnage:test:ci_e2e".into(),
            "test:carnage:lib::seed::roundtrip".into(),
            "test:carnage:ci_e2e::docs_only".into(),
            "doc:carnage".into(),
        ];
        let p = TargetPlan::parse(&labels);
        assert!(!p.full);
        assert!(p.clippy_lib.contains("carnage"));
        assert!(p.clippy_test.contains(&("carnage".into(), "ci_e2e".into())));
        assert!(p.test_lib_exact.get("carnage").unwrap().contains("seed::roundtrip"));
        assert!(
            p.test_integ_exact
                .get(&("carnage".into(), "ci_e2e".into()))
                .unwrap()
                .contains("docs_only")
        );
        assert!(p.doc_crates.contains("carnage"));
    }

    #[test]
    fn unknown_label_fails_closed_to_full() {
        let p = TargetPlan::parse(&["weird:target".into()]);
        assert!(p.full);
    }

    #[test]
    fn parses_all_cargo_package_id_formats() {
        assert_eq!(
            pkg_name_from_id("path+file:///tmp/ws/crates/carnage#0.3.2"),
            "carnage"
        );
        assert_eq!(
            pkg_name_from_id("path+file:///tmp/ws/examples#blood-examples@0.1.0"),
            "blood-examples"
        );
        assert_eq!(
            pkg_name_from_id("carnage 0.3.2 (path+file:///tmp/ws/crates/carnage)"),
            "carnage"
        );
    }

    #[test]
    fn combines_multi_crate_test_all_and_clippy_all_into_single_cargo_call() {
        let labels = vec![
            "test:a:all".into(),
            "test:b:all".into(),
            "clippy:a".into(),
            "clippy:b".into(),
        ];
        let p = TargetPlan::parse(&labels);
        let test_invs = build_no_run_invocations(&p, false);
        assert_eq!(test_invs.len(), 1, "must combine test_all crates into 1 cargo call: {test_invs:?}");
        assert!(test_invs[0].windows(2).any(|w| w == ["-p", "a"]));
        assert!(test_invs[0].windows(2).any(|w| w == ["-p", "b"]));

        let clippy_invs = build_clippy_invocations(&p, false);
        assert_eq!(clippy_invs.len(), 1, "must combine clippy_all crates into 1 cargo call: {clippy_invs:?}");
        assert!(clippy_invs[0].1.windows(2).any(|w| w == ["-p", "a"]));
        assert!(clippy_invs[0].1.windows(2).any(|w| w == ["-p", "b"]));
    }

    #[test]
    fn clippy_lib_includes_tests_flag_to_match_test_feature_graph() {
        let p = TargetPlan::parse(&["clippy:blood-examples:lib".into()]);
        let invs = build_clippy_invocations(&p, false);
        assert_eq!(invs.len(), 1);
        assert!(invs[0].1.iter().any(|a| a == "--lib"), "args: {:?}", invs[0].1);
        assert!(invs[0].1.iter().any(|a| a == "--tests"), "args: {:?}", invs[0].1);
    }
}
