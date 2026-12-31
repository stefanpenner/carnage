use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;
use serde::{Deserialize, Serialize};

use crate::build_inputs::{EmittedDepInfo, diff_build_inputs, parse_dep_info};
use crate::gate::{GateDecision, evaluate_gate, fingerprint_source};
use crate::workspace::{
    CapturedRustc, CrateInfo, WorkspaceState, ensure_cache_dir,
    merge_emitted_dep_infos_into_build_inputs, read_file_stamp,
};

#[derive(Debug, Serialize, Deserialize)]
pub struct CheckReport {
    pub mode: String,
    pub elapsed_ms: f64,
    pub gate_ms: f64,
    pub rustc_ms: f64,
    pub edited_crates: Vec<String>,
    pub skipped_rdeps: Vec<String>,
    pub changed_fns: Vec<String>,
    pub fallback_reason: Option<String>,
    pub ok: bool,
    pub stderr: String,
}

fn shadow_rustc_arg_violation(args: &[String]) -> Option<String> {
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-C" || a == "--codegen" {
            if let Some(next) = args.get(i + 1) {
                let n = next.trim();
                if n == "panic=abort" {
                    return Some("shadow rustc received -C panic=abort".into());
                }
            }
            i += 2;
            continue;
        }
        if let Some(cg) = a.strip_prefix("-C").or_else(|| a.strip_prefix("--codegen="))
            && cg.trim() == "panic=abort"
        {
            return Some(format!("shadow rustc received {a}"));
        }
        if a == "-Z" {
            if let Some(next) = args.get(i + 1)
                && let Some(val) = next
                    .strip_prefix("codegen-backend=")
                    .or_else(|| next.strip_prefix("codegen_backend="))
                && val != "llvm"
            {
                return Some(format!("shadow rustc received non-LLVM backend -Z {next}"));
            }
            i += 2;
            continue;
        }
        if let Some(z) = a.strip_prefix("-Z")
            && let Some(val) = z
                .strip_prefix("codegen-backend=")
                .or_else(|| z.strip_prefix("codegen_backend="))
            && val != "llvm"
        {
            return Some(format!("shadow rustc received non-LLVM backend {a}"));
        }
        i += 1;
    }
    None
}

/// Transparent `RUSTC_WORKSPACE_WRAPPER` entrypoint used when `CARNAGE_CAPTURE_DIR` or
/// `CARNAGE_SHADOW_CFG_TEST` is set.
pub fn maybe_run_rustc_wrapper() -> Option<ExitCode> {
    if env::var_os("CARNAGE_SHADOW_CFG_TEST").is_some() {
        let args: Vec<String> = env::args().collect();
        if args.len() < 2 {
            return Some(ExitCode::from(2));
        }
        let real_rustc = &args[1];
        let rustc_args = &args[2..];
        let is_probe = rustc_args
            .iter()
            .any(|a| a == "-vV" || a.starts_with("--print"));
        let is_build_script =
            extract_flag_value(rustc_args, "--crate-name").as_deref() == Some("build_script_build");
        if !is_probe
            && let Some(expected_rustc) = env::var_os("CARNAGE_SHADOW_EXPECTED_RUSTC")
            && !expected_rustc.is_empty()
        {
            let actual_p = Path::new(real_rustc);
            let expected_p = Path::new(&expected_rustc);
            let paths_match = actual_p == expected_p
                || (fs::canonicalize(actual_p).ok().is_some()
                    && fs::canonicalize(actual_p).ok() == fs::canonicalize(expected_p).ok());
            if !paths_match {
                eprintln!(
                    "carnage shadow wrapper rejected mismatched rustc: expected {}, got {}",
                    expected_p.display(),
                    actual_p.display()
                );
                return Some(ExitCode::from(2));
            }
        }
        if !is_probe
            && !is_build_script
            && let Some(reason) = shadow_rustc_arg_violation(rustc_args)
        {
            eprintln!("carnage shadow wrapper rejected incompatible flag: {reason}");
            return Some(ExitCode::from(2));
        }
        let mut cmd = Command::new(real_rustc);
        cmd.args(rustc_args);
        if !is_probe && !is_build_script {
            cmd.args(["--cfg", "test"]);
            if let Some(shadow_cap_dir) = env::var_os("CARNAGE_SHADOW_CAPTURE_DIR")
                && let Some(crate_name) = extract_flag_value(rustc_args, "--crate-name")
                && crate_name != "__carnage_harness"
                && crate_name != "__carnage_patch"
                && is_library_crate_type(rustc_args)
            {
                let mut captured_env = BTreeMap::new();
                for (k, v) in env::vars() {
                    if is_captured_shadow_rustc_env_key(&k) {
                        captured_env.insert(k, v);
                    }
                }
                let mut cap_args = rustc_args.to_vec();
                cap_args.push("--cfg".to_string());
                cap_args.push("test".to_string());
                let cap = CapturedRustc {
                    rustc: real_rustc.clone(),
                    args: cap_args,
                    env: captured_env,
                    cwd: env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
                };
                let _ = fs::create_dir_all(&shadow_cap_dir);
                let cap_path = PathBuf::from(&shadow_cap_dir).join(format!("{crate_name}.json"));
                if let Ok(bytes) = serde_json::to_vec(&cap) {
                    let _ = fs::write(cap_path, bytes);
                }
            }
        }
        apply_cached_macos_sdkroot(&mut cmd);
        let status = match cmd.status() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("carnage shadow wrapper failed to spawn {real_rustc}: {e}");
                return Some(ExitCode::from(1));
            }
        };
        return Some(ExitCode::from(status.code().unwrap_or(1) as u8));
    }

    let capture_dir = env::var_os("CARNAGE_CAPTURE_DIR")?;
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        return Some(ExitCode::from(2));
    }
    let real_rustc = &args[1];
    let rustc_args = &args[2..];

    // Record real crate builds (skip probe calls like -vV, --print, or build_script_build)
    let is_probe = rustc_args
        .iter()
        .any(|a| a == "-vV" || a.starts_with("--print"));
    if !is_probe
        && let Some(crate_name) = extract_flag_value(rustc_args, "--crate-name") {
            let is_build_script = crate_name == "build_script_build";
            let is_test = rustc_args.iter().any(|a| a == "--test");
            if !is_build_script && !is_test {
                let mut captured_env = BTreeMap::new();
                for (k, v) in env::vars() {
                    if is_captured_rustc_env_key(&k) {
                        captured_env.insert(k, v);
                    }
                }
                let cap = CapturedRustc {
                    rustc: real_rustc.clone(),
                    args: rustc_args.to_vec(),
                    env: captured_env,
                    cwd: env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
                };
                let cap_stem = capture_file_stem(&crate_name, rustc_args);
                let cap_path = PathBuf::from(&capture_dir).join(format!("{cap_stem}.json"));
                let _ = fs::create_dir_all(&capture_dir);
                if let Ok(bytes) = serde_json::to_vec(&cap) {
                    let _ = fs::write(cap_path, bytes);
                }
            }
        }

    let mut cmd = Command::new(real_rustc);
    cmd.args(rustc_args).env_remove("CARNAGE_CAPTURE_DIR");
    apply_cached_macos_sdkroot(&mut cmd);
    let status = cmd.status();
    match status {
        Ok(s) => Some(ExitCode::from(s.code().unwrap_or(1) as u8)),
        Err(e) => {
            eprintln!("carnage rustc wrapper failed to exec {real_rustc}: {e}");
            Some(ExitCode::from(1))
        }
    }
}

fn is_secret_or_proxy_env_key(k: &str) -> bool {
    let upper = k.to_ascii_uppercase();
    upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("CREDENTIAL")
        || upper.contains("AUTH")
        || upper.contains("PROXY")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("API_KEY")
        || upper.starts_with("CARGO_HTTP_")
        || upper.starts_with("CARGO_REGISTRIES_")
        || upper.starts_with("CARGO_REGISTRY_")
}

fn is_captured_rustc_env_key(k: &str) -> bool {
    if is_secret_or_proxy_env_key(k) {
        return false;
    }
    k.starts_with("CARGO_PKG_")
        || k.starts_with("CARGO_FEATURE_")
        || k.starts_with("CARGO_CFG_")
        || k.starts_with("CARGO_BIN_EXE_")
        || matches!(
            k,
            "CARGO"
                | "CARGO_CRATE_NAME"
                | "CARGO_MANIFEST_DIR"
                | "CARGO_MANIFEST_PATH"
                | "CARGO_MANIFEST_LINKS"
                | "CARGO_PRIMARY_PACKAGE"
                | "CARGO_BIN_NAME"
                | "CARGO_TARGET_TMPDIR"
                | "CARGO_WORKSPACE_DIR"
                | "OUT_DIR"
                | "OPT_LEVEL"
                | "DEBUG"
                | "PROFILE"
                | "TARGET"
                | "HOST"
                | "NUM_JOBS"
                | "LINKS"
        )
}

pub(crate) fn is_captured_shadow_rustc_env_key(k: &str) -> bool {
    if is_secret_or_proxy_env_key(k) {
        return false;
    }
    is_captured_rustc_env_key(k)
        || matches!(
            k,
            "PATH"
                | "SDKROOT"
                | "MACOSX_DEPLOYMENT_TARGET"
                | "DEVELOPER_DIR"
                | "CC"
                | "CXX"
                | "AR"
                | "TMPDIR"
                | "HOME"
                | "CARGO_HOME"
                | "RUSTUP_HOME"
                | "RUSTUP_TOOLCHAIN"
                | "RUSTC_BOOTSTRAP"
                | "DYLD_LIBRARY_PATH"
                | "LD_LIBRARY_PATH"
                | "DYLD_FALLBACK_LIBRARY_PATH"
        )
}

fn is_library_crate_type(args: &[String]) -> bool {
    let mut saw_crate_type = false;
    let mut is_lib = false;
    let mut i = 0;
    while i < args.len() {
        let val = if args[i] == "--crate-type" {
            i += 1;
            args.get(i).map(String::as_str)
        } else {
            args[i].strip_prefix("--crate-type=")
        };
        if let Some(ct_list) = val {
            saw_crate_type = true;
            for ct in ct_list.split(',') {
                if matches!(
                    ct.trim(),
                    "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
                ) {
                    is_lib = true;
                }
            }
        }
        i += 1;
    }
    saw_crate_type && is_lib
}

/// Key captured rustc invocations so a binary target (`src/main.rs`) sharing the same
/// `--crate-name` as `src/lib.rs` never overwrites the library capture.
fn capture_file_stem(crate_name: &str, rustc_args: &[String]) -> String {
    if is_library_crate_type(rustc_args) {
        return crate_name.to_string();
    }
    let src_arg = rustc_args
        .iter()
        .find(|a| !a.starts_with('-') && a.ends_with(".rs"))
        .map(String::as_str)
        .unwrap_or("bin");
    let hash = blake3::hash(src_arg.as_bytes()).to_hex();
    format!("{crate_name}__bin_{}", &hash.as_str()[..8])
}

fn extract_flag_value(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
        i += 1;
    }
    None
}

/// Cache the macOS SDK path once per process via `xcrun --show-sdk-path` so spawned
/// `rustc`/`cargo` link invocations skip repeated ~18ms `xcrun` subprocess lookups.
pub fn cached_macos_sdkroot() -> Option<&'static str> {
    #[cfg(target_os = "macos")]
    {
        use std::sync::OnceLock;
        static SDKROOT: OnceLock<Option<String>> = OnceLock::new();
        SDKROOT
            .get_or_init(|| {
                let out = Command::new("xcrun")
                    .arg("--show-sdk-path")
                    .output()
                    .ok()?;
                if !out.status.success() {
                    return None;
                }
                let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if path.is_empty() { None } else { Some(path) }
            })
            .as_deref()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

fn apply_sdkroot_if_unset(cmd: &mut Command, existing: Option<&std::ffi::OsStr>, cached: Option<&str>) {
    if existing.is_none()
        && let Some(sdk) = cached
    {
        cmd.env("SDKROOT", sdk);
    }
}

/// Inject the cached macOS `SDKROOT` into `cmd` only when `SDKROOT` is not already set in the environment.
pub fn apply_cached_macos_sdkroot(cmd: &mut Command) {
    if cfg!(target_os = "macos") && env::var_os("SDKROOT").is_none() {
        apply_sdkroot_if_unset(cmd, None, cached_macos_sdkroot());
    }
}

/// Detect whether Cargo should be invoked with `--offline` (or `--locked` when explicitly configured).
/// Never forces `--locked` merely because `Cargo.lock` exists, so editing `Cargo.toml` works
/// identically to plain `cargo check` / `cargo test`.
pub fn cargo_lock_offline_flags(root: &Path) -> Vec<&'static str> {
    let mut flags = Vec::new();
    if let Ok(cfg) = fs::read_to_string(root.join(".cargo").join("config.toml")) {
        if cfg.contains("offline = true") || cfg.contains("vendored-sources") {
            flags.push("--offline");
        }
        if cfg.contains("locked = true") {
            flags.push("--locked");
        }
    }
    flags
}

/// Run `cargo check --workspace` with `RUSTC_WORKSPACE_WRAPPER=carnage` so exact rustc args are captured.
/// Uses an isolated `CARGO_TARGET_DIR` (`<cache_dir>/capture-target`) so wrapped `check` never thrashes
/// the user's main `target/` fingerprints used by `cargo test` / `cargo build`.
pub fn run_cargo_check_with_capture(root: &Path) -> Result<(bool, String), String> {
    run_cargo_check_with_capture_with_color(root, false)
}

pub fn run_cargo_check_with_capture_with_color(
    root: &Path,
    color: bool,
) -> Result<(bool, String), String> {
    run_cargo_check_with_capture_opts(root, None, color, None)
}

/// Apply the CLI client's environment to a fallback `cargo` `Command` so both build-affecting
/// variables (`RUSTFLAGS`, `RUSTUP_TOOLCHAIN`) and arbitrary `rerun-if-env-changed` variables
/// (`DYN_VAL`, etc.) match the caller's environment rather than the daemon's startup environment.
pub fn apply_build_env(cmd: &mut Command, env_map: &BTreeMap<String, String>) {
    cmd.env_clear();
    for (k, v) in env_map {
        cmd.env(k, v);
    }
}

pub fn run_cargo_check_with_capture_opts(
    root: &Path,
    package: Option<&str>,
    color: bool,
    client_env: Option<&BTreeMap<String, String>>,
) -> Result<(bool, String), String> {
    let cache = ensure_cache_dir(root)?;
    let cap_dir = WorkspaceState::capture_dir(root);
    fs::create_dir_all(&cap_dir).map_err(|e| format!("create capture dir: {e}"))?;
    let capture_target = cache.join("capture-target");
    let _ = crate::seed::try_seed_if_empty_with_env(root, &capture_target, "debug", client_env);
    let exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut cmd = Command::new("cargo");
    cmd.arg("check");
    if let Some(pkg) = package.filter(|p| !p.is_empty()) {
        cmd.args(["-p", pkg]);
    } else {
        let is_member_only = fs::read_to_string(root.join("Cargo.toml"))
            .is_ok_and(|s| s.contains("[package]") && !s.contains("[workspace]"));
        if !is_member_only {
            cmd.arg("--workspace");
        }
    }
    for flag in cargo_lock_offline_flags(root) {
        cmd.arg(flag);
    }
    if color {
        cmd.arg("--color=always");
    }
    cmd.current_dir(root);
    if let Some(env_map) = client_env {
        apply_build_env(&mut cmd, env_map);
    }
    apply_cached_macos_sdkroot(&mut cmd);
    let out = cmd
        .env("CARGO_TARGET_DIR", &capture_target)
        .env("RUSTC_WRAPPER", "")
        .env("CARGO_BUILD_RUSTC_WRAPPER", "")
        .env("RUSTC_WORKSPACE_WRAPPER", &exe)
        .env("CARNAGE_CAPTURE_DIR", &cap_dir)
        .output()
        .map_err(|e| format!("run cargo check: {e}"))?;
    if out.status.success() {
        let _ = crate::seed::try_populate_seed_from_target_with_env(
            root,
            &capture_target,
            "debug",
            client_env,
        );
    }
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// Run T1 body-only interface hash gate + isolated rustc metadata check (or full fallback).
pub fn run_check(workspace_dir: &Path) -> Result<CheckReport, String> {
    run_check_scoped_with_color(workspace_dir, None, false)
}

pub fn run_check_with_color(workspace_dir: &Path, color: bool) -> Result<CheckReport, String> {
    run_check_scoped_with_color(workspace_dir, None, color)
}

fn push_qualified_item(out: &mut Vec<String>, crate_name: &str, item: &str) {
    let mut s = String::with_capacity(crate_name.len() + 2 + item.len());
    s.push_str(crate_name);
    s.push_str("::");
    s.push_str(item);
    out.push(s);
}

fn push_reason_with_path(prefix: &str, path: &Path) -> String {
    let disp = path.to_string_lossy();
    let mut s = String::with_capacity(prefix.len() + disp.len());
    s.push_str(prefix);
    s.push_str(&disp);
    s
}

pub fn run_check_scoped_with_color(
    workspace_dir: &Path,
    package: Option<&str>,
    color: bool,
) -> Result<CheckReport, String> {
    let total_t0 = Instant::now();
    let root = fs::canonicalize(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf());

    let Some(mut state) = WorkspaceState::load_cached(&root) else {
        return cold_full_check(
            &root,
            package,
            "cold cache (no cached state.json)",
            total_t0,
            color,
        );
    };

    let gate_t0 = Instant::now();
    let curr_build_inputs = state.current_build_inputs();
    if let Some(reason) = diff_build_inputs(&state.build_inputs, &curr_build_inputs) {
        return cold_full_check(&root, package, &reason, total_t0, color);
    }

    let scope_closure: Option<std::collections::BTreeSet<String>> = if let Some(pkg) = package {
        if !state.crates.contains_key(pkg) {
            return cold_full_check(
                &root,
                package,
                &format!("unknown package in cached state: {pkg}"),
                total_t0,
                color,
            );
        }
        let mut closure = std::collections::BTreeSet::new();
        closure.insert(pkg.to_string());
        closure.extend(state.transitive_deps(pkg));
        Some(closure)
    } else {
        None
    };

    // Fail closed if any crate in scope has dynamic/missing `include!(...)` or unresolved `#[path]`.
    for (cname, cinfo) in &state.crates {
        if scope_closure
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(cname))
        {
            continue;
        }
        if cinfo.has_unresolved_refs {
            return cold_full_check(
                &root,
                package,
                "crate has dynamic include or unresolved #[path]",
                total_t0,
                color,
            );
        }
    }

    let mut edited_crates = Vec::new();
    let mut edited_files_by_crate: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    let mut changed_fns = Vec::new();
    let mut has_body_edits = false;
    let mut has_test_edits = false;
    let mut updated_fps = Vec::new();

    for (path, crate_name) in &state.file_to_crate {
        if scope_closure
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(crate_name))
        {
            continue;
        }
        let Some(new_stamp) = read_file_stamp(path) else {
            let msg = push_reason_with_path("file removed or unreadable: ", path);
            return cold_full_check(&root, package, &msg, total_t0, color);
        };
        if state.stamps.get(path) == Some(&new_stamp) {
            continue;
        }
        let is_shared_or_non_rs = path.extension().and_then(|s| s.to_str()) != Some("rs")
            || state
                .crates
                .get(crate_name)
                .is_some_and(|c| c.shared_target_files.contains(path));
        if is_shared_or_non_rs {
            let msg = push_reason_with_path("included or generator input file changed: ", path);
            return cold_full_check(&root, package, &msg, total_t0, color);
        }
        let Ok(src) = fs::read_to_string(path) else {
            let msg = push_reason_with_path("file unreadable: ", path);
            return cold_full_check(&root, package, &msg, total_t0, color);
        };
        let curr_fp = match fingerprint_source(&src) {
            Ok(fp) => fp,
            Err(_) => {
                let msg = push_reason_with_path("parse error in ", path);
                return cold_full_check(&root, package, &msg, total_t0, color);
            }
        };
        let Some(prev_fp) = state.fingerprints.get(path) else {
            return cold_full_check(
                &root,
                package,
                "new file missing fingerprint",
                total_t0,
                color,
            );
        };
        if !prev_fp.external_refs_hash.is_empty()
            && prev_fp.external_refs_hash != curr_fp.external_refs_hash
        {
            let msg = push_reason_with_path("external refs changed in ", path);
            return cold_full_check(&root, package, &msg, total_t0, color);
        }
        match evaluate_gate(prev_fp, &curr_fp) {
            GateDecision::NoChange => {
                updated_fps.push((path.clone(), curr_fp, new_stamp));
            }
            GateDecision::BodyOnly { changed_fns: fns } => {
                if state.has_build_rdeps(crate_name) {
                    return cold_full_check(
                        &root,
                        package,
                        "build-dependency crate edited",
                        total_t0,
                        color,
                    );
                }
                has_body_edits = true;
                if !edited_crates.contains(crate_name) {
                    edited_crates.push(crate_name.clone());
                }
                edited_files_by_crate
                    .entry(crate_name.clone())
                    .or_default()
                    .push(path.clone());
                for f in fns {
                    push_qualified_item(&mut changed_fns, crate_name, &f);
                }
                updated_fps.push((path.clone(), curr_fp, new_stamp));
            }
            GateDecision::TestOnly {
                changed_tests: tests,
            } => {
                has_test_edits = true;
                if !edited_crates.contains(crate_name) {
                    edited_crates.push(crate_name.clone());
                }
                edited_files_by_crate
                    .entry(crate_name.clone())
                    .or_default()
                    .push(path.clone());
                for t in tests {
                    push_qualified_item(&mut changed_fns, crate_name, &t);
                }
                updated_fps.push((path.clone(), curr_fp, new_stamp));
            }
            GateDecision::Fallback { reason } => {
                return cold_full_check(&root, package, &reason, total_t0, color);
            }
        }
    }
    let gate_ms = gate_t0.elapsed().as_secs_f64() * 1000.0;

    if edited_crates.is_empty() {
        for (p, fp, st) in updated_fps {
            state.fingerprints.insert(p.clone(), fp);
            state.stamps.insert(p, st);
        }
        return Ok(CheckReport {
            mode: "no-change".into(),
            elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            gate_ms,
            rustc_ms: 0.0,
            edited_crates,
            skipped_rdeps: Vec::new(),
            changed_fns,
            fallback_reason: None,
            ok: true,
            stderr: String::new(),
        });
    }

    let rustc_t0 = Instant::now();
    let scratch_dir = ensure_cache_dir(&state.root)?.join("scratch");
    fs::create_dir_all(&scratch_dir).map_err(|e| format!("create scratch dir: {e}"))?;

    let mut skipped_rdeps = Vec::new();
    let mut combined_stderr = String::new();
    let mut emitted_dep_infos = Vec::new();
    for cname in &edited_crates {
        let Some(cinfo) = state.crates.get(cname) else {
            return cold_full_check(&root, package, "unknown crate in state", total_t0, color);
        };
        for rdep in state.transitive_rdeps(cname) {
            if !edited_crates.contains(&rdep) && !skipped_rdeps.contains(&rdep) {
                skipped_rdeps.push(rdep);
            }
        }
        let edited_files = edited_files_by_crate
            .get(cname)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let direct = run_direct_rustc_check_with_dep_info(
            &state,
            cinfo,
            edited_files,
            &scratch_dir,
            color,
            None,
        )?;
        combined_stderr.push_str(&direct.stderr);
        if !direct.ok {
            return Ok(CheckReport {
                mode: if has_test_edits && !has_body_edits {
                    "test-only-error".into()
                } else {
                    "body-only-error".into()
                },
                elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                gate_ms,
                rustc_ms: rustc_t0.elapsed().as_secs_f64() * 1000.0,
                edited_crates,
                skipped_rdeps,
                changed_fns,
                fallback_reason: None,
                ok: false,
                stderr: combined_stderr,
            });
        }
        emitted_dep_infos.extend(direct.dep_infos);
    }
    let rustc_ms = rustc_t0.elapsed().as_secs_f64() * 1000.0;

    merge_emitted_dep_infos_into_build_inputs(
        &state.crates,
        &state.file_to_crate,
        &emitted_dep_infos,
        &mut state.build_inputs,
        None,
    );
    for (p, fp, st) in updated_fps {
        state.fingerprints.insert(p.clone(), fp);
        state.stamps.insert(p, st);
    }
    state.save()?;

    Ok(CheckReport {
        mode: if has_test_edits && !has_body_edits {
            "test-only".into()
        } else {
            "body-only".into()
        },
        elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
        gate_ms,
        rustc_ms,
        edited_crates,
        skipped_rdeps,
        changed_fns,
        fallback_reason: None,
        ok: true,
        stderr: combined_stderr,
    })
}

pub struct DirectCheckOutput {
    pub ok: bool,
    pub stderr: String,
    pub dep_infos: Vec<EmittedDepInfo>,
}

pub fn run_direct_rustc_check(
    state: &WorkspaceState,
    cinfo: &CrateInfo,
    scratch_dir: &Path,
) -> Result<(bool, String), String> {
    run_direct_rustc_check_with_color(state, cinfo, scratch_dir, false)
}

pub fn run_direct_rustc_check_with_color(
    state: &WorkspaceState,
    cinfo: &CrateInfo,
    scratch_dir: &Path,
    color: bool,
) -> Result<(bool, String), String> {
    let out =
        run_direct_rustc_check_with_dep_info(state, cinfo, &[], scratch_dir, color, None)?;
    Ok((out.ok, out.stderr))
}

fn read_emitted_dep_info(dep_path: &Path, cwd: &Path) -> EmittedDepInfo {
    let parsed = fs::read_to_string(dep_path)
        .map_err(|e| format!("missing or unreadable direct dep-info {}: {e}", dep_path.display()))
        .and_then(|txt| parse_dep_info(&txt));
    EmittedDepInfo {
        cwd: cwd.to_path_buf(),
        parsed,
    }
}

fn run_single_captured_rustc(
    cap: &CapturedRustc,
    lib_name: &str,
    idx: usize,
    scratch_dir: &Path,
    color: bool,
    client_env: Option<&BTreeMap<String, String>>,
) -> Result<DirectCheckOutput, String> {
    let mut cmd = Command::new(&cap.rustc);
    let mut i = 0;
    while i < cap.args.len() {
        let a = &cap.args[i];
        if a == "--out-dir" || a == "-o" || a == "--color" || a == "--emit" {
            i += 2;
            continue;
        }
        if a == "-C"
            && let Some(next) = cap.args.get(i + 1)
            && (next.starts_with("incremental=") || next.starts_with("extra-filename="))
        {
            i += 2;
            continue;
        }
        if a.starts_with("--emit=")
            || a.starts_with("--error-format=")
            || a.starts_with("--json=")
            || a.starts_with("--color=")
            || a.starts_with("-Cincremental=")
            || a.starts_with("-Cextra-filename=")
        {
            i += 1;
            continue;
        }
        cmd.arg(a);
        i += 1;
    }
    let incr_dir = scratch_dir.join("incr").join(format!("{lib_name}_{idx}"));
    let _ = fs::create_dir_all(&incr_dir);
    let rmeta_path = scratch_dir.join(format!("lib{lib_name}_{idx}.rmeta"));
    let dep_path = scratch_dir.join(format!("lib{lib_name}_{idx}.d"));
    let _ = fs::remove_file(&dep_path);
    cmd.arg(format!(
        "--emit=metadata={},dep-info={}",
        rmeta_path.display(),
        dep_path.display()
    ))
    .arg(if color {
        "--color=always"
    } else {
        "--color=never"
    })
    .arg("-C")
    .arg(format!("incremental={}", incr_dir.display()))
    .current_dir(&cap.cwd);
    if let Some(env_map) = client_env {
        apply_build_env(&mut cmd, env_map);
    }
    cmd.env_remove("CARNAGE_CAPTURE_DIR")
        .env_remove("CARGO_MAKEFLAGS");
    for (k, v) in &cap.env {
        if k != "CARGO_MAKEFLAGS" {
            cmd.env(k, v);
        }
    }
    if client_env.is_none_or(|m| !m.contains_key("SDKROOT")) {
        apply_cached_macos_sdkroot(&mut cmd);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("spawn captured rustc: {e}"))?;
    let ok = out.status.success();
    let dep_infos = if ok {
        vec![read_emitted_dep_info(&dep_path, &cap.cwd)]
    } else {
        Vec::new()
    };
    Ok(DirectCheckOutput {
        ok,
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        dep_infos,
    })
}

pub fn run_direct_rustc_check_with_color_for_files(
    state: &WorkspaceState,
    cinfo: &CrateInfo,
    edited_files: &[PathBuf],
    scratch_dir: &Path,
    color: bool,
) -> Result<(bool, String), String> {
    let out = run_direct_rustc_check_with_dep_info(
        state,
        cinfo,
        edited_files,
        scratch_dir,
        color,
        None,
    )?;
    Ok((out.ok, out.stderr))
}

pub fn run_direct_rustc_check_with_dep_info(
    state: &WorkspaceState,
    cinfo: &CrateInfo,
    edited_files: &[PathBuf],
    scratch_dir: &Path,
    color: bool,
    client_env: Option<&BTreeMap<String, String>>,
) -> Result<DirectCheckOutput, String> {
    let caps = state.captured_rustc_for_edited_files(cinfo, edited_files);
    if caps.len() == 1 {
        return run_single_captured_rustc(
            caps[0],
            &cinfo.lib_name,
            0,
            scratch_dir,
            color,
            client_env,
        );
    }
    if !caps.is_empty() {
        let results: Vec<Result<DirectCheckOutput, String>> = std::thread::scope(|s| {
            let handles: Vec<_> = caps
                .into_iter()
                .enumerate()
                .map(|(idx, cap)| {
                    let lib_name = cinfo.lib_name.as_str();
                    s.spawn(move || {
                        run_single_captured_rustc(
                            cap,
                            lib_name,
                            idx,
                            scratch_dir,
                            color,
                            client_env,
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err("captured rustc worker panicked".to_string()))
                })
                .collect()
        });
        let mut combined_stderr = String::new();
        let mut dep_infos = Vec::new();
        let mut all_ok = true;
        for res in results {
            let item = res?;
            combined_stderr.push_str(&item.stderr);
            if item.ok {
                dep_infos.extend(item.dep_infos);
            } else {
                all_ok = false;
            }
        }
        return Ok(DirectCheckOutput {
            ok: all_ok,
            stderr: combined_stderr,
            dep_infos,
        });
    }

    // Fallback simple invocation when no captured args exist
    let deps_dir = state.target_dir.join("debug").join("deps");
    let rmeta_path = scratch_dir.join(format!("lib{}.rmeta", cinfo.lib_name));
    let dep_path = scratch_dir.join(format!("lib{}.d", cinfo.lib_name));
    let _ = fs::remove_file(&dep_path);
    let mut cmd = Command::new("rustc");
    cmd.arg("--crate-name")
        .arg(&cinfo.lib_name)
        .arg("--edition")
        .arg(&cinfo.edition)
        .arg(&cinfo.src_root)
        .arg("--crate-type")
        .arg(if cinfo.is_bin_only { "bin" } else { "lib" })
        .arg(format!(
            "--emit=metadata={},dep-info={}",
            rmeta_path.display(),
            dep_path.display()
        ))
        .arg(if color {
            "--color=always"
        } else {
            "--color=never"
        });

    if deps_dir.exists() {
        cmd.arg("-L").arg(format!("dependency={}", deps_dir.display()));
    }

    let mut extern_arg = String::new();
    for dep_name in &cinfo.deps {
        if let Some(dep_info) = state.crates.get(dep_name)
            && let Some(artifact) = find_dep_artifact(&deps_dir, &dep_info.lib_name)
        {
            extern_arg.clear();
            let _ = std::fmt::Write::write_fmt(
                &mut extern_arg,
                format_args!("{}={}", dep_info.lib_name, artifact.display()),
            );
            cmd.arg("--extern").arg(&extern_arg);
        }
    }

    if let Some(env_map) = client_env {
        apply_build_env(&mut cmd, env_map);
    }
    if client_env.is_none_or(|m| !m.contains_key("SDKROOT")) {
        apply_cached_macos_sdkroot(&mut cmd);
    }
    let out = cmd
        .current_dir(&state.root)
        .output()
        .map_err(|e| format!("spawn rustc: {e}"))?;
    let ok = out.status.success();
    let dep_infos = if ok {
        vec![read_emitted_dep_info(&dep_path, &state.root)]
    } else {
        Vec::new()
    };
    Ok(DirectCheckOutput {
        ok,
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        dep_infos,
    })
}

fn find_dep_artifact(deps_dir: &Path, lib_name: &str) -> Option<PathBuf> {
    let prefix = format!("lib{lib_name}-");
    let entries = fs::read_dir(deps_dir).ok()?;
    let mut best: Option<PathBuf> = None;
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.starts_with(&prefix) && (fname.ends_with(".rmeta") || fname.ends_with(".rlib")) {
            if fname.ends_with(".rmeta") {
                return Some(p);
            }
            best = Some(p);
        }
    }
    best
}

fn cold_full_check(
    root: &Path,
    package: Option<&str>,
    reason: &str,
    total_t0: Instant,
    color: bool,
) -> Result<CheckReport, String> {
    let rustc_t0 = Instant::now();
    let (ok, stderr) = run_cargo_check_with_capture_opts(root, package, color, None)?;
    let rustc_ms = rustc_t0.elapsed().as_secs_f64() * 1000.0;

    // Only persist workspace-wide `state.json` after a full workspace check so a `-p <pkg>`
    // check never certifies unrelated dirty workspace files.
    if ok && package.is_none() {
        let state = WorkspaceState::discover(root)?;
        state.save()?;
    }

    Ok(CheckReport {
        mode: "fallback-full".into(),
        elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
        gate_ms: 0.0,
        rustc_ms,
        edited_crates: Vec::new(),
        skipped_rdeps: Vec::new(),
        changed_fns: Vec::new(),
        fallback_reason: Some(reason.to_string()),
        ok,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn captured_env_excludes_cargo_makeflags() {
        assert!(!is_captured_rustc_env_key("CARGO_MAKEFLAGS"));
        assert!(is_captured_rustc_env_key("CARGO_PKG_NAME"));
        assert!(is_captured_rustc_env_key("OUT_DIR"));
    }

    #[test]
    fn apply_sdkroot_injects_when_unset_and_preserves_when_set() {
        let mut cmd_unset = Command::new("rustc");
        apply_sdkroot_if_unset(&mut cmd_unset, None, Some("/fake/MacOSX.sdk"));
        let injected = cmd_unset
            .get_envs()
            .find(|(k, _)| *k == OsStr::new("SDKROOT"))
            .and_then(|(_, v)| v)
            .and_then(|v| v.to_str());
        assert_eq!(injected, Some("/fake/MacOSX.sdk"));

        let mut cmd_set = Command::new("rustc");
        apply_sdkroot_if_unset(
            &mut cmd_set,
            Some(OsStr::new("/custom/MacOSX.sdk")),
            Some("/fake/MacOSX.sdk"),
        );
        let overridden = cmd_set
            .get_envs()
            .find(|(k, _)| *k == OsStr::new("SDKROOT"));
        assert!(overridden.is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn cached_macos_sdkroot_resolves_and_caches_dir() {
        let first = cached_macos_sdkroot();
        let second = cached_macos_sdkroot();
        assert_eq!(first, second);
        if let Some(path) = first {
            assert!(
                Path::new(path).is_dir(),
                "cached SDKROOT should point to an existing directory: {path}"
            );
        }
    }

    #[test]
    fn capture_file_stem_separates_lib_and_bin_sharing_crate_name() {
        let lib_args = vec![
            "--crate-name".to_string(),
            "app".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "src/lib.rs".to_string(),
        ];
        let main_args = vec![
            "--crate-name".to_string(),
            "app".to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "src/main.rs".to_string(),
        ];
        let other_bin_args = vec![
            "--crate-name".to_string(),
            "app".to_string(),
            "src/bin/other.rs".to_string(),
        ];
        let lib_stem = capture_file_stem("app", &lib_args);
        let main_stem = capture_file_stem("app", &main_args);
        let other_stem = capture_file_stem("app", &other_bin_args);
        assert_eq!(lib_stem, "app");
        assert_ne!(lib_stem, main_stem);
        assert_ne!(main_stem, other_stem);
        assert!(main_stem.starts_with("app__bin_"));
    }

    #[test]
    fn cargo_lock_offline_flags_does_not_force_locked_on_stale_lockfile() {
        let dir = std::env::temp_dir().join(format!(
            "carnage_lock_flags_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Cargo.lock"), "version = 4\n").unwrap();
        assert!(
            !cargo_lock_offline_flags(&dir).contains(&"--locked"),
            "existing Cargo.lock alone must not force --locked"
        );
        fs::create_dir_all(dir.join(".cargo")).unwrap();
        fs::write(
            dir.join(".cargo/config.toml"),
            "[net]\noffline = true\nlocked = true\n",
        )
        .unwrap();
        let flags = cargo_lock_offline_flags(&dir);
        assert!(flags.contains(&"--offline"));
        assert!(flags.contains(&"--locked"));
        let _ = fs::remove_dir_all(&dir);
    }
}
