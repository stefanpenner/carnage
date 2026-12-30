//! Pure-Rust CI planner, cache key generator, and structured runner (`carnage ci`).
//!
//! Replaces shell/awk CI glue with one formally verified (`docs/specs/CiPlan.tla`),
//! fail-closed engine that runs identically locally, in `git-mq`, and in GitHub Actions.
#![forbid(unsafe_code)]

pub mod executor;
pub mod scope;
pub use scope::{CiScopeMode, classify_ci_diff, classify_ci_diff_for_plan};

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::impact::format::{ColorMode, format_impact_card, format_impact_markdown};
use crate::impact::{ImpactMode, ImpactReport, compute_impact};
use crate::seed;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiPlan {
    pub mode: CiScopeMode,
    pub skip: bool,
    pub packages: Vec<String>,
    pub rustc_version: String,
    pub rust_source: String,
    pub linker: String,
    pub resolved_rustflags: String,
    pub env_key: String,
    pub deps_hash: String,
    pub cache_key: String,
    pub restore_key: String,
    #[serde(default)]
    pub ws_cache_key: String,
    #[serde(default)]
    pub ws_restore_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiStageResult {
    pub label: String,
    pub ok: bool,
    pub exit_code: i32,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiRunReport {
    pub plan: CiPlan,
    pub stages: Vec<CiStageResult>,
    pub ok: bool,
    pub total_ms: f64,
}

#[derive(Debug, Clone)]
pub struct CiOptions {
    pub workspace_dir: PathBuf,
    pub event: String,
    pub base_sha: Option<String>,
    pub head_sha: String,
    pub profile: String,
    pub extra_rustflags: Option<String>,
    pub force_full: bool,
    pub skip_clippy: bool,
    pub skip_ratchet: bool,
    pub dogfood_check: bool,
    pub save_seed: bool,
    pub save_ws_seed: bool,
    pub cache_hit: bool,
    pub explain: bool,
    pub color: ColorMode,
    pub json_out: bool,
    pub quiet: bool,
}

fn env_bool(key: &str) -> bool {
    matches!(env::var(key).as_deref(), Ok("true" | "1"))
}

impl Default for CiOptions {
    fn default() -> Self {
        Self {
            workspace_dir: PathBuf::from("."),
            event: "local".into(),
            base_sha: None,
            head_sha: "HEAD".into(),
            profile: "debug".into(),
            extra_rustflags: None,
            force_full: false,
            skip_clippy: false,
            skip_ratchet: false,
            dogfood_check: false,
            save_seed: false,
            save_ws_seed: false,
            cache_hit: false,
            explain: false,
            color: ColorMode::Auto,
            json_out: false,
            quiet: false,
        }
    }
}

impl CiOptions {
    pub fn from_env() -> Self {
        Self {
            event: env::var("GITHUB_EVENT_NAME").unwrap_or_else(|_| "local".into()),
            base_sha: env::var("CARNAGE_CI_BASE_SHA").ok().filter(|s| !s.is_empty()),
            extra_rustflags: env::var("CARNAGE_CI_RUSTFLAGS").ok().filter(|s| !s.trim().is_empty()),
            force_full: env_bool("CARNAGE_CI_FORCE_FULL") || env_bool("CARNAGE_CI_FULL"),
            skip_clippy: env_bool("CARNAGE_CI_SKIP_CLIPPY"),
            skip_ratchet: env_bool("CARNAGE_CI_SKIP_RATCHET"),
            dogfood_check: env_bool("CARNAGE_CI_DOGFOOD_CHECK"),
            save_seed: env_bool("CARNAGE_CI_SAVE_SEED"),
            save_ws_seed: env_bool("CARNAGE_CI_SAVE_WS_SEED"),
            cache_hit: env_bool("CARNAGE_SEED_CACHE_HIT"),
            explain: env_bool("CARNAGE_IMPACT_EXPLAIN"),
            ..Self::default()
        }
    }
}

fn cmd_stdout(root: &Path, prog: &str, args: &[&str]) -> Option<String> {
    Command::new(prog)
        .args(args)
        .current_dir(root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

fn find_in_path(exe: &str) -> bool {
    env::var_os("PATH").is_some_and(|p| env::split_paths(&p).any(|d| d.join(exe).is_file()))
}

pub fn merge_rustflags(existing: Option<&str>, extra: Option<&str>, linker_flags: &str) -> String {
    let mut tokens: Vec<&str> = existing.map(|s| s.split_whitespace().collect()).unwrap_or_default();
    if let Some(extra_str) = extra.map(str::trim).filter(|s| !s.is_empty()) {
        let extra_toks: Vec<&str> = extra_str.split_whitespace().collect();
        if !tokens.windows(extra_toks.len()).any(|w| w == extra_toks.as_slice()) {
            tokens.extend(extra_toks);
        }
    }
    let has_linker = tokens.iter().any(|t| t.starts_with("-fuse-ld=") || t.contains("link-arg=-fuse-ld="));
    if !linker_flags.is_empty() && !has_linker {
        tokens.extend(linker_flags.split_whitespace());
    }
    tokens.join(" ")
}

fn setup_rust_and_linker(
    root: &Path,
    need_clippy: bool,
    extra_rustflags: Option<&str>,
    quiet_stdio: bool,
) -> Result<(String, String, String, String), String> {
    let mut rust_source = "preinstalled".to_string();
    // Run `rustc -vV` and `cargo clippy --version` in parallel (deduplicating `rustc --version`).
    let (mut rustc_vv_opt, clippy_ok) = std::thread::scope(|s| {
        let h_rustc = s.spawn(|| cmd_stdout(root, "rustc", &["-vV"]));
        let h_clippy = need_clippy.then(|| s.spawn(|| cmd_stdout(root, "cargo", &["clippy", "--version"]).is_some()));
        let rvv = h_rustc.join().ok().flatten();
        let cok = h_clippy.is_none_or(|h| h.join().unwrap_or(false));
        (rvv, cok)
    });

    let rustc_ok = rustc_vv_opt.as_deref().and_then(|vv| vv.lines().next()).is_some_and(|line| {
        let mut p = line.split_whitespace().nth(1).unwrap_or("").split('.');
        let (maj, min) = (p.next().and_then(|s| s.parse::<u32>().ok()), p.next().and_then(|s| s.parse::<u32>().ok()));
        matches!((maj, min), (Some(ma), Some(mi)) if ma > 1 || (ma == 1 && mi >= 85))
    });

    if !rustc_ok {
        rust_source = "rustup".into();
        let mut cmd = Command::new("rustup");
        cmd.args(["toolchain", "install", "stable", "--profile", "minimal"]);
        if need_clippy {
            cmd.args(["--component", "clippy"]);
        }
        if quiet_stdio {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
        if !cmd.status().map_err(|e| format!("rustup install: {e}"))?.success() {
            return Err("rustup toolchain install stable failed".into());
        }
        let mut def_cmd = Command::new("rustup");
        def_cmd.args(["default", "stable"]);
        if quiet_stdio {
            def_cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
        let _ = def_cmd.status();
        rustc_vv_opt = cmd_stdout(root, "rustc", &["-vV"]);
    } else if need_clippy && !clippy_ok {
        rust_source = "preinstalled+component".into();
        let mut add_cmd = Command::new("rustup");
        add_cmd.args(["component", "add", "clippy"]);
        if quiet_stdio {
            add_cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
        if !add_cmd
            .status()
            .map_err(|e| format!("rustup component add clippy: {e}"))?
            .success()
        {
            return Err("rustup component add clippy failed".into());
        }
    }

    let rustc_vv = rustc_vv_opt.unwrap_or_else(|| "unknown-rustc".into());
    let rustc_version = rustc_vv.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("unknown").to_string();

    let (mut linker, mut linker_flags) = ("default".to_string(), String::new());
    if cfg!(target_os = "linux") {
        if find_in_path("mold") {
            (linker, linker_flags) = ("mold".into(), "-C link-arg=-fuse-ld=mold".into());
        } else if find_in_path("ld.lld") {
            (linker, linker_flags) = ("lld".into(), "-C link-arg=-fuse-ld=lld".into());
        } else if let Some(sysroot) = cmd_stdout(root, "rustc", &["--print", "sysroot"])
            && let Some(host) = rustc_vv.lines().find_map(|l| l.strip_prefix("host:").map(str::trim))
        {
            let gcc_ld = PathBuf::from(sysroot.trim()).join("lib/rustlib").join(host).join("bin/gcc-ld");
            if gcc_ld.join("ld.lld").is_file() {
                linker = "rust-lld".into();
                linker_flags = format!("-C link-arg=-B{} -C link-arg=-fuse-ld=lld", gcc_ld.display());
            }
        }
    }

    let existing = env::var("RUSTFLAGS").ok();
    let resolved = merge_rustflags(existing.as_deref(), extra_rustflags, &linker_flags);
    Ok((rustc_version, rust_source, linker, resolved))
}

fn is_gha(json_out: bool) -> bool {
    !json_out && env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
}

fn disable_incremental_in_ci() -> bool {
    env::var("GITHUB_ACTIONS").as_deref() == Ok("true") && env::var_os("CARGO_INCREMENTAL").is_none()
}

fn append_env_file(env_var: &str, content: &str) {
    if let Ok(path) = env::var(env_var)
        && !path.is_empty()
        && let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&path)
    {
        let _ = std::io::Write::write_all(&mut f, content.as_bytes());
    }
}

pub fn build_ci_plan(opts: &CiOptions) -> Result<CiPlan, String> {
    build_ci_plan_inner(opts, false)
}

fn build_ci_plan_inner(opts: &CiOptions, pre_cache: bool) -> Result<CiPlan, String> {
    let root = fs::canonicalize(&opts.workspace_dir).unwrap_or_else(|_| opts.workspace_dir.clone());
    let mode = if pre_cache {
        classify_ci_diff_for_plan(&root, &opts.event, opts.base_sha.as_deref(), &opts.head_sha, opts.force_full)
    } else {
        classify_ci_diff(&root, &opts.event, opts.base_sha.as_deref(), &opts.head_sha, opts.force_full)
    };
    let packages = match &mode {
        CiScopeMode::ScopedCrates { packages, .. } => packages.clone(),
        _ => Vec::new(),
    };
    if matches!(mode, CiScopeMode::DocsOnly { .. }) {
        return Ok(CiPlan {
            mode,
            skip: true,
            packages,
            rustc_version: String::new(),
            rust_source: "skipped".into(),
            linker: "none".into(),
            resolved_rustflags: String::new(),
            env_key: String::new(),
            deps_hash: String::new(),
            cache_key: String::new(),
            restore_key: String::new(),
            ws_cache_key: String::new(),
            ws_restore_key: String::new(),
        });
    }

    let (rustc_version, rust_source, linker, resolved_rustflags) = setup_rust_and_linker(
        &root,
        !opts.skip_clippy,
        opts.extra_rustflags.as_deref(),
        opts.quiet || opts.json_out,
    )?;
    let (env_key, deps_hash) = seed::resolve_seed_keys_with_rustflags(&root, &opts.profile, &resolved_rustflags);
    let os_tag = env::var("RUNNER_OS").unwrap_or_else(|_| env::consts::OS.into());
    let arch_tag = env::var("RUNNER_ARCH").unwrap_or_else(|_| env::consts::ARCH.into());
    let restore_key = format!("carnage-seed-v6-{os_tag}-{arch_tag}-{env_key}-");
    let cache_key = format!("{restore_key}{deps_hash}");
    let ws_commit = resolve_ws_commit_sha(&root, opts);
    let ws_restore_key = format!("carnage-ws-v1-{os_tag}-{arch_tag}-{env_key}-{deps_hash}-");
    let ws_cache_key = format!("{ws_restore_key}{ws_commit}");

    Ok(CiPlan {
        mode,
        skip: false,
        packages,
        rustc_version,
        rust_source,
        linker,
        resolved_rustflags,
        env_key,
        deps_hash,
        cache_key,
        restore_key,
        ws_cache_key,
        ws_restore_key,
    })
}

fn resolve_ws_commit_sha(root: &Path, opts: &CiOptions) -> String {
    if opts.event == "pull_request"
        && let Some(base) = opts.base_sha.as_deref().map(str::trim).filter(|s| !s.is_empty())
    {
        return base.to_string();
    }
    if let Some(sha) = cmd_stdout(root, "git", &["rev-parse", &opts.head_sha])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return sha;
    }
    env::var("GITHUB_SHA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "head".to_string())
}

pub fn emit_ci_plan_outputs(plan: &CiPlan) {
    append_env_file(
        "GITHUB_OUTPUT",
        &format!(
            "skip={}\ncache_key={}\nrestore_key={}\nws_cache_key={}\nws_restore_key={}\nenv_key={}\ndeps_hash={}\npackages={}\n",
            plan.skip,
            plan.cache_key,
            plan.restore_key,
            plan.ws_cache_key,
            plan.ws_restore_key,
            plan.env_key,
            plan.deps_hash,
            plan.packages.join(" ")
        ),
    );
    if !plan.resolved_rustflags.is_empty() {
        append_env_file("GITHUB_ENV", &format!("RUSTFLAGS={}\n", plan.resolved_rustflags));
    }
    if !plan.skip && disable_incremental_in_ci() {
        append_env_file("GITHUB_ENV", "CARGO_INCREMENTAL=0\n");
    }
    log_plan_scope(plan);
}

fn log_plan_scope(plan: &CiPlan) {
    match &plan.mode {
        CiScopeMode::DocsOnly { files } => {
            eprintln!("✓ Diff classification: docs-only ({} files) — skipping Rust build & tests", files.len());
            append_env_file(
                "GITHUB_STEP_SUMMARY",
                &format!("### Carnage CI Summary\n\n- **Diff:** docs-only ({} files) — skipped Rust stages\n", files.len()),
            );
        }
        CiScopeMode::ScopedCrates { packages, skipped_packages, .. } => {
            eprintln!(
                "▸ Diff: scoped ({} crate(s): {}, skipped {}) · Rust {} ({}) · linker={}",
                packages.len(), packages.join(", "), skipped_packages.len(),
                plan.rustc_version, plan.rust_source, plan.linker
            );
        }
        CiScopeMode::Full { reason } => {
            eprintln!(
                "▸ Diff: full workspace ({reason}) · Rust {} ({}) · linker={}",
                plan.rustc_version, plan.rust_source, plan.linker
            );
        }
    }
}

fn materialize_seed(
    root: &Path,
    profile: &str,
    resolved_rustflags: &str,
    silent: bool,
) -> Result<seed::SeedReport, String> {
    let gha = is_gha(silent);
    if gha {
        println!("::group::Restore Registry-Only CoW Seed ({profile})");
    }
    let res = seed::restore_seed_with_rustflags(root, None, profile, resolved_rustflags);
    match &res {
        Ok(sr) if !silent => {
            let card = seed::format_seed_card(sr);
            println!("{card}");
            if gha {
                println!("::endgroup::");
            }
            if sr.seed_hit {
                println!("✓ CoW Seed restored ({profile}) in {:.0} ms", sr.total_ms);
                append_env_file("GITHUB_STEP_SUMMARY", &format!("### Registry-Only CoW Seed (Restore)\n\n```text\n{card}\n```\n\n"));
            } else {
                println!("ℹ CoW Seed miss ({profile}) — will populate after verification");
            }
        }
        Err(_) if gha => println!("::endgroup::"),
        _ => {}
    }
    res
}

fn run_stage(
    label: &str,
    root: &Path,
    prog: &str,
    args: &[String],
    rustflags: &str,
    json_out: bool,
    quiet: bool,
) -> CiStageResult {
    let silent = json_out || quiet;
    let gha = is_gha(silent);
    let t0 = Instant::now();
    if gha {
        println!("::group::{label}");
    }
    if !quiet {
        if json_out {
            eprintln!("$ {prog} {}", args.join(" "));
        } else {
            println!("$ {prog} {}", args.join(" "));
        }
    }
    let mut cmd = Command::new(prog);
    cmd.args(args).current_dir(root);
    if !rustflags.is_empty() {
        cmd.env("RUSTFLAGS", rustflags);
    }
    if disable_incremental_in_ci() {
        cmd.env("CARGO_INCREMENTAL", "0");
    }
    if silent {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    }
    let status = cmd.status();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    if gha {
        println!("::endgroup::");
    }
    match status {
        Ok(st) if st.success() => {
            if !silent {
                println!("✓ {label} ({:.2}s)", elapsed_ms / 1000.0);
            }
            CiStageResult { label: label.into(), ok: true, exit_code: 0, elapsed_ms }
        }
        Ok(st) => {
            let code = st.code().unwrap_or(1);
            if gha {
                println!("::error title={label} failed::Exit {code}: {prog} {}", args.join(" "));
            }
            if !quiet {
                eprintln!("✗ {label} failed (exit {code}, {:.2}s)", elapsed_ms / 1000.0);
            }
            CiStageResult { label: label.into(), ok: false, exit_code: code, elapsed_ms }
        }
        Err(e) => {
            if gha {
                println!("::error title={label} failed::Spawn {prog}: {e}");
            }
            if !quiet {
                eprintln!("✗ {label} failed to spawn {prog}: {e}");
            }
            CiStageResult { label: label.into(), ok: false, exit_code: 1, elapsed_ms }
        }
    }
}

fn cargo_scoped_args(subcmd: &str, release: bool, packages: &[String], tail: &[&str]) -> Vec<String> {
    let mut args = vec![subcmd.to_string()];
    if release {
        args.push("--release".into());
    }
    if packages.is_empty() {
        args.push("--workspace".into());
    } else {
        for p in packages {
            args.push("-p".into());
            args.push(p.clone());
        }
    }
    args.extend(tail.iter().map(|s| (*s).to_string()));
    args
}

fn write_run_summary(report: &CiRunReport) {
    let mut md = String::from("### Carnage CI Verification Summary\n\n");
    match &report.plan.mode {
        CiScopeMode::DocsOnly { files } => {
            let _ = writeln!(md, "- **Scope:** docs-only ({} files)\n", files.len());
        }
        CiScopeMode::ScopedCrates { packages, skipped_packages, .. } => {
            let _ = writeln!(md, "- **Scope:** scoped (`{}` — skipped {} unrelated)\n", packages.join(", "), skipped_packages.len());
        }
        CiScopeMode::Full { reason } => {
            let _ = writeln!(md, "- **Scope:** full workspace ({reason})\n");
        }
    }
    let _ = writeln!(md, "| Stage | Status | Duration |\n|---|---|---:|");
    for s in &report.stages {
        if s.ok {
            let _ = writeln!(md, "| {} | Passed | {:.2}s |", s.label, s.elapsed_ms / 1000.0);
        } else {
            let _ = writeln!(md, "| {} | Failed (exit {}) | {:.2}s |", s.label, s.exit_code, s.elapsed_ms / 1000.0);
        }
    }
    let _ = writeln!(md, "| **Total** | — | **{:.2}s** |\n", report.total_ms / 1000.0);
    append_env_file("GITHUB_STEP_SUMMARY", &md);
}

fn resolve_target_plan_for_ci(
    root: &Path,
    opts: &CiOptions,
    silent: bool,
    gha: bool,
) -> (Option<ImpactReport>, executor::TargetPlan) {
    if let Some(mq_labels) = executor::read_mq_verify_targets() {
        return (None, executor::TargetPlan::parse(&mq_labels));
    }
    let impact_rep = compute_impact(
        root,
        &opts.event,
        opts.base_sha.as_deref(),
        &opts.head_sha,
        opts.force_full,
    );
    if !silent {
        let color = crate::impact::resolve_color_enabled(opts.color);
        if opts.explain && gha {
            println!("::group::Carnage Impact Explanation");
            print!("{}", format_impact_card(&impact_rep, color, true));
            println!("::endgroup::");
        } else {
            print!("{}", format_impact_card(&impact_rep, color, opts.explain));
        }
        append_env_file("GITHUB_STEP_SUMMARY", &format_impact_markdown(&impact_rep));
    }
    let tplan = if impact_rep.mode == ImpactMode::DocsOnly {
        executor::TargetPlan::default()
    } else {
        executor::TargetPlan::parse(&impact_rep.targets)
    };
    (Some(impact_rep), tplan)
}

fn save_seed_after_run(
    root: &Path,
    opts: &CiOptions,
    plan: &CiPlan,
    _target_plan: &executor::TargetPlan,
    silent: bool,
) -> CiStageResult {
    let t0 = Instant::now();
    let gha = is_gha(silent);
    let is_release = opts.profile == "release";
    if gha {
        println!("::group::Save Registry-Only CoW Seed ({})", opts.profile);
    }
    // Always warm the non-dev (`cargo build --workspace`) feature graph once on a dep-seed miss so
    // scoped `-p <crate>` PRs and non-test bins do not rebuild proc-macros / serde against `--workspace`.
    let build_args = cargo_scoped_args("build", is_release, &[], &[]);
    let mut cmd = Command::new("cargo");
    cmd.args(&build_args).current_dir(root);
    if !plan.resolved_rustflags.is_empty() {
        cmd.env("RUSTFLAGS", &plan.resolved_rustflags);
    }
    if disable_incremental_in_ci() {
        cmd.env("CARGO_INCREMENTAL", "0");
    }
    if silent {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    }
    let build_ok = cmd.status().is_ok_and(|s| s.success());
    let res = if build_ok {
        seed::save_seed_with_rustflags(root, None, &opts.profile, &plan.resolved_rustflags)
    } else {
        Err("cargo build --workspace failed while warming non-dev dep-seed".into())
    };
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    if gha {
        println!("::endgroup::");
    }
    let ok = match res {
        Ok(sr) => {
            if !silent {
                println!(
                    "{}\n✓ CoW Seed saved ({}) in {:.2}s",
                    seed::format_seed_card(&sr),
                    opts.profile,
                    elapsed_ms / 1000.0
                );
            }
            true
        }
        Err(e) => {
            if !opts.quiet {
                eprintln!("✗ Save CoW seed failed: {e}");
            }
            false
        }
    };
    CiStageResult { label: "Save CoW seed".into(), ok, exit_code: i32::from(!ok), elapsed_ms }
}

fn save_ws_seed_after_run(
    root: &Path,
    opts: &CiOptions,
    plan: &CiPlan,
    silent: bool,
) -> CiStageResult {
    let t0 = Instant::now();
    let res = seed::ws::save_ws_seed(root, None, &opts.profile, &plan.env_key, &plan.deps_hash);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    match res {
        Ok(r) => {
            if !silent {
                println!(
                    "✓ Workspace CoW Seed saved ({} member(s): {}, {:.1} MiB) in {:.0} ms",
                    r.saved_members.len(),
                    r.saved_members.join(", "),
                    r.seed_bytes as f64 / (1024.0 * 1024.0),
                    r.total_ms
                );
            }
            CiStageResult { label: "Save Workspace CoW seed".into(), ok: true, exit_code: 0, elapsed_ms }
        }
        Err(e) => {
            if !opts.quiet {
                eprintln!("⚠ Workspace CoW Seed save skipped: {e}");
            }
            CiStageResult { label: "Save Workspace CoW seed".into(), ok: true, exit_code: 0, elapsed_ms }
        }
    }
}

pub fn run_ci(opts: &CiOptions) -> Result<CiRunReport, String> {
    let total_t0 = Instant::now();
    let silent = opts.json_out || opts.quiet;
    let gha = is_gha(silent);
    let root = fs::canonicalize(&opts.workspace_dir).unwrap_or_else(|_| opts.workspace_dir.clone());
    let plan = build_ci_plan(opts)?;
    if !silent {
        append_env_file("GITHUB_OUTPUT", &format!("packages={}\n", plan.packages.join(" ")));
    }
    if plan.skip && executor::read_mq_verify_targets().is_none() {
        if !silent {
            log_plan_scope(&plan);
        }
        let report = CiRunReport { plan, stages: Vec::new(), ok: true, total_ms: total_t0.elapsed().as_secs_f64() * 1000.0 };
        if !silent {
            write_run_summary(&report);
        }
        return Ok(report);
    }

    let (_impact_rep, target_plan) = resolve_target_plan_for_ci(&root, opts, silent, gha);
    if target_plan.is_empty() {
        executor::write_mq_summary_if_requested(&executor::MqSummaryJson::default());
        let report = CiRunReport { plan, stages: Vec::new(), ok: true, total_ms: total_t0.elapsed().as_secs_f64() * 1000.0 };
        if !silent {
            write_run_summary(&report);
            println!("✓ No Rust targets impacted ({:.2}s)", report.total_ms / 1000.0);
        }
        return Ok(report);
    }

    if root.join("Cargo.lock").is_file() {
        match materialize_seed(&root, &opts.profile, &plan.resolved_rustflags, silent) {
            Ok(sr) if sr.seed_hit && sr.method != seed::CloneMethod::None => {
                let ws_rep = seed::ws::restore_ws_seed(
                    &root,
                    None,
                    &opts.profile,
                    &plan.env_key,
                    &plan.deps_hash,
                );
                if !silent {
                    if ws_rep.hit {
                        println!(
                            "✓ Workspace CoW Seed restored ({} clean: {}; {} dirty: {}; {} files, {} mtimes) in {:.0} ms",
                            ws_rep.restored_members.len(),
                            ws_rep.restored_members.join(", "),
                            ws_rep.dirty_members.len(),
                            ws_rep.dirty_members.join(", "),
                            ws_rep.files_restored,
                            ws_rep.mtimes_restored,
                            ws_rep.total_ms
                        );
                    } else if let Some(reason) = &ws_rep.skipped_reason {
                        println!("ℹ Workspace CoW Seed skipped ({reason})");
                    }
                }
            }
            Ok(_) => {}
            Err(e) if !opts.quiet => eprintln!("⚠ CoW Seed restore skipped: {e}"),
            Err(_) => {}
        }
    }

    let local_bin = root.join("target").join(&opts.profile).join("carnage");
    let carnage_str = if local_bin.is_file() {
        local_bin
    } else {
        env::current_exe().unwrap_or_else(|_| PathBuf::from("carnage"))
    }
    .to_string_lossy()
    .into_owned();

    let run_ratchet_bin = (!opts.skip_ratchet && root.join(".carnage/ratchet.txt").is_file())
        .then_some(carnage_str.as_str());

    let overlap_cfg = executor::OverlapRunConfig {
        root: &root,
        plan: &target_plan,
        is_release: opts.profile == "release",
        rustflags: &plan.resolved_rustflags,
        disable_incr: disable_incremental_in_ci(),
        skip_clippy: opts.skip_clippy,
        run_ratchet_bin,
        silent,
        gha,
    };
    let (mut stages, mq_summary, mut all_ok) = executor::execute_overlapped_plan(&overlap_cfg);
    executor::write_mq_summary_if_requested(&mq_summary);

    if all_ok && opts.save_seed && !opts.cache_hit && root.join("Cargo.lock").is_file() {
        let st = save_seed_after_run(&root, opts, &plan, &target_plan, silent);
        all_ok &= st.ok;
        stages.push(st);
    }

    if all_ok && opts.save_ws_seed && root.join("Cargo.lock").is_file() {
        let st = save_ws_seed_after_run(&root, opts, &plan, silent);
        stages.push(st);
    }

    if all_ok && opts.dogfood_check {
        let r = run_stage("Dogfood carnage check", &root, &carnage_str, &["check".into(), "-w".into(), ".".into()], &plan.resolved_rustflags, opts.json_out, opts.quiet);
        all_ok &= r.ok;
        stages.push(r);
    }

    let report = CiRunReport { plan, stages, ok: all_ok, total_ms: total_t0.elapsed().as_secs_f64() * 1000.0 };
    if !silent {
        write_run_summary(&report);
        if report.ok {
            println!("✓ All verification stages passed in {:.2}s", report.total_ms / 1000.0);
        }
    }
    Ok(report)
}

fn emit_json<T: Serialize>(val: &T) {
    println!("{}", serde_json::to_string_pretty(val).unwrap_or_default());
}

pub fn run_cli(action: Option<&str>, opts: &CiOptions) -> ExitCode {
    match action.unwrap_or("run") {
        "plan" => match build_ci_plan_inner(opts, !opts.json_out) {
            Ok(plan) => {
                if opts.json_out { emit_json(&plan); } else { emit_ci_plan_outputs(&plan); }
                ExitCode::SUCCESS
            }
            Err(e) => { eprintln!("carnage ci plan error: {e}"); ExitCode::from(1) }
        },
        _ => match run_ci(opts) {
            Ok(rep) => {
                if opts.json_out { emit_json(&rep); }
                if rep.ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
            }
            Err(e) => { eprintln!("carnage ci error: {e}"); ExitCode::from(1) }
        },
    }
}
