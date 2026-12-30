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
    #[serde(default)]
    pub skip_caches: bool,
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
    // Ensure `<base>^{tree}` is fetched on shallow (`fetch-depth: 1`) PR clones BEFORE diff classification.
    if opts.event == "pull_request"
        && let Some(base) = opts.base_sha.as_deref().map(str::trim).filter(|s| !s.is_empty())
    {
        let _ = crate::cgr1::producer::ensure_tree_sha(&root, base);
    }
    let mode = if pre_cache {
        classify_ci_diff_for_plan(&root, &opts.event, opts.base_sha.as_deref(), &opts.head_sha, opts.force_full)
    } else {
        classify_ci_diff(&root, &opts.event, opts.base_sha.as_deref(), &opts.head_sha, opts.force_full)
    };
    let packages = match &mode {
        CiScopeMode::ScopedCrates { packages, .. } => packages.clone(),
        _ => Vec::new(),
    };
    if matches!(mode, CiScopeMode::DocsOnly { .. } | CiScopeMode::RatchetOnly { .. }) {
        let is_docs = matches!(mode, CiScopeMode::DocsOnly { .. });
        let deps_hash = if is_docs { String::new() } else { seed::compute_deps_hash(&root) };
        return Ok(CiPlan {
            mode,
            skip: is_docs,
            skip_caches: true,
            packages,
            rustc_version: String::new(),
            rust_source: "skipped".into(),
            linker: "none".into(),
            resolved_rustflags: String::new(),
            env_key: String::new(),
            deps_hash,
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
    let ws_tree = resolve_ws_tree_sha(&root, opts);
    let ws_restore_key = format!("carnage-ws-v2-{os_tag}-{arch_tag}-{env_key}-{deps_hash}-");
    let ws_cache_key = format!("{ws_restore_key}{ws_tree}");

    Ok(CiPlan {
        mode,
        skip: false,
        skip_caches: false,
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

fn resolve_ws_tree_sha(root: &Path, opts: &CiOptions) -> String {
    let target_rev = if opts.event == "pull_request"
        && let Some(base) = opts.base_sha.as_deref().map(str::trim).filter(|s| !s.is_empty())
    {
        base
    } else {
        opts.head_sha.as_str()
    };
    if let Ok(tree) = crate::cgr1::producer::ensure_tree_sha(root, target_rev) {
        return tree;
    }
    if let Some(sha) = cmd_stdout(root, "git", &["rev-parse", target_rev])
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
            "skip={}\nskip_caches={}\ncache_key={}\nrestore_key={}\nws_cache_key={}\nws_restore_key={}\nenv_key={}\ndeps_hash={}\npackages={}\n",
            plan.skip,
            plan.skip_caches,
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
        CiScopeMode::RatchetOnly { files } => {
            eprintln!("▸ Plan: ratchet-only ({} file(s)) — skipping CoW seeds, Cargo build & tests", files.len());
        }
        CiScopeMode::ScopedCrates { packages, skipped_packages, .. } => {
            eprintln!(
                "▸ Diff: scoped ({} crate(s): {}, skipped {}) · Rust {} ({}) · linker={}",
                packages.len(), packages.join(", "), skipped_packages.len(),
                plan.rustc_version, plan.rust_source, plan.linker
            );
        }
        CiScopeMode::Full { reason } if reason.contains("deferred until after cache restore") => {
            eprintln!(
                "▸ Plan: code diff (impact scoping runs after cache restore) · Rust {} ({}) · linker={}",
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
    let res = seed::restore_seed_with_rustflags(root, None, profile, resolved_rustflags);
    match &res {
        Ok(sr) if !silent => {
            let card = seed::format_seed_card(sr);
            if gha {
                println!("::group::Dep CoW Seed details ({profile})");
                println!("{card}");
                println!("::endgroup::");
            } else {
                println!("{card}");
            }
            if sr.seed_hit {
                let mb = sr.seed_bytes as f64 / (1024.0 * 1024.0);
                let ok_mark = if gha { "\x1b[1;32m✓\x1b[0m" } else { "✓" };
                println!(
                    "{ok_mark} Dep CoW Seed restored ({profile}, {}, {:.1} MiB) in {:.0} ms",
                    sr.method.as_str(),
                    mb,
                    sr.total_ms
                );
                append_env_file("GITHUB_STEP_SUMMARY", &format!("### Registry-Only CoW Seed (Restore)\n\n```text\n{card}\n```\n\n"));
            } else {
                println!("ℹ Dep CoW Seed miss ({profile}) — will populate after verification");
            }
        }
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
        CiScopeMode::RatchetOnly { files } => {
            let _ = writeln!(md, "- **Scope:** ratchet-only ({} file(s))\n", files.len());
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

fn format_impact_headline(rep: &ImpactReport, color: bool) -> String {
    let mode_lbl = rep.mode.as_str();
    let (prefix, mode_col, dim, rst) = if color {
        let mc = match rep.mode {
            ImpactMode::DocsOnly | ImpactMode::RatchetOnly | ImpactMode::NoChange => "\x1b[1;32m",
            ImpactMode::TestOnly | ImpactMode::BodyOnly => "\x1b[1;36m",
            ImpactMode::ScopedCrates => "\x1b[1;34m",
            ImpactMode::Full => "\x1b[1;33m",
        };
        ("\x1b[1;36m▸\x1b[0m", mc, "\x1b[2m", "\x1b[0m")
    } else {
        ("▸", "", "", "")
    };
    let mut line = format!(
        "{prefix} Impact: {mode_col}{mode_lbl}{rst} {dim}(fast_lane={}){rst} · {} target(s)",
        rep.fast_lane,
        rep.targets.len()
    );
    if !rep.skipped_packages.is_empty() {
        let _ = write!(line, " · skipped: {}", rep.skipped_packages.join(", "));
    } else if let Some(b) = &rep.boundary_hit {
        let _ = write!(line, " · {}", b.boundary.label());
    }
    line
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
            println!("{}", format_impact_headline(&impact_rep, color));
            println!("::group::Impact witness tree");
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
    let (build_ok, build_log) = if silent {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        (cmd.status().is_ok_and(|s| s.success()), String::new())
    } else if gha {
        match cmd.output() {
            Ok(out) => {
                let mut log = String::from_utf8_lossy(&out.stderr).into_owned();
                log.push_str(&String::from_utf8_lossy(&out.stdout));
                (out.status.success(), log)
            }
            Err(e) => (false, format!("cargo build spawn failed: {e}\n")),
        }
    } else {
        (cmd.status().is_ok_and(|s| s.success()), String::new())
    };
    let res = if build_ok {
        seed::save_seed_with_rustflags(root, None, &opts.profile, &plan.resolved_rustflags)
    } else {
        Err("cargo build --workspace failed while warming non-dev dep-seed".into())
    };
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let ok = match res {
        Ok(sr) => {
            if !silent {
                let card = seed::format_seed_card(&sr);
                if gha {
                    println!("::group::Save Dep CoW Seed ({})", opts.profile);
                    if !build_log.trim().is_empty() {
                        print!("{build_log}");
                    }
                    println!("{card}");
                    println!("::endgroup::");
                    println!(
                        "\x1b[1;32m✓\x1b[0m Dep CoW Seed saved ({}, {:.1} MiB) in {:.2}s",
                        opts.profile,
                        sr.seed_bytes as f64 / (1024.0 * 1024.0),
                        elapsed_ms / 1000.0
                    );
                } else {
                    println!("{card}\n✓ Dep CoW Seed saved ({}) in {:.2}s", opts.profile, elapsed_ms / 1000.0);
                }
            }
            true
        }
        Err(e) => {
            if gha && !build_log.trim().is_empty() {
                println!("::group::Save Dep CoW Seed ({})", opts.profile);
                print!("{build_log}");
                println!("::endgroup::");
            }
            if !opts.quiet {
                eprintln!("✗ Save Dep CoW Seed failed: {e}");
            }
            false
        }
    };
    CiStageResult { label: "Save Dep CoW seed".into(), ok, exit_code: i32::from(!ok), elapsed_ms }
}

fn save_ws_seed_after_run(
    root: &Path,
    opts: &CiOptions,
    plan: &CiPlan,
    silent: bool,
) -> CiStageResult {
    let t0 = Instant::now();
    let gha = is_gha(silent);
    let res = seed::ws::save_ws_seed(root, None, &opts.profile, &plan.env_key, &plan.deps_hash);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    match res {
        Ok(r) => {
            if !silent {
                let mark = if gha { "\x1b[1;32m✓\x1b[0m" } else { "✓" };
                println!(
                    "{mark} Workspace CoW Seed saved ({} member(s): {}, {:.1} MiB) in {:.0} ms",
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

    let (_impact_rep, mut target_plan) = resolve_target_plan_for_ci(&root, opts, silent, gha);
    if target_plan.is_empty() {
        executor::write_mq_summary_if_requested(&executor::MqSummaryJson::default());
        let report = CiRunReport { plan, stages: Vec::new(), ok: true, total_ms: total_t0.elapsed().as_secs_f64() * 1000.0 };
        if !silent {
            write_run_summary(&report);
            println!("✓ No Rust targets impacted ({:.2}s)", report.total_ms / 1000.0);
        }
        return Ok(report);
    }

    let ratchet_only = target_plan.is_ratchet_only();
    if !ratchet_only && root.join("Cargo.lock").is_file() {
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
                    let ok_mark = if gha { "\x1b[1;32m✓\x1b[0m" } else { "✓" };
                    if ws_rep.hit {
                        println!(
                            "{ok_mark} Workspace CoW Seed restored ({} clean: {} · {} dirty: {}) in {:.0} ms",
                            ws_rep.restored_members.len(),
                            ws_rep.restored_members.join(", "),
                            ws_rep.dirty_members.len(),
                            ws_rep.dirty_members.join(", "),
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

    let cgr1_ghcr_enabled = env_bool("CARNAGE_CGR1_GHCR") && root.join("Cargo.lock").is_file();
    let cgr1_build_digest = if cgr1_ghcr_enabled || env_bool("CARNAGE_CGR1_SAVE") {
        Some(crate::cgr1::producer::compute_cgr1_build_digest(
            &root,
            &opts.profile,
            &plan.resolved_rustflags,
        ))
    } else {
        None
    };

    let (cgr1_pulled_archive, cgr1_splice_ctx) = if cgr1_ghcr_enabled
        && !ratchet_only
        && !opts.force_full
        && opts.event == "pull_request"
        && executor::read_mq_verify_targets().is_none()
        && let Some(digest) = cgr1_build_digest
    {
        try_cgr1_ghcr_select(
            &root,
            opts,
            &plan.resolved_rustflags,
            digest,
            run_ratchet_bin.is_some(),
            &mut target_plan,
            silent,
            gha,
        )
    } else {
        (None, None)
    };

    let want_cgr1_capture = !ratchet_only
        && root.join("Cargo.lock").is_file()
        && ((opts.save_ws_seed && env_bool("CARNAGE_CGR1_SAVE"))
            || (cgr1_ghcr_enabled && !env_bool("CARNAGE_IS_FORK_PR")));
    let live_cgr1_session = if want_cgr1_capture && (target_plan.full || cgr1_splice_ctx.is_some()) {
        crate::cgr1::producer::prepare_live_capture(&root, env::current_exe().ok().as_deref()).ok()
    } else {
        None
    };
    let cgr1_json_buf = std::sync::Mutex::new(Vec::new());
    let cgr1_capture_arg = live_cgr1_session.as_ref().map(|s| {
        (
            s.rustc_shim.as_path(),
            s.link_shim.as_path(),
            s.cap_dir.as_path(),
            s.target_prefix.as_str(),
        )
    });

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
        cgr1_capture: cgr1_capture_arg,
        cgr1_json_out: cgr1_capture_arg.map(|_| &cgr1_json_buf),
    };
    let used_live_capture = cgr1_capture_arg.is_some();
    let (mut stages, mq_summary, mut all_ok) = executor::execute_overlapped_plan(&overlap_cfg);
    executor::write_mq_summary_if_requested(&mq_summary);

    if env_bool("CARNAGE_CGR1_SHADOW")
        && let Some(base) = opts.base_sha.as_deref()
        && let Some(archive_path) = cgr1_pulled_archive.clone().or_else(|| {
            let bt = crate::cgr1::producer::ensure_tree_sha(&root, base).ok();
            crate::cgr1::producer::discover_cgr1_archive_for_tree(
                &root,
                bt.as_deref(),
                cgr1_build_digest.as_ref(),
                &plan.env_key,
                &plan.deps_hash,
            )
        })
    {
        let t_sh = Instant::now();
        let shadow_failures: Vec<String> = mq_summary
            .failed_targets
            .iter()
            .filter(|t| *t == "full" || t.starts_with("test:"))
            .cloned()
            .collect();
        let compile_failed = !all_ok
            && shadow_failures.is_empty()
            && stages.iter().any(|s| {
                !s.ok
                    && (s.label.contains("compile")
                        || s.label.contains("build")
                        || s.label.contains("test"))
            });
        match crate::cgr1::producer::query_cgr1_for_diff(
            &archive_path,
            &root,
            base,
            &opts.head_sha,
            &opts.profile,
            &plan.resolved_rustflags,
        ) {
            Ok(eval_res) => {
                let shadow =
                    crate::cgr1::compare_shadow_prediction(&eval_res.decision, &shadow_failures);
                let ok = shadow.ok && !compile_failed;
                let elapsed_ms = t_sh.elapsed().as_secs_f64() * 1000.0;
                if !ok {
                    all_ok = false;
                    if !silent {
                        eprintln!(
                            "✗ CGR1 shadow MISSED failure(s): {}",
                            if compile_failed {
                                "compile failed during full verification".into()
                            } else {
                                shadow.missed_failures.join(", ")
                            }
                        );
                    }
                } else if !silent {
                    println!(
                        "✓ CGR1 shadow parity OK (shards_loaded={}, 0 missed failures, {:.1} ms)",
                        eval_res.shards_loaded, elapsed_ms
                    );
                }
                stages.push(CiStageResult {
                    label: "CGR1 shadow parity".into(),
                    ok,
                    exit_code: i32::from(!ok),
                    elapsed_ms,
                });
            }
            Err(e) => {
                all_ok = false;
                if !silent {
                    eprintln!("✗ CGR1 shadow query failed: {e}");
                }
                stages.push(CiStageResult {
                    label: "CGR1 shadow parity".into(),
                    ok: false,
                    exit_code: 1,
                    elapsed_ms: t_sh.elapsed().as_secs_f64() * 1000.0,
                });
            }
        }
    }

    if !ratchet_only && all_ok && opts.save_seed && !opts.cache_hit && root.join("Cargo.lock").is_file() {
        let st = save_seed_after_run(&root, opts, &plan, &target_plan, silent);
        all_ok &= st.ok;
        stages.push(st);
    }

    if !ratchet_only && all_ok && opts.save_ws_seed && root.join("Cargo.lock").is_file() {
        let st = save_ws_seed_after_run(&root, opts, &plan, silent);
        stages.push(st);
    }

    if !ratchet_only && all_ok && want_cgr1_capture {
        let captured_json = cgr1_json_buf.into_inner().unwrap_or_default();
        publish_cgr1_after_run(
            &root,
            opts,
            &plan,
            cgr1_build_digest,
            cgr1_ghcr_enabled,
            target_plan.full,
            used_live_capture,
            live_cgr1_session,
            cgr1_splice_ctx,
            &captured_json,
            silent,
        );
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
            let mark = if gha { "\x1b[1;32m✓\x1b[0m" } else { "✓" };
            println!("{mark} All verification stages passed in {:.2}s", report.total_ms / 1000.0);
        }
    }
    Ok(report)
}

type Cgr1SpliceCtx = (PathBuf, String, String, Vec<String>);

#[allow(clippy::too_many_arguments)]
fn try_cgr1_ghcr_select(
    root: &Path,
    opts: &CiOptions,
    resolved_rustflags: &str,
    digest: [u8; 32],
    with_ratchet: bool,
    target_plan: &mut executor::TargetPlan,
    silent: bool,
    gha: bool,
) -> (Option<PathBuf>, Option<Cgr1SpliceCtx>) {
    let Some(base) = opts.base_sha.as_deref() else {
        return (None, None);
    };
    let (Ok(base_tree), Ok(head_tree)) = (
        crate::cgr1::producer::ensure_tree_sha(root, base),
        crate::cgr1::producer::ensure_tree_sha(root, &opts.head_sha),
    ) else {
        return (None, None);
    };
    let pull_disabled = env_bool("CARNAGE_CGR1_DISABLE_PULL");
    let pull_res = if pull_disabled {
        Ok(None)
    } else if let Some(repo) = crate::cgr1::oci::resolve_ghcr_repo() {
        let dest = crate::cgr1::oci::local_tree_cache_path(&base_tree, &digest);
        let token = crate::cgr1::oci::resolve_ghcr_token();
        crate::cgr1::oci::ghcr_pull_cgr1(&repo, token.as_deref(), &base_tree, digest, &dest)
    } else {
        Ok(None)
    };
    match pull_res {
        Ok(Some(st)) => {
            let t_q = Instant::now();
            match crate::cgr1::producer::query_cgr1_for_diff(
                &st.path,
                root,
                &base_tree,
                &head_tree,
                &opts.profile,
                resolved_rustflags,
            ) {
                Ok(eval_res) => {
                    let q_ms = t_q.elapsed().as_secs_f64() * 1000.0;
                    if !silent {
                        let mark = if gha { "\x1b[1;32m✓\x1b[0m" } else { "✓" };
                        let kind = match &eval_res.decision {
                            crate::cgr1::Cgr1Decision::Narrow { targets, .. } => {
                                format!("narrow({} targets)", targets.len())
                            }
                            crate::cgr1::Cgr1Decision::ScopedUnits { targets, .. } => {
                                format!("scoped-units({} targets)", targets.len())
                            }
                            crate::cgr1::Cgr1Decision::NoTargets => "no-targets".into(),
                            crate::cgr1::Cgr1Decision::Full { reason } => format!("full({reason})"),
                        };
                        println!(
                            "{mark} CGR1 GHCR hit (tree={}, {} KB, pull={:.0} ms, query={:.1} ms, shards={}, {})",
                            &base_tree[..12],
                            st.bytes / 1024,
                            st.elapsed_ms,
                            q_ms,
                            eval_res.shards_loaded,
                            kind
                        );
                    }
                    let mut splice_ctx = None;
                    if !env_bool("CARNAGE_CGR1_SHADOW")
                        && let Some(cgr_plan) =
                            target_plan_from_cgr1(&eval_res.decision, with_ratchet)
                    {
                        *target_plan = cgr_plan;
                        if matches!(eval_res.decision, crate::cgr1::Cgr1Decision::Narrow { .. })
                            && let Ok(diff_ents) = crate::cgr1::cli::read_tree_diff_entries(
                                root, &base_tree, &head_tree,
                            )
                            && diff_ents.iter().all(|(s, p)| s == "M" && p.ends_with(".rs"))
                        {
                            let edited: Vec<String> =
                                diff_ents.into_iter().map(|(_, p)| p).collect();
                            splice_ctx = Some((st.path.clone(), base_tree, head_tree, edited));
                        }
                    }
                    (Some(st.path), splice_ctx)
                }
                Err(e) => {
                    if !silent {
                        println!("ℹ CGR1 query fallback ({e}) — running standard verification");
                    }
                    (Some(st.path), None)
                }
            }
        }
        Ok(None) => {
            if !silent {
                let why = if pull_disabled {
                    "disabled via CARNAGE_CGR1_DISABLE_PULL"
                } else {
                    "not cached in GHCR yet"
                };
                println!(
                    "ℹ CGR1 GHCR miss (tree={}, {why}) — fallback to standard verification",
                    &base_tree[..12]
                );
            }
            (None, None)
        }
        Err(e) => {
            if !silent {
                println!(
                    "ℹ CGR1 GHCR pull fallback (tree={}, {e}) — running standard verification",
                    &base_tree[..12]
                );
            }
            (None, None)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn publish_cgr1_after_run(
    root: &Path,
    opts: &CiOptions,
    plan: &CiPlan,
    cgr1_build_digest: Option<[u8; 32]>,
    cgr1_ghcr_enabled: bool,
    is_full_plan: bool,
    used_live_capture: bool,
    live_cgr1_session: Option<crate::cgr1::producer::Cgr1LiveCaptureSession>,
    cgr1_splice_ctx: Option<Cgr1SpliceCtx>,
    captured_json: &[u8],
    silent: bool,
) {
    let t_cgr = Instant::now();
    let head_tree = crate::cgr1::producer::ensure_tree_sha(root, &opts.head_sha).ok();
    let digest = cgr1_build_digest.unwrap_or_else(|| {
        crate::cgr1::producer::compute_cgr1_build_digest(
            root,
            &opts.profile,
            &plan.resolved_rustflags,
        )
    });
    let out_path = if opts.save_ws_seed && env_bool("CARNAGE_CGR1_SAVE") {
        seed::ws::ws_seed_dir_for(&plan.env_key, &plan.deps_hash).join("cgr1.bin")
    } else if let Some(ht) = &head_tree {
        crate::cgr1::oci::local_tree_cache_path(ht, &digest)
    } else {
        root.join("target/carnage-cgr1.bin")
    };
    let cgr_opts = crate::cgr1::producer::Cgr1BuildOptions {
        profile: opts.profile.clone(),
        rustflags: plan.resolved_rustflags.clone(),
        out_path: Some(out_path),
        carnage_bin: env::current_exe().ok(),
        publish_mq: false,
        quiet: silent,
    };
    let built_rep = if used_live_capture
        && let Some(session) = live_cgr1_session
    {
        if is_full_plan {
            Some(crate::cgr1::producer::finish_live_capture(
                session,
                root,
                &cgr_opts,
                captured_json,
                t_cgr,
            ))
        } else if let Some((base_arch, base_tree, h_tree, edited_files)) = cgr1_splice_ctx {
            Some(crate::cgr1::producer::splice_cgr1_archive(
                session,
                &base_arch,
                root,
                &base_tree,
                &h_tree,
                &edited_files,
                &cgr_opts,
                captured_json,
                t_cgr,
            ))
        } else {
            None
        }
    } else if opts.save_ws_seed && env_bool("CARNAGE_CGR1_SAVE") {
        Some(crate::cgr1::producer::build_cgr1_archive(root, &cgr_opts))
    } else {
        None
    };

    let Some(res) = built_rep else { return };
    match res {
        Ok(rep) => {
            if !silent {
                println!(
                    "✓ CGR1 indexed (tree={}, {} KB, {} units, {:.0} ms)",
                    &rep.baseline_sha[..rep.baseline_sha.len().min(12)],
                    rep.archive_bytes / 1024,
                    rep.units,
                    rep.elapsed_ms
                );
            }
            if cgr1_ghcr_enabled
                && !env_bool("CARNAGE_IS_FORK_PR")
                && let (Some(repo), Some(token)) = (
                    crate::cgr1::oci::resolve_ghcr_repo(),
                    crate::cgr1::oci::resolve_ghcr_token(),
                )
            {
                match crate::cgr1::oci::ghcr_push_cgr1(
                    &repo,
                    &token,
                    &rep.baseline_sha,
                    digest,
                    &rep.archive_path,
                ) {
                    Ok(pst) if !silent => println!(
                        "✓ CGR1 GHCR push ({}, {} KB, {:.0} ms, skipped={})",
                        pst.tag,
                        pst.bytes / 1024,
                        pst.elapsed_ms,
                        pst.skipped_existing
                    ),
                    Err(e) if !silent => eprintln!("⚠ CGR1 GHCR push skipped: {e}"),
                    _ => {}
                }
            }
        }
        Err(e) if !silent => {
            if is_full_plan {
                eprintln!("⚠ CGR1 save failed: {e}");
            } else {
                println!("ℹ CGR1 PR splice skipped ({e})");
            }
        }
        Err(_) => {}
    }
}

fn target_plan_from_cgr1(
    decision: &crate::cgr1::Cgr1Decision,
    with_ratchet: bool,
) -> Option<executor::TargetPlan> {
    let (targets, affected_units) = match decision {
        crate::cgr1::Cgr1Decision::NoTargets => return Some(executor::TargetPlan::default()),
        crate::cgr1::Cgr1Decision::Full { .. } => return None,
        crate::cgr1::Cgr1Decision::Narrow {
            targets,
            affected_units,
            ..
        }
        | crate::cgr1::Cgr1Decision::ScopedUnits {
            targets,
            affected_units,
            ..
        } => (targets, affected_units),
    };
    let mut crates = std::collections::BTreeSet::new();
    for u in affected_units {
        if let Some(c) = u.split(':').next()
            && !c.is_empty()
        {
            crates.insert(c.to_string());
        }
    }
    let mut labels: Vec<String> = Vec::new();
    for c in &crates {
        let mut clippy_lbl = String::from("clippy:");
        clippy_lbl.push_str(c);
        labels.push(clippy_lbl);
        let mut doc_lbl = String::from("doc:");
        doc_lbl.push_str(c);
        labels.push(doc_lbl);
    }
    labels.extend(targets.iter().cloned());
    if with_ratchet {
        labels.push("ratchet".into());
    }
    Some(executor::TargetPlan::parse(&labels))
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
