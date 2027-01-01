//! Static workspace analyzer (`carnage analyze -w <ws> [--json]`) and structural
//! ratchet (`carnage ratchet -w <ws>`) using AST inspection + `cargo metadata`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::visit::Visit;
use syn::{
    Attribute, Block, ExprMethodCall, ExprPath, Item, ItemMod, ItemUse, Signature, Visibility,
};

use crate::host::{LintHost, LintWorkspace};
use crate::rules_tiered::{
    EffectiveToggles, HotFinding, TieredOptions, audit_tiered_file, parse_crate_meta,
    parse_workspace_tiers, rule_matches_key,
};
use crate::tcb::{self, UnsafeInventory};
use crate::{promises, proven};

mod cache;
mod fast_build;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VelocityHotspot {
    pub crate_name: String,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub fn_name: String,
    pub blast_radius: String,
    pub reason: String,
    pub rdeps: usize,
    pub body_lines: usize,
    pub score: usize,
    pub verify_cmd: String,
    pub suggestion: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SansIoHotspot {
    pub crate_name: String,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub pattern: String,
    pub count: usize,
    pub suggestion: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BuildConfigGap {
    pub build_system: String,
    pub check: String,
    pub file: String,
    pub suggestion: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AnalyzeReport {
    pub workspace_crates: usize,
    pub tcb_crates: Vec<String>,
    pub isolated_fns: usize,
    pub dep_count: usize,
    pub proc_macro_deps: usize,
    pub unsafe_blocks: usize,
    pub panic_sites: usize,
    pub velocity_hotspots: Vec<VelocityHotspot>,
    pub sans_io_hotspots: Vec<SansIoHotspot>,
    pub build_config_gaps: Vec<BuildConfigGap>,
    pub hot_findings: Vec<HotFinding>,
    #[serde(skip)]
    pub dep_names: BTreeSet<String>,
    #[serde(skip)]
    pub proc_macro_names: BTreeSet<String>,
    #[serde(skip)]
    pub unsafe_sites: BTreeSet<String>,
    #[serde(skip)]
    pub todo_locations: BTreeSet<String>,
    #[serde(skip)]
    pub panic_locations: BTreeSet<String>,
    #[serde(skip)]
    pub monolith_files: BTreeSet<String>,
    #[serde(skip)]
    pub correctness_sites: BTreeSet<String>,
    #[serde(skip)]
    pub perf_sites: BTreeSet<String>,
    #[serde(skip)]
    pub tiered_safe_keys: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tcb_unsafe_inventory: BTreeMap<String, UnsafeInventory>,
}

impl AnalyzeReport {
    pub fn ratchet_keys(&self) -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        for h in &self.velocity_hotspots {
            if h.blast_radius == "pub-fanout" {
                keys.insert(format!("pub_fanout {}", h.crate_name));
            } else {
                let file = h.file.replace('\\', "/");
                keys.insert(format!("velocity {file}::{}", h.fn_name));
            }
        }
        for h in &self.sans_io_hotspots {
            let file = h.file.replace('\\', "/");
            keys.insert(format!("sans_io {file}::{}", h.pattern));
        }
        for g in &self.build_config_gaps {
            keys.insert(format!("build_config {}::{}", g.build_system, g.check));
        }
        for dep in &self.dep_names {
            keys.insert(format!("dep {dep}"));
        }
        for pm in &self.proc_macro_names {
            keys.insert(format!("proc_macro {pm}"));
        }
        for loc in &self.unsafe_sites {
            let loc = loc.replace('\\', "/");
            keys.insert(format!("unsafe {loc}"));
        }
        for loc in &self.panic_locations {
            let loc = loc.replace('\\', "/");
            keys.insert(format!("panic {loc}"));
        }
        for loc in &self.todo_locations {
            let loc = loc.replace('\\', "/");
            keys.insert(format!("todo {loc}"));
        }
        for path in &self.monolith_files {
            let path = path.replace('\\', "/");
            keys.insert(format!("monolith {path}"));
        }
        for loc in &self.correctness_sites {
            let loc = loc.replace('\\', "/");
            keys.insert(format!("correctness {loc}"));
        }
        for loc in &self.perf_sites {
            let loc = loc.replace('\\', "/");
            keys.insert(format!("perf {loc}"));
        }
        for h in &self.hot_findings {
            keys.insert(h.ratchet_key());
        }
        for k in &self.tiered_safe_keys {
            keys.insert(k.clone());
        }
        keys
    }
}

pub fn audit_build_config(workspace: &Path) -> Vec<BuildConfigGap> {
    let mut gaps = Vec::new();

    if workspace.join("Cargo.toml").exists() {
        let cfg_path = workspace.join(".cargo/config.toml");
        let cfg = fs::read_to_string(&cfg_path).unwrap_or_default();
        let active_lines: String = cfg
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        if !active_lines.contains("lld") && !active_lines.contains("mold") {
            gaps.push(BuildConfigGap {
                build_system: "cargo".to_string(),
                check: "fast_linker".to_string(),
                file: ".cargo/config.toml".to_string(),
                suggestion:
                    "Enable `lld` or `mold` in `.cargo/config.toml` for sub-second dev linking"
                        .to_string(),
            });
        }
        if !active_lines.contains("prefer-dynamic") {
            gaps.push(BuildConfigGap {
                build_system: "cargo".to_string(),
                check: "dynamic_linking".to_string(),
                file: ".cargo/config.toml".to_string(),
                suggestion: "Enable `-C prefer-dynamic` in dev `.cargo/config.toml` to avoid static relinking".to_string(),
            });
        }
        if !active_lines.contains("cranelift") {
            gaps.push(BuildConfigGap {
                build_system: "cargo".to_string(),
                check: "cranelift".to_string(),
                file: ".cargo/config.toml".to_string(),
                suggestion: "Install nightly `rustc-codegen-cranelift-preview` and set `codegen-backend = \"cranelift\"` for 2x-4x faster dev codegen".to_string(),
            });
        }
    }

    let mq = workspace.join(".mq.toml");
    if mq.exists() {
        let mut ratchet = false;
        let mut gate = false;
        let mut has_release_cargo = false;
        let mut has_dev_cargo = false;
        let raw = fs::read_to_string(mq).unwrap_or_default();
        for (key, value) in crate::toml_fields::fields(&raw, "gates") {
            if matches!(key.as_str(), "name" | "needs" | "paths") {
                continue;
            }
            for cmd in crate::toml_fields::strings(&value) {
                if cmd.contains(['#', '|', ';', '\n']) {
                    continue;
                }
                let segments: Vec<&str> = cmd.split("&&").collect();
                if segments
                    .iter()
                    .any(|seg| seg.trim().is_empty() || seg.contains('&'))
                {
                    continue;
                }
                for seg in segments {
                    let words: Vec<_> = seg
                        .split_whitespace()
                        .skip_while(|w| {
                            w.split_once('=').is_some_and(|(k, _)| {
                                !k.is_empty()
                                    && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                            })
                        })
                        .collect();
                    if words.iter().any(|arg| matches!(*arg, "--help" | "-h")) {
                        continue;
                    }
                    if let ["cargo", sub @ ("build" | "check" | "test"), rest @ ..] =
                        words.as_slice()
                    {
                        if rest.contains(&"--release") {
                            has_release_cargo = true;
                        } else if matches!(*sub, "check" | "test") {
                            has_dev_cargo = true;
                        }
                    }
                    let args = match words.as_slice() {
                        [bin, rest @ ..]
                            if *bin == "carnage" || bin.ends_with("/carnage") =>
                        {
                            rest
                        }
                        ["cargo", "run", opts @ ..] => {
                            let Some(i) = opts.windows(2).position(|w| w == ["--bin", "carnage"])
                            else {
                                continue;
                            };
                            &opts[i + 2..]
                        }
                        _ => continue,
                    };
                    match args.strip_prefix(&["--"]).unwrap_or(args) {
                        ["check" | "test", ..] => gate = true,
                        ["ratchet", flags @ ..] if flags.contains(&"--check") => ratchet = true,
                        _ => {}
                    }
                }
            }
        }
        // Release-only final verification gates (with `carnage ratchet --check` and
        // `cargo build/test --release`, no dev `cargo check/test`) should not be forced
        // to add dev-mode `carnage check`.
        if ratchet && has_release_cargo && !has_dev_cargo {
            gate = true;
        }
        for (ok, check, cmd) in [
            (ratchet, "carnage_ratchet", "ratchet -w . --check"),
            (gate, "carnage_gate", "check -w ."),
        ] {
            if !ok {
                gaps.push(BuildConfigGap {
                    build_system: "mq".into(),
                    check: check.into(),
                    file: ".mq.toml".into(),
                    suggestion: format!("Add `carnage {cmd}` to the merge queue"),
                });
            }
        }
    }

    let is_bazel = workspace.join("MODULE.bazel").exists()
        || workspace.join("WORKSPACE").exists()
        || workspace.join("WORKSPACE.bazel").exists();
    if is_bazel {
        let bazelrc = fs::read_to_string(workspace.join(".bazelrc")).unwrap_or_default();
        let active_rc: String = bazelrc
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        if !active_rc.contains("lld") && !active_rc.contains("mold") {
            gaps.push(BuildConfigGap {
                build_system: "bazel".to_string(),
                check: "fast_linker".to_string(),
                file: ".bazelrc".to_string(),
                suggestion:
                    "Enable `lld` or `mold` in `.bazelrc` for faster fastbuild/test linking"
                        .to_string(),
            });
        }
        if !active_rc.contains("pipelined_compilation") {
            gaps.push(BuildConfigGap {
                build_system: "bazel".to_string(),
                check: "pipelined_compilation".to_string(),
                file: ".bazelrc".to_string(),
                suggestion:
                    "Enable `--@rules_rust//rust/settings:pipelined_compilation=true` in `.bazelrc`"
                        .to_string(),
            });
        }
        if !active_rc.contains("carnage_header") {
            gaps.push(BuildConfigGap {
                build_system: "bazel".to_string(),
                check: "carnage_header".to_string(),
                file: ".bazelrc".to_string(),
                suggestion:
                    "Wire `@carnage//crates/carnage:carnage_header` for Bazel Turbine early cutoff"
                        .to_string(),
            });
        }
    }

    gaps
}

pub(crate) fn is_test_attr(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        if attr.path().is_ident("test") {
            return true;
        }
        if attr.path().is_ident("cfg") {
            let mut is_cfg_test = false;
            let _ = attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("test") {
                    is_cfg_test = true;
                }
                Ok(())
            });
            if is_cfg_test {
                return true;
            }
        }
    }
    false
}

mod ast_audit;
mod deps;
pub use ast_audit::{AstAuditVisitor, DependencyResult, check_pub_fanout_hotspot, has_workspace_dep_glob, is_test_source_path};
pub use deps::{DependencyAudit, audit_formal_workspace, dependency_closures, host_target_triple, offline_metadata, parse_cargo_lock_dep_names, parse_cargo_metadata};
use ast_audit::*;
use deps::*;

struct CrateCtx<'a> {
    manifest_dir: &'a Path,
    is_core: bool,
    excluded: bool,
    checks_proofs: bool,
    audit_deps: bool,
    native_forbid_unsafe: bool,
    inherits_ws_lints: bool,
    name: &'a str,
    rdeps: usize,
    meta: crate::rules_tiered::CrateMeta,
    dep_lib_names: BTreeSet<String>,
    root_rel: String,
    binary: bool,
    root: &'a Path,
    ctx_hash: [u8; 32],
}

fn key_covered_by_native_clippy(key: &str, ws_lints: &crate::os_seam::NativeLintConfig) -> bool {
    if key.ends_with("::long_fn") && ws_lints.denies_clippy("too_many_lines") {
        return true;
    }
    if key.ends_with("::await_under_lock") && ws_lints.denies_clippy("await_holding_lock") {
        return true;
    }
    if key.starts_with("lock_unwrap ")
        && ws_lints.denies_clippy("unwrap_used")
        && ws_lints.denies_clippy("expect_used")
    {
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn analyze_single_file(
    host: &dyn LintHost,
    ctx: &CrateCtx<'_>,
    file_path: &Path,
    rel: &str,
    crate_rel: &str,
    src: &str,
    integration_test: bool,
    ws_tiers: &crate::rules_tiered::WorkspaceTiers,
    ws_lints: &crate::os_seam::NativeLintConfig,
) -> Result<cache::CachedFileResult, String> {
    let mut out = cache::CachedFileResult::default();
    if ws_tiers.is_excluded(rel) {
        return Ok(out);
    }
    let (eff_ws, eff_meta) = ws_tiers.resolve_for_file(rel, &ctx.meta);
    let eff_check_proofs = eff_ws.verify || eff_ws.proven;
    let parsed = syn::parse_file(src).map_err(|e| format!("parse {}: {e}", file_path.display()))?;
    let toggles = EffectiveToggles::for_crate(&eff_ws, &eff_meta);

    if eff_check_proofs {
        let scan = proven::scan_proven_rust_file(rel, &parsed);
        if scan.has_property_or_model_test {
            out.has_proven_test = true;
        }
        out.tiered_safe_keys.extend(
            scan.ignored_proof_keys
                .into_iter()
                .filter(|k| !toggles.is_disabled_key(k)),
        );
    }
    let is_test_src = integration_test || is_test_source_path(crate_rel);
    if eff_check_proofs && is_test_src {
        return Ok(out);
    }
    let is_bin = ctx.binary || crate_rel.contains("/bin/") || crate_rel.ends_with("/main.rs");
    let safe_tier = eff_ws.safe;
    let is_hot = eff_meta.file_is_hot(rel);
    let run_safe = safe_tier || toggles.activates_safe();
    let run_live = eff_ws.live || toggles.activates_live();
    let run_verify = eff_ws.verify || toggles.activates_verify();
    let run_unsorted_read_dir = toggles.is_enabled_key("verify x::y::unsorted_read_dir");
    let run_os_seam = toggles
        .enable
        .iter()
        .any(|t| t == "os_seam" || t.starts_with("os_seam::"));
    let run_test_impure = toggles.is_enabled_key("test_impure");
    let run_hot = is_hot || toggles.activates_hot();
    if run_safe
        || run_live
        || run_verify
        || run_unsorted_read_dir
        || run_os_seam
        || run_test_impure
        || eff_meta.tcb
        || run_hot
    {
        let (hot, safe) = audit_tiered_file(
            ctx.name,
            rel,
            &parsed,
            TieredOptions {
                safe: run_safe,
                live: run_live,
                verify: run_verify,
                unsorted_read_dir: run_unsorted_read_dir,
                os_seam: run_os_seam,
                test_impure: run_test_impure,
                impure_test_collector: host.impure_test_collector(),
                tcb: eff_meta.requires_forbid_unsafe(safe_tier),
                native_forbid_unsafe: ctx.native_forbid_unsafe,
                allow_io: eff_meta.file_allows_io(crate_rel),
                allow_os: eff_meta.file_allows_os(crate_rel),
                test: is_test_src,
                root: file_path == ctx.root,
                hot: run_hot,
                bytes: src.len(),
                binary: is_bin,
            },
        );
        let dedup_large_enum = ctx.inherits_ws_lints && ws_lints.denies_clippy("large_enum_variant");
        let dedup_boxed = ctx.inherits_ws_lints
            && ws_lints.denies_clippy("vec_box")
            && ws_lints.denies_clippy("linkedlist");
        out.hot_findings.extend(hot.into_iter().filter(|f| {
            toggles.keep_hot_rule(&f.rule, is_hot)
                && !(dedup_large_enum && f.rule == "large_enum_variant")
                && !(dedup_boxed && f.rule == "boxed_collection")
        }));
        out.tiered_safe_keys.extend(safe.into_iter().filter(|k| {
            toggles.keep_tiered_key(k, safe_tier, eff_meta.tcb, eff_ws.live, eff_ws.verify)
                && !(ctx.inherits_ws_lints && key_covered_by_native_clippy(k, ws_lints))
        }));
    }
    if is_test_src {
        return Ok(out);
    }
    if eff_ws.live
        || eff_ws.promises
        || toggles.is_enabled_key("promises high_cardinality_label")
    {
        out.tiered_safe_keys.extend(
            promises::audit_metric_labels_file(rel, &parsed)
                .into_iter()
                .filter(|k| !toggles.is_disabled_key(k)),
        );
    }
    if (!is_bin || eff_meta.tcb) && eff_meta.file_requires_tcb(safe_tier, crate_rel) {
        let (inventory, keys) = tcb::audit_tcb_file(rel, &parsed);
        out.inventory = Some(inventory);
        out.tiered_safe_keys
            .extend(keys.into_iter().filter(|k| !toggles.is_disabled_key(k)));
    }
    if src.lines().count() > MONOLITH_LINE_LIMIT
        && !toggles.is_disabled_key(&format!("monolith {rel}"))
    {
        out.monolith_file = Some(rel.to_owned());
    }
    let skip_sans_io = is_bin || (safe_tier && eff_meta.file_allows_io(crate_rel));
    out.pub_count = count_pub_items(&parsed.items);

    let mut visitor = AstAuditVisitor {
        host,
        crate_name: ctx.name,
        rel_file: rel,
        rdeps: ctx.rdeps,
        skip_sans_io,
        workspace_dep_lib_names: &ctx.dep_lib_names,
        in_loop: false,
        cold: false,
        current_fn: None,
        isolated_fns: 0,
        unsafe_blocks: 0,
        panic_sites: 0,
        unsafe_sites: BTreeSet::new(),
        todo_locations: BTreeSet::new(),
        panic_locations: BTreeSet::new(),
        correctness_sites: BTreeSet::new(),
        perf_sites: BTreeSet::new(),
        velocity_hotspots: Vec::new(),
        io_hits: BTreeMap::new(),
    };
    for item in &parsed.items {
        if let Item::Mod(m) = item
            && is_test_attr(&m.attrs)
        {
            continue;
        }
        visitor.visit_item(item);
    }

    out.isolated_fns = visitor.isolated_fns;
    out.unsafe_blocks = visitor.unsafe_blocks;
    out.panic_sites = visitor.panic_sites;
    out.unsafe_sites = visitor.unsafe_sites;
    if !(ctx.inherits_ws_lints
        && ws_lints.denies_clippy("todo")
        && ws_lints.denies_clippy("unimplemented"))
    {
        out.todo_locations = visitor.todo_locations;
    }
    if !(ctx.inherits_ws_lints
        && ws_lints.denies_clippy("unwrap_used")
        && ws_lints.denies_clippy("expect_used")
        && ws_lints.denies_clippy("panic"))
    {
        out.panic_locations = visitor.panic_locations;
    }
    if !(ctx.inherits_ws_lints && ws_lints.denies_clippy("dbg_macro")) {
        out.correctness_sites = visitor.correctness_sites;
    }
    if ctx.inherits_ws_lints && ws_lints.denies_clippy("inline_always") {
        out.perf_sites = visitor
            .perf_sites
            .into_iter()
            .filter(|s| !s.ends_with("::large_inline_always"))
            .collect();
    } else {
        out.perf_sites = visitor.perf_sites;
    }
    out.velocity_hotspots = visitor.velocity_hotspots;
    for (pat, (count, start_line, end_line, suggestion)) in visitor.io_hits {
        out.sans_io_hotspots.push(SansIoHotspot {
            crate_name: ctx.name.to_string(),
            file: rel.to_owned(),
            start_line,
            end_line,
            pattern: pat.to_string(),
            count,
            suggestion: suggestion.to_string(),
        });
    }
    Ok(out)
}

pub fn run_analyze_with_host(
    workspace: &Path,
    host: &(dyn LintHost + Sync),
) -> Result<AnalyzeReport, String> {
    let bin_key = cache::bin_cache_key();
    let host_triple = host_target_triple().unwrap_or_default();
    let cached_meta = cache::try_load_meta_cache(workspace, &bin_key, &host_triple, host);
    let (state, cached_dep_info) = match cached_meta {
        Some((st, dep, c_tcb, c_all)) => (st, Some((dep, c_tcb, c_all))),
        None => (host.discover_workspace(workspace)?, None),
    };
    let ws_canon = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let manifest = fs::read_to_string(workspace.join("Cargo.toml"))
        .map_err(|e| format!("read workspace manifest: {e}"))?;
    let clippy_toml = fs::read_to_string(workspace.join("clippy.toml")).ok();
    let ws_tiers = parse_workspace_tiers(&manifest);
    let ws_lints = crate::os_seam::parse_native_lints(&manifest, clippy_toml.as_deref());
    let mut workspace_keys = BTreeSet::new();
    let mut fast_build_keys = BTreeSet::new();
    let mut member_lint_audits: Vec<(String, String, bool, bool)> = Vec::new();
    if ws_tiers.promises {
        let specs = promises::parse_workspace_promises(&manifest);
        let names = state.crates.keys().cloned().collect::<Vec<_>>();
        workspace_keys = promises::audit_workspace_promises(&specs, &names);
    }
    let check_proofs = ws_tiers.verify || ws_tiers.proven;
    if check_proofs {
        workspace_keys.extend(
            audit_formal_workspace(workspace).map_err(|e| format!("read formal artifacts: {e}"))?,
        );
    }

    let mut crate_ctxs: Vec<CrateCtx<'_>> = Vec::with_capacity(state.crates.len());
    // Flatten all files across crates and sort largest-first (LPT) so huge crates never stall one core.
    let mut work_items: Vec<(usize, u64, &Path, bool)> = Vec::new();
    for (crate_name, info) in &state.crates {
        let cidx = crate_ctxs.len();
        let member_toml = fs::read_to_string(info.manifest_dir.join("Cargo.toml"))
            .map_err(|e| format!("read {crate_name} manifest: {e}"))?;
        let meta = parse_crate_meta(&member_toml);
        let is_ws_root = fs::canonicalize(&info.manifest_dir)
            .map(|p| p == ws_canon)
            .unwrap_or(info.manifest_dir == workspace);
        let inherits_ws_lints =
            is_ws_root || crate::os_seam::crate_inherits_workspace_lints(&member_toml);
        let native_forbid_unsafe =
            crate::os_seam::crate_has_native_forbid_unsafe(&member_toml, &ws_lints, is_ws_root);
        let dep_lib_names: BTreeSet<String> = state
            .crates
            .values()
            .filter(|c| c.name != *crate_name)
            .map(|c| c.lib_name.clone())
            .collect();
        let root = info.src_root.as_path();
        if info.rs_files.binary_search(&info.src_root).is_err() {
            return Err(format!("missing crate root: {}", root.display()));
        }
        let root_rel = root
            .strip_prefix(&ws_canon)
            .or_else(|_| root.strip_prefix(workspace))
            .unwrap_or(root)
            .display()
            .to_string();
        let crate_excluded = ws_tiers.is_excluded(&root_rel);
        let (crate_ws, crate_meta) = ws_tiers.resolve_for_file(&root_rel, &meta);
        let toggles = EffectiveToggles::for_crate(&crate_ws, &crate_meta);
        if !crate_excluded && (crate_ws.safe || crate_meta.tcb) {
            let build_rs_path = info.manifest_dir.join("build.rs");
            let build_rs_rel = build_rs_path
                .strip_prefix(&ws_canon)
                .or_else(|_| build_rs_path.strip_prefix(workspace))
                .unwrap_or(&build_rs_path)
                .display()
                .to_string();
            let build_key = format!("build_script {crate_name}");
            if build_rs_path.is_file()
                && !ws_tiers.is_excluded(&build_rs_rel)
                && !toggles.is_disabled_key(&build_key)
            {
                workspace_keys.insert(build_key);
            }
            let mono_key = format!("monolith_crate {crate_name}");
            if info.rdeps.len() >= 2
                && !toggles.is_disabled_key(&mono_key)
                && info
                    .rs_files
                    .iter()
                    .filter(|file| {
                        let rel_file = file
                            .strip_prefix(&ws_canon)
                            .or_else(|_| file.strip_prefix(workspace))
                            .unwrap_or(file)
                            .display()
                            .to_string();
                        !ws_tiers.is_excluded(&rel_file)
                            && !is_test_source_path(
                                &file
                                    .strip_prefix(&info.manifest_dir)
                                    .unwrap_or(file)
                                    .to_string_lossy(),
                            )
                    })
                    .nth(40)
                    .is_some()
            {
                workspace_keys.insert(mono_key);
            }
        }
        if !crate_excluded {
            fast_build_keys.extend(fast_build::audit_fast_build_crate(
                &state,
                info,
                crate_name,
                crate_ws.fast,
                &toggles,
                host,
            ));
            workspace_keys.extend(meta.config_conflicts(crate_name));
            let os_seam_enabled = toggles
                .enable
                .iter()
                .any(|t| t == "os_seam" || t.starts_with("os_seam::"));
            if os_seam_enabled {
                let crate_has_allow_os = !crate_meta.allow_os.is_none()
                    || info.rs_files.iter().any(|p| {
                        let rf = p
                            .strip_prefix(&ws_canon)
                            .or_else(|_| p.strip_prefix(workspace))
                            .unwrap_or(p)
                            .display()
                            .to_string();
                        let (_, fm) = ws_tiers.resolve_for_file(&rf, &meta);
                        let cr = p
                            .strip_prefix(&info.manifest_dir)
                            .unwrap_or(p)
                            .to_string_lossy();
                        fm.file_allows_os(&cr)
                    });
                workspace_keys.extend(
                    crate::os_seam::audit_os_seam_manifest(
                        crate_name,
                        &member_toml,
                        crate_has_allow_os,
                    )
                    .into_iter()
                    .filter(|k| !toggles.is_disabled_key(k)),
                );
            }
            let has_override_grant = info.is_bin_only
                || !crate_meta.allow_io.is_none()
                || !crate_meta.allow_ffi.is_none()
                || !crate_meta.allow_os.is_none();
            member_lint_audits.push((
                crate_name.clone(),
                member_toml,
                is_ws_root,
                has_override_grant,
            ));
        }
        let crate_checks_proofs = !crate_excluded && (crate_ws.verify || crate_ws.proven);
        let integration = info.integration_test_files.iter().filter(|path| {
            if info.rs_files.binary_search(path).is_ok() {
                return false;
            }
            let test_rel = path
                .strip_prefix(&ws_canon)
                .or_else(|_| path.strip_prefix(workspace))
                .unwrap_or(path)
                .display()
                .to_string();
            if ws_tiers.is_excluded(&test_rel) {
                return false;
            }
            if crate_checks_proofs {
                return true;
            }
            let (t_ws, _) = ws_tiers.resolve_for_file(&test_rel, &meta);
            t_ws.verify || t_ws.proven
        });
        for (file_path, integration_test) in info
            .rs_files
            .iter()
            .map(|path| (path, false))
            .chain(integration.map(|path| (path, true)))
        {
            let bytes = fs::metadata(file_path).map(|m| m.len()).unwrap_or(0);
            work_items.push((cidx, bytes, file_path.as_path(), integration_test));
        }
        let is_core = !crate_excluded
            && (crate_meta.tcb || (!info.is_bin_only && crate_meta.is_tcb_crate(crate_ws.safe)));
        let ctx_hash = cache::crate_context_hash(
            crate_name.as_str(),
            info.rdeps.len(),
            is_core,
            info.is_bin_only,
            check_proofs,
            native_forbid_unsafe,
            inherits_ws_lints,
            &ws_tiers,
            &ws_lints,
            &meta,
            &dep_lib_names,
        );
        crate_ctxs.push(CrateCtx {
            is_core,
            excluded: crate_excluded,
            checks_proofs: crate_checks_proofs,
            manifest_dir: &info.manifest_dir,
            audit_deps: !crate_excluded
                && (crate_meta.allowed_deps.is_some()
                    || is_core
                    || (crate_ws.safe
                        && !info.is_bin_only
                        && !crate_meta.allow_ffi.is_all()
                        && !crate_meta.allow_io.is_all())),
            native_forbid_unsafe,
            inherits_ws_lints,
            name: crate_name.as_str(),
            rdeps: info.rdeps.len(),
            meta,
            dep_lib_names,
            root_rel,
            binary: info.is_bin_only,
            root,
            ctx_hash,
        });
    }
    work_items.sort_by_key(|a| std::cmp::Reverse(a.1));

    let max_workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let has_proven_test = AtomicBool::new(false);
    let next_idx = AtomicUsize::new(0);

    // Overlap `query_dependencies` (`cargo metadata`) with the work-stealing AST workers.
    // Crate contexts preserve the workspace BTreeMap's name order.
    let tcb_crates: Vec<_> = crate_ctxs
        .iter()
        .filter(|ctx| ctx.is_core)
        .map(|ctx| ctx.name.to_owned())
        .collect();
    let has_tcb = crate_ctxs.iter().any(|ctx| ctx.audit_deps);
    let all_targets_first = crate_ctxs.iter().any(|ctx| ctx.meta.allowed_deps.is_some());
    let reusable_dep = match cached_dep_info {
        Some((dep, c_tcb, c_all)) if c_tcb == has_tcb && c_all == all_targets_first => Some(dep),
        _ => None,
    };
    let meta_cache_miss = reusable_dep.is_none();
    let mut ast_cache = cache::load_ast_cache(workspace, &bin_key, host);
    // Avoid spawning 30 OS threads when most files are expected to hit the warm AST cache.
    let worker_cap = if ast_cache.files.len() >= work_items.len() && !work_items.is_empty() {
        4.min(max_workers)
    } else {
        max_workers
    };
    let workers = worker_cap.min(work_items.len().max(1));
    let (dep_audit, per_worker) = std::thread::scope(|s| {
        let dep_handle = match reusable_dep {
            Some(dep) => s.spawn(move || Ok(dep)),
            None => s.spawn(|| query_dependencies(workspace, &state, has_tcb, all_targets_first)),
        };
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let work_ref = &work_items;
            let ctxs_ref = &crate_ctxs;
            let next_ref = &next_idx;
            let ws_canon_ref = &ws_canon;
            let has_proven_test = &has_proven_test;
            let ws_tiers_ref = &ws_tiers;
            let ws_lints_ref = &ws_lints;
            let ast_cache_ref = &ast_cache;
            handles.push(s.spawn(move || {
                let mut isolated_fns = 0usize;
                let mut unsafe_blocks = 0usize;
                let mut panic_sites = 0usize;
                let mut unsafe_sites = BTreeSet::new();
                let mut todo_locations = BTreeSet::new();
                let mut panic_locations = BTreeSet::new();
                let mut monolith_files = BTreeSet::new();
                let mut correctness_sites = BTreeSet::new();
                let mut perf_sites = BTreeSet::new();
                let mut hot_findings = Vec::new();
                let mut tiered_safe_keys = BTreeSet::new();
                let mut inventories = BTreeMap::new();
                let mut velocity_hotspots = Vec::new();
                let mut sans_io_hotspots = Vec::new();
                let mut crate_pub_counts = vec![0usize; ctxs_ref.len()];
                let mut seen_rels = Vec::new();
                let mut cache_updates = Vec::new();

                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(&(cidx, _, file_path, integration_test)) = work_ref.get(idx) else {
                        break;
                    };
                    let ctx = &ctxs_ref[cidx];
                    let src = fs::read_to_string(file_path)
                        .map_err(|e| format!("read {}: {e}", file_path.display()))?;
                    let rel = file_path
                        .strip_prefix(ws_canon_ref)
                        .or_else(|_| file_path.strip_prefix(workspace))
                        .unwrap_or(file_path)
                        .display()
                        .to_string();
                    let crate_rel = file_path
                        .strip_prefix(ctx.manifest_dir)
                        .map_err(|e| format!("crate path {}: {e}", file_path.display()))?
                        .to_string_lossy();
                    let content_hash = cache::hash_bytes(src.as_bytes());
                    let context_hash = cache::file_context_hash(
                        &ctx.ctx_hash,
                        &crate_rel,
                        file_path == ctx.root,
                        integration_test,
                    );
                    let file_res = match ast_cache_ref.files.get(&rel) {
                        Some(entry)
                            if entry.content_hash == content_hash
                                && entry.context_hash == context_hash =>
                        {
                            entry.result.clone()
                        }
                        _ => {
                            let res = analyze_single_file(
                                host,
                                ctx,
                                file_path,
                                &rel,
                                &crate_rel,
                                &src,
                                integration_test,
                                ws_tiers_ref,
                                ws_lints_ref,
                            )?;
                            cache_updates.push((
                                rel.clone(),
                                cache::CachedFileEntry {
                                    content_hash,
                                    context_hash,
                                    result: res.clone(),
                                },
                            ));
                            res
                        }
                    };
                    seen_rels.push(rel.clone());

                    if file_res.has_proven_test {
                        has_proven_test.store(true, Ordering::Relaxed);
                    }
                    isolated_fns += file_res.isolated_fns;
                    unsafe_blocks += file_res.unsafe_blocks;
                    panic_sites += file_res.panic_sites;
                    unsafe_sites.extend(file_res.unsafe_sites);
                    todo_locations.extend(file_res.todo_locations);
                    panic_locations.extend(file_res.panic_locations);
                    if let Some(m) = file_res.monolith_file {
                        monolith_files.insert(m);
                    }
                    correctness_sites.extend(file_res.correctness_sites);
                    perf_sites.extend(file_res.perf_sites);
                    hot_findings.extend(file_res.hot_findings);
                    tiered_safe_keys.extend(file_res.tiered_safe_keys);
                    if let Some(inv) = file_res.inventory {
                        inventories.insert(rel, inv);
                    }
                    velocity_hotspots.extend(file_res.velocity_hotspots);
                    sans_io_hotspots.extend(file_res.sans_io_hotspots);
                    crate_pub_counts[cidx] += file_res.pub_count;
                }
                Ok::<_, String>((
                    isolated_fns,
                    unsafe_blocks,
                    panic_sites,
                    unsafe_sites,
                    todo_locations,
                    panic_locations,
                    monolith_files,
                    correctness_sites,
                    perf_sites,
                    hot_findings,
                    tiered_safe_keys,
                    inventories,
                    velocity_hotspots,
                    sans_io_hotspots,
                    crate_pub_counts,
                    seen_rels,
                    cache_updates,
                ))
            }));
        }
        // Join every worker before propagating errors so scope cannot rethrow a second panic.
        let dep = dep_handle.join().map_err(|_| "dependency worker panicked");
        let mut chunks = Vec::with_capacity(workers);
        for handle in handles {
            chunks.push(
                handle
                    .join()
                    .map_err(|_| "analysis worker panicked".to_owned())
                    .flatten(),
            );
        }
        Ok::<_, String>((dep??, chunks.into_iter().collect::<Result<Vec<_>, _>>()?))
    })?;
    if meta_cache_miss {
        cache::save_meta_cache(
            workspace,
            &bin_key,
            &host_triple,
            has_tcb,
            all_targets_first,
            &state,
            &dep_audit,
            host,
        );
    }

    let mut isolated_fns = 0usize;
    let mut unsafe_blocks = 0usize;
    let mut panic_sites = 0usize;
    let mut unsafe_sites = BTreeSet::new();
    let mut todo_locations = BTreeSet::new();
    let mut panic_locations = BTreeSet::new();
    let mut monolith_files = BTreeSet::new();
    let mut correctness_sites = BTreeSet::new();
    let mut perf_sites = BTreeSet::new();
    let mut hot_findings = Vec::new();
    let mut tiered_safe_keys = workspace_keys;
    let mut tcb_unsafe_inventory = BTreeMap::new();
    let any_proof_check = crate_ctxs.iter().any(|ctx| ctx.checks_proofs);
    if any_proof_check && !has_proven_test.load(Ordering::Relaxed) {
        // Preserve the legacy single-crate safety audit key.
        let scope = match crate_ctxs.as_slice() {
            [ctx] if ctx.audit_deps => ctx.name,
            _ => "workspace",
        };
        if crate_ctxs.iter().any(|ctx| !ctx.excluded) {
            tiered_safe_keys.insert(format!("proven {scope}::missing_property_or_model_test"));
        }
        for ctx in crate_ctxs
            .iter()
            .filter(|ctx| ctx.meta.tcb && ctx.checks_proofs)
        {
            let (c_ws, c_meta) = ws_tiers.resolve_for_file(&ctx.root_rel, &ctx.meta);
            let toggles = EffectiveToggles::for_crate(&c_ws, &c_meta);
            let key = format!("proven {}::missing_property_or_model_test", ctx.name);
            if !toggles.is_disabled_key(&key) {
                tiered_safe_keys.insert(key);
            }
        }
    }
    for ctx in crate_ctxs.iter().filter(|ctx| ctx.audit_deps) {
        let deps = dep_audit
            .transitive_deps
            .get(ctx.name)
            .ok_or_else(|| format!("cargo metadata missing TCB crate {}", ctx.name))?;
        let (c_ws, c_meta) = ws_tiers.resolve_for_file(&ctx.root_rel, &ctx.meta);
        let toggles = EffectiveToggles::for_crate(&c_ws, &c_meta);
        tiered_safe_keys.extend(
            tcb::audit_tcb_deps_with_native(
                ctx.name,
                deps,
                ctx.meta.allowed_deps.as_deref(),
                &ctx.meta.allow_native,
            )
            .into_iter()
            .filter(|k| !toggles.is_disabled_key(k)),
        );
    }
    // Apply workspace-level `disable` only to workspace/dependency keys; per-file keys
    // and `fast_build_keys` already applied resolved path + crate EffectiveToggles.
    if !ws_tiers.disable.is_empty() {
        tiered_safe_keys.retain(|k| !ws_tiers.disable.iter().any(|t| rule_matches_key(t, k)));
    }
    let mut velocity_hotspots = Vec::new();
    let mut sans_io_hotspots = Vec::new();
    let mut total_pub_counts = vec![0usize; crate_ctxs.len()];
    let mut active_rels = BTreeSet::new();
    let mut ast_dirty = false;
    for (
        iso,
        uns,
        pan,
        u_sites,
        todo_locs,
        p_locs,
        m_files,
        c_sites,
        pf_sites,
        h_finds,
        t_safe,
        inventories,
        vel,
        sio,
        pub_counts,
        seen_rels,
        cache_updates,
    ) in per_worker
    {
        isolated_fns += iso;
        unsafe_blocks += uns;
        panic_sites += pan;
        unsafe_sites.extend(u_sites);
        todo_locations.extend(todo_locs);
        panic_locations.extend(p_locs);
        monolith_files.extend(m_files);
        correctness_sites.extend(c_sites);
        perf_sites.extend(pf_sites);
        hot_findings.extend(h_finds);
        tiered_safe_keys.extend(t_safe);
        tcb_unsafe_inventory.extend(inventories);
        velocity_hotspots.extend(vel);
        sans_io_hotspots.extend(sio);
        for (dst, src) in total_pub_counts.iter_mut().zip(pub_counts) {
            *dst += src;
        }
        active_rels.extend(seen_rels);
        if !cache_updates.is_empty() {
            ast_dirty = true;
            for (k, v) in cache_updates {
                ast_cache.files.insert(k, v);
            }
        }
    }
    if ast_cache.files.len() != active_rels.len() {
        ast_cache.files.retain(|k, _| active_rels.contains(k));
        ast_dirty = true;
    }
    if ast_dirty {
        cache::save_ast_cache(workspace, &ast_cache, host);
    }
    for (ctx, pub_items) in crate_ctxs.iter().zip(total_pub_counts) {
        if let Some(fanout) =
            check_pub_fanout_hotspot(ctx.name, &ctx.root_rel, pub_items, ctx.rdeps)
        {
            velocity_hotspots.push(fanout);
        }
    }
    hot_findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule.cmp(&b.rule))
    });

    velocity_hotspots.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.start_line.cmp(&b.start_line))
    });
    sans_io_hotspots.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.pattern.cmp(&b.pattern))
    });

    if ws_tiers.enable.iter().any(|t| t == "dup_dep") {
        let mut all_dups = dep_audit.duplicates.clone();
        if let Ok(lock_raw) = fs::read_to_string(workspace.join("Cargo.lock")) {
            let member_names: BTreeSet<String> = state.crates.keys().cloned().collect();
            let (_, _, lock_dups) = parse_cargo_lock_dep_names(&lock_raw, &member_names);
            all_dups.extend(lock_dups);
        }
        for dup in &all_dups {
            let key = ["dup_dep ", dup.as_str()].concat();
            if !ws_tiers.disable.iter().any(|t| rule_matches_key(t, &key)) {
                tiered_safe_keys.insert(key);
            }
        }
    }
    let mut raw_build_gaps = audit_build_config(workspace);
    if ws_tiers.enable.iter().any(|t| t == "native_lints") {
        raw_build_gaps.extend(crate::os_seam::audit_native_lint_config(
            &ws_tiers,
            &ws_lints,
            &member_lint_audits,
        ));
    }
    let build_config_gaps: Vec<BuildConfigGap> = raw_build_gaps
        .into_iter()
        .filter(|g| {
            let key = format!("build_config {}::{}", g.build_system, g.check);
            !ws_tiers.disable.iter().any(|t| rule_matches_key(t, &key))
        })
        .collect();
    // `fast_build_keys` already evaluated per-crate EffectiveToggles (including path/crate
    // `enable` overriding workspace `disable`).
    tiered_safe_keys.extend(fast_build_keys);

    Ok(AnalyzeReport {
        workspace_crates: state.crates.len(),
        isolated_fns,
        dep_count: dep_audit.dep_count,
        proc_macro_deps: dep_audit.proc_macro_deps,
        unsafe_blocks,
        panic_sites,
        velocity_hotspots,
        sans_io_hotspots,
        build_config_gaps,
        hot_findings,
        dep_names: dep_audit.dep_names,
        proc_macro_names: dep_audit.proc_macro_names,
        unsafe_sites,
        todo_locations,
        panic_locations,
        monolith_files,
        correctness_sites,
        perf_sites,
        tiered_safe_keys,
        tcb_crates,
        tcb_unsafe_inventory,
    })
}

pub use crate::ratchet::*;

pub fn run_ratchet_with_host(
    workspace: &Path,
    update: bool,
    check_only: bool,
    host: &(dyn LintHost + Sync),
) -> Result<RatchetResult, String> {
    run_ratchet_with_unlock_and_host(workspace, update, check_only, false, &BTreeSet::new(), host)
}

pub fn ratchet_read_only(check_only: bool) -> bool {
    check_only
        || std::env::var_os("CI").is_some()
        || std::env::var_os("CARNAGE_RATCHET_READONLY").is_some()
}

pub fn run_ratchet_with_unlock_and_host(
    workspace: &Path,
    update: bool,
    check_only: bool,
    unlock: bool,
    categories: &BTreeSet<String>,
    host: &(dyn LintHost + Sync),
) -> Result<RatchetResult, String> {
    let read_only = ratchet_read_only(check_only);
    if update && read_only {
        return Err("cannot update ratchet in read-only mode".into());
    }
    if !categories.is_empty() && (update || !read_only) {
        return Err("cannot combine --categories with baseline writes; pass --check".into());
    }
    let path = workspace.join(".carnage/ratchet.txt");
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => Some(raw),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("read ratchet: {e}")),
    };
    if read_only && raw.is_none() {
        let legacy_path = workspace.join(".carnage/ratchet.json");
        if legacy_path.exists() {
            return Err(format!(
                "ratchet baseline missing in read-only mode: {} (found legacy {}; run `carnage ratchet --init` to migrate)",
                path.display(),
                legacy_path.display()
            ));
        }
        return Err(format!(
            "ratchet baseline missing in read-only mode: {}",
            path.display()
        ));
    }
    let current = crate::ratchet::filter_ratchet_keys(
        &run_analyze_with_host(workspace, host)?.ratchet_keys(),
        categories,
    );
    let mut locks = raw.as_deref().map(parse_ratchet_locks).unwrap_or_default();
    if !categories.is_empty() {
        locks.retain(|cat| categories.contains(cat));
    }
    let result = if update || raw.is_none() {
        let mut result = evaluate_ratchet_with_locks(&current, &locks, &current);
        if !result.ok {
            if !unlock {
                return Err(format!(
                    "{} (use --unlock to update)",
                    result.regressions.join(", ")
                ));
            }
            locks.retain(|cat| !result.category_counts.contains_key(cat));
            result = evaluate_ratchet_with_locks(&current, &locks, &current);
        }
        result
    } else {
        let allowed = crate::ratchet::filter_ratchet_keys(
            &parse_ratchet_txt(raw.as_deref().unwrap_or_default()),
            categories,
        );
        evaluate_ratchet_with_locks(&allowed, &locks, &current)
    };
    if !read_only && (update || raw.is_none() || result.tightened) {
        fs::create_dir_all(workspace.join(".carnage"))
            .map_err(|e| format!("create .carnage: {e}"))?;
        fs::write(&path, format_ratchet_txt_with_locks(&current, &locks))
            .map_err(|e| format!("write ratchet: {e}"))?;
    }
    Ok(result)
}
