//! Unified fail-closed impact engine (`carnage impact`) for local dev, `carnage ci`, and `git-mq`.
//!
//! Computes `impact(base_sha, head_sha) -> { mode, fast_lane, targets, affected, witnesses }`
//! by combining Cargo workspace DAG + `gate.rs` AST isolation + the 4-boundary reverse-BFS graph.
#![forbid(unsafe_code)]

pub mod format;
pub mod graph;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{IsTerminal, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use serde::{Deserialize, Serialize};

use crate::ci::scope::{
    WorkspaceGraph, any_crate_includes_doc_files, any_cross_crate_source_consumer,
    any_file_includes_or_paths_rs, any_file_references_rs, collect_crate_rs_files, is_doc_path,
    is_non_code_path, is_ratchet_path, load_workspace_graph, read_pr_diff_entries,
};
use crate::gate::{GateDecision, evaluate_gate, fingerprint_source};
use format::{
    ColorMode, GitMqImpactRequest, GitMqImpactResponse, GitMqItemImpact, format_impact_card,
};
use graph::{BoundaryKind, BoundaryWitness, GraphQueryResult, TargetKind, TokenGraph};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImpactMode {
    DocsOnly,
    RatchetOnly,
    NoChange,
    TestOnly,
    BodyOnly,
    ScopedCrates,
    Full,
}

impl ImpactMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DocsOnly => "docs-only",
            Self::RatchetOnly => "ratchet-only",
            Self::NoChange => "no-change",
            Self::TestOnly => "test-only",
            Self::BodyOnly => "body-only",
            Self::ScopedCrates => "scoped-crates",
            Self::Full => "full",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiffSummary {
    pub status: String,
    pub path: String,
    pub verdict: String,
    pub changed_symbols: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessEntry {
    pub action: String,
    pub target: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactReport {
    pub mode: ImpactMode,
    pub fast_lane: bool,
    pub targets: Vec<String>,
    pub affected: Vec<String>,
    pub packages: Vec<String>,
    pub skipped_packages: Vec<String>,
    pub files: Vec<FileDiffSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boundary_hit: Option<BoundaryWitness>,
    pub witnesses: Vec<WitnessEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn full_report(reason: impl Into<String>, files: Vec<FileDiffSummary>) -> ImpactReport {
    ImpactReport {
        mode: ImpactMode::Full,
        fast_lane: false,
        targets: vec!["full".into()],
        affected: Vec::new(),
        packages: Vec::new(),
        skipped_packages: Vec::new(),
        files,
        boundary_hit: None,
        witnesses: Vec::new(),
        reason: Some(reason.into()),
    }
}

fn git_show_file(root: &Path, rev: &str, rel_path: &str) -> Option<String> {
    let out = Command::new("git")
        .args(["show", &format!("{rev}:{rel_path}")])
        .current_dir(root)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn manifest_has_harness_false(manifest_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(manifest_path) else {
        return true;
    };
    raw.lines().any(|line| {
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        compact.starts_with("harness=false")
    })
}

fn manifest_names_file(manifest_path: &Path, rel_in_crate: &str) -> bool {
    let Ok(raw) = fs::read_to_string(manifest_path) else {
        return true;
    };
    raw.contains(rel_in_crate)
}

fn standalone_test_target(
    graph: &WorkspaceGraph,
    owner: &str,
    abs_path: &Path,
) -> Option<String> {
    let id = graph.member_id.get(owner)?;
    let pkg = graph.pkgs.get(id)?;
    let canon = fs::canonicalize(abs_path).unwrap_or_else(|_| abs_path.to_path_buf());
    for t in &pkg.targets {
        if t.kind.iter().any(|k| k == "test") {
            let tc = fs::canonicalize(&t.src_path).unwrap_or_else(|_| t.src_path.clone());
            if tc == canon {
                return Some(t.name.clone());
            }
        }
    }
    None
}

fn crate_has_lib_doctests(graph: &WorkspaceGraph, crate_name: &str) -> bool {
    let Some(id) = graph.member_id.get(crate_name) else {
        return true;
    };
    let Some(pkg) = graph.pkgs.get(id) else {
        return true;
    };
    pkg.targets
        .iter()
        .any(|t| t.kind.iter().any(|k| k == "lib" || k == "rlib") && t.doctest)
}

pub fn resolve_color_enabled(mode: ColorMode) -> bool {
    let no_color = env::var_os("NO_COLOR").is_some();
    let force_color = env::var("CLICOLOR_FORCE").is_ok_and(|v| v != "0" && !v.is_empty());
    let is_gha = env::var("GITHUB_ACTIONS").as_deref() == Ok("true");
    let is_tty = std::io::stdout().is_terminal();
    mode.resolve(no_color, force_color, is_gha, is_tty)
}

fn crate_harness_false_targets(graph: &WorkspaceGraph, crate_name: &str, tg: &TokenGraph) -> Vec<String> {
    let Some(id) = graph.member_id.get(crate_name) else {
        return Vec::new();
    };
    let Some(pkg) = graph.pkgs.get(id) else {
        return Vec::new();
    };
    let force_all_tests = manifest_has_harness_false(&pkg.manifest_path);
    pkg.targets
        .iter()
        .filter(|t| {
            t.kind.iter().any(|k| k == "test")
                && t.test
                && (force_all_tests || !tg.integration_target_has_tests(crate_name, &t.name))
        })
        .map(|t| format!("test:{crate_name}:{}", t.name))
        .collect()
}

fn classify_file_target(
    graph: &WorkspaceGraph,
    crate_name: &str,
    abs_path: &Path,
) -> (TargetKind, String) {
    let Some(id) = graph.member_id.get(crate_name) else {
        return (TargetKind::Lib, String::new());
    };
    let Some(pkg) = graph.pkgs.get(id) else {
        return (TargetKind::Lib, String::new());
    };
    let canon = fs::canonicalize(abs_path).unwrap_or_else(|_| abs_path.to_path_buf());
    for t in &pkg.targets {
        let tc = fs::canonicalize(&t.src_path).unwrap_or_else(|_| t.src_path.clone());
        if tc == canon {
            if t.kind.iter().any(|k| k == "test") {
                return (TargetKind::Integration(t.name.clone()), String::new());
            }
            if t.kind.iter().any(|k| k == "bin") {
                return (TargetKind::Bin(t.name.clone()), String::new());
            }
            return (TargetKind::Lib, String::new());
        }
    }
    // Check if nested under `<crate>/src/` for module prefix computation.
    if let Some(mdir) = graph.manifest_dirs.get(crate_name) {
        let src_dir = mdir.join("src");
        if let Ok(rel) = canon.strip_prefix(&src_dir) {
            let comps: Vec<String> = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            let mut parts = Vec::new();
            for (i, c) in comps.iter().enumerate() {
                if i + 1 == comps.len() {
                    let stem = c.strip_suffix(".rs").unwrap_or(c);
                    if stem != "mod" && !(comps.len() == 1 && (stem == "lib" || stem == "main")) {
                        parts.push(stem.to_string());
                    }
                } else {
                    parts.push(c.clone());
                }
            }
            return (TargetKind::Lib, parts.join("::"));
        }
    }
    (TargetKind::Lib, String::new())
}

fn ingest_crate_rs_file(
    root: &Path,
    graph: &WorkspaceGraph,
    crate_name: &str,
    rs: &Path,
    tg: &mut TokenGraph,
) {
    let rel = rs
        .strip_prefix(root)
        .unwrap_or(rs)
        .to_string_lossy()
        .replace('\\', "/");
    let (tkind, mod_prefix) = classify_file_target(graph, crate_name, rs);
    match fs::read_to_string(rs) {
        Ok(src) => tg.add_source_file(crate_name, &rel, &tkind, &mod_prefix, &src),
        Err(e) => tg.record_crate_boundary(
            crate_name,
            BoundaryWitness {
                boundary: BoundaryKind::HiddenSyntax,
                symbol: rel.clone(),
                file: rel,
                line: 1,
                chain: vec![crate_name.to_string()],
                detail: format!("failed reading source: {e}"),
            },
        ),
    }
}

fn collect_subdir_rs(
    mdir: &Path,
    sub: &str,
    crate_name: &str,
    out: &mut Vec<PathBuf>,
    tg: &mut TokenGraph,
) -> bool {
    let dir = mdir.join(sub);
    if !dir.is_dir() {
        return true;
    }
    match collect_crate_rs_files(&dir) {
        Ok(mut f) => {
            out.append(&mut f);
            true
        }
        Err(e) => {
            tg.record_crate_boundary(
                crate_name,
                BoundaryWitness {
                    boundary: BoundaryKind::HiddenSyntax,
                    symbol: crate_name.to_string(),
                    file: dir.display().to_string(),
                    line: 1,
                    chain: vec![crate_name.to_string()],
                    detail: format!("failed walking crate files: {e}"),
                },
            );
            false
        }
    }
}

fn ingest_crate_dir(root: &Path, graph: &WorkspaceGraph, crate_name: &str, tg: &mut TokenGraph) {
    let Some(mdir) = graph.manifest_dirs.get(crate_name) else {
        return;
    };
    let mut rs_files = Vec::new();
    if !collect_subdir_rs(mdir, "src", crate_name, &mut rs_files, tg)
        || !collect_subdir_rs(mdir, "tests", crate_name, &mut rs_files, tg)
    {
        return;
    }
    rs_files.sort();
    rs_files.dedup();
    for rs in &rs_files {
        ingest_crate_rs_file(root, graph, crate_name, rs, tg);
    }
}

fn build_workspace_token_graph(root: &Path, graph: &WorkspaceGraph, crates: &BTreeSet<String>) -> TokenGraph {
    let mut tg = TokenGraph::default();
    for crate_name in crates {
        ingest_crate_dir(root, graph, crate_name, &mut tg);
    }
    tg
}

fn push_crate_scoped_targets(graph: &WorkspaceGraph, p: &str, out: &mut Vec<String>) {
    out.push(format!("clippy:{p}"));
    out.push(format!("test:{p}:all"));
    if crate_has_lib_doctests(graph, p) {
        out.push(format!("doc:{p}"));
    }
}

fn scoped_crate_targets(graph: &WorkspaceGraph, packages: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(packages.len() * 3);
    for p in packages {
        push_crate_scoped_targets(graph, p, &mut out);
    }
    out
}

fn build_scoped_crates_report(
    graph: &WorkspaceGraph,
    closure: &BTreeSet<String>,
    files: Vec<FileDiffSummary>,
    boundary_hit: Option<BoundaryWitness>,
    reason: Option<String>,
) -> ImpactReport {
    let packages: Vec<String> = closure.iter().cloned().collect();
    let skipped_packages: Vec<String> = graph.members.difference(closure).cloned().collect();
    let mut witnesses: Vec<WitnessEntry> = packages
        .iter()
        .map(|p| WitnessEntry {
            action: "RUN".into(),
            target: format!("pkg:{p}"),
            reason: boundary_hit
                .as_ref()
                .map(|b| format!("fail-closed: {}", b.boundary.label()))
                .or_else(|| reason.clone())
                .unwrap_or_else(|| "in reverse-dependency closure".into()),
        })
        .collect();
    witnesses.extend(skipped_packages.iter().map(|sp| WitnessEntry {
        action: "SKIP".into(),
        target: format!("pkg:{sp}"),
        reason: "not in reverse-dependency closure".into(),
    }));
    // When every workspace member is in closure, emit `full` (`--workspace`) so Cargo keeps
    // workspace feature unification and hits the Registry-Only CoW Seed without recompiling deps.
    if closure.len() >= graph.members.len() {
        return ImpactReport {
            mode: ImpactMode::Full,
            fast_lane: false,
            targets: vec!["full".into()],
            affected: packages,
            packages: Vec::new(),
            skipped_packages: Vec::new(),
            files,
            boundary_hit,
            witnesses,
            reason,
        };
    }
    let targets = scoped_crate_targets(graph, &packages);
    ImpactReport {
        mode: ImpactMode::ScopedCrates,
        fast_lane: false,
        targets,
        affected: packages.clone(),
        packages,
        skipped_packages,
        files,
        boundary_hit,
        witnesses,
        reason,
    }
}

struct ClassifiedDiff {
    all_no_change: bool,
    all_test_only: bool,
    all_body_only: bool,
    line_count_changed_files: Vec<String>,
    changed_tests: Vec<(String, TargetKind, String, String)>, // (crate, target, mod_prefix, test_fn)
    changed_fns: Vec<String>,
    edited_crates: BTreeSet<String>,
    edited_targets: BTreeMap<String, BTreeSet<String>>, // crate -> clippy target suffixes ("lib" or "test:<name>")
    summaries: Vec<FileDiffSummary>,
    fallback_reason: Option<String>,
}

fn classify_one_modified_file(
    root: &Path,
    graph: &WorkspaceGraph,
    base_sha: &str,
    head_sha: Option<&str>,
    status: &str,
    rel: &str,
    res: &mut ClassifiedDiff,
) -> bool {
    if is_doc_path(rel) {
        res.summaries.push(FileDiffSummary {
            status: status.to_string(),
            path: rel.to_string(),
            verdict: "Doc".into(),
            changed_symbols: Vec::new(),
        });
        return true;
    }
    if is_ratchet_path(rel) {
        return true;
    }
    let abs = root.join(rel);
    let Some(owner) = graph.owner_for_file(&abs) else {
        res.all_no_change = false;
        res.all_test_only = false;
        res.all_body_only = false;
        res.fallback_reason = Some(format!("unowned file `{rel}`"));
        return false;
    };
    res.edited_crates.insert(owner.clone());
    let (tkind, mod_prefix) = classify_file_target(graph, &owner, &abs);
    let clippy_suffix = match &tkind {
        TargetKind::Lib => "lib".to_string(),
        TargetKind::Integration(t) => format!("test:{t}"),
        TargetKind::Bin(_) => "all".to_string(),
    };
    res.edited_targets.entry(owner.clone()).or_default().insert(clippy_suffix);

    let old_src = git_show_file(root, base_sha, rel);
    let new_src = match head_sha {
        Some(h) => git_show_file(root, h, rel),
        None => fs::read_to_string(&abs).ok(),
    };
    let (Some(old_s), Some(new_s)) = (old_src, new_src) else {
        mark_fallback(res, status, rel, format!("unable to read base/head text for `{rel}`"));
        return true;
    };
    if old_s.lines().count() != new_s.lines().count() {
        res.line_count_changed_files.push(rel.to_string());
    }
    let (Ok(old_fp), Ok(new_fp)) = (fingerprint_source(&old_s), fingerprint_source(&new_s)) else {
        mark_fallback(res, status, rel, format!("syntax parse failed for `{rel}`"));
        return true;
    };
    match evaluate_gate(&old_fp, &new_fp) {
        GateDecision::NoChange => {
            res.summaries.push(FileDiffSummary {
                status: status.to_string(),
                path: rel.to_string(),
                verdict: "NoChange".into(),
                changed_symbols: Vec::new(),
            });
        }
        GateDecision::TestOnly { changed_tests } => {
            res.all_no_change = false;
            res.all_body_only = false;
            for t in &changed_tests {
                res.changed_tests
                    .push((owner.clone(), tkind.clone(), mod_prefix.clone(), t.clone()));
            }
            res.summaries.push(FileDiffSummary {
                status: status.to_string(),
                path: rel.to_string(),
                verdict: "TestOnly".into(),
                changed_symbols: changed_tests,
            });
        }
        GateDecision::BodyOnly { changed_fns } => {
            res.all_no_change = false;
            res.all_test_only = false;
            res.changed_fns.extend(changed_fns.iter().cloned());
            res.summaries.push(FileDiffSummary {
                status: status.to_string(),
                path: rel.to_string(),
                verdict: "BodyOnly".into(),
                changed_symbols: changed_fns,
            });
        }
        GateDecision::Fallback { reason } => {
            mark_fallback(res, status, rel, format!("{rel}: {reason}"));
        }
    }
    true
}

fn mark_fallback(res: &mut ClassifiedDiff, status: &str, rel: &str, reason: String) {
    res.all_no_change = false;
    res.all_test_only = false;
    res.all_body_only = false;
    if res.fallback_reason.is_none() {
        res.fallback_reason = Some(reason);
    }
    res.summaries.push(FileDiffSummary {
        status: status.to_string(),
        path: rel.to_string(),
        verdict: "Fallback".into(),
        changed_symbols: Vec::new(),
    });
}

fn classify_modified_rs_files(
    root: &Path,
    graph: &WorkspaceGraph,
    base_sha: &str,
    head_sha: Option<&str>,
    entries: &[(String, String)],
) -> ClassifiedDiff {
    let mut res = ClassifiedDiff {
        all_no_change: true,
        all_test_only: true,
        all_body_only: true,
        line_count_changed_files: Vec::new(),
        changed_tests: Vec::new(),
        changed_fns: Vec::new(),
        edited_crates: BTreeSet::new(),
        edited_targets: BTreeMap::new(),
        summaries: Vec::new(),
        fallback_reason: None,
    };
    for (status, rel) in entries {
        if !classify_one_modified_file(root, graph, base_sha, head_sha, status, rel, &mut res) {
            break;
        }
    }
    res
}

fn push_crate_clippy_labels(crate_name: &str, suffixes: &BTreeSet<String>, out: &mut Vec<String>) {
    if suffixes.contains("all") {
        out.push(format!("clippy:{crate_name}"));
    } else {
        out.extend(suffixes.iter().map(|s| format!("clippy:{crate_name}:{s}")));
    }
}

fn clippy_labels_for_edited(edited_targets: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    let mut out = Vec::new();
    for (crate_name, suffixes) in edited_targets {
        push_crate_clippy_labels(crate_name, suffixes, &mut out);
    }
    out
}

#[derive(Default)]
struct StandaloneAccum {
    targets: Vec<String>,
    packages: BTreeSet<String>,
    files: Vec<FileDiffSummary>,
    witnesses: Vec<WitnessEntry>,
    any_added: bool,
    any_removed: bool,
}

fn try_one_standalone_test_entry(
    root: &Path,
    graph: &WorkspaceGraph,
    status: &str,
    rel: &str,
    acc: &mut StandaloneAccum,
) -> bool {
    if is_doc_path(rel) {
        acc.files.push(FileDiffSummary {
            status: status.to_string(),
            path: rel.to_string(),
            verdict: "Doc".into(),
            changed_symbols: Vec::new(),
        });
        return true;
    }
    if is_ratchet_path(rel) {
        return true;
    }
    if !rel.ends_with(".rs") {
        return false;
    }
    let abs = root.join(rel);
    let Some(owner) = graph.owner_for_file(&abs) else { return false };
    if graph.proc_macros.contains(&owner) || graph.build_rdeps.contains(&owner) {
        return false;
    }
    let (Some(mdir), Some(id)) = (graph.manifest_dirs.get(&owner), graph.member_id.get(&owner)) else {
        return false;
    };
    let Some(pkg) = graph.pkgs.get(id) else { return false };
    let Ok(rel_sub) = abs.strip_prefix(mdir) else { return false };
    let rel_in_crate = rel_sub.to_string_lossy().replace('\\', "/");
    if !rel_in_crate.starts_with("tests/") || rel_in_crate.matches('/').count() != 1 {
        return false;
    }
    if any_file_references_rs(root, graph, &abs) {
        return false;
    }
    if status == "A" {
        let Some(tname) = standalone_test_target(graph, &owner, &abs) else { return false };
        acc.any_added = true;
        acc.packages.insert(owner.clone());
        acc.targets.push(format!("clippy:{owner}:test:{tname}"));
        let tlabel = format!("test:{owner}:{tname}");
        acc.targets.push(tlabel.clone());
        acc.files.push(FileDiffSummary {
            status: "A".into(),
            path: rel.to_string(),
            verdict: "AddedTest".into(),
            changed_symbols: vec![tname],
        });
        acc.witnesses.push(WitnessEntry {
            action: "RUN".into(),
            target: tlabel,
            reason: format!("new standalone integration test `{rel}`"),
        });
        true
    } else if status == "D" {
        if manifest_names_file(&pkg.manifest_path, &rel_in_crate) {
            return false;
        }
        acc.any_removed = true;
        acc.files.push(FileDiffSummary {
            status: "D".into(),
            path: rel.to_string(),
            verdict: "RemovedTest".into(),
            changed_symbols: Vec::new(),
        });
        acc.witnesses.push(WitnessEntry {
            action: "SKIP".into(),
            target: rel.to_string(),
            reason: "deleted unreferenced standalone integration test".into(),
        });
        true
    } else {
        false
    }
}

fn try_standalone_test_add_or_remove(
    root: &Path,
    graph: &WorkspaceGraph,
    entries: &[(String, String)],
) -> Option<ImpactReport> {
    let mut acc = StandaloneAccum::default();
    for (status, rel) in entries {
        if !try_one_standalone_test_entry(root, graph, status, rel, &mut acc) {
            return None;
        }
    }
    if !acc.any_added && !acc.any_removed {
        return None;
    }
    if !acc.packages.is_empty() && graph.has_skipped_feature_unification(&acc.packages) {
        return None;
    }
    let pkg_vec: Vec<String> = acc.packages.iter().cloned().collect();
    let skipped: Vec<String> = graph.members.difference(&acc.packages).cloned().collect();
    Some(ImpactReport {
        mode: if acc.any_added { ImpactMode::TestOnly } else { ImpactMode::NoChange },
        fast_lane: true,
        targets: acc.targets,
        affected: pkg_vec.clone(),
        packages: pkg_vec,
        skipped_packages: skipped,
        files: acc.files,
        boundary_hit: None,
        witnesses: acc.witnesses,
        reason: None,
    })
}

fn collect_edited_crates(
    root: &Path,
    graph: &WorkspaceGraph,
    entries: &[(String, String)],
) -> Result<(BTreeSet<String>, BTreeSet<PathBuf>, bool), Box<ImpactReport>> {
    let (mut edited_crates, mut changed_rs, mut all_modified_only) =
        (BTreeSet::new(), BTreeSet::new(), true);
    for (status, rel) in entries {
        if is_non_code_path(rel) {
            continue;
        }
        if !rel.ends_with(".rs") {
            return Err(Box::new(full_report(format!("non-Rust build input ({rel}) requires full workspace"), Vec::new())));
        }
        let abs = root.join(rel);
        if fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(Box::new(full_report(format!("symlink source file ({rel}) requires full workspace"), Vec::new())));
        }
        if rel.ends_with("/build.rs") || rel == "build.rs" {
            return Err(Box::new(full_report(format!("build script ({rel}) requires full workspace"), Vec::new())));
        }
        let canon = fs::canonicalize(&abs).unwrap_or_else(|_| abs.clone());
        if graph.build_scripts.contains(&canon) {
            return Err(Box::new(full_report(format!("build script ({rel}) requires full workspace"), Vec::new())));
        }
        let Some(owner) = graph.owner_for_file(&abs) else {
            return Err(Box::new(full_report(format!("unowned Rust file ({rel}) requires full workspace"), Vec::new())));
        };
        if graph.proc_macros.contains(&owner) {
            return Err(Box::new(full_report(format!("proc-macro crate ({owner}) requires full workspace"), Vec::new())));
        }
        if graph.build_rdeps.contains(&owner) {
            return Err(Box::new(full_report(format!("build-dependency crate ({owner}) requires full workspace"), Vec::new())));
        }
        if status != "M" {
            all_modified_only = false;
        }
        edited_crates.insert(owner);
        changed_rs.insert(canon);
    }
    Ok((edited_crates, changed_rs, all_modified_only))
}

fn check_head_overlay_boundaries(
    root: &Path,
    graph: &WorkspaceGraph,
    head_rev: &str,
    entries: &[(String, String)],
    closure: &BTreeSet<String>,
    line_changed: &[String],
) -> Option<BoundaryWitness> {
    let mut changed_tg = TokenGraph::default();
    for (_, rel) in entries {
        if !is_non_code_path(rel)
            && rel.ends_with(".rs")
            && let Some(owner) = graph.owner_for_file(&root.join(rel))
            && let Some(src) = git_show_file(root, head_rev, rel)
        {
            let (tkind, mod_prefix) = classify_file_target(graph, &owner, &root.join(rel));
            changed_tg.add_source_file(&owner, rel, &tkind, &mod_prefix, &src);
        }
    }
    if let GraphQueryResult::FailClosed(w) = changed_tg.query_impact(closure, &[]) {
        return Some(w);
    }
    line_changed.iter().find(|rel| changed_tg.has_line_reflection(rel)).map(|rel| BoundaryWitness {
        boundary: BoundaryKind::NonTestTarget,
        symbol: "line!/column!".into(),
        file: rel.clone(),
        line: 1,
        chain: vec![rel.clone()],
        detail: "line count changed in file containing line!()/column!()".into(),
    })
}

fn attach_ratchet_target(mut rep: ImpactReport, ratchet_touched: bool) -> ImpactReport {
    if !ratchet_touched || rep.mode == ImpactMode::Full || rep.mode == ImpactMode::RatchetOnly {
        return rep;
    }
    if !rep.targets.iter().any(|t| t == "ratchet") {
        rep.targets.push("ratchet".into());
        rep.targets.sort();
        rep.targets.dedup();
    }
    rep.files.push(FileDiffSummary {
        status: "M".into(),
        path: ".carnage/ratchet.txt".into(),
        verdict: "Ratchet".into(),
        changed_symbols: Vec::new(),
    });
    rep.witnesses.push(WitnessEntry {
        action: "RUN".into(),
        target: "ratchet".into(),
        reason: "edited .carnage/ratchet.txt baseline".into(),
    });
    rep
}

fn evaluate_entries_against_graph(
    root: &Path,
    graph: &WorkspaceGraph,
    base_sha: &str,
    head_sha: Option<&str>,
    entries: &[(String, String)],
    precomputed_tg: Option<&TokenGraph>,
) -> ImpactReport {
    let non_code_paths: Vec<String> = entries
        .iter()
        .filter(|(_, p)| is_non_code_path(p))
        .map(|(_, p)| p.clone())
        .collect();
    let ratchet_touched = entries.iter().any(|(_, p)| is_ratchet_path(p));
    if ratchet_touched {
        for (status, rel) in entries {
            if is_ratchet_path(rel) {
                let abs = root.join(rel);
                if status == "D"
                    || !abs.is_file()
                    || fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_symlink())
                {
                    return full_report(
                        format!("deleted or symlinked ratchet file ({rel}) requires full workspace"),
                        Vec::new(),
                    );
                }
            }
        }
    }
    if !non_code_paths.is_empty() && any_crate_includes_doc_files(root, graph, &non_code_paths) {
        return full_report("changed doc/ratchet file referenced by include_str!/include!/build.rs", Vec::new());
    }
    if !entries.is_empty() && non_code_paths.len() == entries.len() {
        let files: Vec<FileDiffSummary> = entries
            .iter()
            .map(|(st, p)| FileDiffSummary {
                status: st.clone(),
                path: p.clone(),
                verdict: if is_ratchet_path(p) { "Ratchet" } else { "Doc" }.into(),
                changed_symbols: Vec::new(),
            })
            .collect();
        if ratchet_touched {
            return ImpactReport {
                mode: ImpactMode::RatchetOnly,
                fast_lane: true,
                targets: vec!["ratchet".into()],
                affected: Vec::new(),
                packages: Vec::new(),
                skipped_packages: graph.members.iter().cloned().collect(),
                files,
                boundary_hit: None,
                witnesses: vec![
                    WitnessEntry {
                        action: "RUN".into(),
                        target: "ratchet".into(),
                        reason: "edited .carnage/ratchet.txt baseline (no Rust inputs changed)".into(),
                    },
                    WitnessEntry {
                        action: "SKIP".into(),
                        target: "workspace".into(),
                        reason: "unreferenced ratchet-only diff skips Cargo build & tests".into(),
                    },
                ],
                reason: None,
            };
        }
        return ImpactReport {
            mode: ImpactMode::DocsOnly,
            fast_lane: true,
            targets: Vec::new(),
            affected: Vec::new(),
            packages: Vec::new(),
            skipped_packages: graph.members.iter().cloned().collect(),
            files,
            boundary_hit: None,
            witnesses: vec![WitnessEntry {
                action: "SKIP".into(),
                target: "workspace".into(),
                reason: "unreferenced docs-only diff".into(),
            }],
            reason: None,
        };
    }
    if entries.iter().any(|(st, p)| !is_non_code_path(p) && (st == "A" || st == "D"))
        && let Some(rep) = try_standalone_test_add_or_remove(root, graph, entries)
    {
        return attach_ratchet_target(rep, ratchet_touched);
    }

    let (edited_crates, changed_rs, all_modified_only) = match collect_edited_crates(root, graph, entries) {
        Ok(v) => v,
        Err(rep) => return *rep,
    };
    if edited_crates.is_empty() {
        return full_report("no Rust crates resolved; failing closed", Vec::new());
    }
    if any_cross_crate_source_consumer(root, graph, &changed_rs) {
        return full_report("cross-crate #[path]/include! source sharing requires full workspace", Vec::new());
    }
    let closure = WorkspaceGraph::bfs_strings(&edited_crates, &graph.rdeps);
    if graph.has_skipped_feature_unification(&closure) {
        return full_report("feature unification across skipped workspace crates", Vec::new());
    }
    if !all_modified_only {
        if closure.len() >= graph.members.len() {
            return full_report("all workspace crates impacted by file addition/deletion", Vec::new());
        }
        let files = entries
            .iter()
            .map(|(st, p)| FileDiffSummary {
                status: st.clone(),
                path: p.clone(),
                verdict: if st == "A" { "Added" } else if st == "D" { "Removed" } else { "Modified" }.into(),
                changed_symbols: Vec::new(),
            })
            .collect();
        return attach_ratchet_target(
            build_scoped_crates_report(graph, &closure, files, None, Some("file addition/deletion inside crate".into())),
            ratchet_touched,
        );
    }

    let Some(head_rev) = head_sha else {
        if closure.len() >= graph.members.len() {
            return full_report("all workspace crates impacted (no head_sha for symbol diff)", Vec::new());
        }
        let files = entries
            .iter()
            .map(|(st, p)| FileDiffSummary {
                status: st.clone(),
                path: p.clone(),
                verdict: "Modified".into(),
                changed_symbols: Vec::new(),
            })
            .collect();
        return attach_ratchet_target(
            build_scoped_crates_report(
                graph, &closure, files, None,
                Some("crate-level closure (pass head_sha for symbol-level narrowing)".into()),
            ),
            ratchet_touched,
        );
    };

    let classified = classify_modified_rs_files(root, graph, base_sha, Some(head_rev), entries);
    // Sound guard: if another file (e.g. a bin target or `#[cfg(test)] #[path = "..."]`) directly
    // includes or `#[path]`-imports an edited `.rs` file, fail closed to crate closure / full.
    if let Some(ref_rel) = entries
        .iter()
        .map(|(_, rel)| rel)
        .find(|rel| !is_non_code_path(rel) && any_file_includes_or_paths_rs(root, graph, &root.join(rel)))
    {
        let witness = BoundaryWitness {
            boundary: BoundaryKind::HiddenSyntax,
            symbol: ref_rel.clone(),
            file: ref_rel.clone(),
            line: 1,
            chain: vec![ref_rel.clone()],
            detail: "edited file is referenced via #[path] or include! by another target".into(),
        };
        return attach_ratchet_target(
            build_scoped_crates_report(graph, &closure, classified.summaries, Some(witness), None),
            ratchet_touched,
        );
    }
    if let Some(existing) = precomputed_tg {
        if let Some(w) = check_head_overlay_boundaries(
            root, graph, head_rev, entries, &closure, &classified.line_count_changed_files,
        ) {
            return attach_ratchet_target(
                build_scoped_crates_report(graph, &closure, classified.summaries, Some(w), None),
                ratchet_touched,
            );
        }
        return attach_ratchet_target(
            finalize_modified_impact(graph, &closure, classified, existing),
            ratchet_touched,
        );
    }
    let fresh_tg = build_workspace_token_graph(root, graph, &closure);
    attach_ratchet_target(
        finalize_modified_impact(graph, &closure, classified, &fresh_tg),
        ratchet_touched,
    )
}

fn finalize_modified_impact(
    graph: &WorkspaceGraph,
    closure: &BTreeSet<String>,
    classified: ClassifiedDiff,
    tg: &TokenGraph,
) -> ImpactReport {
    for rel in &classified.line_count_changed_files {
        if tg.has_line_reflection(rel) {
            let witness = BoundaryWitness {
                boundary: BoundaryKind::NonTestTarget,
                symbol: "line!/column!".into(),
                file: rel.clone(),
                line: 1,
                chain: vec![rel.clone()],
                detail: "line count changed in file containing line!()/column!()".into(),
            };
            return build_scoped_crates_report(graph, closure, classified.summaries, Some(witness), None);
        }
    }

    if classified.all_no_change {
        return build_no_change_report(graph, &classified);
    }
    if classified.all_test_only && !classified.changed_tests.is_empty() {
        return build_test_only_report(graph, closure, &classified, tg);
    }
    if classified.all_body_only && !classified.changed_fns.is_empty() {
        return build_body_only_report(graph, closure, &classified, tg);
    }

    if closure.len() >= graph.members.len() {
        return full_report(
            classified
                .fallback_reason
                .unwrap_or_else(|| "all workspace crates impacted".into()),
            classified.summaries,
        );
    }
    build_scoped_crates_report(graph, closure, classified.summaries, None, classified.fallback_reason)
}

fn build_no_change_report(graph: &WorkspaceGraph, classified: &ClassifiedDiff) -> ImpactReport {
    let targets = clippy_labels_for_edited(&classified.edited_targets);
    let pkgs: Vec<String> = classified.edited_crates.iter().cloned().collect();
    let skipped: Vec<String> = graph.members.difference(&classified.edited_crates).cloned().collect();
    let witnesses = targets
        .iter()
        .map(|t| WitnessEntry {
            action: "RUN".into(),
            target: t.clone(),
            reason: "NoChange AST diff (lint check only)".into(),
        })
        .collect();
    ImpactReport {
        mode: ImpactMode::NoChange,
        fast_lane: true,
        targets,
        affected: pkgs.clone(),
        packages: pkgs,
        skipped_packages: skipped,
        files: classified.summaries.clone(),
        boundary_hit: None,
        witnesses,
        reason: None,
    }
}

fn push_edited_test_target(
    crate_name: &str,
    tkind: &TargetKind,
    mod_prefix: &str,
    test_fn: &str,
    targets: &mut Vec<String>,
    witnesses: &mut Vec<WitnessEntry>,
) {
    let test_path = if mod_prefix.is_empty() {
        test_fn.to_string()
    } else {
        format!("{mod_prefix}::{test_fn}")
    };
    let label = tkind.test_label(crate_name, &test_path);
    targets.push(label.clone());
    witnesses.push(WitnessEntry {
        action: "RUN".into(),
        target: label,
        reason: format!("edited #[test] body `{test_fn}`"),
    });
}

fn build_test_only_report(
    graph: &WorkspaceGraph,
    closure: &BTreeSet<String>,
    classified: &ClassifiedDiff,
    tg: &TokenGraph,
) -> ImpactReport {
    let seed_names: Vec<String> = classified.changed_tests.iter().map(|(_, _, _, n)| n.clone()).collect();
    let mut targets = clippy_labels_for_edited(&classified.edited_targets);
    let mut witnesses = Vec::new();
    for (crate_name, tkind, mod_prefix, test_fn) in &classified.changed_tests {
        push_edited_test_target(crate_name, tkind, mod_prefix, test_fn, &mut targets, &mut witnesses);
    }
    match tg.query_impact(&classified.edited_crates, &seed_names) {
        GraphQueryResult::FailClosed(w) => {
            return build_scoped_crates_report(graph, closure, classified.summaries.clone(), Some(w), None);
        }
        GraphQueryResult::Scoped { hits } => {
            for h in hits {
                if !targets.contains(&h.target_label) {
                    push_caller_test_witness(h, &mut targets, &mut witnesses);
                }
            }
        }
    }
    targets.sort();
    targets.dedup();
    let pkgs: Vec<String> = classified.edited_crates.iter().cloned().collect();
    let skipped: Vec<String> = graph.members.difference(&classified.edited_crates).cloned().collect();
    witnesses.extend(skipped.iter().map(|sp| WitnessEntry {
        action: "SKIP".into(),
        target: format!("pkg:{sp}"),
        reason: "TestOnly edit cannot impact other crates".into(),
    }));
    ImpactReport {
        mode: ImpactMode::TestOnly,
        fast_lane: true,
        targets,
        affected: pkgs.clone(),
        packages: pkgs,
        skipped_packages: skipped,
        files: classified.summaries.clone(),
        boundary_hit: None,
        witnesses,
        reason: None,
    }
}

fn push_caller_test_witness(
    h: graph::ScopedTestHit,
    targets: &mut Vec<String>,
    witnesses: &mut Vec<WitnessEntry>,
) {
    witnesses.push(WitnessEntry {
        action: "RUN".into(),
        target: h.target_label.clone(),
        reason: format!("calls edited test via {}", h.witness_chain.join(" -> ")),
    });
    targets.push(h.target_label);
}

fn closure_bin_names(graph: &WorkspaceGraph, closure: &BTreeSet<String>) -> BTreeSet<String> {
    let mut bins = BTreeSet::new();
    for c in closure {
        if let Some(id) = graph.member_id.get(c)
            && let Some(pkg) = graph.pkgs.get(id)
        {
            for t in &pkg.targets {
                if t.kind.iter().any(|k| k == "bin") && !t.name.is_empty() {
                    bins.insert(t.name.clone());
                }
            }
        }
    }
    bins
}

fn push_doc_and_harness_targets(
    graph: &WorkspaceGraph,
    closure: &BTreeSet<String>,
    edited_crates: &BTreeSet<String>,
    tg: &TokenGraph,
    impacted_crates: &mut BTreeSet<String>,
    targets: &mut Vec<String>,
    witnesses: &mut Vec<WitnessEntry>,
) -> Result<(), BoundaryWitness> {
    let doc_items: Vec<String> = edited_crates
        .iter()
        .filter(|c| crate_has_lib_doctests(graph, c))
        .map(|c| format!("doc:{c}"))
        .collect();
    for doc_lbl in doc_items {
        targets.push(doc_lbl.clone());
        witnesses.push(WitnessEntry {
            action: "RUN".into(),
            target: doc_lbl,
            reason: "Boundary 4: preserve doctests on edited crate".into(),
        });
    }
    let harness_items: Vec<(String, String)> = closure
        .iter()
        .flat_map(|c| {
            crate_harness_false_targets(graph, c, tg)
                .into_iter()
                .map(|hf| (c.clone(), hf))
        })
        .collect();
    for (c, hf) in harness_items {
        impacted_crates.insert(c);
        targets.push(hf.clone());
        witnesses.push(WitnessEntry {
            action: "RUN".into(),
            target: hf,
            reason: "Boundary 4: custom/harness=false test target".into(),
        });
    }
    let bins = closure_bin_names(graph, closure);
    if !bins.is_empty() {
        match tg.bin_exe_consumers_for(&bins) {
            Ok(consumers) => {
                let items: Vec<(String, String, WitnessEntry)> = consumers
                    .into_iter()
                    .map(|(bin_name, crate_name, lbl)| {
                        let w = WitnessEntry {
                            action: "RUN".into(),
                            target: lbl.clone(),
                            reason: format!(
                                "Boundary 4: spawns workspace binary `CARGO_BIN_EXE_{bin_name}`"
                            ),
                        };
                        (crate_name, lbl, w)
                    })
                    .collect();
                for (crate_name, lbl, w) in items {
                    impacted_crates.insert(crate_name);
                    targets.push(lbl);
                    witnesses.push(w);
                }
            }
            Err(detail) => {
                return Err(BoundaryWitness {
                    boundary: BoundaryKind::NonTestTarget,
                    symbol: "CARGO_BIN_EXE_*".into(),
                    file: String::new(),
                    line: 1,
                    chain: vec!["CARGO_BIN_EXE_*".into()],
                    detail: detail.into(),
                });
            }
        }
    }
    Ok(())
}

fn build_body_only_report(
    graph: &WorkspaceGraph,
    closure: &BTreeSet<String>,
    classified: &ClassifiedDiff,
    tg: &TokenGraph,
) -> ImpactReport {
    match tg.query_impact(closure, &classified.changed_fns) {
        GraphQueryResult::FailClosed(w) => {
            build_scoped_crates_report(graph, closure, classified.summaries.clone(), Some(w), None)
        }
        GraphQueryResult::Scoped { hits } => {
            let mut targets = clippy_labels_for_edited(&classified.edited_targets);
            let mut impacted_crates = classified.edited_crates.clone();
            let mut witnesses: Vec<WitnessEntry> = hits
                .iter()
                .map(|h| {
                    impacted_crates.insert(h.crate_name.clone());
                    targets.push(h.target_label.clone());
                    WitnessEntry {
                        action: "RUN".into(),
                        target: h.target_label.clone(),
                        reason: format!("via {}", h.witness_chain.join(" -> ")),
                    }
                })
                .collect();
            if let Err(w) = push_doc_and_harness_targets(
                graph, closure, &classified.edited_crates, tg,
                &mut impacted_crates, &mut targets, &mut witnesses,
            ) {
                return build_scoped_crates_report(graph, closure, classified.summaries.clone(), Some(w), None);
            }
            targets.sort();
            targets.dedup();
            let pkgs: Vec<String> = impacted_crates.iter().cloned().collect();
            let skipped: Vec<String> = graph.members.difference(&impacted_crates).cloned().collect();
            witnesses.extend(skipped.iter().map(|sp| WitnessEntry {
                action: "SKIP".into(),
                target: format!("pkg:{sp}"),
                reason: "BodyOnly: identical .rmeta interface and no reachable tests".into(),
            }));
            ImpactReport {
                mode: ImpactMode::BodyOnly,
                fast_lane: true,
                targets,
                affected: closure.iter().cloned().collect(),
                packages: pkgs,
                skipped_packages: skipped,
                files: classified.summaries.clone(),
                boundary_hit: None,
                witnesses,
                reason: None,
            }
        }
    }
}

pub fn compute_impact(
    root: &Path,
    event: &str,
    base_sha: Option<&str>,
    head_sha: &str,
    force_full: bool,
) -> ImpactReport {
    let root_buf = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let root = root_buf.as_path();

    if force_full {
        return full_report("forced full verification (--full)", Vec::new());
    }
    if event != "pull_request" && event != "local" {
        return full_report(format!("event={event} always runs full workspace"), Vec::new());
    }
    let Some(base) = base_sha.filter(|s| !s.is_empty()) else {
        return full_report("missing base SHA; failing closed", Vec::new());
    };
    let entries = match read_pr_diff_entries(root, base, head_sha) {
        Ok(e) => e,
        Err(reason) => return full_report(reason, Vec::new()),
    };
    let all_non_code = !entries.is_empty() && entries.iter().all(|(_, p)| is_non_code_path(p));
    let graph = match load_workspace_graph(root, all_non_code) {
        Ok(g) => g,
        Err(reason) => return full_report(reason, Vec::new()),
    };
    evaluate_entries_against_graph(root, &graph, base, Some(head_sha), &entries, None)
}

/// Evaluates an entire `git-mq` JSON v1 batch request while loading `cargo metadata` and
/// parsing the workspace AST graph **once in memory** for all queued commits.
pub fn compute_git_mq_batch(root: &Path, req: &GitMqImpactRequest) -> GitMqImpactResponse {
    let root_buf = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let root = root_buf.as_path();
    if let Some(cgr1_resp) = crate::cgr1::cli::try_git_mq_batch_via_cgr1(root, req) {
        return cgr1_resp;
    }
    let mut results = BTreeMap::new();

    let all_batch_non_code = !req.changes.is_empty()
        && req.changes.iter().all(|c| {
            if !c.file_changes.is_empty() {
                c.file_changes.iter().all(|fc| is_non_code_path(&fc.path))
            } else {
                !c.paths.is_empty() && c.paths.iter().all(|p| is_non_code_path(p))
            }
        });

    let graph = match load_workspace_graph(root, all_batch_non_code) {
        Ok(g) => g,
        Err(reason) => {
            for c in &req.changes {
                results.insert(
                    c.id.clone(),
                    GitMqItemImpact::from_report(&full_report(&reason, Vec::new())),
                );
            }
            return GitMqImpactResponse {
                schema_version: 1,
                results,
            };
        }
    };

    let shared_tg = (!all_batch_non_code).then(|| {
        let all_members = graph.members.clone();
        build_workspace_token_graph(root, &graph, &all_members)
    });

    for change in &req.changes {
        let entries: Vec<(String, String)> = if !change.file_changes.is_empty() {
            change
                .file_changes
                .iter()
                .map(|fc| (fc.status.clone(), fc.path.clone()))
                .collect()
        } else {
            change
                .paths
                .iter()
                .map(|p| ("M".to_string(), p.clone()))
                .collect()
        };
        let rep = if entries.is_empty() {
            full_report("empty change list; failing closed", Vec::new())
        } else {
            evaluate_entries_against_graph(
                root,
                &graph,
                &req.base_sha,
                change.head_sha.as_deref(),
                &entries,
                shared_tg.as_ref(),
            )
        };
        results.insert(change.id.clone(), GitMqItemImpact::from_report(&rep));
    }

    GitMqImpactResponse {
        schema_version: 1,
        results,
    }
}

#[derive(Debug, Clone)]
pub struct ImpactCliOptions {
    pub workspace_dir: PathBuf,
    pub base_ref: Option<String>,
    pub head_ref: String,
    pub force_full: bool,
    pub explain: bool,
    pub json_out: bool,
    pub format_git_mq: bool,
    pub color: ColorMode,
}

pub fn run_impact_cli(opts: &ImpactCliOptions) -> ExitCode {
    if opts.format_git_mq {
        let mut raw = String::new();
        if let Err(e) = std::io::stdin().read_to_string(&mut raw) {
            eprintln!("carnage impact --format=git-mq read stdin error: {e}");
            return ExitCode::from(1);
        }
        let req: GitMqImpactRequest = match serde_json::from_str(&raw) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("carnage impact --format=git-mq parse error: {e}");
                return ExitCode::from(1);
            }
        };
        let resp = compute_git_mq_batch(&opts.workspace_dir, &req);
        println!("{}", serde_json::to_string(&resp).unwrap_or_default());
        return ExitCode::SUCCESS;
    }

    let report = compute_impact(
        &opts.workspace_dir,
        "local",
        opts.base_ref.as_deref(),
        &opts.head_ref,
        opts.force_full,
    );
    if opts.json_out {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    } else {
        let color = resolve_color_enabled(opts.color);
        print!("{}", format_impact_card(&report, color, opts.explain));
    }
    ExitCode::SUCCESS
}
