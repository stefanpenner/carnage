//! Fail-closed diff, workspace graph, feature-unification, and asset-include classifier.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum CiScopeMode {
    DocsOnly {
        files: Vec<String>,
    },
    RatchetOnly {
        files: Vec<String>,
    },
    ScopedCrates {
        packages: Vec<String>,
        skipped_packages: Vec<String>,
        changed_files: Vec<String>,
    },
    Full {
        reason: String,
    },
}

#[derive(Deserialize)]
struct CargoMeta {
    packages: Vec<MetaPkg>,
    workspace_members: Vec<String>,
    #[serde(default)]
    resolve: Option<MetaResolve>,
}

#[derive(Deserialize)]
struct MetaResolve {
    #[serde(default)]
    nodes: Vec<MetaNode>,
}

#[derive(Deserialize)]
struct MetaNode {
    id: String,
    #[serde(default)]
    dependencies: Vec<String>,
    #[serde(default)]
    features: Vec<String>,
}

#[derive(Deserialize)]
pub(crate) struct MetaPkg {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) manifest_path: PathBuf,
    dependencies: Vec<MetaDep>,
    pub(crate) targets: Vec<MetaTarget>,
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
struct MetaDep {
    name: String,
    #[serde(default)]
    rename: Option<String>,
    kind: Option<String>,
    #[serde(default)]
    features: Vec<String>,
    #[serde(default = "default_true")]
    uses_default_features: bool,
}

#[derive(Deserialize)]
pub(crate) struct MetaTarget {
    #[serde(default)]
    pub(crate) name: String,
    pub(crate) kind: Vec<String>,
    pub(crate) src_path: PathBuf,
    #[serde(default = "default_true")]
    pub(crate) test: bool,
    #[serde(default)]
    pub(crate) doctest: bool,
}

fn default_true() -> bool {
    true
}

pub(crate) struct WorkspaceGraph {
    pub(crate) members: BTreeSet<String>,
    pub(crate) member_id: BTreeMap<String, String>,
    pub(crate) pkgs: BTreeMap<String, MetaPkg>,
    resolve_deps: BTreeMap<String, Vec<String>>,
    resolve_feats: BTreeMap<String, Vec<String>>,
    pub(crate) manifest_dirs: BTreeMap<String, PathBuf>,
    pub(crate) rdeps: BTreeMap<String, BTreeSet<String>>,
    pub(crate) build_rdeps: BTreeSet<String>,
    pub(crate) proc_macros: BTreeSet<String>,
    pub(crate) build_scripts: BTreeSet<PathBuf>,
}

pub(crate) fn load_workspace_graph(root: &Path, no_deps: bool) -> Result<WorkspaceGraph, String> {
    let has_lock = root.join("Cargo.lock").is_file();
    let run_meta = |extra: &[&str]| {
        let mut cmd = Command::new("cargo");
        cmd.args(["metadata", "--format-version", "1"]).args(extra).current_dir(root);
        cmd.output().map_err(|e| format!("cargo metadata: {e}"))
    };
    let out = if no_deps {
        run_meta(&["--no-deps"])?
    } else if has_lock {
        let offline = run_meta(&["--locked", "--offline"])?;
        if offline.status.success() { offline } else { run_meta(&["--locked"])? }
    } else {
        run_meta(&[])?
    };
    if !out.status.success() {
        return Err(format!("cargo metadata failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let meta: CargoMeta = serde_json::from_slice(&out.stdout).map_err(|e| format!("parse metadata: {e}"))?;
    let member_ids: BTreeSet<&str> = meta.workspace_members.iter().map(String::as_str).collect();

    let (mut members, mut member_id, mut manifest_dirs) = (BTreeSet::new(), BTreeMap::new(), BTreeMap::new());
    let (mut proc_macros, mut build_scripts) = (BTreeSet::new(), BTreeSet::new());
    let mut pkgs = BTreeMap::new();

    for pkg in meta.packages {
        if member_ids.contains(pkg.id.as_str()) {
            members.insert(pkg.name.clone());
            member_id.insert(pkg.name.clone(), pkg.id.clone());
            let dir = pkg.manifest_path.parent().unwrap_or(root);
            manifest_dirs.insert(pkg.name.clone(), fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()));
            for t in &pkg.targets {
                if t.kind.iter().any(|k| k == "proc-macro") {
                    proc_macros.insert(pkg.name.clone());
                }
                if t.kind.iter().any(|k| k == "custom-build") {
                    build_scripts.insert(fs::canonicalize(&t.src_path).unwrap_or_else(|_| t.src_path.clone()));
                }
            }
        }
        pkgs.insert(pkg.id.clone(), pkg);
    }

    let (mut rdeps, mut build_rdeps) = (BTreeMap::<String, BTreeSet<String>>::new(), BTreeSet::new());
    for id in member_id.values() {
        if let Some(pkg) = pkgs.get(id) {
            for dep in &pkg.dependencies {
                if members.contains(&dep.name) {
                    rdeps.entry(dep.name.clone()).or_default().insert(pkg.name.clone());
                    if dep.kind.as_deref() == Some("build") {
                        build_rdeps.insert(dep.name.clone());
                    }
                }
            }
        }
    }

    let (mut resolve_deps, mut resolve_feats) = (BTreeMap::new(), BTreeMap::new());
    if let Some(res) = meta.resolve {
        for n in res.nodes {
            resolve_deps.insert(n.id.clone(), n.dependencies);
            resolve_feats.insert(n.id, n.features);
        }
    }

    Ok(WorkspaceGraph {
        members,
        member_id,
        pkgs,
        resolve_deps,
        resolve_feats,
        manifest_dirs,
        rdeps,
        build_rdeps,
        proc_macros,
        build_scripts,
    })
}

impl WorkspaceGraph {
    pub(crate) fn bfs_strings(seeds: &BTreeSet<String>, adj: &BTreeMap<String, BTreeSet<String>>) -> BTreeSet<String> {
        let mut seen = seeds.clone();
        let mut q: VecDeque<String> = seeds.iter().cloned().collect();
        while let Some(cur) = q.pop_front() {
            if let Some(nexts) = adj.get(&cur) {
                for n in nexts {
                    if seen.insert(n.clone()) {
                        q.push_back(n.clone());
                    }
                }
            }
        }
        seen
    }

    fn transitive_pkg_ids(&self, names: &BTreeSet<String>) -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        let mut q = VecDeque::new();
        for name in names {
            if let Some(id) = self.member_id.get(name) && seen.insert(id.clone()) {
                q.push_back(id.clone());
            }
        }
        while let Some(cur) = q.pop_front() {
            if let Some(nexts) = self.resolve_deps.get(&cur) {
                for n in nexts {
                    if seen.insert(n.clone()) {
                        q.push_back(n.clone());
                    }
                }
            }
        }
        seen
    }

    pub(crate) fn owner_for_file(&self, abs_file: &Path) -> Option<String> {
        let canon = fs::canonicalize(abs_file).unwrap_or_else(|_| abs_file.to_path_buf());
        self.manifest_dirs
            .iter()
            .filter(|(_, mdir)| canon.starts_with(mdir))
            .max_by_key(|(_, mdir)| mdir.components().count())
            .map(|(pkg, _)| pkg.clone())
    }

    /// Collects `(target_id -> features)` and `default_enabled` targets activated by `src_id`
    /// across its active `resolve_deps` edges (including `[features]` `dep/feat` forwarding).
    fn collect_active_dep_activations(
        &self,
        src_id: &str,
        feats_out: &mut BTreeMap<String, BTreeSet<String>>,
        defaults_out: &mut BTreeSet<String>,
    ) {
        let Some(pkg) = self.pkgs.get(src_id) else { return };
        let Some(active) = self.resolve_deps.get(src_id) else { return };
        for d in &pkg.dependencies {
            for tid in active {
                if self.pkgs.get(tid.as_str()).is_some_and(|p| p.name == d.name) {
                    if d.uses_default_features {
                        defaults_out.insert(tid.clone());
                    }
                    feats_out.entry(tid.clone()).or_default().extend(d.features.iter().cloned());
                }
            }
        }
        let Some(enabled) = self.resolve_feats.get(src_id) else { return };
        for f in enabled {
            for rhs in pkg.features.get(f).into_iter().flatten() {
                let Some((raw_dep, dep_feat)) = rhs.split_once('/') else { continue };
                let key = raw_dep.trim_end_matches('?');
                let target_name = pkg
                    .dependencies
                    .iter()
                    .find(|d| d.rename.as_deref() == Some(key) || d.name == key)
                    .map_or(key, |d| d.name.as_str());
                for tid in active {
                    if self.pkgs.get(tid.as_str()).is_some_and(|p| p.name == target_name) {
                        feats_out.entry(tid.clone()).or_default().insert(dep_feat.to_string());
                    }
                }
            }
        }
    }

    /// Returns `true` if `--workspace` activates features on any crate in `closure`'s active
    /// dependency graph that `-p <closure>` alone would not activate.
    pub(crate) fn has_skipped_feature_unification(&self, closure: &BTreeSet<String>) -> bool {
        let closure_ids = self.transitive_pkg_ids(closure);
        let mut closure_feats = BTreeMap::new();
        let mut closure_defaults: BTreeSet<String> = closure
            .iter()
            .filter_map(|n| self.member_id.get(n).cloned())
            .collect();
        for id in &closure_ids {
            self.collect_active_dep_activations(id, &mut closure_feats, &mut closure_defaults);
        }

        // Skipped workspace members depended on by `closure` have their own root `default` active in `--workspace`.
        for id in &closure_ids {
            let Some(pkg) = self.pkgs.get(id) else { continue };
            if !self.members.contains(&pkg.name) || closure.contains(&pkg.name) {
                continue;
            }
            let has_default = self.resolve_feats.get(id).is_some_and(|v| v.iter().any(|f| f == "default"))
                || pkg.features.get("default").is_some_and(|v| !v.is_empty());
            if has_default && !closure_defaults.contains(id) {
                return true;
            }
        }

        let skipped: BTreeSet<String> = self.members.difference(closure).cloned().collect();
        for src_id in self.transitive_pkg_ids(&skipped) {
            if closure_ids.contains(&src_id) {
                continue;
            }
            let (mut extra_feats, mut extra_defaults) = (BTreeMap::new(), BTreeSet::new());
            self.collect_active_dep_activations(&src_id, &mut extra_feats, &mut extra_defaults);
            if extra_defaults.iter().any(|tid| closure_ids.contains(tid) && !closure_defaults.contains(tid)) {
                return true;
            }
            for (tid, feats) in extra_feats {
                if closure_ids.contains(&tid) {
                    let already = closure_feats.get(&tid);
                    if feats.iter().any(|f| !already.is_some_and(|s| s.contains(f))) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

fn resolve_asset_path(base: &Path, rel: &str) -> PathBuf {
    let raw = fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf()).join(rel);
    if let Ok(canon) = fs::canonicalize(&raw) {
        return canon;
    }
    let mut out = PathBuf::new();
    for c in raw.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[derive(Default)]
struct TokenAssetScan {
    includes: Vec<PathBuf>,
    path_attrs: Vec<PathBuf>,
    unresolved_include: bool,
    unresolved_path_attr: bool,
}

fn scan_tokens(stream: TokenStream, file_dir: &Path, in_attr: bool, out: &mut TokenAssetScan) {
    let trees: Vec<TokenTree> = stream.into_iter().collect();
    let mut i = 0;
    while i < trees.len() {
        match &trees[i] {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                let bang = matches!(trees.get(i + 1), Some(TokenTree::Punct(q)) if q.as_char() == '!');
                let grp_idx = i + 1 + usize::from(bang);
                if let Some(TokenTree::Group(g)) = trees.get(grp_idx) && g.delimiter() == Delimiter::Bracket {
                    scan_tokens(g.stream(), file_dir, true, out);
                    i = grp_idx + 1;
                    continue;
                }
                i += 1;
            }
            TokenTree::Ident(id) => {
                let name = id.to_string();
                if matches!(name.as_str(), "include_str" | "include_bytes" | "include")
                    && matches!(trees.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!')
                    && let Some(TokenTree::Group(g)) = trees.get(i + 2)
                {
                    match syn::parse2::<syn::LitStr>(g.stream()) {
                        Ok(lit) => out.includes.push(resolve_asset_path(file_dir, &lit.value())),
                        Err(_) => out.unresolved_include = true,
                    }
                    scan_tokens(g.stream(), file_dir, false, out);
                    i += 3;
                    continue;
                }
                if in_attr && name == "path" && matches!(trees.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '=') {
                    if let Some(TokenTree::Literal(tok)) = trees.get(i + 2)
                        && let Ok(lit) = syn::parse2::<syn::LitStr>(TokenTree::Literal(tok.clone()).into())
                    {
                        out.path_attrs.push(resolve_asset_path(file_dir, &lit.value()));
                    } else {
                        out.unresolved_path_attr = true;
                    }
                }
                i += 1;
            }
            TokenTree::Group(g) => {
                scan_tokens(g.stream(), file_dir, in_attr, out);
                i += 1;
            }
            _ => i += 1,
        }
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let path = entry.path();
        if matches!(entry.file_name().to_string_lossy().as_ref(), "target" | ".git" | "node_modules") {
            continue;
        }
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("symlink: {}", path.display()));
        }
        if meta.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// Fail-closed scan across all workspace `.rs` files (and `build.rs` scripts for doc refs).
fn scan_workspace_assets(
    root: &Path,
    graph: &WorkspaceGraph,
    check_paths: bool,
    on_file: &mut dyn FnMut(&Path, &TokenAssetScan) -> bool,
) -> bool {
    let mut rs_files = Vec::new();
    for mdir in graph.manifest_dirs.values() {
        if collect_rs_files(mdir, &mut rs_files).is_err() {
            return true;
        }
    }
    rs_files.sort();
    rs_files.dedup();

    for rs in rs_files {
        let Ok(src) = fs::read_to_string(&rs) else { return true };
        if !src.contains("include") && !(check_paths && src.contains("path")) {
            continue;
        }
        let Ok(stream) = src.parse::<TokenStream>() else { return true };
        let mut scan = TokenAssetScan::default();
        scan_tokens(stream, rs.parent().unwrap_or(root), false, &mut scan);
        if on_file(&rs, &scan) {
            return true;
        }
    }
    false
}

pub(crate) fn any_crate_includes_doc_files(root: &Path, graph: &WorkspaceGraph, doc_files: &[String]) -> bool {
    let canon_docs: BTreeSet<PathBuf> = doc_files.iter().map(|r| resolve_asset_path(root, r)).collect();
    if canon_docs.is_empty() {
        return false;
    }
    let watches_ratchet = doc_files.iter().any(|f| is_ratchet_path(f));
    if graph.build_scripts.iter().any(|b| {
        fs::read_to_string(b).map_or(true, |s| {
            s.contains("README.md")
                || s.contains("docs/")
                || (watches_ratchet && (s.contains("ratchet.txt") || s.contains(".carnage/")))
        })
    }) {
        return true;
    }
    scan_workspace_assets(root, graph, false, &mut |_, scan| {
        scan.unresolved_include || scan.includes.iter().any(|p| canon_docs.contains(p))
    })
}

pub(crate) fn any_cross_crate_source_consumer(
    root: &Path,
    graph: &WorkspaceGraph,
    changed_rs: &BTreeSet<PathBuf>,
) -> bool {
    scan_workspace_assets(root, graph, true, &mut |rs, scan| {
        if scan.unresolved_include || scan.unresolved_path_attr {
            return true;
        }
        let rs_owner = graph.owner_for_file(rs);
        scan.includes.iter().chain(&scan.path_attrs).any(|target| {
            changed_rs.contains(target) && graph.owner_for_file(target) != rs_owner
        })
    })
}

/// Checks whether any other workspace `.rs` file references `target_path` via explicit
/// `#[path = "..."]` or `include!("...")` (without flagging normal `mod <stem>;` declarations).
pub(crate) fn any_file_includes_or_paths_rs(
    root: &Path,
    graph: &WorkspaceGraph,
    target_path: &Path,
) -> bool {
    let canon_target = resolve_asset_path(root, &target_path.to_string_lossy());
    scan_workspace_assets(root, graph, true, &mut |rs, scan| {
        if scan.unresolved_include || scan.unresolved_path_attr {
            return true;
        }
        if scan.includes.contains(&canon_target) {
            return true;
        }
        let rs_canon = fs::canonicalize(rs).unwrap_or_else(|_| rs.to_path_buf());
        rs_canon != canon_target && scan.path_attrs.contains(&canon_target)
    })
}

/// Fail-closed check: returns `true` if ANY workspace `.rs` file references `target_path`
/// via `include!`/`#[path]`, or declares `mod <stem>;` in the same directory.
pub(crate) fn any_file_references_rs(
    root: &Path,
    graph: &WorkspaceGraph,
    target_path: &Path,
) -> bool {
    let canon_target = resolve_asset_path(root, &target_path.to_string_lossy());
    let target_stem = target_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let target_dir = canon_target.parent().map(Path::to_path_buf);
    let mod_needle = format!("mod {target_stem};");
    if scan_workspace_assets(root, graph, true, &mut |rs, scan| {
        if scan.unresolved_include || scan.unresolved_path_attr {
            return true;
        }
        let rs_canon = fs::canonicalize(rs).unwrap_or_else(|_| rs.to_path_buf());
        if rs_canon == canon_target {
            return false;
        }
        scan.includes.iter().chain(&scan.path_attrs).any(|p| *p == canon_target)
    }) {
        return true;
    }
    if target_stem.is_empty() {
        return true;
    }
    let Some(tdir) = target_dir else { return true };
    let mut rs_files = Vec::new();
    for mdir in graph.manifest_dirs.values() {
        if collect_rs_files(mdir, &mut rs_files).is_err() {
            return true;
        }
    }
    for rs in rs_files {
        let rs_canon = fs::canonicalize(&rs).unwrap_or_else(|_| rs.clone());
        if rs_canon == canon_target {
            continue;
        }
        if rs_canon.parent() == Some(tdir.as_path())
            && fs::read_to_string(&rs).map_or(true, |s| s.contains(&mod_needle))
        {
            return true;
        }
    }
    false
}

pub(crate) fn collect_crate_rs_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    collect_rs_files(dir, &mut out)?;
    out.sort();
    out.dedup();
    Ok(out)
}

pub(crate) fn is_ratchet_path(rel: &str) -> bool {
    rel == ".carnage/ratchet.txt"
}

pub(crate) fn is_non_code_path(rel: &str) -> bool {
    is_doc_path(rel) || is_ratchet_path(rel)
}

pub(crate) fn is_doc_path(rel: &str) -> bool {
    rel == "README.md"
        || (rel.starts_with("docs/")
            && Path::new(rel)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| {
                    matches!(
                        ext.to_ascii_lowercase().as_str(),
                        "md" | "tla" | "svg" | "png" | "jpg" | "jpeg" | "webp" | "gif"
                    )
                }))
}

fn git_output(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|e| format!("git {}: {e}", args[0]))?;
    if !out.status.success() {
        return Err(format!("git {} failed; failing closed", args[0]));
    }
    Ok(out.stdout)
}

pub(crate) fn read_pr_diff_entries(root: &Path, base_sha: &str, head_sha: &str) -> Result<Vec<(String, String)>, String> {
    if !git_output(root, &["status", "--porcelain"])?.is_empty() {
        return Err("dirty working tree; failing closed".into());
    }
    let head_rev = git_output(root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    let req_rev = git_output(root, &["rev-parse", "--verify", &format!("{head_sha}^{{commit}}")])?;
    if head_rev != req_rev {
        return Err("requested head does not match checked-out HEAD; failing closed".into());
    }

    let have_base = Command::new("git")
        .args(["cat-file", "-e", &format!("{base_sha}^{{commit}}")])
        .current_dir(root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let base_ref = if have_base {
        base_sha
    } else {
        let fetched = Command::new("git")
            .args(["fetch", "--no-tags", "--depth=1", "origin", base_sha])
            .current_dir(root)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !fetched {
            return Err("base commit unavailable; failing closed".into());
        }
        "FETCH_HEAD"
    };

    let raw = git_output(root, &["diff", "--name-status", "-z", "--no-renames", base_ref, head_sha])?;
    let parts: Vec<&[u8]> = raw.split(|&b| b == 0).filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || !parts.len().is_multiple_of(2) {
        return Err("empty or malformed git diff; failing closed".into());
    }
    let mut out = Vec::with_capacity(parts.len() / 2);
    let mut it = parts.into_iter();
    while let (Some(st), Some(p)) = (it.next(), it.next()) {
        out.push((
            String::from_utf8_lossy(st).into_owned(),
            String::from_utf8_lossy(p).into_owned(),
        ));
    }
    Ok(out)
}

/// Fast pre-cache classifier for `carnage ci plan` (runs BEFORE `actions/cache@v6`).
/// Avoids full `cargo metadata` (which would hit crates.io before registry cache restore):
/// returns `DocsOnly` via offline `--no-deps` when all changed files are unreferenced docs,
/// or `Full` immediately on any code/non-doc change (deferring scoped crate closure to `run`).
pub fn classify_ci_diff_for_plan(
    root: &Path,
    event: &str,
    base_sha: Option<&str>,
    head_sha: &str,
    force_full: bool,
) -> CiScopeMode {
    let full = |reason: String| CiScopeMode::Full { reason };
    let root_buf = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let root = root_buf.as_path();

    if force_full {
        return full("forced full verification (--full)".into());
    }
    if event != "pull_request" {
        return full(format!("event={event} always runs full workspace"));
    }
    let Some(base) = base_sha.filter(|s| !s.is_empty()) else {
        return full("missing base SHA; failing closed".into());
    };
    let entries = match read_pr_diff_entries(root, base, head_sha) {
        Ok(e) => e,
        Err(reason) => return full(reason),
    };
    if !entries.iter().all(|(_, p)| is_non_code_path(p)) {
        return full("code diff (crate scoping deferred until after cache restore)".into());
    }
    let has_ratchet = entries.iter().any(|(_, p)| is_ratchet_path(p));
    if has_ratchet {
        for (status, rel) in &entries {
            if is_ratchet_path(rel) {
                let abs = root.join(rel);
                if status == "D"
                    || !abs.is_file()
                    || fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_symlink())
                {
                    return full(format!("deleted or symlinked ratchet file ({rel}) requires full workspace"));
                }
            }
        }
    }
    let non_code_paths: Vec<String> = entries.into_iter().map(|(_, p)| p).collect();
    let graph = match load_workspace_graph(root, true) {
        Ok(g) => g,
        Err(reason) => return full(reason),
    };
    if any_crate_includes_doc_files(root, &graph, &non_code_paths) {
        return full("changed doc/ratchet file referenced by include_str!/include!/build.rs".into());
    }
    if has_ratchet {
        CiScopeMode::RatchetOnly { files: non_code_paths }
    } else {
        CiScopeMode::DocsOnly { files: non_code_paths }
    }
}

/// Fail-closed CI scope classifier backed by `git diff` + `cargo metadata`.
pub fn classify_ci_diff(
    root: &Path,
    event: &str,
    base_sha: Option<&str>,
    head_sha: &str,
    force_full: bool,
) -> CiScopeMode {
    let full = |reason: String| CiScopeMode::Full { reason };
    let root_buf = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let root = root_buf.as_path();

    if force_full {
        return full("forced full verification (--full)".into());
    }
    if event != "pull_request" {
        return full(format!("event={event} always runs full workspace"));
    }
    let Some(base) = base_sha.filter(|s| !s.is_empty()) else {
        return full("missing base SHA; failing closed".into());
    };
    let entries = match read_pr_diff_entries(root, base, head_sha) {
        Ok(e) => e,
        Err(reason) => return full(reason),
    };

    let non_code_paths: Vec<String> = entries
        .iter()
        .filter(|(_, p)| is_non_code_path(p))
        .map(|(_, p)| p.clone())
        .collect();
    let has_ratchet = entries.iter().any(|(_, p)| is_ratchet_path(p));
    let all_non_code = non_code_paths.len() == entries.len();

    if has_ratchet {
        for (status, rel) in &entries {
            if is_ratchet_path(rel) {
                let abs = root.join(rel);
                if status == "D"
                    || !abs.is_file()
                    || fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_symlink())
                {
                    return full(format!("deleted or symlinked ratchet file ({rel}) requires full workspace"));
                }
            }
        }
    }

    // Fast fail-closed before calling full `cargo metadata` when any code entry is already a full-run hazard.
    if !all_non_code {
        for (status, rel) in &entries {
            if is_non_code_path(rel) {
                continue;
            }
            if status != "M" {
                return full(format!("file addition/deletion ({status} {rel}) requires full workspace"));
            }
            if !rel.ends_with(".rs") {
                return full(format!("non-Rust build input ({rel}) requires full workspace"));
            }
            if fs::symlink_metadata(root.join(rel)).is_ok_and(|m| m.file_type().is_symlink()) {
                return full(format!("symlink source file ({rel}) requires full workspace"));
            }
            if rel.ends_with("/build.rs") || rel == "build.rs" {
                return full(format!("build script ({rel}) requires full workspace"));
            }
        }
    }

    let graph = match load_workspace_graph(root, all_non_code) {
        Ok(g) => g,
        Err(reason) => return full(reason),
    };

    if !non_code_paths.is_empty() && any_crate_includes_doc_files(root, &graph, &non_code_paths) {
        return full("changed doc/ratchet file referenced by include_str!/include! macro".into());
    }
    if all_non_code {
        return if has_ratchet {
            CiScopeMode::RatchetOnly { files: non_code_paths }
        } else {
            CiScopeMode::DocsOnly { files: non_code_paths }
        };
    }

    let (mut edited_crates, mut changed_files, mut changed_rs) = (BTreeSet::new(), Vec::new(), BTreeSet::new());
    for (_, rel) in &entries {
        if is_non_code_path(rel) {
            continue;
        }
        let abs = root.join(rel);
        let canon = fs::canonicalize(&abs).unwrap_or_else(|_| abs.clone());
        if graph.build_scripts.contains(&canon) {
            return full(format!("build script ({rel}) requires full workspace"));
        }
        let Some(owner) = graph.owner_for_file(&abs) else {
            return full(format!("unowned Rust file ({rel}) requires full workspace"));
        };
        if graph.proc_macros.contains(&owner) {
            return full(format!("proc-macro crate ({owner}) requires full workspace"));
        }
        if graph.build_rdeps.contains(&owner) {
            return full(format!("build-dependency crate ({owner}) requires full workspace"));
        }
        edited_crates.insert(owner);
        changed_files.push(rel.clone());
        changed_rs.insert(canon);
    }

    if edited_crates.is_empty() {
        return full("no Rust crates resolved; failing closed".into());
    }
    if any_cross_crate_source_consumer(root, &graph, &changed_rs) {
        return full("cross-crate #[path]/include! source sharing requires full workspace".into());
    }

    let closure = WorkspaceGraph::bfs_strings(&edited_crates, &graph.rdeps);
    if graph.has_skipped_feature_unification(&closure) {
        return full("feature unification across skipped workspace crates".into());
    }
    if closure.len() >= graph.members.len() {
        return full("all workspace crates impacted".into());
    }

    CiScopeMode::ScopedCrates {
        skipped_packages: graph.members.difference(&closure).cloned().collect(),
        packages: closure.into_iter().collect(),
        changed_files,
    }
}
