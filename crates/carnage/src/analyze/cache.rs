//! Content-addressed workspace metadata and per-file AST analysis caches.
//! All cache files live strictly under `~/.cache/carnage/<ws-hash>/` and never
//! touch the workspace directory or `target/`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use super::{DependencyAudit, SansIoHotspot, VelocityHotspot};
use crate::os_seam::NativeLintConfig;
use crate::rules_tiered::{CrateMeta, HotFinding, WorkspaceTiers};
use crate::tcb::UnsafeInventory;
use crate::workspace::{CrateInfo, WorkspaceState, collect_rs_files, ensure_cache_dir};

const CACHE_SCHEMA_VERSION: &str = "carnage_analyze_cache_v3";
const META_CACHE_FILE: &str = "analyze_meta_v1.json";
const AST_CACHE_FILE: &str = "analyze_ast_v1.json";
static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedMember {
    name: String,
    lib_name: String,
    edition: String,
    manifest_dir: PathBuf,
    src_root: PathBuf,
    is_bin_only: bool,
    deps: Vec<String>,
    rdeps: Vec<String>,
    #[serde(default)]
    build_deps: Vec<String>,
    #[serde(default)]
    build_script_paths: Vec<PathBuf>,
    extra_test_files: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedDepAudit {
    transitive_deps: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    duplicates: BTreeSet<String>,
    dep_count: usize,
    proc_macro_deps: usize,
    dep_names: BTreeSet<String>,
    proc_macro_names: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MetaCache {
    bin_key: String,
    has_tcb: bool,
    all_targets_first: bool,
    host_triple: String,
    manifest_hashes: BTreeMap<PathBuf, Option<String>>,
    glob_dirs: BTreeMap<PathBuf, Vec<String>>,
    workspace_root: PathBuf,
    target_dir: PathBuf,
    members: Vec<CachedMember>,
    dep_audit: CachedDepAudit,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct CachedFileResult {
    pub isolated_fns: usize,
    pub unsafe_blocks: usize,
    pub panic_sites: usize,
    pub unsafe_sites: BTreeSet<String>,
    pub todo_locations: BTreeSet<String>,
    pub panic_locations: BTreeSet<String>,
    pub monolith_file: Option<String>,
    pub correctness_sites: BTreeSet<String>,
    pub perf_sites: BTreeSet<String>,
    pub hot_findings: Vec<HotFinding>,
    pub tiered_safe_keys: BTreeSet<String>,
    pub inventory: Option<UnsafeInventory>,
    pub velocity_hotspots: Vec<VelocityHotspot>,
    pub sans_io_hotspots: Vec<SansIoHotspot>,
    pub pub_count: usize,
    pub has_proven_test: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct CachedFileEntry {
    pub content_hash: String,
    pub context_hash: String,
    pub result: CachedFileResult,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct AstCache {
    pub bin_key: String,
    pub files: BTreeMap<String, CachedFileEntry>,
}

/// Fast content hash using `blake3` (returns `None` if file is absent or unreadable).
pub(super) fn hash_file_opt(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(blake3::hash(&bytes).to_hex().to_string())
}

pub(super) fn hash_bytes(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Self-fingerprint of the running `carnage` binary so any rebuild auto-invalidates caches.
pub(super) fn bin_cache_key() -> String {
    let mut h = blake3::Hasher::new();
    h.update(CACHE_SCHEMA_VERSION.as_bytes());
    h.update(b"\0");
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    h.update(b"\0");
    if let Ok(exe) = std::env::current_exe() {
        let canon = fs::canonicalize(&exe).unwrap_or(exe);
        h.update(canon.to_string_lossy().as_bytes());
        if let Ok(meta) = fs::metadata(&canon) {
            h.update(&meta.len().to_le_bytes());
            if let Ok(mod_t) = meta.modified()
                && let Ok(dur) = mod_t.duration_since(UNIX_EPOCH)
            {
                h.update(&dur.as_secs().to_le_bytes());
                h.update(&dur.subsec_nanos().to_le_bytes());
            }
        }
    }
    h.finalize().to_hex().to_string()
}

/// Precompute the crate-level portion of the file context hash once per crate.
#[allow(clippy::too_many_arguments)]
pub(super) fn crate_context_hash(
    crate_name: &str,
    rdeps: usize,
    is_core: bool,
    binary: bool,
    check_proofs: bool,
    native_forbid_unsafe: bool,
    inherits_ws_lints: bool,
    ws_tiers: &WorkspaceTiers,
    ws_lints: &NativeLintConfig,
    meta: &CrateMeta,
    dep_lib_names: &BTreeSet<String>,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(crate_name.as_bytes());
    h.update(b"\0");
    h.update(&rdeps.to_le_bytes());
    let flags = u8::from(is_core)
        | (u8::from(binary) << 1)
        | (u8::from(check_proofs) << 2)
        | (u8::from(native_forbid_unsafe) << 3)
        | (u8::from(inherits_ws_lints) << 4);
    h.update(&[flags]);
    if let Ok(bytes) = serde_json::to_vec(ws_tiers) {
        h.update(&bytes);
    }
    h.update(b"\0");
    if let Ok(bytes) = serde_json::to_vec(ws_lints) {
        h.update(&bytes);
    }
    h.update(b"\0");
    if let Ok(bytes) = serde_json::to_vec(meta) {
        h.update(&bytes);
    }
    h.update(b"\0");
    for dep in dep_lib_names {
        h.update(dep.as_bytes());
        h.update(b"\0");
    }
    *h.finalize().as_bytes()
}

/// Deterministic context hash covering all inputs to per-file AST analysis besides file content.
pub(super) fn file_context_hash(
    crate_hash: &[u8; 32],
    crate_rel: &str,
    is_root: bool,
    integration_test: bool,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(crate_hash);
    h.update(crate_rel.as_bytes());
    h.update(b"\0");
    h.update(&[u8::from(is_root) | (u8::from(integration_test) << 1)]);
    h.finalize().to_hex().to_string()
}

fn child_crate_dirs(parent: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir()
            && p.join("Cargo.toml").is_file()
            && let Some(name) = p.file_name().and_then(|s| s.to_str())
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    names
}

fn collect_member_rs_files(
    m: &CachedMember,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
    let mut rs_files = Vec::new();
    let src_dir = m.src_root.parent().unwrap_or(&m.manifest_dir);
    collect_rs_files(src_dir, &mut rs_files)?;
    rs_files.sort();
    rs_files.dedup();

    let mut integration_test_files = Vec::new();
    let tests_dir = m.manifest_dir.join("tests");
    if tests_dir
        .try_exists()
        .map_err(|e| format!("{}: {e}", tests_dir.display()))?
    {
        collect_rs_files(&tests_dir, &mut integration_test_files)?;
    }
    for extra in &m.extra_test_files {
        if extra.is_file() {
            integration_test_files.push(extra.clone());
        }
    }
    integration_test_files.sort();
    integration_test_files.dedup();
    Ok((rs_files, integration_test_files))
}

pub(super) fn try_load_meta_cache(
    workspace: &Path,
    bin_key: &str,
    host_triple: &str,
) -> Option<(WorkspaceState, DependencyAudit, bool, bool)> {
    let cache_dir = ensure_cache_dir(workspace).ok()?;
    let bytes = fs::read(cache_dir.join(META_CACHE_FILE)).ok()?;
    let meta: MetaCache = serde_json::from_slice(&bytes).ok()?;
    if meta.bin_key != bin_key || meta.host_triple != host_triple {
        return None;
    }
    for (path, expected) in &meta.manifest_hashes {
        if &hash_file_opt(path) != expected {
            return None;
        }
    }
    for (dir, expected_children) in &meta.glob_dirs {
        if &child_crate_dirs(dir) != expected_children {
            return None;
        }
    }

    let mut crates = BTreeMap::new();
    for m in &meta.members {
        let (rs_files, integration_test_files) = collect_member_rs_files(m).ok()?;
        crates.insert(
            m.name.clone(),
            CrateInfo {
                name: m.name.clone(),
                lib_name: m.lib_name.clone(),
                edition: m.edition.clone(),
                manifest_dir: m.manifest_dir.clone(),
                src_root: m.src_root.clone(),
                is_bin_only: m.is_bin_only,
                deps: m.deps.clone(),
                rdeps: m.rdeps.clone(),
                rs_files,
                integration_test_files,
                shared_target_files: BTreeSet::new(),
                has_unresolved_refs: true,
                build_deps: m.build_deps.clone(),
                build_script_paths: m.build_script_paths.clone(),
                renamed_deps: Vec::new(),
            },
        );
    }

    let rustc_invocations = WorkspaceState::load_captured_invocations(&meta.workspace_root);
    let state = WorkspaceState {
        root: meta.workspace_root,
        target_dir: meta.target_dir,
        crates,
        file_to_crate: BTreeMap::new(),
        fingerprints: BTreeMap::new(),
        stamps: BTreeMap::new(),
        build_inputs: crate::build_inputs::BuildInputSnapshot::default(),
        rustc_invocations,
    };
    let dep_audit = DependencyAudit {
        transitive_deps: meta.dep_audit.transitive_deps,
        duplicates: meta.dep_audit.duplicates,
        dep_count: meta.dep_audit.dep_count,
        proc_macro_deps: meta.dep_audit.proc_macro_deps,
        dep_names: meta.dep_audit.dep_names,
        proc_macro_names: meta.dep_audit.proc_macro_names,
        local_manifests: Vec::new(),
    };
    Some((state, dep_audit, meta.has_tcb, meta.all_targets_first))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn save_meta_cache(
    workspace: &Path,
    bin_key: &str,
    host_triple: &str,
    has_tcb: bool,
    all_targets_first: bool,
    state: &WorkspaceState,
    dep_audit: &DependencyAudit,
) {
    let Ok(cache_dir) = ensure_cache_dir(workspace) else {
        return;
    };
    let mut manifest_hashes = BTreeMap::new();
    for p in [
        workspace.join("Cargo.toml"),
        workspace.join("Cargo.lock"),
        workspace.join("clippy.toml"),
        workspace.join(".cargo/config.toml"),
    ] {
        manifest_hashes.insert(p.clone(), hash_file_opt(&p));
    }
    for p in &dep_audit.local_manifests {
        manifest_hashes
            .entry(p.clone())
            .or_insert_with(|| hash_file_opt(p));
    }
    let mut glob_dirs = BTreeMap::new();
    glob_dirs.insert(workspace.to_path_buf(), child_crate_dirs(workspace));

    let mut members = Vec::with_capacity(state.crates.len());
    for info in state.crates.values() {
        let mpath = info.manifest_dir.join("Cargo.toml");
        manifest_hashes.insert(mpath.clone(), hash_file_opt(&mpath));
        if let Some(parent) = info.manifest_dir.parent()
            && !glob_dirs.contains_key(parent)
        {
            glob_dirs.insert(parent.to_path_buf(), child_crate_dirs(parent));
        }
        let tests_dir = info.manifest_dir.join("tests");
        let extra_test_files: Vec<PathBuf> = info
            .integration_test_files
            .iter()
            .filter(|p| !p.starts_with(&tests_dir))
            .cloned()
            .collect();
        members.push(CachedMember {
            name: info.name.clone(),
            lib_name: info.lib_name.clone(),
            edition: info.edition.clone(),
            manifest_dir: info.manifest_dir.clone(),
            src_root: info.src_root.clone(),
            is_bin_only: info.is_bin_only,
            deps: info.deps.clone(),
            rdeps: info.rdeps.clone(),
            build_deps: info.build_deps.clone(),
            build_script_paths: info.build_script_paths.clone(),
            extra_test_files,
        });
    }

    let cache = MetaCache {
        bin_key: bin_key.to_owned(),
        has_tcb,
        all_targets_first,
        host_triple: host_triple.to_owned(),
        manifest_hashes,
        glob_dirs,
        workspace_root: state.root.clone(),
        target_dir: state.target_dir.clone(),
        members,
        dep_audit: CachedDepAudit {
            transitive_deps: dep_audit.transitive_deps.clone(),
            duplicates: dep_audit.duplicates.clone(),
            dep_count: dep_audit.dep_count,
            proc_macro_deps: dep_audit.proc_macro_deps,
            dep_names: dep_audit.dep_names.clone(),
            proc_macro_names: dep_audit.proc_macro_names.clone(),
        },
    };
    if let Ok(bytes) = serde_json::to_vec(&cache) {
        write_bytes_atomic(&cache_dir.join(META_CACHE_FILE), &bytes);
    }
}

pub(super) fn load_ast_cache(workspace: &Path, bin_key: &str) -> AstCache {
    let Ok(cache_dir) = ensure_cache_dir(workspace) else {
        return AstCache {
            bin_key: bin_key.to_owned(),
            files: BTreeMap::new(),
        };
    };
    let Ok(bytes) = fs::read(cache_dir.join(AST_CACHE_FILE)) else {
        return AstCache {
            bin_key: bin_key.to_owned(),
            files: BTreeMap::new(),
        };
    };
    match serde_json::from_slice::<AstCache>(&bytes) {
        Ok(c) if c.bin_key == bin_key => c,
        _ => AstCache {
            bin_key: bin_key.to_owned(),
            files: BTreeMap::new(),
        },
    }
}

pub(super) fn save_ast_cache(workspace: &Path, cache: &AstCache) {
    let Ok(cache_dir) = ensure_cache_dir(workspace) else {
        return;
    };
    if let Ok(bytes) = serde_json::to_vec(cache) {
        write_bytes_atomic(&cache_dir.join(AST_CACHE_FILE), &bytes);
    }
}

fn write_bytes_atomic(final_path: &Path, bytes: &[u8]) {
    let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = final_path.with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
    if fs::write(&tmp, bytes).is_ok() && fs::rename(&tmp, final_path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}
