//! I/O producer, linker-capture shim, atomic publisher, lazy query runner, and CLI for `CGR1`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::build_inputs;
use crate::linker::{
    CapturesIndex, load_captures_map, write_linker_shim, write_rustc_wrapper_shim,
};
use crate::obj_reloc::{
    ObjParseOutcome, ObjRelocGraph, demangle_rust_path, parse_object_or_archive,
};
use crate::wire::{
    Cgr1Directory, Cgr1InputRole, Cgr1Node, Cgr1Shard, Cgr1TargetKind, Cgr1UnitDir, Csr,
    NODE_FLAG_TEST, UNIT_FLAG_BOUNDARY, UNIT_FLAG_HAS_BIN_EXE, UNIT_FLAG_HAS_DATA_INCLUDE,
    UNIT_FLAG_INCOMPLETE, UNIT_FLAG_SHARED_SECTION, encode_cgr1_archive,
};
use crate::workspace_graph::{WorkspaceGraph, load_workspace_graph};

static ATOMIC_SEQ: AtomicU64 = AtomicU64::new(0);

pub use crate::cli::{maybe_run_cgr1_cli, query_cgr1_for_diff};

#[derive(Debug, Clone)]
pub struct Cgr1BuildOptions {
    pub profile: String,
    pub rustflags: String,
    pub out_path: Option<PathBuf>,
    pub carnage_bin: Option<PathBuf>,
    pub publish_mq: bool,
    pub quiet: bool,
}

impl Default for Cgr1BuildOptions {
    fn default() -> Self {
        Self {
            profile: "debug".into(),
            rustflags: String::new(),
            out_path: None,
            carnage_bin: None,
            publish_mq: false,
            quiet: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Cgr1BuildReport {
    pub baseline_sha: String,
    pub build_digest_hex: String,
    pub archive_path: PathBuf,
    pub archive_bytes: usize,
    pub units: usize,
    pub total_nodes: usize,
    pub total_edges: usize,
    pub total_listed_tests: usize,
    pub incomplete_units: usize,
    pub elapsed_ms: f64,
}

pub(crate) fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create_dir {}: {e}", parent.display()))?;
    }
    let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {e}", tmp.display(), path.display())
    })
}

pub fn compute_cgr1_build_digest(root: &Path, profile: &str, rustflags: &str) -> [u8; 32] {
    let rustc_vv = Command::new("rustc")
        .arg("-vV")
        .current_dir(root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let lock = fs::read(root.join("Cargo.lock")).unwrap_or_default();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"CGR1_BUILD_DIGEST_V2\0");
    hasher.update(rustc_vv.as_bytes());
    hasher.update(b"\0");
    hasher.update(profile.as_bytes());
    hasher.update(b"\0");
    hasher.update(rustflags.as_bytes());
    hasher.update(b"\0");
    hasher.update(&lock);
    *hasher.finalize().as_bytes()
}

/// Resolves `rev` to its canonical 40-hex Git `tree_sha` (`git rev-parse --verify <rev>^{tree}`).
/// On shallow clones where `rev` is missing locally, fetches `--no-tags --depth=1 origin <rev>` first.
pub fn ensure_tree_sha(root: &Path, rev: &str) -> Result<String, String> {
    let try_tree = |r: &str| -> Option<String> {
        let out = Command::new("git")
            .args(["rev-parse", "--verify", &format!("{r}^{{tree}}")])
            .current_dir(root)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())).then_some(s)
    };
    if let Some(tree) = try_tree(rev) {
        return Ok(tree);
    }
    let fetched = Command::new("git")
        .args(["fetch", "--no-tags", "--depth=1", "origin", rev])
        .current_dir(root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if fetched {
        if let Some(tree) = try_tree(rev) {
            return Ok(tree);
        }
        if let Some(tree) = try_tree("FETCH_HEAD") {
            return Ok(tree);
        }
    }
    Err(format!("unable to resolve tree_sha for `{rev}`"))
}

fn git_rev_parse_head_tree(root: &Path) -> Result<String, String> {
    let dirty = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("git status --porcelain: {e}"))?;
    if !dirty.status.success() {
        return Err("CGR1 build requires a clean git repository".into());
    }
    if !String::from_utf8_lossy(&dirty.stdout).trim().is_empty() {
        return Err("refusing to stamp CGR1 archive on a dirty git worktree (commit or stash changes first)".into());
    }
    ensure_tree_sha(root, "HEAD")
}

#[derive(Deserialize)]
struct CargoArtifactMsg {
    reason: String,
    #[serde(default)]
    package_id: String,
    #[serde(default)]
    target: Option<CargoTargetMsg>,
    #[serde(default)]
    filenames: Vec<String>,
    #[serde(default)]
    executable: Option<String>,
    #[serde(default)]
    out_dir: Option<String>,
    #[serde(default)]
    profile: CargoProfileMsg,
}

#[derive(Deserialize, Default)]
struct CargoProfileMsg {
    #[serde(default)]
    test: bool,
}

#[derive(Deserialize)]
struct CargoTargetMsg {
    name: String,
    #[serde(default)]
    kind: Vec<String>,
    #[serde(default)]
    src_path: String,
}

struct CapturedUnit {
    unit_key: String,
    crate_name: String,
    target_kind: Cgr1TargetKind,
    target_name: String,
    exe_or_rlib: PathBuf,
    dep_info_path: Option<PathBuf>,
    manifest_dir: PathBuf,
    is_test_exe: bool,
    is_build_script: bool,
    has_custom_src_path: bool,
    extra_build_inputs: Vec<String>,
}

/// True when a Cargo target overrides its default root file (`[lib] path = "src/root.rs"`)
/// or library crate name (`[lib] name = "other"`), which can diverge from filename-inferred
/// module paths in `qualified_symbol_for_file`. Such units fail closed (`UNIT_FLAG_INCOMPLETE`).
fn has_nonstandard_target_layout(
    manifest_dir: &Path,
    crate_name: &str,
    src_path: &str,
    tkind: Cgr1TargetKind,
    tname: &str,
) -> bool {
    if matches!(tkind, Cgr1TargetKind::Lib | Cgr1TargetKind::LibRlib)
        && tname.replace('-', "_") != crate_name.replace('-', "_")
    {
        return true;
    }
    if src_path.is_empty() {
        return false;
    }
    let p = Path::new(src_path);
    let canon_p = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let canon_m = fs::canonicalize(manifest_dir).unwrap_or_else(|_| manifest_dir.to_path_buf());
    let matches_any = |candidates: &[PathBuf]| {
        candidates.iter().any(|c| {
            c == p || fs::canonicalize(c).map(|cc| cc == canon_p).unwrap_or(false)
        })
    };
    match tkind {
        Cgr1TargetKind::Lib | Cgr1TargetKind::LibRlib => {
            !matches_any(&[canon_m.join("src/lib.rs")])
        }
        Cgr1TargetKind::Bin | Cgr1TargetKind::BinTest => !matches_any(&[
            canon_m.join("src/main.rs"),
            canon_m.join("src/bin").join(format!("{tname}.rs")),
            canon_m.join("src/bin").join(tname).join("main.rs"),
        ]),
        Cgr1TargetKind::Integration | Cgr1TargetKind::CustomHarness => !matches_any(&[
            canon_m.join("tests").join(format!("{tname}.rs")),
            canon_m.join("tests").join(tname).join("main.rs"),
        ]),
    }
}

fn pkg_name_from_id(id: &str) -> String {
    let tail = id.rsplit('/').next().unwrap_or(id);
    if let Some((before_hash, after_hash)) = tail.split_once('#') {
        if let Some((n, _)) = after_hash.split_once('@') {
            return n.to_string();
        }
        return before_hash.to_string();
    }
    id.split_whitespace().next().unwrap_or(id).to_string()
}

use super::scan::{
    normalize_rel, parse_list_terse, scan_file_for_data_includes_and_bins,
};

fn unit_rust_crate_ident(kind: Cgr1TargetKind, crate_name: &str, target_name: &str) -> String {
    match kind {
        Cgr1TargetKind::Lib | Cgr1TargetKind::LibRlib => crate_name.replace('-', "_"),
        Cgr1TargetKind::Integration
        | Cgr1TargetKind::CustomHarness
        | Cgr1TargetKind::Bin
        | Cgr1TargetKind::BinTest => target_name.replace('-', "_"),
    }
}

fn match_listed_test_for_demangled(
    demangled: &str,
    target_crate_ident: &str,
    listed: &[String],
) -> Option<String> {
    if demangled.is_empty() || listed.is_empty() {
        return None;
    }
    // Require the demangled path to belong strictly to THIS unit's Rust crate root so a symbol
    // from another linked crate (`other::t1`) or an unrelated module (`sub::t1`) can NEVER bind
    // to a listed test (`t1`) and falsely satisfy `all_listed_bound`.
    let stripped = demangled
        .strip_prefix(target_crate_ident)
        .and_then(|s| s.strip_prefix("::"))?;
    if listed
        .binary_search_by(|t| t.as_bytes().cmp(stripped.as_bytes()))
        .is_ok()
    {
        return Some(stripped.to_string());
    }
    // Also bind closures/nested descriptors directly inside the test (`<test>::{{closure}}`, `<test>::0`),
    // preferring the longest exact prefix match.
    let mut best: Option<&str> = None;
    for cand in listed {
        if let Some(rest) = stripped.strip_prefix(cand.as_str())
            && rest.starts_with("::")
            && best.is_none_or(|b| cand.len() > b.len())
        {
            best = Some(cand.as_str());
        }
    }
    best.map(str::to_string)
}

fn build_shard_from_graph(
    unit_key: &str,
    target_crate_ident: &str,
    reloc_graph: ObjRelocGraph,
    complete: bool,
    listed_tests: Vec<String>,
) -> Cgr1Shard {
    let mut all_syms: BTreeSet<String> = BTreeSet::new();
    all_syms.extend(reloc_graph.defined_symbols.keys().cloned());
    for (callee, callers) in &reloc_graph.reverse_edges {
        all_syms.insert(callee.clone());
        all_syms.extend(callers.iter().cloned());
    }
    let sym_list: Vec<String> = all_syms.into_iter().collect();
    let sym_to_id: BTreeMap<&str, u32> = sym_list
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), i as u32))
        .collect();

    let mut nodes = Vec::with_capacity(sym_list.len());
    let mut bound_tests: BTreeSet<String> = BTreeSet::new();
    for sym in &sym_list {
        let mut flags = reloc_graph.defined_symbols.get(sym).copied().unwrap_or(0);
        let demangled = demangle_rust_path(sym).unwrap_or_default();
        let test_name = match_listed_test_for_demangled(&demangled, target_crate_ident, &listed_tests)
            .unwrap_or_default();
        if !test_name.is_empty() {
            flags |= NODE_FLAG_TEST;
            bound_tests.insert(test_name.clone());
        }
        nodes.push(Cgr1Node {
            sym_key: sym.clone(),
            demangled_path: demangled,
            bridge_id: [0u8; 16],
            flags,
            test_name,
        });
    }
    // Fail-closed completeness invariant: every test reported by `--list --format terse` MUST
    // bind to at least one `NODE_FLAG_TEST` node in the shard; otherwise mark the shard incomplete.
    let all_listed_bound = bound_tests.len() >= listed_tests.len();
    let final_complete = complete && all_listed_bound;

    let mut adj: Vec<Vec<u32>> = vec![Vec::new(); sym_list.len()];
    for (callee, callers) in &reloc_graph.reverse_edges {
        if let Some(&cid) = sym_to_id.get(callee.as_str()) {
            let row = &mut adj[cid as usize];
            for caller in callers {
                if let Some(&caller_id) = sym_to_id.get(caller.as_str()) {
                    row.push(caller_id);
                }
            }
            row.sort_unstable();
            row.dedup();
        }
    }

    Cgr1Shard {
        unit_key: unit_key.to_string(),
        unit_complete: final_complete,
        nodes,
        rev_edges: Csr::from_adj(&adj),
        listed_tests,
    }
}

/// Active workspace-only `RUSTC_WORKSPACE_WRAPPER` capture session (cleans up `tmp_dir` on drop).
pub struct Cgr1LiveCaptureSession {
    tmp_dir: PathBuf,
    pub cap_dir: PathBuf,
    pub link_shim: PathBuf,
    pub rustc_shim: PathBuf,
    pub target_prefix: String,
}

impl Drop for Cgr1LiveCaptureSession {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.tmp_dir);
    }
}

pub fn prepare_live_capture(
    ws_root: &Path,
    carnage_bin: Option<&Path>,
) -> Result<Cgr1LiveCaptureSession, String> {
    let root = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
    let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_dir = env::temp_dir().join(format!("carnage_cgr1_cap_{}_{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let cap_dir = tmp_dir.join("caps");
    fs::create_dir_all(&cap_dir).map_err(|e| format!("create capture dir: {e}"))?;
    let target_dir = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"));
    fs::create_dir_all(&target_dir).map_err(|e| format!("create target dir: {e}"))?;
    let canon_target = fs::canonicalize(&target_dir).unwrap_or(target_dir);
    // Keep wrapper shim paths deterministic across runs so Cargo's `-C metadata` / Rust v0 crate
    // disambiguators (and `ws-seed` + PR splice `bridge_id`s!) remain 100% stable.
    let shim_dir = canon_target.join(".carnage-cgr1-shims");
    let link_shim = write_linker_shim(&shim_dir, carnage_bin)?;
    let rustc_shim = write_rustc_wrapper_shim(&shim_dir, carnage_bin)?;
    let target_prefix = canon_target.to_string_lossy().into_owned();
    Ok(Cgr1LiveCaptureSession {
        tmp_dir,
        cap_dir,
        link_shim,
        rustc_shim,
        target_prefix,
    })
}

/// Finalizes a `CGR1` archive from an already-completed `cargo test --no-run --message-format=json` pass.
pub fn finish_live_capture(
    session: Cgr1LiveCaptureSession,
    ws_root: &Path,
    opts: &Cgr1BuildOptions,
    cargo_json_stdout: &[u8],
    t0: Instant,
) -> Result<Cgr1BuildReport, String> {
    let root = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
    let ws_graph = load_workspace_graph(&root, false)?;
    let baseline_sha = git_rev_parse_head_tree(&root)?;
    let build_digest = compute_cgr1_build_digest(&root, &opts.profile, &opts.rustflags);

    let captures = load_captures_map(&session.cap_dir);
    let (captured_units, has_excluded_local_dep) =
        collect_captured_units(&root, &ws_graph, cargo_json_stdout);
    let (dir, shards) = assemble_cgr1(
        &root,
        &ws_graph,
        captured_units,
        &captures,
        has_excluded_local_dep,
    );
    drop(session);

    let total_nodes: usize = shards.iter().map(|s| s.nodes.len()).sum();
    let total_edges: usize = shards.iter().map(|s| s.rev_edges.edges.len()).sum();
    let total_listed_tests: usize = shards.iter().map(|s| s.listed_tests.len()).sum();
    let incomplete_units = dir
        .units
        .iter()
        .filter(|u| (u.flags & UNIT_FLAG_INCOMPLETE) != 0)
        .count();
    let unit_count = dir.units.len();

    let raw_bytes = encode_cgr1_archive(&baseline_sha, build_digest, dir, &shards)?;
    let archive_path = opts
        .out_path
        .clone()
        .unwrap_or_else(|| root.join("target").join("carnage-cgr1.bin"));
    write_bytes_atomic(&archive_path, &raw_bytes)?;
    if opts.publish_mq {
        publish_to_mq_cache(&root, &baseline_sha, &raw_bytes)?;
    }

    Ok(Cgr1BuildReport {
        baseline_sha,
        build_digest_hex: blake3::Hash::from(build_digest).to_hex()[..16].to_string(),
        archive_path,
        archive_bytes: raw_bytes.len(),
        units: unit_count,
        total_nodes,
        total_edges,
        total_listed_tests,
        incomplete_units,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

/// Pre-merge PR shard splicing (enforces TLC `InvSplicePreservesCompleteness` literally):
/// Replaces ONLY the units freshly captured during a selective PR run inside `base_archive_path`,
/// refusing to splice unless every unit owning an edited file was recompiled cleanly.
#[allow(clippy::too_many_arguments)]
pub fn splice_cgr1_archive(
    session: Cgr1LiveCaptureSession,
    base_archive_path: &Path,
    ws_root: &Path,
    base_tree: &str,
    head_tree: &str,
    edited_files: &[String],
    opts: &Cgr1BuildOptions,
    cargo_json_stdout: &[u8],
    t0: Instant,
) -> Result<Cgr1BuildReport, String> {
    let root = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
    let actual_head = git_rev_parse_head_tree(&root)?;
    if actual_head != head_tree {
        return Err("splice head_tree mismatch with checked-out HEAD".into());
    }
    let build_digest = compute_cgr1_build_digest(&root, &opts.profile, &opts.rustflags);
    let mut base_arch = crate::open_cgr1_file(base_archive_path)?;
    if base_arch.header.baseline_sha != base_tree || base_arch.header.build_digest != build_digest {
        return Err("splice base archive identity mismatch".into());
    }
    let mut required_uids: BTreeSet<u32> = BTreeSet::new();
    for rel in edited_files {
        let Some(uids) = base_arch.dir.find_input_units(rel) else {
            return Err(format!("splice edited file `{rel}` not indexed in base archive"));
        };
        required_uids.extend(uids.iter().copied());
    }

    let ws_graph = load_workspace_graph(&root, false)?;
    let captures = load_captures_map(&session.cap_dir);
    let (captured_units, has_excluded) = collect_captured_units(&root, &ws_graph, cargo_json_stdout);
    if has_excluded {
        return Err("splice refused on excluded local path dependency".into());
    }
    let base_unit_idx: BTreeMap<String, usize> = base_arch
        .dir
        .units
        .iter()
        .enumerate()
        .map(|(i, u)| (u.unit_key.clone(), i))
        .collect();
    for ukey in captured_units.keys() {
        if !base_unit_idx.contains_key(ukey) {
            return Err(format!("splice refused: new unit `{ukey}` absent from base archive"));
        }
    }
    let replaced_uids: BTreeSet<usize> = captured_units
        .keys()
        .filter_map(|k| base_unit_idx.get(k).copied())
        .collect();
    let base_bin_names: BTreeSet<String> = base_arch
        .dir
        .units
        .iter()
        .filter(|u| u.target_kind == Cgr1TargetKind::Bin)
        .map(|u| u.target_name.clone())
        .collect();
    // Load all retained shards first and collect every non-zero `bridge_id` so contraction of the
    // fresh shards preserves 100% of cross-unit bridges (including non-workspace std/dep helpers).
    let mut retained_shards: BTreeMap<usize, Cgr1Shard> = BTreeMap::new();
    let mut retained_bridges: BTreeSet<[u8; 16]> = BTreeSet::new();
    for uid in 0..base_arch.dir.units.len() {
        if !replaced_uids.contains(&uid) {
            let orig = base_arch.load_shard(uid as u32)?.clone();
            for n in &orig.nodes {
                if n.bridge_id != [0u8; 16] {
                    retained_bridges.insert(n.bridge_id);
                } else if !n.sym_key.is_empty() {
                    retained_bridges.insert(crate::wire::blake3_bridge_id(&n.sym_key));
                }
            }
            retained_shards.insert(uid, orig);
        }
    }

    let (fresh_dir, fresh_shards) = assemble_cgr1_with_context(
        &root,
        &ws_graph,
        captured_units,
        &captures,
        false,
        &base_bin_names,
        &retained_bridges,
    );
    drop(session);
    if fresh_dir.feature_unification_unsafe {
        return Err("splice refused: feature unification became unsafe".into());
    }

    let fresh_map: BTreeMap<&str, (usize, &Cgr1UnitDir, &Cgr1Shard)> = fresh_dir
        .units
        .iter()
        .zip(fresh_shards.iter())
        .enumerate()
        .map(|(fuid, (u, s))| (u.unit_key.as_str(), (fuid, u, s)))
        .collect();

    for &uid in &required_uids {
        let ukey = base_arch.dir.units[uid as usize].unit_key.as_str();
        let Some((_, _, fshard)) = fresh_map.get(ukey) else {
            return Err(format!("splice missing freshly compiled owning unit `{ukey}`"));
        };
        if !fshard.unit_complete {
            return Err(format!("splice owning unit `{ukey}` incomplete"));
        }
    }

    let mut merged_dir = base_arch.dir.clone();
    let mut merged_shards = Vec::with_capacity(merged_dir.units.len());
    let mut fuid_to_merged: BTreeMap<u32, u32> = BTreeMap::new();
    for uid in 0..merged_dir.units.len() {
        let ukey = merged_dir.units[uid].unit_key.clone();
        if let Some(&(fuid, fu, fs_shard)) = fresh_map.get(ukey.as_str()) {
            // Fail-closed disambiguator-drift guard: every cross-unit `bridge_id` shared between
            // the old base shard and any retained shard MUST still exist in `fs_shard` (catches
            // `CARGO_INCREMENTAL` or `-C metadata` crate-disambiguator drift immediately).
            let old_shard = base_arch.load_shard(uid as u32)?;
            let fresh_bridges: BTreeSet<[u8; 16]> = fs_shard
                .nodes
                .iter()
                .filter_map(|n| {
                    if n.bridge_id != [0u8; 16] {
                        Some(n.bridge_id)
                    } else if !n.sym_key.is_empty() {
                        Some(crate::wire::blake3_bridge_id(&n.sym_key))
                    } else {
                        None
                    }
                })
                .collect();
            for n in &old_shard.nodes {
                let bid = if n.bridge_id != [0u8; 16] {
                    Some(n.bridge_id)
                } else if !n.sym_key.is_empty() {
                    Some(crate::wire::blake3_bridge_id(&n.sym_key))
                } else {
                    None
                };
                if let Some(b) = bid
                    && retained_bridges.contains(&b)
                    && !fresh_bridges.contains(&b)
                {
                    return Err(format!(
                        "splice bridge_id drift in `{ukey}` (e.g. CARGO_INCREMENTAL/metadata mismatch)"
                    ));
                }
            }
            merged_dir.units[uid].flags = fu.flags;
            merged_dir.units[uid].target_kind = fu.target_kind;
            merged_dir.units[uid].inputs = fu.inputs.clone();
            fuid_to_merged.insert(fuid as u32, uid as u32);
            merged_shards.push(fs_shard.clone());
        } else {
            let orig = retained_shards
                .remove(&uid)
                .ok_or_else(|| format!("splice missing retained shard {uid}"))?;
            merged_shards.push(orig);
        }
    }
    // Rebuild directory inverted input index (`all_inputs` + `input_to_units`) and
    // `bin_to_consumers` cleanly from retained + fresh units so newly added `include_str!` or
    // `current_exe()` / `CARGO_BIN_EXE_*` references in spliced units are never lost.
    let mut merged_input_map: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
    for (uid, u) in merged_dir.units.iter().enumerate() {
        for (p, _) in &u.inputs {
            merged_input_map.entry(p.clone()).or_default().insert(uid as u32);
        }
    }
    merged_dir.all_inputs = merged_input_map.keys().cloned().collect();
    let merged_input_adj: Vec<Vec<u32>> = merged_input_map
        .into_values()
        .map(|s| s.into_iter().collect())
        .collect();
    merged_dir.input_to_units = Csr::from_adj(&merged_input_adj);

    let mut merged_bins: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
    for (bname, consumers) in &base_arch.dir.bin_to_consumers {
        for &cuid in consumers {
            if !replaced_uids.contains(&(cuid as usize)) {
                merged_bins.entry(bname.clone()).or_default().insert(cuid);
            }
        }
    }
    for (bname, consumers) in &fresh_dir.bin_to_consumers {
        for &fuid in consumers {
            if let Some(&muid) = fuid_to_merged.get(&fuid) {
                merged_bins.entry(bname.clone()).or_default().insert(muid);
            }
        }
    }
    merged_dir.bin_to_consumers = merged_bins
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();

    let total_nodes: usize = merged_shards.iter().map(|s| s.nodes.len()).sum();
    let total_edges: usize = merged_shards.iter().map(|s| s.rev_edges.edges.len()).sum();
    let total_listed_tests: usize = merged_shards.iter().map(|s| s.listed_tests.len()).sum();
    let incomplete_units = merged_dir
        .units
        .iter()
        .filter(|u| (u.flags & UNIT_FLAG_INCOMPLETE) != 0)
        .count();
    let unit_count = merged_dir.units.len();

    let raw_bytes = encode_cgr1_archive(head_tree, build_digest, merged_dir, &merged_shards)?;
    let archive_path = opts
        .out_path
        .clone()
        .unwrap_or_else(|| crate::oci::local_tree_cache_path(head_tree, &build_digest));
    write_bytes_atomic(&archive_path, &raw_bytes)?;
    if opts.publish_mq {
        publish_to_mq_cache(&root, head_tree, &raw_bytes)?;
    }

    Ok(Cgr1BuildReport {
        baseline_sha: head_tree.to_string(),
        build_digest_hex: blake3::Hash::from(build_digest).to_hex()[..16].to_string(),
        archive_path,
        archive_bytes: raw_bytes.len(),
        units: unit_count,
        total_nodes,
        total_edges,
        total_listed_tests,
        incomplete_units,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

/// Builds a `CGR1` archive for `ws_root` using stable `cargo test --no-run` + linker capture.
pub fn build_cgr1_archive(ws_root: &Path, opts: &Cgr1BuildOptions) -> Result<Cgr1BuildReport, String> {
    let t0 = Instant::now();
    let root = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
    let _ = git_rev_parse_head_tree(&root)?;
    let session = prepare_live_capture(&root, opts.carnage_bin.as_deref())?;

    let mut cmd = Command::new("cargo");
    cmd.args(["test", "--no-run", "--workspace", "--message-format=json"])
        .current_dir(&root)
        .env("RUSTC_WORKSPACE_WRAPPER", &session.rustc_shim)
        .env("CARNAGE_LINK_SHIM", &session.link_shim)
        .env("CARNAGE_LINK_CAPTURE_DIR", &session.cap_dir)
        .env("CARNAGE_LINK_TARGET_PREFIX", &session.target_prefix)
        .env("CARGO_INCREMENTAL", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if !opts.rustflags.trim().is_empty() {
        cmd.env("RUSTFLAGS", opts.rustflags.trim());
    }
    if opts.profile == "release" {
        cmd.arg("--release");
    }
    let out = cmd.output().map_err(|e| format!("spawn cargo test --no-run: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "cargo test --no-run failed (exit {:?}): {}",
            out.status.code(),
            err.trim()
        ));
    }
    finish_live_capture(session, &root, opts, &out.stdout, t0)
}

fn make_unit_key(cname: &str, kind_tag: &str, tname: Option<&str>) -> String {
    let mut s = String::with_capacity(cname.len() + kind_tag.len() + tname.map_or(1, |t| t.len() + 2));
    s.push_str(cname);
    s.push(':');
    s.push_str(kind_tag);
    if let Some(t) = tname {
        s.push(':');
        s.push_str(t);
    }
    s
}

fn find_dep_info_for_artifact(art: &Path) -> Option<PathBuf> {
    let direct = art.with_extension("d");
    if direct.is_file() {
        return Some(direct);
    }
    let parent = art.parent()?;
    let stem = art.file_stem()?.to_str()?;
    // Cargo emits `deps/foo-HASH.d` for `deps/libfoo-HASH.rlib`.
    if let Some(stripped) = stem.strip_prefix("lib") {
        let p = parent.join(format!("{stripped}.d"));
        if p.is_file() {
            return Some(p);
        }
    }
    if stem.contains('-') {
        let p = parent.join(format!("{}.d", stem.replace('-', "_")));
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn parse_build_script_rerun_inputs(
    root: &Path,
    manifest_dir: &Path,
    out_dir: &str,
) -> (Vec<String>, bool) {
    let Some(output_path) = Path::new(out_dir).parent().map(|p| p.join("output")) else {
        return (Vec::new(), true);
    };
    let Ok(raw) = fs::read_to_string(output_path) else {
        return (Vec::new(), true);
    };
    let mut files = Vec::new();
    let mut saw_rerun = false;
    let mut unbounded = false;
    for line in raw.lines() {
        let rest = line
            .strip_prefix("cargo::rerun-if-changed=")
            .or_else(|| line.strip_prefix("cargo:rerun-if-changed="));
        if let Some(p_str) = rest {
            saw_rerun = true;
            let p = Path::new(p_str.trim());
            let abs = if p.is_absolute() {
                p.to_path_buf()
            } else {
                manifest_dir.join(p)
            };
            if abs.is_file()
                && let Some(rel) = normalize_rel(root, &abs)
            {
                files.push(rel);
            } else {
                unbounded = true;
            }
        }
    }
    if !saw_rerun {
        unbounded = true;
    }
    (files, unbounded)
}

fn collect_captured_units(
    root: &Path,
    ws_graph: &WorkspaceGraph,
    cargo_json_stdout: &[u8],
) -> (BTreeMap<String, CapturedUnit>, bool) {
    let mut map: BTreeMap<String, CapturedUnit> = BTreeMap::new();
    let mut build_rerun_files: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut fail_closed_workspace = false;
    for line in String::from_utf8_lossy(cargo_json_stdout).lines() {
        let Ok(msg) = serde_json::from_str::<CargoArtifactMsg>(line) else {
            continue;
        };
        if msg.reason == "build-script-executed" {
            let cname = pkg_name_from_id(&msg.package_id);
            if ws_graph.members.contains(&cname) {
                let manifest_dir = ws_graph
                    .manifest_dirs
                    .get(&cname)
                    .cloned()
                    .unwrap_or_else(|| root.to_path_buf());
                if let Some(out_dir) = &msg.out_dir {
                    let (files, unbounded) =
                        parse_build_script_rerun_inputs(root, &manifest_dir, out_dir);
                    if unbounded {
                        fail_closed_workspace = true;
                    }
                    build_rerun_files.entry(cname).or_default().extend(files);
                } else {
                    fail_closed_workspace = true;
                }
            }
            continue;
        }
        if msg.reason != "compiler-artifact" {
            continue;
        }
        let Some(target) = msg.target else { continue };
        let cname = pkg_name_from_id(&msg.package_id);
        if !ws_graph.members.contains(&cname) {
            if !target.src_path.is_empty()
                && normalize_rel(root, Path::new(&target.src_path)).is_some()
            {
                // Excluded in-repo path dependency sits outside `WorkspaceGraph.members`:
                // fail closed so transitive edges through it are never dropped.
                fail_closed_workspace = true;
            }
            continue;
        }
        let manifest_dir = ws_graph
            .manifest_dirs
            .get(&cname)
            .cloned()
            .unwrap_or_else(|| root.to_path_buf());
        let is_lib = target.kind.iter().any(|k| {
            matches!(
                k.as_str(),
                "lib" | "rlib" | "dylib" | "cdylib" | "staticlib"
            )
        });
        let is_proc_macro = target.kind.iter().any(|k| k == "proc-macro");
        let is_custom_build = target.kind.iter().any(|k| k == "custom-build");
        let is_bin = target.kind.iter().any(|k| k == "bin");
        let is_integ = target.kind.iter().any(|k| k == "test");

        if is_custom_build
            && let Some(exe_str) = msg.executable
        {
            // Capture build-script dep-info (`.d`) so any file `include!`d by `build.rs`
            // (even across workspace crates) is recorded as `Cgr1InputRole::BuildScript`.
            let exe = PathBuf::from(&exe_str);
            let ukey = make_unit_key(&cname, "buildscript", None);
            let dep_info = find_dep_info_for_artifact(&exe);
            map.insert(
                ukey.clone(),
                CapturedUnit {
                    unit_key: ukey,
                    crate_name: cname,
                    target_kind: Cgr1TargetKind::LibRlib,
                    target_name: target.name,
                    exe_or_rlib: exe,
                    dep_info_path: dep_info,
                    manifest_dir,
                    is_test_exe: false,
                    is_build_script: true,
                    has_custom_src_path: false,
                    extra_build_inputs: Vec::new(),
                },
            );
        } else if msg.profile.test
            && let Some(exe_str) = msg.executable
        {
            let exe = PathBuf::from(&exe_str);
            // Capture EVERY test executable (`lib`, `test`, `bin`, `example`, `bench`, `proc-macro`)!
            // Key extra kinds by their actual Cargo kind (`example`/`bench`/...) so same-named
            // example and bench targets never overwrite each other.
            let (tkind, ukey) = if is_lib || is_proc_macro {
                (Cgr1TargetKind::Lib, make_unit_key(&cname, "lib", None))
            } else if is_integ {
                (Cgr1TargetKind::Integration, make_unit_key(&cname, "test", Some(&target.name)))
            } else if is_bin {
                (Cgr1TargetKind::BinTest, make_unit_key(&cname, "bintest", Some(&target.name)))
            } else {
                let kind_tag = target.kind.first().map(String::as_str).unwrap_or("extratest");
                (Cgr1TargetKind::BinTest, make_unit_key(&cname, kind_tag, Some(&target.name)))
            };
            let dep_info = find_dep_info_for_artifact(&exe);
            let custom_layout = has_nonstandard_target_layout(
                &manifest_dir,
                &cname,
                &target.src_path,
                tkind,
                &target.name,
            );
            map.insert(
                ukey.clone(),
                CapturedUnit {
                    unit_key: ukey,
                    crate_name: cname,
                    target_kind: tkind,
                    target_name: target.name,
                    exe_or_rlib: exe,
                    dep_info_path: dep_info,
                    manifest_dir,
                    is_test_exe: true,
                    is_build_script: false,
                    has_custom_src_path: custom_layout,
                    extra_build_inputs: Vec::new(),
                },
            );
        } else if !msg.profile.test
            && is_bin
            && let Some(exe_str) = msg.executable
        {
            let exe = PathBuf::from(&exe_str);
            let ukey = make_unit_key(&cname, "bin", Some(&target.name));
            let dep_info = find_dep_info_for_artifact(&exe);
            let custom_layout = has_nonstandard_target_layout(
                &manifest_dir,
                &cname,
                &target.src_path,
                Cgr1TargetKind::Bin,
                &target.name,
            );
            map.insert(
                ukey.clone(),
                CapturedUnit {
                    unit_key: ukey,
                    crate_name: cname,
                    target_kind: Cgr1TargetKind::Bin,
                    target_name: target.name,
                    exe_or_rlib: exe,
                    dep_info_path: dep_info,
                    manifest_dir,
                    is_test_exe: false,
                    is_build_script: false,
                    has_custom_src_path: custom_layout,
                    extra_build_inputs: Vec::new(),
                },
            );
        } else if !msg.profile.test
            && (is_lib || is_proc_macro)
            && let Some(art_str) = msg
                .filenames
                .iter()
                .find(|f| f.ends_with(".rlib"))
                .or_else(|| msg.filenames.first())
        {
            // Every linkable library (`rlib`, `dylib`, `cdylib`, `staticlib`, `proc-macro`) gets a
            // `LibRlib` unit so `helper -> dylib/proc-macro -> app` reverse edges stay connected.
            // Non-`.rlib` artifacts (e.g. `dylib`/`proc-macro`) automatically mark `Incomplete` and
            // widen downstream consumers cleanly.
            let art = PathBuf::from(art_str);
            let stem = art.file_stem().and_then(|s| s.to_str());
            let base_key = make_unit_key(&cname, "rlib", None);
            let ukey = if map.contains_key(&base_key) {
                make_unit_key(&cname, "rlib", stem)
            } else {
                base_key
            };
            let dep_info = find_dep_info_for_artifact(&art);
            let custom_layout = has_nonstandard_target_layout(
                &manifest_dir,
                &cname,
                &target.src_path,
                Cgr1TargetKind::LibRlib,
                &target.name,
            );
            map.insert(
                ukey.clone(),
                CapturedUnit {
                    unit_key: ukey,
                    crate_name: cname,
                    target_kind: Cgr1TargetKind::LibRlib,
                    target_name: target.name,
                    exe_or_rlib: art,
                    dep_info_path: dep_info,
                    manifest_dir,
                    is_test_exe: false,
                    is_build_script: false,
                    has_custom_src_path: custom_layout,
                    extra_build_inputs: Vec::new(),
                },
            );
        }
    }
    for (cname, files) in build_rerun_files {
        let ukey = make_unit_key(&cname, "buildscript", None);
        if let Some(u) = map.get_mut(&ukey) {
            u.extra_build_inputs.extend(files);
        } else {
            fail_closed_workspace = true;
        }
    }
    (map, fail_closed_workspace)
}

fn assemble_cgr1(
    root: &Path,
    ws_graph: &WorkspaceGraph,
    captured_units: BTreeMap<String, CapturedUnit>,
    captures: &CapturesIndex,
    has_excluded_local_dep: bool,
) -> (Cgr1Directory, Vec<Cgr1Shard>) {
    assemble_cgr1_with_context(
        root,
        ws_graph,
        captured_units,
        captures,
        has_excluded_local_dep,
        &BTreeSet::new(),
        &BTreeSet::new(),
    )
}

fn assemble_cgr1_with_context(
    root: &Path,
    ws_graph: &WorkspaceGraph,
    captured_units: BTreeMap<String, CapturedUnit>,
    captures: &CapturesIndex,
    has_excluded_local_dep: bool,
    extra_bin_names: &BTreeSet<String>,
    extra_pinned_bridges: &BTreeSet<[u8; 16]>,
) -> (Cgr1Directory, Vec<Cgr1Shard>) {
    let unit_list: Vec<CapturedUnit> = captured_units.into_values().collect();
    let n_units = unit_list.len();
    let mut crate_to_uids: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    let mut crates_with_rlib: BTreeSet<String> = BTreeSet::new();
    let mut all_bin_names: BTreeSet<String> = extra_bin_names.clone();
    for (uid, cu) in unit_list.iter().enumerate() {
        crate_to_uids
            .entry(cu.crate_name.clone())
            .or_default()
            .push(uid as u32);
        if cu.target_kind == Cgr1TargetKind::LibRlib {
            crates_with_rlib.insert(cu.crate_name.clone());
        } else if cu.target_kind == Cgr1TargetKind::Bin {
            all_bin_names.insert(cu.target_name.clone());
        }
    }

    let mut units = Vec::with_capacity(n_units);
    let mut shards = Vec::with_capacity(n_units);
    let mut input_map: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
    let mut bin_consumers: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();

    for (uid, cu) in unit_list.iter().enumerate() {
        let mut inputs_role: BTreeMap<String, Cgr1InputRole> = BTreeMap::new();
        let mut data_includes = BTreeSet::new();
        let mut bin_refs = BTreeSet::new();
        let mut unresolved_include = cu.has_custom_src_path;
        let mut wildcard_bin_consumer = false;

        let canon_art = fs::canonicalize(&cu.exe_or_rlib).unwrap_or_else(|_| cu.exe_or_rlib.clone());
        let matched_cap = captures.by_path.get(&canon_art).or_else(|| {
            if cu.exe_or_rlib.extension().and_then(|e| e.to_str()) == Some("rlib") {
                return None;
            }
            let digest = fs::read(&cu.exe_or_rlib)
                .ok()
                .map(|b| blake3::hash(&b).to_hex().to_string())?;
            captures.by_blake3.get(&digest)
        });
        let effective_dep_info = cu.dep_info_path.clone().or_else(|| {
            matched_cap.and_then(|cap| find_dep_info_for_artifact(Path::new(&cap.output_exe)))
        });

        if let Some(dpath) = &effective_dep_info
            && let Ok(raw) = fs::read_to_string(dpath)
            && let Ok(parsed) = build_inputs::parse_dep_info(&raw)
        {
            // Compiler ground truth: `rustc` emits `# env-dep:CARGO_BIN_EXE_<bin>=...` for every
            // compile-time `env!`/`option_env!` regardless of macro aliases or `concat!`.
            for k in parsed.env_deps.keys() {
                if let Some(b) = k.strip_prefix("CARGO_BIN_EXE_")
                    && !b.is_empty()
                {
                    bin_refs.insert(b.to_string());
                }
            }
            for dep in parsed.files {
                let abs = if dep.is_absolute() { dep } else { root.join(dep) };
                if let Some(rel) = normalize_rel(root, &abs) {
                    let is_rs = abs.extension().and_then(|e| e.to_str()) == Some("rs");
                    let role = if cu.is_build_script || rel == "build.rs" || rel.ends_with("/build.rs") {
                        Cgr1InputRole::BuildScript
                    } else if !is_rs {
                        Cgr1InputRole::IncludedData
                    } else {
                        Cgr1InputRole::Source
                    };
                    inputs_role.insert(rel, role);
                    if is_rs {
                        scan_file_for_data_includes_and_bins(
                            root,
                            &abs,
                            &mut data_includes,
                            &mut bin_refs,
                            &mut unresolved_include,
                            &mut wildcard_bin_consumer,
                        );
                    }
                }
            }
        }
        // Fallback: include crate src/*.rs files if `.d` had no entries.
        if inputs_role.is_empty()
            && let Ok(rs_files) = crate::workspace_graph::collect_crate_rs_files(&cu.manifest_dir)
        {
            for rs in rs_files {
                if let Some(rel) = normalize_rel(root, &rs) {
                    inputs_role.insert(rel, Cgr1InputRole::Source);
                }
                scan_file_for_data_includes_and_bins(
                    root,
                    &rs,
                    &mut data_includes,
                    &mut bin_refs,
                    &mut unresolved_include,
                    &mut wildcard_bin_consumer,
                );
            }
        }
        for extra in &cu.extra_build_inputs {
            inputs_role.insert(extra.clone(), Cgr1InputRole::BuildScript);
        }
        for d in &data_includes {
            if inputs_role.get(d) != Some(&Cgr1InputRole::BuildScript) {
                inputs_role.insert(
                    d.clone(),
                    if cu.is_build_script {
                        Cgr1InputRole::BuildScript
                    } else {
                        Cgr1InputRole::IncludedData
                    },
                );
            }
        }
        for b in &bin_refs {
            bin_consumers.entry(b.clone()).or_default().insert(uid as u32);
        }
        if wildcard_bin_consumer {
            for b in &all_bin_names {
                bin_consumers.entry(b.clone()).or_default().insert(uid as u32);
            }
        }

        let (reloc_graph, mut complete) = if let Some(cap) = matched_cap {
            let g = ObjRelocGraph {
                reverse_edges: cap
                    .reverse_edges
                    .iter()
                    .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
                    .collect(),
                defined_symbols: cap.defined_symbols.clone(),
                had_shared_section: cap.had_shared_section,
            };
            (g, cap.complete)
        } else if cu.exe_or_rlib.extension().and_then(|e| e.to_str()) == Some("rlib")
            && let Ok(bytes) = fs::read(&cu.exe_or_rlib)
        {
            match parse_object_or_archive(&bytes) {
                ObjParseOutcome::Complete(g) => (g, true),
                ObjParseOutcome::Incomplete(_) => (ObjRelocGraph::default(), false),
            }
        } else {
            (ObjRelocGraph::default(), false)
        };

        let mut target_kind = cu.target_kind;
        let listed_tests = if cu.is_test_exe {
            match parse_list_terse(&cu.exe_or_rlib, &cu.manifest_dir, &cu.target_name) {
                Ok(v) => v,
                Err(_) => {
                    // Nonzero `--list`, missing libtest summary footer, or `harness = false`:
                    // fail closed to whole-target widening!
                    complete = false;
                    if target_kind == Cgr1TargetKind::Integration {
                        target_kind = Cgr1TargetKind::CustomHarness;
                    }
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };

        if unresolved_include {
            complete = false;
        }
        let had_shared = reloc_graph.had_shared_section;
        let target_crate_ident = unit_rust_crate_ident(target_kind, &cu.crate_name, &cu.target_name);
        let shard = build_shard_from_graph(
            &cu.unit_key,
            &target_crate_ident,
            reloc_graph,
            complete,
            listed_tests,
        );
        let mut flags = 0u32;
        if !shard.unit_complete {
            flags |= UNIT_FLAG_INCOMPLETE;
        }
        if had_shared {
            flags |= UNIT_FLAG_SHARED_SECTION;
        }
        if ws_graph.proc_macros.contains(&cu.crate_name)
            || ws_graph.build_rdeps.contains(&cu.crate_name)
        {
            flags |= UNIT_FLAG_BOUNDARY;
        }
        if !data_includes.is_empty() || unresolved_include {
            flags |= UNIT_FLAG_HAS_DATA_INCLUDE;
        }
        if !bin_refs.is_empty() || wildcard_bin_consumer {
            flags |= UNIT_FLAG_HAS_BIN_EXE;
        }

        for p in inputs_role.keys() {
            input_map.entry(p.clone()).or_default().insert(uid as u32);
        }
        units.push(Cgr1UnitDir {
            unit_key: cu.unit_key.clone(),
            crate_name: cu.crate_name.clone(),
            target_kind,
            target_name: cu.target_name.clone(),
            flags,
            inputs: inputs_role.into_iter().collect(),
            shard_offset: 0,
            shard_len: 0,
            shard_crc: 0,
            shard_blake3: [0u8; 32],
        });
        shards.push(shard);
    }

    // Build reverse unit dependency CSR from WorkspaceGraph rdeps + intra-crate rlib -> test/bin.
    // `LibRlib` is what integration tests, bins, and downstream crates link; `Lib` (unit-test exe)
    // is a leaf binary unless the crate has no `LibRlib` unit.
    let mut rdep_adj: Vec<Vec<u32>> = vec![Vec::new(); n_units];
    for (uid, u) in units.iter().enumerate() {
        let mut deps = BTreeSet::new();
        let is_linkable_lib = u.target_kind == Cgr1TargetKind::LibRlib
            || (u.target_kind == Cgr1TargetKind::Lib && !crates_with_rlib.contains(&u.crate_name));
        if is_linkable_lib {
            if let Some(same_crate) = crate_to_uids.get(&u.crate_name) {
                let is_build_script = u.unit_key.ends_with(":buildscript");
                for &other in same_crate {
                    if other as usize != uid
                        && (is_build_script || units[other as usize].target_kind != Cgr1TargetKind::Lib)
                    {
                        deps.insert(other);
                    }
                }
            }
            if let Some(rcrates) = ws_graph.rdeps.get(&u.crate_name) {
                for rc in rcrates {
                    if let Some(ruids) = crate_to_uids.get(rc) {
                        deps.extend(ruids.iter().copied());
                    }
                }
            }
        }
        rdep_adj[uid] = deps.into_iter().collect();
    }

    let all_inputs: Vec<String> = input_map.keys().cloned().collect();
    let input_adj: Vec<Vec<u32>> = input_map
        .into_values()
        .map(|s| s.into_iter().collect())
        .collect();
    let bin_to_consumers: Vec<(String, Vec<u32>)> = bin_consumers
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();

    // `CGR1` indexes `cargo test --workspace --no-run` (exact workspace-unified features), and
    // `carnage ci` preserves `--workspace --no-run` whenever sibling feature unification exists
    // (`TargetPlan::compile_workspace_for_features`), so only unindexed external path deps mark
    // the archive globally unsafe.
    let feature_unification_unsafe = has_excluded_local_dep;

    let mut ws_crate_idents: BTreeSet<String> = ws_graph
        .members
        .iter()
        .map(|m| m.replace('-', "_"))
        .collect();
    for u in &units {
        ws_crate_idents.insert(unit_rust_crate_ident(u.target_kind, &u.crate_name, &u.target_name));
    }
    let shards = crate::contract::contract_workspace_shards_with_bridges(
        shards,
        &ws_crate_idents,
        extra_pinned_bridges,
    );

    let dir = Cgr1Directory {
        units,
        unit_rdeps: Csr::from_adj(&rdep_adj),
        all_inputs,
        input_to_units: Csr::from_adj(&input_adj),
        bin_to_consumers,
        feature_unification_unsafe,
    };
    (dir, shards)
}

const MAX_LOCAL_BY_TREE_ENTRIES: usize = 16;

fn git_common_dir(root: &Path) -> Option<PathBuf> {
    let out = Command::new("git")
        .args(["rev-parse", "--git-common-dir"])
        .current_dir(root)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let p = PathBuf::from(raw.trim());
    Some(if p.is_absolute() { p } else { root.join(p) })
}

fn prune_by_tree_dir(by_tree_dir: &Path, keep_tree: &str, max_entries: usize) {
    let Ok(rd) = fs::read_dir(by_tree_dir) else {
        return;
    };
    let mut entries: Vec<(u128, PathBuf)> = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_dir() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        if name == keep_tree {
            continue;
        }
        let mtime_ns = ent
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        entries.push((mtime_ns, p));
    }
    entries.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (_, p) in entries.into_iter().skip(max_entries.saturating_sub(1)) {
        let _ = fs::remove_dir_all(p);
    }
}

fn publish_to_mq_cache(root: &Path, tree_sha: &str, raw_bytes: &[u8]) -> Result<(), String> {
    let Some(git_common) = git_common_dir(root) else {
        return Ok(());
    };
    let by_tree_root = git_common.join("mq/cache/baselines/by-tree");
    let tree_dst = by_tree_root.join(tree_sha).join("cgr1/index.cgr1");
    write_bytes_atomic(&tree_dst, raw_bytes)?;
    prune_by_tree_dir(&by_tree_root, tree_sha, MAX_LOCAL_BY_TREE_ENTRIES);

    let latest_dst = git_common.join("mq/cache/baselines/latest/cgr1/index.cgr1");
    write_bytes_atomic(&latest_dst, raw_bytes)
}

/// Discovers the best local `CGR1` archive for `base_tree_sha`, preferring exact `by-tree/<tree_sha>`
/// hits before falling back to `ws-seed` or `latest`.
pub fn discover_cgr1_archive_for_tree(
    root: &Path,
    base_tree_sha: Option<&str>,
    build_digest: Option<&[u8; 32]>,
    env_key: &str,
    deps_hash: &str,
) -> Option<PathBuf> {
    if let Ok(explicit) = env::var("CARNAGE_CGR1_PATH")
        && !explicit.is_empty()
        && Path::new(&explicit).is_file()
    {
        return Some(PathBuf::from(explicit));
    }
    if let Some(tree) = base_tree_sha.filter(|s| s.len() == 40) {
        if let Some(digest) = build_digest {
            let local_cache = crate::oci::local_tree_cache_path(tree, digest);
            if local_cache.is_file() {
                return Some(local_cache);
            }
        }
        if let Ok(mq_dir) = env::var("MQ_BASELINES_DIR") {
            let cand = Path::new(&mq_dir).join("by-tree").join(tree).join("cgr1/index.cgr1");
            if cand.is_file() {
                return Some(cand);
            }
        }
        if let Some(common) = git_common_dir(root) {
            let cand = common
                .join("mq/cache/baselines/by-tree")
                .join(tree)
                .join("cgr1/index.cgr1");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    if !env_key.is_empty() && !deps_hash.is_empty() {
        let base = carnage_core::scope::resolve_cache_base_dir(
            env::var("CARNAGE_CACHE_DIR").ok().as_deref(),
            env::var("XDG_CACHE_HOME").ok().as_deref(),
            env::var("HOME").ok().as_deref(),
            env::temp_dir(),
        );
        let ws_dir = base.join("ws-seed").join(format!("{env_key}-{deps_hash}"));
        let cand = ws_dir.join("cgr1.bin");
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Ok(mq_dir) = env::var("MQ_BASELINES_DIR") {
        let cand = Path::new(&mq_dir).join("latest/cgr1/index.cgr1");
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Some(common) = git_common_dir(root) {
        let cand = common.join("mq/cache/baselines/latest/cgr1/index.cgr1");
        if cand.is_file() {
            return Some(cand);
        }
    }
    let default_target = root.join("target/carnage-cgr1.bin");
    default_target.is_file().then_some(default_target)
}
