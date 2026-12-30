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
use crate::cgr1::linker::{CapturesIndex, load_captures_map, write_linker_shim};
use crate::cgr1::obj_reloc::{
    ObjParseOutcome, ObjRelocGraph, demangle_rust_path, parse_object_or_archive,
};
use crate::cgr1::wire::{
    Cgr1Directory, Cgr1InputRole, Cgr1Node, Cgr1Shard, Cgr1TargetKind, Cgr1UnitDir, Csr,
    NODE_FLAG_TEST, UNIT_FLAG_BOUNDARY, UNIT_FLAG_HAS_BIN_EXE, UNIT_FLAG_HAS_DATA_INCLUDE,
    UNIT_FLAG_INCOMPLETE, UNIT_FLAG_SHARED_SECTION, encode_cgr1_archive,
};
use crate::ci::scope::{WorkspaceGraph, load_workspace_graph};

static ATOMIC_SEQ: AtomicU64 = AtomicU64::new(0);

pub use crate::cgr1::cli::{maybe_run_cgr1_cli, query_cgr1_for_diff};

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

pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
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
    hasher.update(b"CGR1_BUILD_DIGEST_V1\0");
    hasher.update(rustc_vv.as_bytes());
    hasher.update(b"\0");
    hasher.update(profile.as_bytes());
    hasher.update(b"\0");
    hasher.update(rustflags.as_bytes());
    hasher.update(b"\0");
    hasher.update(&lock);
    *hasher.finalize().as_bytes()
}

fn git_rev_parse_head(root: &Path) -> Result<String, String> {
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
    let out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("git rev-parse HEAD: {e}"))?;
    if !out.status.success() {
        return Err("git rev-parse HEAD failed".into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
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
    extra_build_inputs: Vec<String>,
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

fn manifest_declares_custom_harness(manifest_dir: &Path, target_name: &str) -> bool {
    let Ok(raw) = fs::read_to_string(manifest_dir.join("Cargo.toml")) else {
        return false;
    };
    let mut in_matching_section = false;
    let mut section_has_harness_false = false;
    let mut section_name: Option<String> = None;
    let flush = |in_sec: bool, hfalse: bool, name: &Option<String>| -> bool {
        if !in_sec || !hfalse {
            return false;
        }
        name.as_deref().is_none_or(|n| n == target_name)
    };
    for raw_line in raw.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if flush(in_matching_section, section_has_harness_false, &section_name) {
                return true;
            }
            in_matching_section = line == "[[test]]" || line == "[lib]" || line == "[[bin]]";
            section_has_harness_false = false;
            section_name = None;
            continue;
        }
        if !in_matching_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            if key == "name" {
                section_name = Some(val.to_string());
            } else if key == "harness" && val == "false" {
                section_has_harness_false = true;
            }
        }
    }
    flush(in_matching_section, section_has_harness_false, &section_name)
}

fn parse_libtest_summary_footer(line: &str) -> Option<usize> {
    let (left, right) = line.split_once(',')?;
    let tests: usize = left
        .trim()
        .strip_suffix(" tests")
        .or_else(|| left.trim().strip_suffix(" test"))?
        .parse()
        .ok()?;
    let benches: usize = right
        .trim()
        .strip_suffix(" benchmarks")
        .or_else(|| right.trim().strip_suffix(" benchmark"))?
        .parse()
        .ok()?;
    Some(tests + benches)
}

fn parse_list_terse(exe: &Path, manifest_dir: &Path, target_name: &str) -> Result<Vec<String>, String> {
    if manifest_declares_custom_harness(manifest_dir, target_name) {
        return Err(format!("target `{target_name}` declares harness = false"));
    }
    let out = Command::new(exe)
        .arg("--list")
        .current_dir(manifest_dir)
        .output()
        .map_err(|e| format!("spawn {} --list: {e}", exe.display()))?;
    if !out.status.success() {
        return Err(format!("{} --list exited {:?}", exe.display(), out.status.code()));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut footer_total: Option<usize> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(name) = trimmed
            .strip_suffix(": test")
            .or_else(|| trimmed.strip_suffix(": benchmark"))
        {
            names.insert(name.to_string());
        } else if let Some(total) = parse_libtest_summary_footer(trimmed) {
            footer_total = Some(total);
        }
    }
    // Fail closed if `--list` did not print libtest's `<N> test(s), <M> benchmark(s)` footer
    // (catches `harness = false` binaries exiting 0 with empty or custom stdout!).
    match footer_total {
        Some(total) if total == names.len() => Ok(names.into_iter().collect()),
        _ => Err(format!("{} --list missing valid libtest summary footer", exe.display())),
    }
}

fn normalize_rel(root: &Path, p: &Path) -> Option<String> {
    let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    canon
        .strip_prefix(root)
        .ok()
        .map(|r| r.to_string_lossy().replace('\\', "/"))
}

fn scan_file_for_data_includes_and_bins(
    root: &Path,
    rs_path: &Path,
    data_out: &mut BTreeSet<String>,
    bins_out: &mut BTreeSet<String>,
    unresolved_include: &mut bool,
    wildcard_bin_consumer: &mut bool,
) {
    let Ok(src) = fs::read_to_string(rs_path) else {
        return;
    };
    if !src.contains("include")
        && !src.contains("BIN_EXE")
        && !src.contains("CARGO_BIN")
        && !src.contains("env")
        && !src.contains("current_exe")
    {
        return;
    }
    let Ok(ts) = src.parse::<proc_macro2::TokenStream>() else {
        *unresolved_include = true;
        *wildcard_bin_consumer = true;
        return;
    };
    let dir = rs_path.parent().unwrap_or(root);
    scan_stream_roles(
        root,
        dir,
        ts,
        data_out,
        bins_out,
        unresolved_include,
        wildcard_bin_consumer,
    );
}

fn extract_first_env_literal(stream: proc_macro2::TokenStream) -> Option<String> {
    let tts: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    let valid_shape = tts.len() == 1
        || (tts.len() == 3
            && matches!(&tts[1], proc_macro2::TokenTree::Punct(p) if p.as_char() == ',')
            && matches!(&tts[2], proc_macro2::TokenTree::Literal(_)));
    if !valid_shape {
        return None;
    }
    let proc_macro2::TokenTree::Literal(lit) = &tts[0] else {
        return None;
    };
    syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit.clone()).into())
        .ok()
        .map(|s| s.value())
}

fn scan_stream_roles(
    root: &Path,
    dir: &Path,
    stream: proc_macro2::TokenStream,
    data_out: &mut BTreeSet<String>,
    bins_out: &mut BTreeSet<String>,
    unresolved_include: &mut bool,
    wildcard_bin_consumer: &mut bool,
) {
    let tts: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    for (i, tt) in tts.iter().enumerate() {
        match tt {
            proc_macro2::TokenTree::Ident(id)
                if matches!(id.to_string().as_str(), "include_str" | "include_bytes" | "include")
                    && matches!(tts.get(i + 1), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '!')
                    && let Some(proc_macro2::TokenTree::Group(g)) = tts.get(i + 2) =>
            {
                if let Ok(lit) = syn::parse2::<syn::LitStr>(g.stream()) {
                    if let Some(rel) = normalize_rel(root, &dir.join(lit.value())) {
                        data_out.insert(rel);
                    } else {
                        *unresolved_include = true;
                    }
                } else {
                    *unresolved_include = true;
                }
            }
            proc_macro2::TokenTree::Ident(id)
                if matches!(id.to_string().as_str(), "env" | "option_env")
                    && matches!(tts.get(i + 1), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '!')
                    && let Some(proc_macro2::TokenTree::Group(g)) = tts.get(i + 2) =>
            {
                if let Some(val) = extract_first_env_literal(g.stream()) {
                    if let Some(rest) = val.strip_prefix("CARGO_BIN_EXE_")
                        && !rest.is_empty()
                    {
                        bins_out.insert(rest.to_string());
                    }
                } else {
                    // Non-literal `env!(concat!("CARGO_BIN_", "EXE_app"))` or macro variable:
                    // fail closed by attaching this unit as a consumer of EVERY workspace binary.
                    *wildcard_bin_consumer = true;
                }
            }
            proc_macro2::TokenTree::Ident(id) if id == "current_exe" => {
                // Runtime sibling-binary discovery (`current_exe().parent().join("../app")`).
                *wildcard_bin_consumer = true;
            }
            proc_macro2::TokenTree::Literal(lit) => {
                if let Ok(s) = syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit.clone()).into()) {
                    let val = s.value();
                    if let Some(rest) = val.strip_prefix("CARGO_BIN_EXE_")
                        && !rest.is_empty()
                    {
                        bins_out.insert(rest.to_string());
                    } else if val.contains("BIN_EXE_") || val.contains("CARGO_BIN_") {
                        *wildcard_bin_consumer = true;
                    }
                }
            }
            proc_macro2::TokenTree::Group(g) => {
                scan_stream_roles(
                    root,
                    dir,
                    g.stream(),
                    data_out,
                    bins_out,
                    unresolved_include,
                    wildcard_bin_consumer,
                );
            }
            _ => {}
        }
    }
}

fn matches_candidate_path(stripped: &str, candidate: &str) -> bool {
    if stripped == candidate {
        return true;
    }
    if let Some(prefix) = stripped.strip_suffix(candidate)
        && prefix.ends_with("::")
    {
        return true;
    }
    if let Some(pos) = stripped.find(candidate) {
        let after = &stripped[pos + candidate.len()..];
        let before_ok = pos == 0 || stripped[..pos].ends_with("::");
        if before_ok && after.starts_with("::") {
            return true;
        }
    }
    false
}

fn match_listed_test_for_demangled(demangled: &str, crate_name: &str, listed: &[String]) -> Option<String> {
    if demangled.is_empty() || listed.is_empty() {
        return None;
    }
    let crate_ident = crate_name.replace('-', "_");
    let stripped = demangled
        .strip_prefix(&crate_ident)
        .and_then(|s| s.strip_prefix("::"))
        .unwrap_or(demangled);
    if listed
        .binary_search_by(|t| t.as_bytes().cmp(stripped.as_bytes()))
        .is_ok()
    {
        return Some(stripped.to_string());
    }
    listed
        .iter()
        .find(|cand| matches_candidate_path(stripped, cand))
        .cloned()
}

fn build_shard_from_graph(
    unit_key: &str,
    crate_name: &str,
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
        let test_name = match_listed_test_for_demangled(&demangled, crate_name, &listed_tests)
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

fn cargo_target_linker_env_key(root: &Path) -> Option<String> {
    let out = Command::new("rustc")
        .arg("-vV")
        .current_dir(root)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let host = text
        .lines()
        .find_map(|l| l.strip_prefix("host:"))
        .map(str::trim)?;
    if host.is_empty() {
        return None;
    }
    let mut key = String::from("CARGO_TARGET_");
    for ch in host.chars() {
        if ch == '-' {
            key.push('_');
        } else {
            key.push(ch.to_ascii_uppercase());
        }
    }
    key.push_str("_LINKER");
    Some(key)
}

/// Active linker-capture session for single-pass `CGR1` indexing (automatically cleans up `tmp_dir`).
pub struct Cgr1LiveCaptureSession {
    tmp_dir: PathBuf,
    pub cap_dir: PathBuf,
    pub shim: PathBuf,
    pub target_prefix: String,
    pub linker_env_key: Option<String>,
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
    let shim = write_linker_shim(&tmp_dir, carnage_bin)?;
    let target_dir = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"));
    let target_prefix = fs::canonicalize(&target_dir)
        .unwrap_or(target_dir)
        .to_string_lossy()
        .into_owned();
    let linker_env_key = cargo_target_linker_env_key(&root);
    Ok(Cgr1LiveCaptureSession {
        tmp_dir,
        cap_dir,
        shim,
        target_prefix,
        linker_env_key,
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
    let baseline_sha = git_rev_parse_head(&root)?;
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
        publish_to_mq_cache(&root, &raw_bytes)?;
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

/// Builds a `CGR1` archive for `ws_root` using stable `cargo test --no-run` + linker capture.
pub fn build_cgr1_archive(ws_root: &Path, opts: &Cgr1BuildOptions) -> Result<Cgr1BuildReport, String> {
    let t0 = Instant::now();
    let root = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
    let _ = git_rev_parse_head(&root)?;
    let session = prepare_live_capture(&root, opts.carnage_bin.as_deref())?;

    let mut cmd = Command::new("cargo");
    cmd.args(["test", "--no-run", "--workspace", "--message-format=json"])
        .current_dir(&root)
        .env("CARNAGE_LINK_CAPTURE_DIR", &session.cap_dir)
        .env("CARNAGE_LINK_TARGET_PREFIX", &session.target_prefix)
        .env("CARGO_INCREMENTAL", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(env_key) = &session.linker_env_key {
        if !opts.rustflags.trim().is_empty() {
            cmd.env("RUSTFLAGS", opts.rustflags.trim());
        }
        cmd.env(env_key, &session.shim);
    } else {
        let combined = if opts.rustflags.trim().is_empty() {
            format!("-C linker={}", session.shim.display())
        } else {
            format!("{} -C linker={}", opts.rustflags.trim(), session.shim.display())
        };
        cmd.env("RUSTFLAGS", &combined)
            .env_remove("CARGO_ENCODED_RUSTFLAGS");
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
    let unit_list: Vec<CapturedUnit> = captured_units.into_values().collect();
    let n_units = unit_list.len();
    let mut crate_to_uids: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    let mut crates_with_rlib: BTreeSet<String> = BTreeSet::new();
    let mut all_bin_names: BTreeSet<String> = BTreeSet::new();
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
        let mut unresolved_include = false;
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
                    let role = if cu.is_build_script || rel == "build.rs" || rel.ends_with("/build.rs") {
                        Cgr1InputRole::BuildScript
                    } else {
                        Cgr1InputRole::Source
                    };
                    inputs_role.insert(rel, role);
                    if abs.extension().and_then(|e| e.to_str()) == Some("rs") {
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
            && let Ok(rs_files) = crate::ci::scope::collect_crate_rs_files(&cu.manifest_dir)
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
        let shard = build_shard_from_graph(
            &cu.unit_key,
            &cu.crate_name,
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

    let feature_unification_unsafe = has_excluded_local_dep
        || ws_graph.members.iter().any(|m| {
            let closure = WorkspaceGraph::bfs_strings(&BTreeSet::from([m.clone()]), &ws_graph.rdeps);
            closure.len() < ws_graph.members.len()
                && ws_graph.has_skipped_feature_unification(&closure)
        });

    let ws_crate_idents: BTreeSet<String> = ws_graph
        .members
        .iter()
        .map(|m| m.replace('-', "_"))
        .collect();
    let shards = crate::cgr1::contract::contract_workspace_shards(shards, &ws_crate_idents);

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

fn publish_to_mq_cache(root: &Path, raw_bytes: &[u8]) -> Result<(), String> {
    let common_dir = Command::new("git")
        .args(["rev-parse", "--git-common-dir"])
        .current_dir(root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            let p = PathBuf::from(String::from_utf8_lossy(&o.stdout).trim());
            if p.is_absolute() { p } else { root.join(p) }
        });
    let Some(git_common) = common_dir else {
        return Ok(());
    };
    let dst = git_common.join("mq/cache/baselines/latest/cgr1/index.cgr1");
    write_bytes_atomic(&dst, raw_bytes)
}

pub fn discover_cgr1_archive(root: &Path, env_key: &str, deps_hash: &str) -> Option<PathBuf> {
    if let Ok(explicit) = env::var("CARNAGE_CGR1_PATH")
        && !explicit.is_empty()
        && Path::new(&explicit).is_file()
    {
        return Some(PathBuf::from(explicit));
    }
    if !env_key.is_empty() && !deps_hash.is_empty() {
        let ws_dir = crate::seed::ws::ws_seed_dir_for(env_key, deps_hash);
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
    let default_target = root.join("target/carnage-cgr1.bin");
    default_target.is_file().then_some(default_target)
}
