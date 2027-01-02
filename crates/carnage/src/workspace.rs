use quote::ToTokens;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use syn::visit::Visit;

use crate::build_inputs::BuildInputSnapshot;
use crate::gate::{FileFingerprint, fingerprint_source};

mod dep_info;
pub use dep_info::{
    collect_build_inputs, merge_dep_info_into_build_inputs,
    merge_emitted_dep_infos_into_build_inputs, merge_target_dep_info_into_build_inputs,
    read_file_blake3, snapshot_cargo_configs,
};
use dep_info::{
    collect_non_member_path_pkgs, load_cargo_metadata, read_sorted_dir_entries,
    track_non_member_path_deps,
};

mod out_dir;
pub use out_dir::{
    BuildScriptRerunEntries, parse_build_script_rerun_entries, parse_build_script_rerun_files,
    parse_out_dir_include_suffix,
};
use out_dir::{OutDirContext, file_shadows_out_dir_macros};

pub use carnage_core::scope::FileStamp;

pub fn read_file_stamp(p: &Path) -> Option<FileStamp> {
    let m = fs::metadata(p).ok()?;
    let dur = m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    Some(FileStamp {
        mtime_secs: dur.as_secs(),
        mtime_nanos: dur.subsec_nanos(),
        len: m.len(),
    })
}

fn cap_matches_pkg(key: &str, cap: &CapturedRustc, pkg_name: &str, lib_name: &str) -> bool {
    match cap.env.get("CARGO_PKG_NAME").map(String::as_str) {
        Some(cap_pkg) => cap_pkg == pkg_name,
        None => key == lib_name || key == pkg_name,
    }
}

pub(crate) fn find_captured_rustc_for_pkg<'a>(
    rustc_invocations: &'a BTreeMap<String, CapturedRustc>,
    pkg_name: &str,
    lib_name: &str,
) -> Option<&'a CapturedRustc> {
    if let Some(cap) = rustc_invocations.get(lib_name)
        && cap_matches_pkg(lib_name, cap, pkg_name, lib_name)
    {
        return Some(cap);
    }
    if let Some(cap) = rustc_invocations.get(pkg_name)
        && cap_matches_pkg(pkg_name, cap, pkg_name, lib_name)
    {
        return Some(cap);
    }
    rustc_invocations
        .iter()
        .find(|(k, cap)| {
            cap_matches_pkg(k, cap, pkg_name, lib_name)
                && !cap.env.contains_key("CARGO_BIN_NAME")
        })
        .or_else(|| {
            rustc_invocations
                .iter()
                .find(|(k, cap)| cap_matches_pkg(k, cap, pkg_name, lib_name))
        })
        .map(|(_, cap)| cap)
}

pub(crate) fn find_all_captured_rustc_for_pkg<'a>(
    rustc_invocations: &'a BTreeMap<String, CapturedRustc>,
    pkg_name: &str,
    lib_name: &str,
) -> Vec<&'a CapturedRustc> {
    let mut out = Vec::new();
    if let Some(cap) = rustc_invocations.get(lib_name)
        && cap_matches_pkg(lib_name, cap, pkg_name, lib_name)
    {
        out.push(cap);
    }
    for (k, cap) in rustc_invocations {
        if k != lib_name && cap_matches_pkg(k, cap, pkg_name, lib_name) {
            out.push(cap);
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedRustc {
    pub rustc: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub cwd: PathBuf,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrateInfo {
    pub name: String,
    pub lib_name: String,
    pub edition: String,
    pub manifest_dir: PathBuf,
    pub src_root: PathBuf,
    pub is_bin_only: bool,
    pub deps: Vec<String>,
    pub rdeps: Vec<String>,
    pub rs_files: Vec<PathBuf>,
    #[serde(default)]
    pub integration_test_files: Vec<PathBuf>,
    #[serde(default)]
    pub shared_target_files: BTreeSet<PathBuf>,
    #[serde(default = "default_true")]
    pub has_unresolved_refs: bool,
    #[serde(default)]
    pub build_deps: Vec<String>,
    #[serde(default)]
    pub build_script_paths: Vec<PathBuf>,
    #[serde(default)]
    pub renamed_deps: Vec<(String, String)>,
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_hex_scalar(chars: &mut std::str::Chars<'_>, digits: usize) -> Option<char> {
    let mut val = 0u32;
    for _ in 0..digits {
        let d = chars.next()?.to_digit(16)?;
        val = (val << 4) | d;
    }
    char::from_u32(val)
}

fn unescape_toml_basic_string(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next()? {
            '\\' => out.push('\\'),
            '"' => out.push('"'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'b' => out.push('\u{0008}'),
            'f' => out.push('\u{000C}'),
            'u' => out.push(parse_hex_scalar(&mut chars, 4)?),
            'U' => out.push(parse_hex_scalar(&mut chars, 8)?),
            _ => return None,
        }
    }
    Some(out)
}

fn parse_toml_string_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return unescape_toml_basic_string(inner);
    }
    if let Some(inner) = trimmed.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Some(inner.to_string());
    }
    None
}

fn rel_mod_prefix(rel: &Path) -> String {
    let mut parts = Vec::new();
    let comps: Vec<_> = rel.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        let s = comp.as_os_str().to_string_lossy();
        if idx + 1 == comps.len() {
            let stem = s.strip_suffix(".rs").unwrap_or(&s);
            if stem != "mod" {
                parts.push(stem.to_string());
            }
        } else {
            parts.push(s.to_string());
        }
    }
    parts.join("::")
}

impl CrateInfo {
    pub(crate) fn explicit_manifest_targets(&self, section: &str) -> Vec<(String, PathBuf)> {
        let Ok(raw) = fs::read_to_string(self.manifest_dir.join("Cargo.toml")) else {
            return Vec::new();
        };
        let header_match = format!("[[{section}]]");
        let (mut out, mut in_section, mut cur_name, mut cur_path) = (Vec::new(), false, None::<String>, None::<String>);
        let flush = |cur_name: &mut Option<String>, cur_path: &mut Option<String>, out: &mut Vec<(String, PathBuf)>| {
            let Some(name) = cur_name.take() else { *cur_path = None; return; };
            let resolved = if let Some(rel) = cur_path.take() {
                self.manifest_dir.join(rel)
            } else if section == "bin" {
                let c1 = self.manifest_dir.join("src/bin").join(format!("{name}.rs"));
                let c2 = self.manifest_dir.join("src/bin").join(&name).join("main.rs");
                if c1.is_file() { c1 } else if c2.is_file() { c2 } else { self.manifest_dir.join("src/main.rs") }
            } else {
                let c1 = self.manifest_dir.join("tests").join(format!("{name}.rs"));
                let c2 = self.manifest_dir.join("tests").join(&name).join("main.rs");
                if c1.is_file() { c1 } else { c2 }
            };
            out.push((name, fs::canonicalize(&resolved).unwrap_or(resolved)));
        };
        for raw_line in raw.lines() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() { continue; }
            if line.starts_with('[') && line.ends_with(']') {
                if in_section { flush(&mut cur_name, &mut cur_path, &mut out); }
                let inner = line.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")).map(|s| s.trim().trim_matches('"').trim_matches('\''));
                in_section = line == header_match || inner == Some(section);
                continue;
            }
            if in_section && let Some((lhs, rhs)) = line.split_once('=') && let Some(val) = parse_toml_string_value(rhs) {
                match lhs.trim().trim_matches('"').trim_matches('\'') {
                    "name" => cur_name = Some(val),
                    "path" => cur_path = Some(val),
                    _ => {}
                }
            }
        }
        if in_section { flush(&mut cur_name, &mut cur_path, &mut out); }
        out
    }

    pub fn bin_targets_for_file(&self, path: &Path) -> Vec<(String, String)> {
        if self.is_integration_test_file(path) { return Vec::new(); }
        let canon_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let explicit_bins = self.explicit_manifest_targets("bin");
        let mut matched = Vec::new();
        for (name, bin_src) in &explicit_bins {
            if canon_path == *bin_src {
                matched.push((name.clone(), String::new()));
            } else if bin_src.file_name().and_then(|s| s.to_str()) == Some("main.rs")
                && let Some(parent) = bin_src.parent()
                && parent.file_name().and_then(|s| s.to_str()) != Some("src")
                && let Ok(rel) = canon_path.strip_prefix(parent)
            {
                matched.push((name.clone(), rel_mod_prefix(rel)));
            }
        }
        if !matched.is_empty() { return matched; }
        let src_dir = self.manifest_dir.join("src");
        let canon_src_dir = fs::canonicalize(&src_dir).unwrap_or_else(|_| src_dir.clone());
        let Ok(rel) = canon_path.strip_prefix(&canon_src_dir).or_else(|_| path.strip_prefix(&src_dir)) else { return Vec::new() };
        if rel == Path::new("main.rs") { return vec![(self.name.clone(), String::new())]; }
        let comps: Vec<_> = rel.components().collect();
        if comps.len() >= 2 && comps[0].as_os_str() == "bin" {
            if comps.len() == 2 {
                if let Some(stem) = comps[1].as_os_str().to_string_lossy().strip_suffix(".rs") {
                    return vec![(stem.to_string(), String::new())];
                }
            } else {
                let dir_name = comps[1].as_os_str().to_string_lossy().to_string();
                let has_main = canon_src_dir.join("bin").join(&dir_name).join("main.rs").is_file()
                    || src_dir.join("bin").join(&dir_name).join("main.rs").is_file();
                if has_main {
                    let sub_rel: PathBuf = comps[2..].iter().collect();
                    let pref = if sub_rel == Path::new("main.rs") { String::new() } else { rel_mod_prefix(&sub_rel) };
                    return vec![(dir_name, pref)];
                }
            }
        }
        if self.is_bin_only {
            let canon_root = fs::canonicalize(&self.src_root).unwrap_or_else(|_| self.src_root.clone());
            let primary_name = explicit_bins.iter().find(|(_, src)| *src == canon_root).map(|(n, _)| n.clone()).unwrap_or_else(|| self.name.clone());
            let prefix = if canon_path == canon_root || rel == Path::new("main.rs") { String::new() } else { rel_mod_prefix(rel) };
            return vec![(primary_name, prefix)];
        }
        Vec::new()
    }

    pub fn bin_target_and_prefix(&self, path: &Path) -> Option<(String, String)> {
        self.bin_targets_for_file(path).into_iter().next()
    }

    pub fn resolve_bin_name_for_exe(&self, abs_src: &Path, exe_stem: &str) -> Option<String> {
        let candidates = self.bin_targets_for_file(abs_src);
        if let Some((name, _)) = candidates.iter().find(|(n, _)| n.replace('-', "_") == exe_stem || n == exe_stem) {
            return Some(name.clone());
        }
        (candidates.len() == 1).then(|| candidates[0].0.clone())
    }

    pub fn is_integration_test_file(&self, path: &Path) -> bool {
        let tests_dir = self.manifest_dir.join("tests");
        let canon_tests_dir = fs::canonicalize(&tests_dir).unwrap_or_else(|_| tests_dir.clone());
        if path.starts_with(&canon_tests_dir) || path.starts_with(&tests_dir) { return true; }
        let canon_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.integration_test_files.iter().any(|p| p == path || fs::canonicalize(p).unwrap_or_else(|_| p.clone()) == canon_path)
    }

    pub fn integration_test_targets_for_file(&self, path: &Path) -> Vec<(String, String)> {
        let canon_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let explicit: Vec<_> = self.explicit_manifest_targets("test").into_iter().filter(|(_, s)| canon_path == *s).map(|(n, _)| (n, String::new())).collect();
        if !explicit.is_empty() { return explicit; }
        let tests_dir = self.manifest_dir.join("tests");
        let canon_tests_dir = fs::canonicalize(&tests_dir).unwrap_or_else(|_| tests_dir.clone());
        let Ok(rel) = canon_path.strip_prefix(&canon_tests_dir).or_else(|_| path.strip_prefix(&canon_tests_dir)).or_else(|_| path.strip_prefix(&tests_dir)) else { return Vec::new() };
        let comps: Vec<_> = rel.components().collect();
        if comps.is_empty() { return Vec::new(); }
        if comps.len() == 1 {
            return comps[0].as_os_str().to_string_lossy().strip_suffix(".rs").map(|s| vec![(s.to_string(), String::new())]).unwrap_or_default();
        }
        let dir_name = comps[0].as_os_str().to_string_lossy().to_string();
        if !(canon_tests_dir.join(&dir_name).join("main.rs").is_file() || tests_dir.join(&dir_name).join("main.rs").is_file()) {
            return Vec::new();
        }
        let sub_comps = &comps[1..];
        if sub_comps.len() == 1 && sub_comps[0].as_os_str() == "main.rs" {
            return vec![(dir_name, String::new())];
        }
        let sub_rel: PathBuf = sub_comps.iter().collect();
        vec![(dir_name, rel_mod_prefix(&sub_rel))]
    }

    pub fn has_ambiguous_integration_test_targets(&self) -> bool {
        let mut seen = BTreeSet::new();
        self.explicit_manifest_targets("test").into_iter().any(|(_, s)| !seen.insert(s))
    }

    pub fn integration_test_target_and_prefix(&self, path: &Path) -> Option<(String, String)> {
        let targets = self.integration_test_targets_for_file(path);
        (targets.len() == 1).then(|| targets.into_iter().next()).flatten()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceState {
    pub root: PathBuf,
    pub target_dir: PathBuf,
    pub crates: BTreeMap<String, CrateInfo>,
    pub file_to_crate: BTreeMap<PathBuf, String>,
    pub fingerprints: BTreeMap<PathBuf, FileFingerprint>,
    #[serde(default)]
    pub stamps: BTreeMap<PathBuf, FileStamp>,
    #[serde(default)]
    pub build_inputs: BuildInputSnapshot,
    #[serde(default)]
    pub rustc_invocations: BTreeMap<String, CapturedRustc>,
}

const CACHEDIR_TAG_CONTENT: &str = "Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by carnage.\n";

use carnage_core::scope::resolve_cache_base_dir;

/// Base directory for all ephemeral carnage caches (`$CARNAGE_CACHE_DIR`,
/// `$XDG_CACHE_HOME/carnage`, `$HOME/.cache/carnage`, or `<temp_dir>/carnage`).
pub fn cache_base_dir() -> PathBuf {
    let carnage_cache_dir = std::env::var("CARNAGE_CACHE_DIR").ok();
    let xdg_cache_home = std::env::var("XDG_CACHE_HOME").ok();
    let home = std::env::var("HOME").ok();
    resolve_cache_base_dir(
        carnage_cache_dir.as_deref(),
        xdg_cache_home.as_deref(),
        home.as_deref(),
        std::env::temp_dir(),
    )
}

/// First 16 hex chars of `blake3(canonical_ws_root)` — shared by `cache_dir`
/// and `daemon::socket_path` so both always agree.
pub fn workspace_hash(ws_root: &Path) -> String {
    let root = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
    let hash = blake3::hash(root.to_string_lossy().as_bytes()).to_hex();
    hash.as_str()[..16].to_string()
}

fn cache_base_dir_for_workspace(ws_root: &Path) -> PathBuf {
    if std::env::var_os("CARNAGE_CACHE_DIR").is_some_and(|v| !v.is_empty()) {
        return cache_base_dir();
    }
    let tmp = std::env::temp_dir();
    let canon_tmp = fs::canonicalize(&tmp).unwrap_or_else(|_| tmp.clone());
    let canon_ws = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
    if canon_ws.starts_with(&canon_tmp) || ws_root.starts_with(&tmp) {
        return tmp.join("carnage-ephemeral-cache");
    }
    cache_base_dir()
}

/// Out-of-repo per-workspace cache directory (`<cache_base_dir>/<ws-hash>`).
/// Ephemeral workspaces created under the OS temp directory automatically store their
/// caches under `<temp_dir>/carnage-ephemeral-cache/` unless `CARNAGE_CACHE_DIR` is set,
/// preventing test runs from leaking directories into `~/.cache/carnage/`.
pub fn cache_dir(ws_root: &Path) -> PathBuf {
    cache_base_dir_for_workspace(ws_root).join(workspace_hash(ws_root))
}

/// Canonical path to the daemon stderr log file for a workspace (`<cache_dir>/daemon.log`).
pub fn daemon_log_path(ws_root: &Path) -> PathBuf {
    cache_dir(ws_root).join("daemon.log")
}

const DEFAULT_CACHE_TTL_SECS: u64 = 7 * 24 * 3600;
const CACHE_PRUNE_INTERVAL_SECS: u64 = 3600;
const MAX_CACHE_PRUNE_PER_SWEEP: usize = 256;
const WS_ROOT_FILE: &str = ".ws_root";
const LAST_USED_FILE: &str = ".last_used";
const LAST_PRUNE_FILE: &str = ".last_prune";

#[allow(clippy::disallowed_types)]
fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn path_mtime_secs(path: &Path) -> Option<u64> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn is_workspace_hash_dir_name(name: &str) -> bool {
    name.len() == 16
        && name
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn dir_last_active_secs(dir: &Path) -> Option<u64> {
    let mut latest = path_mtime_secs(dir);
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Some(ts) = path_mtime_secs(&entry.path()) {
                latest = Some(latest.map_or(ts, |cur| cur.max(ts)));
            }
        }
    }
    latest
}

fn recorded_ws_root_is_gone(dir: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(dir.join(WS_ROOT_FILE)) else {
        return false;
    };
    let recorded = raw.trim();
    !recorded.is_empty() && !Path::new(recorded).exists()
}

/// Prunes stale or deleted-worktree 16-hex workspace cache directories under `base`.
/// Never removes `active_hash` or non-hash entries (`cgr1`, `oss`, `CACHEDIR.TAG`, etc.).
/// Passing `ttl_secs == 0` disables pruning.
pub fn prune_stale_cache_dirs_in_base(
    base: &Path,
    active_hash: &str,
    now_secs: u64,
    ttl_secs: u64,
    max_removals: usize,
) -> usize {
    if ttl_secs == 0 || max_removals == 0 {
        return 0;
    }
    let Ok(entries) = fs::read_dir(base) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        if removed >= max_removals {
            break;
        }
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if name == active_hash || !is_workspace_hash_dir_name(name) {
            continue;
        }
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let expired = dir_last_active_secs(&path)
            .is_some_and(|last| now_secs.saturating_sub(last) >= ttl_secs);
        if (expired || recorded_ws_root_is_gone(&path)) && fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn configured_cache_ttl_secs() -> u64 {
    std::env::var("CARNAGE_CACHE_TTL_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_CACHE_TTL_SECS)
}

fn maybe_prune_cache_base(base: &Path, active_hash: &str) {
    let ttl_secs = configured_cache_ttl_secs();
    if ttl_secs == 0 {
        return;
    }
    let now_secs = now_unix_secs();
    let stamp = base.join(LAST_PRUNE_FILE);
    if path_mtime_secs(&stamp)
        .is_some_and(|last| now_secs.saturating_sub(last) < CACHE_PRUNE_INTERVAL_SECS)
    {
        return;
    }
    let _ = fs::write(&stamp, b"");
    let _ = prune_stale_cache_dirs_in_base(
        base,
        active_hash,
        now_secs,
        ttl_secs,
        MAX_CACHE_PRUNE_PER_SWEEP,
    );
}

fn ensure_cache_dir_in_base(base: &Path, ws_root: &Path) -> Result<PathBuf, String> {
    let hash = workspace_hash(ws_root);
    let dir = base.join(&hash);
    fs::create_dir_all(&dir).map_err(|e| format!("create cache dir {}: {e}", dir.display()))?;

    let tag_path = base.join("CACHEDIR.TAG");
    if !tag_path.exists() {
        let _ = fs::write(&tag_path, CACHEDIR_TAG_CONTENT);
    }
    let no_index = base.join(".metadata_never_index");
    if !no_index.exists() {
        let _ = fs::write(&no_index, b"");
    }

    let ws_root_file = dir.join(WS_ROOT_FILE);
    if !ws_root_file.exists() {
        let canon = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
        let _ = fs::write(&ws_root_file, canon.to_string_lossy().as_bytes());
    }
    let last_used = dir.join(LAST_USED_FILE);
    let now_secs = now_unix_secs();
    if path_mtime_secs(&last_used)
        .is_none_or(|last| now_secs.saturating_sub(last) >= CACHE_PRUNE_INTERVAL_SECS)
    {
        let _ = fs::write(&last_used, b"");
    }

    maybe_prune_cache_base(base, &hash);

    Ok(dir)
}

/// Ensure both the base cache directory (with `CACHEDIR.TAG` and
/// `.metadata_never_index` markers) and the per-workspace subdir exist.
pub fn ensure_cache_dir(ws_root: &Path) -> Result<PathBuf, String> {
    ensure_cache_dir_in_base(&cache_base_dir_for_workspace(ws_root), ws_root)
}

fn rustc_flag_takes_value(flag: &str) -> bool {
    matches!(
        flag,
        "-o"
            | "--out-dir"
            | "--extern"
            | "-L"
            | "-C"
            | "--cfg"
            | "--check-cfg"
            | "--edition"
            | "--crate-name"
            | "--crate-type"
            | "--emit"
            | "--error-format"
            | "--json"
            | "--color"
            | "--cap-lints"
            | "--sysroot"
            | "--target"
            | "-l"
            | "--remap-path-prefix"
            | "--diagnostic-width"
            | "-A"
            | "-W"
            | "-D"
            | "-F"
            | "--allow"
            | "--warn"
            | "--deny"
            | "--forbid"
            | "--force-warn"
            | "-Z"
            | "--explain"
            | "--print"
    )
}

fn captured_rustc_root_dir(cap: &CapturedRustc) -> Option<PathBuf> {
    let mut found: Option<&str> = None;
    let mut i = 0;
    while i < cap.args.len() {
        let arg = cap.args[i].as_str();
        if rustc_flag_takes_value(arg) {
            i += 2;
            continue;
        }
        if !arg.starts_with('-') && arg.ends_with(".rs") {
            if found.is_some() {
                return None;
            }
            found = Some(arg);
        }
        i += 1;
    }
    let src = found?;
    let path = Path::new(src);
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cap.cwd.join(path)
    };
    let canon = fs::canonicalize(&abs).unwrap_or(abs);
    canon.parent().map(Path::to_path_buf)
}

impl WorkspaceState {
    pub fn state_path(root: &Path) -> PathBuf {
        cache_dir(root).join("state.json")
    }

    pub fn capture_dir(root: &Path) -> PathBuf {
        cache_dir(root).join("rustc_args")
    }

    pub fn load_cached(root: &Path) -> Option<Self> {
        let data = fs::read(Self::state_path(root)).ok()?;
        serde_json::from_slice(&data).ok()
    }

    pub fn save(&self) -> Result<(), String> {
        let dir = ensure_cache_dir(&self.root)?;
        let bytes = serde_json::to_vec(self).map_err(|e| format!("serialize state: {e}"))?;
        let tmp_path = dir.join(format!("state.json.tmp.{}", std::process::id()));
        let final_path = dir.join("state.json");
        fs::write(&tmp_path, bytes).map_err(|e| format!("write temp state: {e}"))?;
        fs::rename(&tmp_path, &final_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("rename state: {e}")
        })
    }

    pub fn discover(workspace_dir: &Path) -> Result<Self, String> {
        Self::discover_inner(workspace_dir, true)
    }

    /// Lightweight workspace discovery skipping AST fingerprinting (for `analyze` and `profile`).
    pub fn discover_structure(workspace_dir: &Path) -> Result<Self, String> {
        Self::discover_inner(workspace_dir, false)
    }

    fn discover_inner(workspace_dir: &Path, include_fingerprints: bool) -> Result<Self, String> {
        let meta = load_cargo_metadata(workspace_dir, include_fingerprints)?;

        let member_ids: BTreeSet<&str> =
            meta.workspace_members.iter().map(|s| s.as_str()).collect();
        let mut crates: BTreeMap<String, CrateInfo> = BTreeMap::new();
        let mut ws_names: BTreeSet<String> = BTreeSet::new();
        let non_member_path_pkgs = collect_non_member_path_pkgs(&meta.packages, &member_ids);

        for pkg in &meta.packages {
            if member_ids.contains(pkg.id.as_str()) {
                ws_names.insert(pkg.name.clone());
            }
        }

        // Load any captured rustc invocations from `<cache_dir>/rustc_args/` first so
        // `include!(concat!(env!("OUT_DIR"), "/..."))` can resolve against `OUT_DIR` + `rerun-if-changed`.
        let rustc_invocations = Self::load_captured_invocations(&meta.workspace_root);

        let mut file_to_crate = BTreeMap::new();
        let mut fingerprints = BTreeMap::new();
        let mut stamps = BTreeMap::new();

        for pkg in &meta.packages {
            if !member_ids.contains(pkg.id.as_str()) {
                continue;
            }
            let manifest_dir = pkg
                .manifest_path
                .parent()
                .unwrap_or(&meta.workspace_root)
                .to_path_buf();

            let lib_target = pkg.targets.iter().find(|t| {
                t.kind.iter().any(|k| {
                    matches!(
                        k.as_str(),
                        "lib" | "rlib" | "staticlib" | "cdylib" | "dylib" | "proc-macro"
                    )
                })
            });
            let bin_target = pkg
                .targets
                .iter()
                .find(|t| t.kind.iter().any(|k| k == "bin"));
            let (src_root, lib_name, is_bin_only) = match (lib_target, bin_target) {
                (Some(t), _) => (t.src_path.clone(), t.name.replace('-', "_"), false),
                (None, Some(t)) => (t.src_path.clone(), t.name.replace('-', "_"), true),
                (None, None) => continue,
            };

            let deps: Vec<String> = pkg
                .dependencies
                .iter()
                .filter(|d| ws_names.contains(&d.name))
                .map(|d| d.name.clone())
                .collect();
            let build_deps: Vec<String> = pkg
                .dependencies
                .iter()
                .filter(|d| d.kind.as_deref() == Some("build") && ws_names.contains(&d.name))
                .map(|d| d.name.clone())
                .collect();
            let renamed_deps: Vec<(String, String)> = pkg
                .dependencies
                .iter()
                .filter(|d| ws_names.contains(&d.name))
                .filter_map(|d| {
                    d.rename
                        .as_ref()
                        .map(|r| (r.replace('-', "_"), d.name.clone()))
                })
                .collect();
            let mut build_script_paths: Vec<PathBuf> = pkg
                .targets
                .iter()
                .filter(|t| t.kind.iter().any(|k| k == "custom-build"))
                .map(|t| t.src_path.clone())
                .collect();
            build_script_paths.sort();
            build_script_paths.dedup();

            let mut rs_files = Vec::new();
            let src_dir = src_root.parent().unwrap_or(&manifest_dir);
            collect_rs_files(src_dir, &mut rs_files)?;
            rs_files.sort();
            rs_files.dedup();

            let mut integration_test_files = Vec::new();
            let tests_dir = manifest_dir.join("tests");
            if tests_dir
                .try_exists()
                .map_err(|e| format!("{}: {e}", tests_dir.display()))?
            {
                collect_rs_files(&tests_dir, &mut integration_test_files)?;
            }
            for t in &pkg.targets {
                if t.kind.iter().any(|k| k == "test") && t.src_path.is_file() {
                    integration_test_files.push(t.src_path.clone());
                }
            }
            integration_test_files.sort();
            integration_test_files.dedup();

            let mut shared_target_files = BTreeSet::new();
            let mut has_unresolved_refs = true;
            let mut crate_watched_dirs = Vec::new();
            if include_fingerprints {
                let out_dir_ctx =
                    find_all_captured_rustc_for_pkg(&rustc_invocations, &pkg.name, &lib_name)
                        .into_iter()
                        .find_map(|cap| OutDirContext::from_capture(cap, &pkg.name, &manifest_dir));
                let mut disc = SourceDiscovery::default();
                let mut visited = BTreeSet::new();
                for f in rs_files.iter().chain(integration_test_files.iter()) {
                    let canon = fs::canonicalize(f).unwrap_or_else(|_| f.clone());
                    file_to_crate.insert(canon.clone(), pkg.name.clone());
                    if let Some(st) = read_file_stamp(&canon) {
                        stamps.insert(canon.clone(), st);
                    }
                    if let Ok(src) = fs::read_to_string(&canon) {
                        if visited.insert(canon.clone()) {
                            discover_source_refs(
                                &canon,
                                &src,
                                false,
                                out_dir_ctx.as_ref(),
                                &mut visited,
                                &mut disc,
                            );
                        }
                        if let Ok(fp) = fingerprint_source(&src) {
                            fingerprints.insert(canon, fp);
                        }
                    }
                }
                has_unresolved_refs = disc.has_dynamic_include
                    || disc.has_unresolved_path
                    || (!build_script_paths.is_empty() && out_dir_ctx.is_none());
                crate_watched_dirs.extend(disc.watched_dirs);
                for extra in disc
                    .included_files
                    .into_iter()
                    .chain(disc.path_attr_files)
                {
                    shared_target_files.insert(extra.clone());
                    file_to_crate
                        .entry(extra.clone())
                        .or_insert_with(|| pkg.name.clone());
                    if let Some(st) = read_file_stamp(&extra) {
                        stamps.insert(extra.clone(), st);
                    }
                    if extra.extension().and_then(|s| s.to_str()) == Some("rs")
                        && !fingerprints.contains_key(&extra)
                        && let Ok(src) = fs::read_to_string(&extra)
                        && let Ok(fp) = fingerprint_source(&src)
                    {
                        fingerprints.insert(extra, fp);
                    }
                }
            }

            crates.insert(
                pkg.name.clone(),
                CrateInfo {
                    name: pkg.name.clone(),
                    lib_name,
                    edition: pkg.edition.clone(),
                    manifest_dir,
                    src_root,
                    is_bin_only,
                    deps,
                    rdeps: Vec::new(),
                    rs_files,
                    integration_test_files,
                    shared_target_files,
                    has_unresolved_refs,
                    build_deps,
                    build_script_paths,
                    renamed_deps,
                },
            );
            let _ = crate_watched_dirs;
        }

        // Populate reverse dependencies
        let dep_edges: Vec<(String, String)> = crates
            .values()
            .flat_map(|c| c.deps.iter().map(move |d| (d.clone(), c.name.clone())))
            .collect();
        for (dep, user) in dep_edges {
            if let Some(info) = crates.get_mut(&dep)
                && !info.rdeps.contains(&user)
            {
                info.rdeps.push(user);
            }
        }

        let manifest_dirs: Vec<PathBuf> = crates.values().map(|c| c.manifest_dir.clone()).collect();
        let mut build_inputs = collect_build_inputs(&meta.workspace_root, &manifest_dirs);
        // Track custom-build scripts (including non-default `build = "..."` paths and sibling modules)
        // plus watched directories from `cargo:rerun-if-changed=<dir>`.
        let mut extra_watched_dirs = BTreeSet::new();
        for cinfo in crates.values() {
            for bs in &cinfo.build_script_paths {
                build_inputs.files.insert(bs.clone(), read_file_stamp(bs));
                if let Some(parent) = bs.parent()
                    && parent != cinfo.manifest_dir
                    && parent.is_dir()
                {
                    extra_watched_dirs.insert(parent.to_path_buf());
                    let mut helper_rs = Vec::new();
                    if collect_rs_files(parent, &mut helper_rs).is_ok() {
                        for h in helper_rs {
                            build_inputs.files.insert(h.clone(), read_file_stamp(&h));
                        }
                    }
                }
            }
            if let Some(ctx) =
                find_all_captured_rustc_for_pkg(&rustc_invocations, &cinfo.name, &cinfo.lib_name)
                    .into_iter()
                    .find_map(|cap| {
                        OutDirContext::from_capture(cap, &cinfo.name, &cinfo.manifest_dir)
                    })
            {
                for f in ctx.rerun_files {
                    build_inputs.files.insert(f.clone(), read_file_stamp(&f));
                }
                for d in ctx.rerun_dirs {
                    extra_watched_dirs.insert(d);
                }
                for var in ctx.rerun_env_vars {
                    build_inputs.watched_env.insert(var.clone(), std::env::var(&var).ok());
                }
            }
        }
        for dir in extra_watched_dirs {
            build_inputs
                .watched_dirs
                .insert(dir.clone(), read_sorted_dir_entries(&dir));
        }

        merge_dep_info_into_build_inputs(
            &crates,
            &file_to_crate,
            &rustc_invocations,
            &mut build_inputs,
            None,
        );
        track_non_member_path_deps(
            &meta.workspace_root,
            &meta.target_directory,
            &crates,
            &file_to_crate,
            &non_member_path_pkgs,
            &mut build_inputs,
        );

        Ok(Self {
            root: meta.workspace_root,
            target_dir: meta.target_directory,
            crates,
            file_to_crate,
            fingerprints,
            stamps,
            build_inputs,
            rustc_invocations,
        })
    }

    /// Collect the current build-input snapshot for this workspace.
    pub fn current_build_inputs(&self) -> BuildInputSnapshot {
        let manifest_dirs: Vec<PathBuf> =
            self.crates.values().map(|c| c.manifest_dir.clone()).collect();
        let mut snap = collect_build_inputs(&self.root, &manifest_dirs);
        // Re-snapshot all previously recorded extra files (custom-build scripts/helpers,
        // `rerun-if-changed` files, dep-info files), watched directories, and watched env vars.
        for path in self.build_inputs.files.keys() {
            snap.files
                .entry(path.clone())
                .or_insert_with(|| read_file_stamp(path));
        }
        for path in self.build_inputs.dep_file_hashes.keys() {
            snap.dep_file_hashes
                .insert(path.clone(), read_file_blake3(path));
        }
        for dir in self.build_inputs.watched_dirs.keys() {
            snap.watched_dirs
                .insert(dir.clone(), read_sorted_dir_entries(dir));
        }
        for var in self.build_inputs.watched_env.keys() {
            snap.watched_env
                .insert(var.clone(), std::env::var(var).ok());
        }
        snap
    }

    /// Returns `true` if any workspace crate depends on `crate_name` directly or transitively
    /// through a build-dependency. Body edits to build dependencies can alter `build.rs`
    /// generated output and must fail closed.
    pub fn has_build_rdeps(&self, crate_name: &str) -> bool {
        self.crates.values().any(|c| {
            c.build_deps.iter().any(|b| {
                b == crate_name || self.transitive_deps(b).iter().any(|d| d == crate_name)
            })
        })
    }

    pub fn transitive_rdeps(&self, crate_name: &str) -> Vec<String> {
        self.walk_crate_graph(crate_name, |c| &c.rdeps)
    }

    pub fn transitive_deps(&self, crate_name: &str) -> Vec<String> {
        self.walk_crate_graph(crate_name, |c| &c.deps)
    }

    fn walk_crate_graph(&self, start: &str, edges: fn(&CrateInfo) -> &[String]) -> Vec<String> {
        let (mut visited, mut stack) = (BTreeSet::new(), vec![start.to_string()]);
        while let Some(curr) = stack.pop() {
            if let Some(info) = self.crates.get(&curr) {
                for next in edges(info) {
                    if visited.insert(next.clone()) { stack.push(next.clone()); }
                }
            }
        }
        visited.into_iter().collect()
    }

    pub fn captured_rustc_for(&self, cinfo: &CrateInfo) -> Option<&CapturedRustc> {
        find_captured_rustc_for_pkg(&self.rustc_invocations, &cinfo.name, &cinfo.lib_name)
    }

    pub fn captured_rustc_all_for(&self, cinfo: &CrateInfo) -> Vec<&CapturedRustc> {
        find_all_captured_rustc_for_pkg(&self.rustc_invocations, &cinfo.name, &cinfo.lib_name)
    }

    pub fn captured_rustc_for_edited_files(&self, cinfo: &CrateInfo, edited_files: &[PathBuf]) -> Vec<&CapturedRustc> {
        let all = self.captured_rustc_all_for(cinfo);
        if all.len() <= 1 || edited_files.is_empty() || cinfo.has_unresolved_refs { return all; }
        let canon_edited: Vec<PathBuf> = edited_files.iter().map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone())).collect();
        if canon_edited.iter().any(|p| cinfo.shared_target_files.contains(p) || cinfo.is_integration_test_file(p)) {
            return all;
        }
        let mut selected = Vec::new();
        for cap in &all {
            let Some(root_dir) = captured_rustc_root_dir(cap) else { selected.push(*cap); continue; };
            if canon_edited.iter().any(|p| p.starts_with(&root_dir)) { selected.push(*cap); }
        }
        if selected.is_empty() { all } else { selected }
    }

    pub(crate) fn load_captured_invocations(root: &Path) -> BTreeMap<String, CapturedRustc> {
        let mut rustc_invocations = BTreeMap::new();
        let cap_dir = Self::capture_dir(root);
        if let Ok(entries) = fs::read_dir(&cap_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("json")
                    && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
                    && let Ok(data) = fs::read(&p)
                    && let Ok(cap) = serde_json::from_slice::<CapturedRustc>(&data)
                {
                    rustc_invocations.insert(stem.to_string(), cap);
                }
            }
        }
        rustc_invocations
    }

    pub(crate) fn captured_build_script_stdout(&self, cinfo: &CrateInfo) -> Option<String> {
        let cap = self.captured_rustc_for(cinfo)?;
        OutDirContext::read_captured_stdout(cap, &cinfo.name)
    }

    /// Pure AST check for genuinely dynamic/unresolvable `include!(...)` or `#[path = ...]`.
    /// Valid `include!(concat!(env!("OUT_DIR"), "/..."))` syntax is accepted even on a cold
    /// workspace without a capture yet, so cold `carnage ratchet` never false-positives on it.
    pub(crate) fn crate_has_ast_dynamic_include_or_unresolved_path(
        &self,
        cinfo: &CrateInfo,
    ) -> bool {
        let out_dir_ctx = self
            .captured_rustc_for(cinfo)
            .and_then(|cap| OutDirContext::from_capture(cap, &cinfo.name, &cinfo.manifest_dir));
        let mut disc = SourceDiscovery {
            allow_cold_out_dir_syntax: out_dir_ctx.is_none(),
            ..SourceDiscovery::default()
        };
        let mut visited = BTreeSet::new();
        for f in cinfo.rs_files.iter().chain(cinfo.integration_test_files.iter()) {
            let canon = fs::canonicalize(f).unwrap_or_else(|_| f.clone());
            if visited.insert(canon.clone())
                && let Ok(src) = fs::read_to_string(&canon)
            {
                discover_source_refs(
                    &canon,
                    &src,
                    false,
                    out_dir_ctx.as_ref(),
                    &mut visited,
                    &mut disc,
                );
            }
        }
        disc.has_dynamic_include || disc.has_unresolved_path
    }

    pub(crate) fn resolved_out_dir_for_crate(&self, cinfo: &CrateInfo) -> Option<PathBuf> {
        self.captured_rustc_for(cinfo)
            .and_then(|cap| OutDirContext::from_capture(cap, &cinfo.name, &cinfo.manifest_dir))
            .map(|ctx| ctx.out_dir)
    }

    pub(crate) fn collect_extras(&self) -> WorkspaceExtras {
        let mut extras = WorkspaceExtras::default();
        for (path, crate_name) in &self.file_to_crate {
            extras.file_to_crates.entry(path.clone()).or_default().insert(crate_name.clone());
        }
        for (crate_name, cinfo) in &self.crates {
            let out_dir_ctx = self
                .captured_rustc_for(cinfo)
                .and_then(|cap| OutDirContext::from_capture(cap, &cinfo.name, &cinfo.manifest_dir));
            let (mut disc, mut visited) = (SourceDiscovery::default(), BTreeSet::new());
            for f in cinfo.rs_files.iter().chain(cinfo.integration_test_files.iter()) {
                let canon = fs::canonicalize(f).unwrap_or_else(|_| f.clone());
                extras.file_to_crates.entry(canon.clone()).or_default().insert(crate_name.clone());
                if visited.insert(canon.clone()) && let Ok(src) = fs::read_to_string(&canon) {
                    discover_source_refs(
                        &canon,
                        &src,
                        false,
                        out_dir_ctx.as_ref(),
                        &mut visited,
                        &mut disc,
                    );
                }
            }
            for inc in disc.included_files {
                extras.file_to_crates.entry(inc.clone()).or_default().insert(crate_name.clone());
                extras.included_files.insert(inc);
            }
            for pf in disc.path_attr_files {
                extras.file_to_crates.entry(pf.clone()).or_default().insert(crate_name.clone());
                extras.path_attr_files.insert(pf);
            }
            if disc.has_dynamic_include
                || (!cinfo.build_script_paths.is_empty() && out_dir_ctx.is_none())
            {
                extras.dynamic_include_crates.insert(crate_name.clone());
            }
            if disc.has_unresolved_path { extras.unresolved_path_crates.insert(crate_name.clone()); }
            if cinfo.has_ambiguous_integration_test_targets() {
                extras.ambiguous_test_target_crates.insert(crate_name.clone());
            }
        }
        extras
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct WorkspaceExtras {
    pub file_to_crates: BTreeMap<PathBuf, BTreeSet<String>>,
    pub included_files: BTreeSet<PathBuf>,
    pub path_attr_files: BTreeSet<PathBuf>,
    pub dynamic_include_crates: BTreeSet<String>,
    pub unresolved_path_crates: BTreeSet<String>,
    pub ambiguous_test_target_crates: BTreeSet<String>,
}

#[derive(Debug, Default)]
struct SourceDiscovery {
    included_files: BTreeSet<PathBuf>,
    path_attr_files: BTreeSet<PathBuf>,
    watched_dirs: BTreeSet<PathBuf>,
    include_aliases: BTreeSet<String>,
    shadowed_out_dir_macros: bool,
    allow_cold_out_dir_syntax: bool,
    has_dynamic_include: bool,
    has_unresolved_path: bool,
}

pub(crate) fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries =
        fs::read_dir(dir).map_err(|e| format!("read directory {}: {e}", dir.display()))?;
    collect_rs_entries(dir, &mut entries, out)
}

fn is_include_macro_path(path: &syn::Path) -> bool {
    if path.is_ident("include") {
        return true;
    }
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    segs.len() >= 2
        && segs.last().map(String::as_str) == Some("include")
        && matches!(segs[0].as_str(), "std" | "core")
}

fn collect_use_rename_pairs(tree: &syn::UseTree, pairs: &mut Vec<(String, String)>) {
    match tree {
        syn::UseTree::Path(p) => collect_use_rename_pairs(&p.tree, pairs),
        syn::UseTree::Rename(r) => {
            if r.rename != "_" {
                pairs.push((r.ident.to_string(), r.rename.to_string()));
            }
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_use_rename_pairs(item, pairs);
            }
        }
        _ => {}
    }
}

struct IncludeAliasCollector {
    pairs: Vec<(String, String)>,
}

impl<'ast> Visit<'ast> for IncludeAliasCollector {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        collect_use_rename_pairs(&node.tree, &mut self.pairs);
        syn::visit::visit_item_use(self, node);
    }
}

fn collect_include_aliases(file: &syn::File, out: &mut BTreeSet<String>) {
    let mut col = IncludeAliasCollector { pairs: Vec::new() };
    col.visit_file(file);
    let mut changed = true;
    while changed {
        changed = false;
        for (orig, alias) in &col.pairs {
            if (orig == "include" || out.contains(orig)) && out.insert(alias.clone()) {
                changed = true;
            }
        }
    }
}

fn token_stream_has_include_bang(
    stream: proc_macro2::TokenStream,
    aliases: &BTreeSet<String>,
) -> bool {
    let tts: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    for (i, tt) in tts.iter().enumerate() {
        match tt {
            proc_macro2::TokenTree::Ident(id)
                if id == "include" || aliases.iter().any(|a| id == a.as_str()) =>
            {
                if let Some(proc_macro2::TokenTree::Punct(p)) = tts.get(i + 1)
                    && p.as_char() == '!'
                {
                    return true;
                }
            }
            proc_macro2::TokenTree::Group(g)
                if token_stream_has_include_bang(g.stream(), aliases) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn collect_include_refs_in_items(
    items: &[syn::Item],
    dir: &Path,
    in_external_tree: bool,
    out_dir_ctx: Option<&OutDirContext>,
    visited: &mut BTreeSet<PathBuf>,
    out: &mut SourceDiscovery,
) {
    for item in items {
        match item {
            syn::Item::Mod(m) if m.content.is_some() => {
                if m.attrs
                    .iter()
                    .any(|a| token_stream_has_include_bang(a.to_token_stream(), &out.include_aliases))
                {
                    out.has_dynamic_include = true;
                }
                if let Some((_, sub)) = &m.content {
                    collect_include_refs_in_items(
                        sub,
                        dir,
                        in_external_tree,
                        out_dir_ctx,
                        visited,
                        out,
                    );
                }
            }
            syn::Item::Macro(m) if m.ident.is_none() && is_include_macro_path(&m.mac.path) => {
                if m.attrs
                    .iter()
                    .any(|a| token_stream_has_include_bang(a.to_token_stream(), &out.include_aliases))
                {
                    out.has_dynamic_include = true;
                }
                let resolved_target = if let Ok(lit) = syn::parse2::<syn::LitStr>(m.mac.tokens.clone())
                {
                    Some((dir.join(lit.value()), false))
                } else if !out.shadowed_out_dir_macros
                    && let Some(suffix) = parse_out_dir_include_suffix(m.mac.tokens.clone())
                {
                    if let Some(ctx) = out_dir_ctx {
                        Some((ctx.out_dir.join(suffix), true))
                    } else if out.allow_cold_out_dir_syntax {
                        continue;
                    } else {
                        None
                    }
                } else {
                    None
                };

                let Some((target, is_out_dir)) = resolved_target else {
                    out.has_dynamic_include = true;
                    continue;
                };
                if !target.is_file() {
                    out.has_dynamic_include = true;
                    continue;
                }
                let canon = fs::canonicalize(&target).unwrap_or(target);
                out.included_files.insert(canon.clone());
                if is_out_dir && let Some(ctx) = out_dir_ctx {
                    for rerun_file in &ctx.rerun_files {
                        out.included_files.insert(rerun_file.clone());
                    }
                    for rerun_dir in &ctx.rerun_dirs {
                        out.watched_dirs.insert(rerun_dir.clone());
                    }
                }
                if visited.insert(canon.clone()) {
                    if let Ok(nested_src) = fs::read_to_string(&canon) {
                        if syn::parse_file(&nested_src).is_ok() {
                            discover_source_refs(
                                &canon,
                                &nested_src,
                                in_external_tree,
                                out_dir_ctx,
                                visited,
                                out,
                            );
                        } else {
                            out.has_dynamic_include = true;
                        }
                    } else {
                        out.has_dynamic_include = true;
                    }
                }
            }
            _ => {
                if token_stream_has_include_bang(item.to_token_stream(), &out.include_aliases) {
                    out.has_dynamic_include = true;
                }
            }
        }
    }
}

enum ParsedPathAttr {
    Literal(String),
    Dynamic,
}

fn extract_cfg_attr_path_attrs(
    tokens: proc_macro2::TokenStream,
    out: &mut Vec<ParsedPathAttr>,
) {
    let tts: Vec<proc_macro2::TokenTree> = tokens.into_iter().collect();
    let Some(first_comma) = tts
        .iter()
        .position(|t| matches!(t, proc_macro2::TokenTree::Punct(p) if p.as_char() == ','))
    else {
        return;
    };
    let mut start = first_comma + 1;
    while start < tts.len() {
        let mut end = start;
        while end < tts.len()
            && !matches!(&tts[end], proc_macro2::TokenTree::Punct(p) if p.as_char() == ',')
        {
            end += 1;
        }
        let slice = &tts[start..end];
        if let Some(proc_macro2::TokenTree::Ident(id)) = slice.first() {
            if id == "cfg_attr" {
                if let [_, proc_macro2::TokenTree::Group(g)] = slice {
                    extract_cfg_attr_path_attrs(g.stream(), out);
                }
            } else if id == "path" {
                if let [_, proc_macro2::TokenTree::Punct(eq), val] = slice
                    && eq.as_char() == '='
                    && let Ok(lit) = syn::parse2::<syn::LitStr>(val.clone().into())
                {
                    out.push(ParsedPathAttr::Literal(lit.value()));
                } else {
                    out.push(ParsedPathAttr::Dynamic);
                }
            }
        }
        start = end + 1;
    }
}

fn extract_path_attrs(attrs: &[syn::Attribute]) -> Vec<ParsedPathAttr> {
    let mut out = Vec::new();
    for attr in attrs {
        if attr.path().is_ident("path") {
            match &attr.meta {
                syn::Meta::NameValue(nv) => {
                    if let syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(s),
                        ..
                    }) = &nv.value
                    {
                        out.push(ParsedPathAttr::Literal(s.value()));
                    } else {
                        out.push(ParsedPathAttr::Dynamic);
                    }
                }
                _ => out.push(ParsedPathAttr::Dynamic),
            }
        } else if attr.path().is_ident("cfg_attr")
            && let syn::Meta::List(ml) = &attr.meta
        {
            extract_cfg_attr_path_attrs(ml.tokens.clone(), &mut out);
        }
    }
    out
}

fn join_mod_ident_dir(base: &Path, ident: &syn::Ident) -> PathBuf {
    let mut name = String::new();
    let _ = std::fmt::Write::write_fmt(&mut name, format_args!("{ident}"));
    base.join(name)
}

fn resolve_external_mod_file(
    mod_dir: &Path,
    file_dir: &Path,
    ident: &syn::Ident,
) -> Option<PathBuf> {
    let mut name = String::new();
    let _ = std::fmt::Write::write_fmt(&mut name, format_args!("{ident}"));
    let mut rs_name = String::with_capacity(name.len() + 3);
    rs_name.push_str(&name);
    rs_name.push_str(".rs");
    let candidates = [
        mod_dir.join(&rs_name),
        mod_dir.join(&name).join("mod.rs"),
        file_dir.join(&rs_name),
        file_dir.join(&name).join("mod.rs"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

fn collect_path_attr_refs_in_items(
    items: &[syn::Item],
    file_dir: &Path,
    mod_dir: &Path,
    in_external_tree: bool,
    out_dir_ctx: Option<&OutDirContext>,
    visited: &mut BTreeSet<PathBuf>,
    out: &mut SourceDiscovery,
) {
    for item in items {
        let syn::Item::Mod(m) = item else { continue };
        let path_attrs = extract_path_attrs(&m.attrs);
        if !path_attrs.is_empty() {
            for pa in path_attrs {
                match pa {
                    ParsedPathAttr::Dynamic => out.has_unresolved_path = true,
                    ParsedPathAttr::Literal(rel) => {
                        if let Some((_, sub)) = &m.content {
                            if let Some(next_dir) = [mod_dir, file_dir].into_iter().map(|b| b.join(&rel)).find(|p| p.is_dir()) {
                                collect_path_attr_refs_in_items(sub, &next_dir, &next_dir, true, out_dir_ctx, visited, out);
                            } else {
                                out.has_unresolved_path = true;
                            }
                        } else if let Some(target) = [mod_dir, file_dir].into_iter().map(|b| b.join(&rel)).find(|p| p.is_file()) {
                            let canon = fs::canonicalize(&target).unwrap_or(target);
                            out.path_attr_files.insert(canon.clone());
                            if visited.insert(canon.clone()) && let Ok(nested_src) = fs::read_to_string(&canon) {
                                discover_source_refs(&canon, &nested_src, true, out_dir_ctx, visited, out);
                            }
                        } else {
                            out.has_unresolved_path = true;
                        }
                    }
                }
            }
        } else if let Some((_, sub)) = &m.content {
            let next_mod_dir = join_mod_ident_dir(mod_dir, &m.ident);
            collect_path_attr_refs_in_items(sub, file_dir, &next_mod_dir, in_external_tree, out_dir_ctx, visited, out);
        } else if in_external_tree {
            if let Some(target) = resolve_external_mod_file(mod_dir, file_dir, &m.ident) {
                let canon = fs::canonicalize(&target).unwrap_or(target);
                out.path_attr_files.insert(canon.clone());
                if visited.insert(canon.clone()) && let Ok(nested_src) = fs::read_to_string(&canon) {
                    discover_source_refs(&canon, &nested_src, true, out_dir_ctx, visited, out);
                }
            } else {
                out.has_unresolved_path = true;
            }
        }
    }
}

fn discover_source_refs(
    path: &Path,
    src: &str,
    in_external_tree: bool,
    out_dir_ctx: Option<&OutDirContext>,
    visited: &mut BTreeSet<PathBuf>,
    out: &mut SourceDiscovery,
) {
    let Some(dir) = path.parent() else { return };
    let Ok(parsed) = syn::parse_file(src) else {
        if let Ok(ts) = src.parse::<proc_macro2::TokenStream>() && token_stream_has_include_bang(ts, &out.include_aliases) {
            out.has_dynamic_include = true;
        }
        return;
    };
    collect_include_aliases(&parsed, &mut out.include_aliases);
    if file_shadows_out_dir_macros(&parsed) {
        out.shadowed_out_dir_macros = true;
    }
    if parsed.attrs.iter().any(|a| token_stream_has_include_bang(a.to_token_stream(), &out.include_aliases)) {
        out.has_dynamic_include = true;
    }
    collect_include_refs_in_items(
        &parsed.items,
        dir,
        in_external_tree,
        out_dir_ctx,
        visited,
        out,
    );
    let mod_dir = match path.file_stem().and_then(|s| s.to_str()) {
        Some("lib" | "main" | "mod") | None => dir.to_path_buf(),
        Some(stem) => {
            let sub = dir.join(stem);
            if sub.is_dir() { sub } else { dir.to_path_buf() }
        }
    };
    collect_path_attr_refs_in_items(
        &parsed.items,
        dir,
        &mod_dir,
        in_external_tree,
        out_dir_ctx,
        visited,
        out,
    );
}

fn collect_rs_entries(
    dir: &Path, entries: &mut dyn Iterator<Item = std::io::Result<fs::DirEntry>>, out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    for entry in entries {
        let p = entry.map_err(|e| format!("read entry in {}: {e}", dir.display()))?.path();
        if p.metadata().map_err(|e| format!("{}: {e}", p.display()))?.is_dir() {
            collect_rs_files(&p, out)?;
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
