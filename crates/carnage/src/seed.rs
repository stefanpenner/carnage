//! Cross-platform, zero-hardlink Registry-Only Copy-on-Write (CoW) Seed.
//!
//! Works with or without Bazel and with or without `git-mq`:
//! - Cargo / hybrid repos: parses `Cargo.lock` in pure Rust, keeps ONLY immutable
//!   `source = "registry+..."` and `"git+..."` crates in `<cache>/dep-seed/<key>/`, strips
//!   all workspace members, path deps, `incremental/`, and locks, and clones via kernel CoW
//!   (`clonefile` on macOS APFS, `FICLONE` on Linux Btrfs/XFS, or isolated copy on ext4/Windows).
//!   Never uses hardlinks on any OS. Never caches mutable workspace state across worktrees.
//! - Pure Bazel repos: detects Bazel (`MODULE.bazel` / `WORKSPACE.bazel`) and leaves
//!   `bazel-out/` untouched.

mod os;
pub(crate) use os::try_cow_clone_dir;
pub mod ws;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::workspace::cache_base_dir;

pub use os::clone_tree;

const MIN_AUTO_SEED_IMMUTABLE_CRATES: usize = 15;

/// Detected build systems and merge-queue presence in a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoProfile {
    pub has_cargo: bool,
    pub has_bazel: bool,
    pub has_git_mq: bool,
    pub has_cargo_lock: bool,
}

impl RepoProfile {
    pub fn label(&self) -> &'static str {
        match (self.has_cargo, self.has_bazel) {
            (true, true) => "hybrid(cargo+bazel)",
            (true, false) => "cargo",
            (false, true) => "bazel",
            (false, false) => "unknown",
        }
    }
}

/// Package allowlist derived purely from `Cargo.lock` (fail-closed).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockPackageSets {
    pub immutable: BTreeSet<String>,
    pub mutable: BTreeSet<String>,
}

/// How the target tree was materialized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloneMethod {
    ApfsClonefile,
    LinuxFiclone,
    WindowsRefsClone,
    KernelCopy,
    BazelDiskCache,
    None,
}

impl CloneMethod {
    pub fn is_cow(self) -> bool {
        matches!(
            self,
            Self::ApfsClonefile | Self::LinuxFiclone | Self::WindowsRefsClone
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApfsClonefile => "apfs_clonefile",
            Self::LinuxFiclone => "linux_ficlone",
            Self::WindowsRefsClone => "windows_refs_clone",
            Self::KernelCopy => "kernel_copy",
            Self::BazelDiskCache => "bazel_disk_cache",
            Self::None => "none",
        }
    }
}

/// Google SRE Golden 4 Metrics for a seed operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedReport {
    pub repo: RepoProfile,
    pub seed_key: String,
    pub seed_dir: PathBuf,
    pub target_dir: PathBuf,
    pub method: CloneMethod,
    pub clone_ms: f64,
    pub sanitize_ms: f64,
    pub build_ms: f64,
    pub total_ms: f64,
    pub seed_hit: bool,
    pub files_cloned: usize,
    pub immutable_crates_kept: usize,
    pub mutable_crates_stripped: usize,
    pub ok: bool,
    pub error: Option<String>,
    pub seed_bytes: u64,
    pub cow_saved_bytes: u64,
}

pub fn detect_repo_profile(root: &Path) -> RepoProfile {
    RepoProfile {
        has_cargo: root.join("Cargo.toml").exists(),
        has_bazel: root.join("MODULE.bazel").exists()
            || root.join("WORKSPACE.bazel").exists()
            || root.join("WORKSPACE").exists(),
        has_git_mq: root.join(".mq.toml").exists(),
        has_cargo_lock: root.join("Cargo.lock").exists(),
    }
}

/// Pure, fail-closed parser for `Cargo.lock` `[[package]]` blocks.
/// Any package without `source = "registry+..."` or `"git+..."` is mutable and stripped.
pub fn parse_lock_packages(lock_toml: &str) -> LockPackageSets {
    let mut immutable = BTreeSet::new();
    let mut mutable = BTreeSet::new();
    let mut cur_name: Option<String> = None;
    let mut cur_source: Option<String> = None;

    let flush = |name: Option<String>,
                 source: Option<String>,
                 imm: &mut BTreeSet<String>,
                 muts: &mut BTreeSet<String>| {
        let Some(n) = name else { return };
        let is_imm = source
            .as_deref()
            .is_some_and(|s| s.starts_with("registry+") || s.starts_with("git+"));
        if is_imm {
            imm.insert(n);
        } else {
            muts.insert(n);
        }
    };

    for raw in lock_toml.lines() {
        let line = raw.trim();
        if line == "[[package]]" || line.starts_with('[') {
            flush(cur_name.take(), cur_source.take(), &mut immutable, &mut mutable);
            continue;
        }
        if let Some(rest) = line.strip_prefix("name")
            && let Some(val) = rest.trim_start().strip_prefix('=')
            && let Some(s) = val.trim().strip_prefix('"').and_then(|v| v.strip_suffix('"'))
        {
            cur_name = Some(s.to_string());
        } else if let Some(rest) = line.strip_prefix("source")
            && let Some(val) = rest.trim_start().strip_prefix('=')
            && let Some(s) = val.trim().strip_prefix('"').and_then(|v| v.strip_suffix('"'))
        {
            cur_source = Some(s.to_string());
        }
    }
    flush(cur_name, cur_source, &mut immutable, &mut mutable);

    for m in &mutable {
        immutable.remove(m);
    }

    LockPackageSets { immutable, mutable }
}

/// Deterministic bytes representing ONLY immutable external `(name, version, source)` tuples
/// from `Cargo.lock`. Workspace version bumps or internal crate additions leave this unchanged.
pub fn immutable_lock_fingerprint(lock_toml: &str) -> Vec<u8> {
    let mut imm_entries: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut mutable_norm: BTreeSet<String> = BTreeSet::new();
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<String> = None;
    let mut cur_source: Option<String> = None;

    let flush = |name: Option<String>,
                 ver: Option<String>,
                 source: Option<String>,
                 imm: &mut BTreeSet<(String, String, String)>,
                 muts: &mut BTreeSet<String>| {
        let Some(n) = name else { return };
        let is_imm = source
            .as_deref()
            .is_some_and(|s| s.starts_with("registry+") || s.starts_with("git+"));
        if is_imm {
            imm.insert((n, ver.unwrap_or_default(), source.unwrap_or_default()));
        } else {
            muts.insert(n.replace('-', "_").to_ascii_lowercase());
        }
    };

    for raw in lock_toml.lines() {
        let line = raw.trim();
        if line == "[[package]]" || line.starts_with('[') {
            flush(
                cur_name.take(),
                cur_ver.take(),
                cur_source.take(),
                &mut imm_entries,
                &mut mutable_norm,
            );
            continue;
        }
        if let Some(rest) = line.strip_prefix("name")
            && let Some(val) = rest.trim_start().strip_prefix('=')
            && let Some(s) = val.trim().strip_prefix('"').and_then(|v| v.strip_suffix('"'))
        {
            cur_name = Some(s.to_string());
        } else if let Some(rest) = line.strip_prefix("version")
            && let Some(val) = rest.trim_start().strip_prefix('=')
            && let Some(s) = val.trim().strip_prefix('"').and_then(|v| v.strip_suffix('"'))
        {
            cur_ver = Some(s.to_string());
        } else if let Some(rest) = line.strip_prefix("source")
            && let Some(val) = rest.trim_start().strip_prefix('=')
            && let Some(s) = val.trim().strip_prefix('"').and_then(|v| v.strip_suffix('"'))
        {
            cur_source = Some(s.to_string());
        }
    }
    flush(
        cur_name,
        cur_ver,
        cur_source,
        &mut imm_entries,
        &mut mutable_norm,
    );

    let mut out = Vec::new();
    for (n, v, s) in imm_entries {
        if mutable_norm.contains(&n.replace('-', "_").to_ascii_lowercase()) {
            continue;
        }
        out.extend_from_slice(n.as_bytes());
        out.push(0);
        out.extend_from_slice(v.as_bytes());
        out.push(0);
        out.extend_from_slice(s.as_bytes());
        out.push(b'\n');
    }
    out
}

pub fn compute_seed_env_key(
    rustc_vv: &str,
    profile: &str,
    rustflags: &str,
    target_triple: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"carnage-dep-seed-env-v3\n");
    hasher.update(rustc_vv.as_bytes());
    hasher.update(b"\0");
    hasher.update(profile.as_bytes());
    hasher.update(b"\0");
    hasher.update(rustflags.as_bytes());
    hasher.update(b"\0");
    hasher.update(target_triple.as_bytes());
    hasher.finalize().to_hex()[..16].to_string()
}

fn local_env_tag(env_key: &str, root: &Path) -> String {
    let ws_id = blake3::hash(root.to_string_lossy().as_bytes()).to_hex();
    format!("{env_key}:{}", &ws_id[..16])
}

pub fn compute_seed_key(
    lock_bytes: &[u8],
    rustc_vv: &str,
    profile: &str,
    rustflags: &str,
    target_triple: &str,
) -> String {
    let imm_fp = immutable_lock_fingerprint(&String::from_utf8_lossy(lock_bytes));
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"carnage-dep-seed-v3\n");
    hasher.update(&(imm_fp.len() as u64).to_le_bytes());
    hasher.update(&imm_fp);
    hasher.update(b"\0");
    hasher.update(rustc_vv.as_bytes());
    hasher.update(b"\0");
    hasher.update(profile.as_bytes());
    hasher.update(b"\0");
    hasher.update(rustflags.as_bytes());
    hasher.update(b"\0");
    hasher.update(target_triple.as_bytes());
    hasher.finalize().to_hex()[..16].to_string()
}

pub fn artifact_matches_allowlist(entry_name: &str, allow_norm: &BTreeSet<String>) -> bool {
    let Some((raw_prefix, rest)) = entry_name.rsplit_once('-') else {
        return false;
    };
    let hash_part = rest.split('.').next().unwrap_or("");
    if hash_part.len() < 8 || !hash_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let norm = raw_prefix.replace('-', "_").to_ascii_lowercase();
    if allow_norm.contains(&norm) {
        return true;
    }
    if let Some(stripped) = norm.strip_prefix("lib") {
        return allow_norm.contains(stripped);
    }
    false
}

fn normalized_allowlist(sets: &LockPackageSets) -> BTreeSet<String> {
    let mutable_norm: BTreeSet<String> = sets
        .mutable
        .iter()
        .map(|n| n.replace('-', "_").to_ascii_lowercase())
        .collect();
    sets.immutable
        .iter()
        .map(|n| n.replace('-', "_").to_ascii_lowercase())
        .filter(|n| !mutable_norm.contains(n))
        .collect()
}

pub fn seed_store_dir() -> PathBuf {
    cache_base_dir().join("dep-seed")
}

fn env_override(
    client_env: Option<&BTreeMap<String, String>>,
    key: &str,
) -> Option<String> {
    if let Some(map) = client_env {
        map.get(key).cloned()
    } else {
        env::var(key).ok()
    }
}

fn active_rustc_vv_with_env(
    root: &Path,
    client_env: Option<&BTreeMap<String, String>>,
) -> String {
    let rustc = env_override(client_env, "RUSTC").unwrap_or_else(|| "rustc".to_string());
    let mut cmd = Command::new(rustc);
    cmd.arg("-vV").current_dir(root);
    if let Some(map) = client_env {
        if let Some(tc) = map.get("RUSTUP_TOOLCHAIN") {
            cmd.env("RUSTUP_TOOLCHAIN", tc);
        } else {
            cmd.env_remove("RUSTUP_TOOLCHAIN");
        }
    }
    cmd.output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_else(|| "unknown-rustc".to_string())
}

pub fn resolve_seed_location(
    root: &Path,
    profile: &str,
) -> Result<(String, PathBuf, LockPackageSets), String> {
    resolve_seed_location_with_env(root, profile, None)
}

struct ResolvedSeed {
    key: String,
    local_env: String,
    seed_dir: PathBuf,
    pkgs: LockPackageSets,
}

fn resolve_seed_full(
    root: &Path,
    profile: &str,
    client_env: Option<&BTreeMap<String, String>>,
) -> Result<ResolvedSeed, String> {
    let lock_path = root.join("Cargo.lock");
    let lock_bytes =
        fs::read(&lock_path).map_err(|e| format!("read {}: {e}", lock_path.display()))?;
    let pkgs = parse_lock_packages(&String::from_utf8_lossy(&lock_bytes));
    let mut flags = format!(
        "{}|{}",
        env_override(client_env, "RUSTFLAGS").unwrap_or_default(),
        env_override(client_env, "CARGO_ENCODED_RUSTFLAGS").unwrap_or_default()
    );
    let profile_debug_var = if profile == "release" {
        "CARGO_PROFILE_RELEASE_DEBUG"
    } else {
        "CARGO_PROFILE_DEV_DEBUG"
    };
    if let Some(val) = env_override(client_env, profile_debug_var).filter(|v| !v.is_empty()) {
        flags.push('|');
        flags.push_str(profile_debug_var);
        flags.push('=');
        flags.push_str(&val);
    }
    let rustc_vv = active_rustc_vv_with_env(root, client_env);
    let target_triple = env_override(client_env, "CARGO_BUILD_TARGET").unwrap_or_default();
    let env_key = compute_seed_env_key(&rustc_vv, profile, &flags, &target_triple);
    let local_env = local_env_tag(&env_key, root);
    let key = compute_seed_key(&lock_bytes, &rustc_vv, profile, &flags, &target_triple);
    Ok(ResolvedSeed {
        seed_dir: seed_store_dir().join(&key),
        key,
        local_env,
        pkgs,
    })
}

pub fn compute_deps_hash(root: &Path) -> String {
    match fs::read(root.join("Cargo.lock")) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            let fp = immutable_lock_fingerprint(&text);
            blake3::hash(&fp).to_hex()[..16].to_string()
        }
        Err(_) => "nolock".to_string(),
    }
}

pub fn resolve_seed_keys_with_rustflags(
    root: &Path,
    profile: &str,
    rustflags: &str,
) -> (String, String) {
    let env_map = env_with_rustflags(rustflags);
    let client_env = Some(&env_map);
    let deps_hash = compute_deps_hash(root);
    let mut flags = format!(
        "{}|{}",
        env_override(client_env, "RUSTFLAGS").unwrap_or_default(),
        env_override(client_env, "CARGO_ENCODED_RUSTFLAGS").unwrap_or_default()
    );
    let debug_var = if profile == "release" {
        "CARGO_PROFILE_RELEASE_DEBUG"
    } else {
        "CARGO_PROFILE_DEV_DEBUG"
    };
    if let Some(val) = env_override(client_env, debug_var).filter(|v| !v.is_empty()) {
        flags.push('|');
        flags.push_str(debug_var);
        flags.push('=');
        flags.push_str(&val);
    }
    let rustc_vv = active_rustc_vv_with_env(root, client_env);
    let target = env_override(client_env, "CARGO_BUILD_TARGET").unwrap_or_default();
    let env_key = compute_seed_env_key(&rustc_vv, profile, &flags, &target);
    (env_key, deps_hash)
}

pub fn resolve_seed_location_with_env(
    root: &Path,
    profile: &str,
    client_env: Option<&BTreeMap<String, String>>,
) -> Result<(String, PathBuf, LockPackageSets), String> {
    let r = resolve_seed_full(root, profile, client_env)?;
    Ok((r.key, r.seed_dir, r.pkgs))
}

fn find_partial_seed_by_env(env_key: &str, profile: &str) -> Option<PathBuf> {
    let store = seed_store_dir();
    let entries = fs::read_dir(&store).ok()?;
    let mut best: Option<(u64, PathBuf)> = None;
    for entry in entries.flatten() {
        let dir = entry.path();
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') || !dir.is_dir() {
            continue;
        }
        if !dir.join(profile).is_dir() {
            continue;
        }
        let Ok(stored_env) = fs::read_to_string(dir.join(".carnage-seed.env")) else {
            continue;
        };
        if stored_env.trim() != env_key {
            continue;
        }
        let bytes = read_seed_meta(&dir).map_or(0, |(b, _)| b);
        if best.as_ref().is_none_or(|(prev, _)| bytes > *prev) {
            best = Some((bytes, dir));
        }
    }
    best.map(|(_, dir)| dir)
}

fn prune_stale_seeds_for_env(env_key: &str, keep_key: &str) {
    let store = seed_store_dir();
    let Ok(entries) = fs::read_dir(&store) else {
        return;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') || name_str == keep_key || !dir.is_dir() {
            continue;
        }
        let Ok(stored_env) = fs::read_to_string(dir.join(".carnage-seed.env")) else {
            continue;
        };
        if stored_env.trim() == env_key {
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

pub fn read_seed_meta(dir: &Path) -> Option<(u64, usize)> {
    let text = fs::read_to_string(dir.join(".carnage-seed.meta")).ok()?;
    let mut parts = text.split_whitespace();
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

pub fn measure_tree(root: &Path) -> (u64, usize) {
    let (mut bytes, mut files) = (0u64, 0usize);
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else { continue };
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                bytes = bytes.saturating_add(meta.len());
                files += 1;
            }
        }
    }
    (bytes, files)
}

/// Strip `incremental/`, locks, binaries, workspace crates, and path deps from `staging_target`.
/// Keeps ONLY immutable registry and pinned-git crates from `Cargo.lock`.
pub fn sanitize_seed_dir(
    staging_target: &Path,
    profile: &str,
    pkgs: &LockPackageSets,
) -> Result<(usize, usize, u64, usize), String> {
    let allow_norm = normalized_allowlist(pkgs);

    for entry in fs::read_dir(staging_target).map_err(|e| format!("read_dir: {e}"))? {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let path = entry.path();
        if name_str == profile {
            continue;
        }
        remove_entry(&path)?;
    }

    let prof_dir = staging_target.join(profile);
    if !prof_dir.is_dir() {
        return Err(format!("missing profile dir {}", prof_dir.display()));
    }

    let (kept, stripped) = sanitize_profile_dir(&prof_dir, &allow_norm)?;

    let (bytes, files) = measure_tree(staging_target);
    let _ = fs::write(
        staging_target.join(".carnage-seed.meta"),
        format!("{bytes} {files}\n"),
    );
    Ok((kept, stripped, bytes, files))
}

fn sanitize_profile_dir(
    prof_dir: &Path,
    allow_norm: &BTreeSet<String>,
) -> Result<(usize, usize), String> {
    let (mut kept, mut stripped) = (0usize, 0usize);
    for entry in fs::read_dir(prof_dir).map_err(|e| format!("read_dir profile: {e}"))? {
        let entry = entry.map_err(|e| format!("profile entry: {e}"))?;
        let name = entry.file_name();
        let path = entry.path();
        match name.to_string_lossy().as_ref() {
            "build" if path.is_dir() => {
                prune_dir(&path, allow_norm, true, &mut kept, &mut stripped)?;
            }
            ".fingerprint" | "deps" if path.is_dir() => {
                prune_dir(&path, allow_norm, false, &mut kept, &mut stripped)?;
            }
            _ => remove_entry(&path)?,
        }
    }
    Ok((kept, stripped))
}

fn remove_entry(path: &Path) -> Result<(), String> {
    if path.is_dir() {
        fs::remove_dir_all(path).map_err(|e| format!("remove {}: {e}", path.display()))
    } else {
        fs::remove_file(path).map_err(|e| format!("remove {}: {e}", path.display()))
    }
}

fn prune_dir(
    dir: &Path,
    allow_norm: &BTreeSet<String>,
    allow_exact_crate_name: bool,
    kept: &mut usize,
    stripped: &mut usize,
) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("entry: {e}"))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let ok = (allow_exact_crate_name
            && allow_norm.contains(&name_str.replace('-', "_").to_ascii_lowercase()))
            || artifact_matches_allowlist(&name_str, allow_norm);
        if ok {
            *kept += 1;
        } else {
            *stripped += 1;
            remove_entry(&entry.path())?;
        }
    }
    Ok(())
}

/// Populate the immutable registry-dep seed from an existing `source_target` if absent.
pub fn populate_seed_from_target(
    root: &Path,
    source_target: &Path,
    profile: &str,
) -> Result<SeedReport, String> {
    let repo = detect_repo_profile(root);
    let resolved = resolve_seed_full(root, profile, None)?;
    populate_seed_from_resolved(repo, resolved, source_target, profile)
}

fn populate_seed_from_resolved(
    repo: RepoProfile,
    resolved: ResolvedSeed,
    source_target: &Path,
    profile: &str,
) -> Result<SeedReport, String> {
    let ResolvedSeed {
        key,
        local_env,
        seed_dir,
        pkgs,
    } = resolved;
    let total_t0 = Instant::now();

    if seed_dir.is_dir() {
        let (bytes, files) = read_seed_meta(&seed_dir).unwrap_or_else(|| measure_tree(&seed_dir));
        return Ok(SeedReport {
            repo,
            seed_key: key,
            seed_dir,
            target_dir: source_target.to_path_buf(),
            method: CloneMethod::None,
            clone_ms: 0.0,
            sanitize_ms: 0.0,
            build_ms: 0.0,
            total_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            seed_hit: true,
            files_cloned: files,
            immutable_crates_kept: pkgs.immutable.len(),
            mutable_crates_stripped: pkgs.mutable.len(),
            ok: true,
            error: None,
            seed_bytes: bytes,
            cow_saved_bytes: 0,
        });
    }

    let store = seed_store_dir();
    fs::create_dir_all(&store).map_err(|e| format!("create seed store: {e}"))?;
    let staging = store.join(format!(".{key}.staging.{}", std::process::id()));
    if staging.exists() {
        let _ = fs::remove_dir_all(&staging);
    }

    let clone_t0 = Instant::now();
    let (method, _) = clone_tree(source_target, &staging)?;
    let clone_ms = clone_t0.elapsed().as_secs_f64() * 1000.0;

    let san_t0 = Instant::now();
    let (kept, stripped, bytes, files) = match sanitize_seed_dir(&staging, profile, &pkgs) {
        Ok(res) => res,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
    };
    let _ = fs::write(staging.join(".carnage-seed.env"), format!("{local_env}\n"));
    let sanitize_ms = san_t0.elapsed().as_secs_f64() * 1000.0;

    if seed_dir.exists() {
        let _ = fs::remove_dir_all(&staging);
    } else if let Err(e) = fs::rename(&staging, &seed_dir) {
        let _ = fs::remove_dir_all(&staging);
        if !seed_dir.exists() {
            return Err(format!("publish seed {}: {e}", seed_dir.display()));
        }
    }
    prune_stale_seeds_for_env(&local_env, &key);

    Ok(SeedReport {
        repo,
        seed_key: key,
        seed_dir,
        target_dir: source_target.to_path_buf(),
        method,
        clone_ms,
        sanitize_ms,
        build_ms: 0.0,
        total_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
        seed_hit: false,
        files_cloned: files,
        immutable_crates_kept: kept,
        mutable_crates_stripped: stripped,
        ok: true,
        error: None,
        seed_bytes: bytes,
        cow_saved_bytes: if method.is_cow() { bytes } else { 0 },
    })
}

/// Auto-populate the seed after a successful capture when the workspace meets the auto-seed threshold.
pub fn try_populate_seed_from_target(
    root: &Path,
    source_target: &Path,
    profile: &str,
) -> Option<SeedReport> {
    try_populate_seed_from_target_with_env(root, source_target, profile, None)
}

pub fn try_populate_seed_from_target_with_env(
    root: &Path,
    source_target: &Path,
    profile: &str,
    client_env: Option<&BTreeMap<String, String>>,
) -> Option<SeedReport> {
    let repo = detect_repo_profile(root);
    if !repo.has_cargo || !repo.has_cargo_lock {
        return None;
    }
    let resolved = resolve_seed_full(root, profile, client_env).ok()?;
    if resolved.pkgs.immutable.len() < MIN_AUTO_SEED_IMMUTABLE_CRATES || resolved.seed_dir.is_dir()
    {
        return None;
    }
    populate_seed_from_resolved(repo, resolved, source_target, profile).ok()
}

/// Auto-seed an empty `dst_target` from an existing Registry-Only CoW Seed.
pub fn try_seed_if_empty(root: &Path, dst_target: &Path, profile: &str) -> Option<SeedReport> {
    try_seed_if_empty_with_env(root, dst_target, profile, None)
}

pub fn try_seed_if_empty_with_env(
    root: &Path,
    dst_target: &Path,
    profile: &str,
    client_env: Option<&BTreeMap<String, String>>,
) -> Option<SeedReport> {
    if dst_target.exists() {
        return None;
    }
    let repo = detect_repo_profile(root);
    if !repo.has_cargo || !repo.has_cargo_lock {
        return None;
    }
    let (key, seed_dir, pkgs) = resolve_seed_location_with_env(root, profile, client_env).ok()?;
    if pkgs.immutable.len() < MIN_AUTO_SEED_IMMUTABLE_CRATES || !seed_dir.is_dir() {
        return None;
    }
    let t0 = Instant::now();
    let (method, files) = clone_tree(&seed_dir, dst_target).ok()?;
    let clone_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (bytes, _) = read_seed_meta(&seed_dir).unwrap_or_else(|| measure_tree(&seed_dir));
    Some(SeedReport {
        repo,
        seed_key: key,
        seed_dir,
        target_dir: dst_target.to_path_buf(),
        method,
        clone_ms,
        sanitize_ms: 0.0,
        build_ms: 0.0,
        total_ms: clone_ms,
        seed_hit: true,
        files_cloned: files,
        immutable_crates_kept: pkgs.immutable.len(),
        mutable_crates_stripped: pkgs.mutable.len(),
        ok: true,
        error: None,
        seed_bytes: bytes,
        cow_saved_bytes: if method.is_cow() { bytes } else { 0 },
    })
}

/// Main `carnage _seed` entrypoint.
pub fn run_seed(
    workspace_dir: &Path,
    into_target: Option<&Path>,
    profile: &str,
) -> Result<SeedReport, String> {
    let total_t0 = Instant::now();
    let root = fs::canonicalize(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf());
    let repo = detect_repo_profile(&root);
    let dst_target = into_target
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.join("target"));

    if repo.has_bazel && !repo.has_cargo {
        return Ok(SeedReport {
            repo,
            seed_key: "bazel".to_string(),
            seed_dir: root.join("bazel-out"),
            target_dir: dst_target,
            method: CloneMethod::BazelDiskCache,
            clone_ms: 0.0,
            sanitize_ms: 0.0,
            build_ms: 0.0,
            total_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            seed_hit: true,
            files_cloned: 0,
            immutable_crates_kept: 0,
            mutable_crates_stripped: 0,
            ok: true,
            error: None,
            seed_bytes: 0,
            cow_saved_bytes: 0,
        });
    }
    if !repo.has_cargo {
        return Err(format!("no Cargo.toml or MODULE.bazel in {}", root.display()));
    }
    if !repo.has_cargo_lock {
        return Err(format!("missing Cargo.lock in {}", root.display()));
    }

    let (key, seed_dir, pkgs) = resolve_seed_location(&root, profile)?;
    let (mut build_ms, mut sanitize_ms) = (0.0, 0.0);
    let (mut kept, mut stripped) = (pkgs.immutable.len(), pkgs.mutable.len());
    let seed_hit = seed_dir.is_dir();

    if !seed_hit {
        let existing_target = root.join("target");
        if existing_target.join(profile).is_dir() && existing_target != dst_target {
            let pop = populate_seed_from_target(&root, &existing_target, profile)?;
            sanitize_ms = pop.sanitize_ms;
            kept = pop.immutable_crates_kept;
            stripped = pop.mutable_crates_stripped;
        } else {
            let store = seed_store_dir();
            fs::create_dir_all(&store).map_err(|e| format!("create seed store: {e}"))?;
            let build_target = store.join(format!(".{key}.build.{}", std::process::id()));
            if build_target.exists() {
                let _ = fs::remove_dir_all(&build_target);
            }
            let b_t0 = Instant::now();
            let mut cmd = Command::new("cargo");
            cmd.arg("check");
            if profile == "release" {
                cmd.arg("--release");
            }
            if !fs::read_to_string(root.join("Cargo.toml"))
                .is_ok_and(|s| s.contains("[package]") && !s.contains("[workspace]"))
            {
                cmd.arg("--workspace");
            }
            let out = cmd
                .current_dir(&root)
                .env("CARGO_TARGET_DIR", &build_target)
                .env("RUSTC_WRAPPER", "")
                .env("CARGO_BUILD_RUSTC_WRAPPER", "")
                .output()
                .map_err(|e| format!("spawn cargo check for seed: {e}"))?;
            build_ms = b_t0.elapsed().as_secs_f64() * 1000.0;
            if !out.status.success() {
                let _ = fs::remove_dir_all(&build_target);
                return Err(format!(
                    "seed build failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            let san_t0 = Instant::now();
            let (k, s, _, _) = sanitize_seed_dir(&build_target, profile, &pkgs)?;
            sanitize_ms = san_t0.elapsed().as_secs_f64() * 1000.0;
            kept = k;
            stripped = s;
            if seed_dir.exists() {
                let _ = fs::remove_dir_all(&build_target);
            } else {
                fs::rename(&build_target, &seed_dir)
                    .map_err(|e| format!("publish seed {}: {e}", seed_dir.display()))?;
            }
        }
    }

    let clone_t0 = Instant::now();
    let (method, files) = clone_tree(&seed_dir, &dst_target)?;
    let clone_ms = clone_t0.elapsed().as_secs_f64() * 1000.0;
    let (bytes, _) = read_seed_meta(&seed_dir).unwrap_or_else(|| measure_tree(&seed_dir));

    Ok(SeedReport {
        repo,
        seed_key: key,
        seed_dir,
        target_dir: dst_target,
        method,
        clone_ms,
        sanitize_ms,
        build_ms,
        total_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
        seed_hit,
        files_cloned: files,
        immutable_crates_kept: kept,
        mutable_crates_stripped: stripped,
        ok: true,
        error: None,
        seed_bytes: bytes,
        cow_saved_bytes: if method.is_cow() { bytes } else { 0 },
    })
}

fn env_with_rustflags(rustflags: &str) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = env::vars().collect();
    if rustflags.trim().is_empty() {
        map.remove("RUSTFLAGS");
    } else {
        map.insert("RUSTFLAGS".to_string(), rustflags.to_string());
    }
    map
}

/// Restore an existing Registry-Only CoW Seed into `into_target` (or `<root>/target`).
/// Returns a clean miss (`seed_hit=false, ok=true`) when no cached seed exists for this key.
pub fn restore_seed(
    workspace_dir: &Path,
    into_target: Option<&Path>,
    profile: &str,
) -> Result<SeedReport, String> {
    restore_seed_with_env(workspace_dir, into_target, profile, None)
}

pub fn restore_seed_with_rustflags(
    workspace_dir: &Path,
    into_target: Option<&Path>,
    profile: &str,
    rustflags: &str,
) -> Result<SeedReport, String> {
    let env_map = env_with_rustflags(rustflags);
    restore_seed_with_env(workspace_dir, into_target, profile, Some(&env_map))
}

fn restore_seed_with_env(
    workspace_dir: &Path,
    into_target: Option<&Path>,
    profile: &str,
    client_env: Option<&BTreeMap<String, String>>,
) -> Result<SeedReport, String> {
    let total_t0 = Instant::now();
    let root = fs::canonicalize(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf());
    let repo = detect_repo_profile(&root);
    let dst_target = into_target
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.join("target"));

    if !repo.has_cargo {
        return Err(format!("no Cargo.toml in {}", root.display()));
    }
    if !repo.has_cargo_lock {
        return Err(format!("missing Cargo.lock in {}", root.display()));
    }

    let resolved = resolve_seed_full(&root, profile, client_env)?;
    let (key, local_env, pkgs) = (resolved.key, resolved.local_env, resolved.pkgs);
    let (seed_dir, is_partial) = if resolved.seed_dir.is_dir() {
        (resolved.seed_dir, false)
    } else if let Some(partial_dir) = find_partial_seed_by_env(&local_env, profile) {
        (partial_dir, true)
    } else {
        return Ok(SeedReport {
            repo,
            seed_key: key,
            seed_dir: resolved.seed_dir,
            target_dir: dst_target,
            method: CloneMethod::None,
            clone_ms: 0.0,
            sanitize_ms: 0.0,
            build_ms: 0.0,
            total_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            seed_hit: false,
            files_cloned: 0,
            immutable_crates_kept: pkgs.immutable.len(),
            mutable_crates_stripped: pkgs.mutable.len(),
            ok: true,
            error: None,
            seed_bytes: 0,
            cow_saved_bytes: 0,
        });
    };

    let (bytes, cached_files) = read_seed_meta(&seed_dir).unwrap_or_else(|| measure_tree(&seed_dir));
    let dst_profile = dst_target.join(profile);
    if dst_profile.exists() {
        return Ok(SeedReport {
            repo,
            seed_key: key,
            seed_dir,
            target_dir: dst_target,
            method: CloneMethod::None,
            clone_ms: 0.0,
            sanitize_ms: 0.0,
            build_ms: 0.0,
            total_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            seed_hit: true,
            files_cloned: cached_files,
            immutable_crates_kept: pkgs.immutable.len(),
            mutable_crates_stripped: pkgs.mutable.len(),
            ok: true,
            error: None,
            seed_bytes: bytes,
            cow_saved_bytes: 0,
        });
    }

    let clone_t0 = Instant::now();
    let (method, files) = if dst_target.exists() && seed_dir.join(profile).is_dir() {
        clone_tree(&seed_dir.join(profile), &dst_profile)?
    } else {
        clone_tree(&seed_dir, &dst_target)?
    };
    let clone_ms = clone_t0.elapsed().as_secs_f64() * 1000.0;

    // On a partial (prefix) restore, re-sanitize against CURRENT Cargo.lock so any newly
    // added workspace or local path crate colliding with a prior dependency is stripped.
    let mut sanitize_ms = 0.0;
    if is_partial && dst_profile.is_dir() {
        let san_t0 = Instant::now();
        let allow_norm = normalized_allowlist(&pkgs);
        if let Err(e) = sanitize_profile_dir(&dst_profile, &allow_norm) {
            let _ = fs::remove_dir_all(&dst_profile);
            return Err(e);
        }
        sanitize_ms = san_t0.elapsed().as_secs_f64() * 1000.0;
    }

    Ok(SeedReport {
        repo,
        seed_key: key,
        seed_dir,
        target_dir: dst_target,
        method,
        clone_ms,
        sanitize_ms,
        build_ms: 0.0,
        total_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
        seed_hit: true,
        files_cloned: files,
        immutable_crates_kept: pkgs.immutable.len(),
        mutable_crates_stripped: pkgs.mutable.len(),
        ok: true,
        error: None,
        seed_bytes: bytes,
        cow_saved_bytes: if method.is_cow() { bytes } else { 0 },
    })
}

/// Sanitize and save a Registry-Only CoW Seed from `from_target` (or `<root>/target`).
pub fn save_seed(
    workspace_dir: &Path,
    from_target: Option<&Path>,
    profile: &str,
) -> Result<SeedReport, String> {
    save_seed_with_env(workspace_dir, from_target, profile, None)
}

pub fn save_seed_with_rustflags(
    workspace_dir: &Path,
    from_target: Option<&Path>,
    profile: &str,
    rustflags: &str,
) -> Result<SeedReport, String> {
    let env_map = env_with_rustflags(rustflags);
    save_seed_with_env(workspace_dir, from_target, profile, Some(&env_map))
}

fn save_seed_with_env(
    workspace_dir: &Path,
    from_target: Option<&Path>,
    profile: &str,
    client_env: Option<&BTreeMap<String, String>>,
) -> Result<SeedReport, String> {
    let root = fs::canonicalize(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf());
    let repo = detect_repo_profile(&root);
    if !repo.has_cargo {
        return Err(format!("no Cargo.toml in {}", root.display()));
    }
    if !repo.has_cargo_lock {
        return Err(format!("missing Cargo.lock in {}", root.display()));
    }
    let source_target = from_target
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.join("target"));
    let resolved = resolve_seed_full(&root, profile, client_env)?;
    populate_seed_from_resolved(repo, resolved, &source_target, profile)
}

/// Format a compact Google SRE Golden 4 Metrics card for `carnage seed`.
pub fn format_seed_card(r: &SeedReport) -> String {
    let mb = r.seed_bytes as f64 / (1024.0 * 1024.0);
    let saved_mb = r.cow_saved_bytes as f64 / (1024.0 * 1024.0);
    let mq = if r.repo.has_git_mq { "+git-mq" } else { "" };
    format!(
        "carnage seed [{}{}] key={} method={}\n  \
         Latency:    clone={:.2} ms  build={:.1} ms  sanitize={:.2} ms  total={:.2} ms\n  \
         Traffic:    hit={}  files={}  immutable_kept={}  mutable_stripped={}\n  \
         Errors:     ok={}{}\n  \
         Saturation: seed={:.1} MiB  cow_saved={:.1} MiB",
        r.repo.label(),
        mq,
        r.seed_key,
        r.method.as_str(),
        r.clone_ms,
        r.build_ms,
        r.sanitize_ms,
        r.total_ms,
        r.seed_hit,
        r.files_cloned,
        r.immutable_crates_kept,
        r.mutable_crates_stripped,
        r.ok,
        r.error
            .as_deref()
            .map(|e| format!("  err={e}"))
            .unwrap_or_default(),
        mb,
        saved_mb,
    )
}
