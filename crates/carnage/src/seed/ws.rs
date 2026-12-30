//! Fail-closed Workspace CoW Seed (`ws-seed`) with BLAKE3-verified mtime restoration.
//!
//! Complements the immutable Registry-Only `dep-seed`:
//! - Saved on `push` builds (`main`) into `<cache>/ws-seed/<env_key>-<deps_hash>/`.
//! - Stores library artifacts (`deps/lib<crate>-*` and `.fingerprint/<crate>-*/` with `lib-*`)
//!   plus `ws-manifest.json` recording `(blake3, size, mtime_sec, mtime_nsec)` for every
//!   workspace input file from rustc `.d` dep-info, `src/` listings, and `# env-dep:` variables.
//! - On restore (read-only on PRs), verifies every member with BLAKE3, propagates dirtiness
//!   to downstream dependents, and restores artifacts + exact nanosecond mtimes ONLY for
//!   100%-unchanged members. Any mismatch, added/deleted file, env change, build script, or
//!   corrupt manifest fails closed to `dep-seed`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::build_inputs::parse_dep_info;
use crate::workspace::cache_base_dir;

const MANIFEST_VERSION: u32 = 1;
const MANIFEST_FILE: &str = "ws-manifest.json";

const GLOBAL_WATCH_PATHS: &[&str] = &[
    "Cargo.lock",
    "Cargo.toml",
    ".cargo/config.toml",
    ".cargo/config",
    "rust-toolchain",
    "rust-toolchain.toml",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtimeRecord {
    pub sec: u64,
    pub nsec: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDigest {
    pub rel_path: String,
    pub blake3: String,
    pub size: u64,
    pub mtime: MtimeRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberSeedEntry {
    pub pkg_name: String,
    pub lib_name: String,
    pub manifest_dir: String,
    pub member_deps: Vec<String>,
    pub files: Vec<FileDigest>,
    pub src_listing: Vec<String>,
    pub env_deps: BTreeMap<String, Option<String>>,
    pub artifacts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsSeedManifest {
    pub version: u32,
    pub workspace_root: String,
    pub profile: String,
    pub env_key: String,
    pub deps_hash: String,
    pub global_files: BTreeMap<String, Option<String>>,
    pub members: BTreeMap<String, MemberSeedEntry>,
    pub artifact_mtimes: BTreeMap<String, MtimeRecord>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WsSeedSaveReport {
    pub seed_dir: PathBuf,
    pub saved_members: Vec<String>,
    pub skipped_members: Vec<String>,
    pub files_saved: usize,
    pub seed_bytes: u64,
    pub total_ms: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WsSeedRestoreReport {
    pub hit: bool,
    pub restored_members: Vec<String>,
    pub dirty_members: Vec<String>,
    pub skipped_reason: Option<String>,
    pub files_restored: usize,
    pub mtimes_restored: usize,
    pub total_ms: f64,
}

pub fn ws_seed_store_dir() -> PathBuf {
    cache_base_dir().join("ws-seed")
}

pub fn ws_seed_dir_for(env_key: &str, deps_hash: &str) -> PathBuf {
    ws_seed_store_dir().join(format!("{env_key}-{deps_hash}"))
}

#[derive(Debug, Deserialize)]
struct CargoMeta {
    packages: Vec<CargoMetaPkg>,
    workspace_members: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CargoMetaPkg {
    id: String,
    name: String,
    manifest_path: String,
    targets: Vec<CargoMetaTarget>,
    dependencies: Vec<CargoMetaDep>,
}

#[derive(Debug, Deserialize)]
struct CargoMetaTarget {
    name: String,
    kind: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CargoMetaDep {
    name: String,
}

#[derive(Debug)]
struct MemberInfo {
    pkg_name: String,
    lib_name: String,
    manifest_dir_rel: String,
    member_deps: Vec<String>,
    has_build_script: bool,
}

fn load_workspace_members(root: &Path) -> Result<Vec<MemberInfo>, String> {
    let out = Command::new("cargo")
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("spawn cargo metadata: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let meta: CargoMeta =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("parse cargo metadata: {e}"))?;
    let ws_ids: BTreeSet<&str> = meta.workspace_members.iter().map(String::as_str).collect();
    let ws_names: BTreeSet<&str> = meta
        .packages
        .iter()
        .filter(|p| ws_ids.contains(p.id.as_str()))
        .map(|p| p.name.as_str())
        .collect();

    let mut members = Vec::new();
    for pkg in &meta.packages {
        if !ws_ids.contains(pkg.id.as_str()) {
            continue;
        }
        let Some(lib_target) = pkg
            .targets
            .iter()
            .find(|t| t.kind.iter().any(|k| k == "lib" || k == "rlib" || k == "proc-macro"))
        else {
            continue;
        };
        let manifest_path = Path::new(&pkg.manifest_path);
        let manifest_dir = manifest_path.parent().unwrap_or(root);
        let canonical_dir = fs::canonicalize(manifest_dir).unwrap_or_else(|_| manifest_dir.to_path_buf());
        let Ok(rel) = canonical_dir.strip_prefix(root) else {
            continue;
        };
        let has_build_script = pkg
            .targets
            .iter()
            .any(|t| t.kind.iter().any(|k| k == "custom-build"));
        let mut member_deps: Vec<String> = pkg
            .dependencies
            .iter()
            .filter(|d| d.name != pkg.name && ws_names.contains(d.name.as_str()))
            .map(|d| d.name.clone())
            .collect();
        member_deps.sort();
        member_deps.dedup();
        members.push(MemberInfo {
            pkg_name: pkg.name.clone(),
            lib_name: lib_target.name.replace('-', "_"),
            manifest_dir_rel: rel.to_string_lossy().replace('\\', "/"),
            member_deps,
            has_build_script,
        });
    }
    members.sort_by(|a, b| a.pkg_name.cmp(&b.pkg_name));
    Ok(members)
}

fn read_file_mtime(meta: &fs::Metadata, path: &Path) -> Result<MtimeRecord, String> {
    let modified = meta
        .modified()
        .map_err(|e| format!("mtime {}: {e}", path.display()))?;
    Ok(match modified.duration_since(UNIX_EPOCH) {
        Ok(d) => MtimeRecord {
            sec: d.as_secs(),
            nsec: d.subsec_nanos(),
        },
        Err(_) => MtimeRecord { sec: 0, nsec: 0 },
    })
}

fn hash_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(blake3::hash(&bytes).to_hex().to_string())
}

fn digest_file(root: &Path, rel_path: &str) -> Result<FileDigest, String> {
    let full = root.join(rel_path);
    let meta = fs::metadata(&full).map_err(|e| format!("stat {}: {e}", full.display()))?;
    let mtime = read_file_mtime(&meta, &full)?;
    let blake3 = hash_file(&full)?;
    Ok(FileDigest {
        rel_path: rel_path.to_string(),
        blake3,
        size: meta.len(),
        mtime,
    })
}

fn capture_global_files(root: &Path) -> Result<BTreeMap<String, Option<String>>, String> {
    let mut map = BTreeMap::new();
    for rel in GLOBAL_WATCH_PATHS {
        let full = root.join(rel);
        if full.is_file() {
            map.insert((*rel).to_string(), Some(hash_file(&full)?));
        } else {
            map.insert((*rel).to_string(), None);
        }
    }
    Ok(map)
}

fn walk_dir_rel(root: &Path, dir: &Path) -> Vec<String> {
    if !dir.is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file()
                && let Ok(rel) = p.strip_prefix(root)
            {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    out.sort();
    out
}

fn is_cargo_synthetic_env_var(key: &str) -> bool {
    key.starts_with("CARGO_PKG_")
        || matches!(
            key,
            "CARGO_MANIFEST_DIR"
                | "CARGO_MANIFEST_PATH"
                | "CARGO_CRATE_NAME"
                | "CARGO_BIN_NAME"
                | "CARGO_PRIMARY_PACKAGE"
                | "CARGO_TARGET_TMPDIR"
                | "CLIPPY_ARGS"
        )
}

fn is_toolchain_or_registry_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.contains("/.cargo/")
        || s.contains("/.rustup/")
        || s.contains("/rustc/")
        || s.starts_with("/usr/")
        || s.starts_with("/Library/")
        || s.starts_with("/System/")
}

fn is_lib_artifact_name(name: &str, lib_name: &str) -> bool {
    let lib_prefix = format!("lib{lib_name}-");
    let plain_prefix = format!("{lib_name}-");
    let (has_lib, rest) = if let Some(r) = name.strip_prefix(&lib_prefix) {
        (true, r)
    } else if let Some(r) = name.strip_prefix(&plain_prefix) {
        (false, r)
    } else {
        return false;
    };
    let Some((hash_part, ext)) = rest.split_once('.') else {
        return false;
    };
    if hash_part.len() < 8 || !hash_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    if has_lib {
        matches!(ext, "rlib" | "rmeta" | "d" | "so" | "dylib" | "dll" | "dll.lib")
    } else {
        ext == "d"
    }
}

fn is_member_lib_fingerprint_dir(dir_name: &str, dir_path: &Path, pkg_name: &str, lib_name: &str) -> bool {
    let Some((raw_prefix, hash_part)) = dir_name.rsplit_once('-') else {
        return false;
    };
    if hash_part.len() < 8 || !hash_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let norm = raw_prefix.replace('-', "_").to_ascii_lowercase();
    let pkg_norm = pkg_name.replace('-', "_").to_ascii_lowercase();
    let lib_norm = lib_name.to_ascii_lowercase();
    if norm != pkg_norm && norm != lib_norm {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir_path) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("lib-") && !n.ends_with(".json"))
    })
}

fn fingerprint_dir_has_lib(fp_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(fp_dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("lib-") && !n.ends_with(".json"))
    })
}

fn push_prefixed_entry(out: &mut Vec<String>, prefix: &str, name: &std::ffi::OsStr) {
    let fname = name.to_string_lossy();
    let mut full = String::with_capacity(prefix.len() + fname.len());
    full.push_str(prefix);
    full.push_str(&fname);
    out.push(full);
}

fn collect_unit_artifacts(
    pkg_dir_name: &str,
    hash_name: &str,
    fp_path: &Path,
    out_path: &Path,
    lib_name: &str,
    artifacts: &mut Vec<String>,
    dep_files: &mut Vec<PathBuf>,
) -> bool {
    let mut unit_has_dep = false;
    let start_len = artifacts.len();
    let out_prefix = format!("build/{pkg_dir_name}/{hash_name}/out/");
    if let Ok(out_entries) = fs::read_dir(out_path) {
        for item in out_entries.flatten() {
            if !item.path().is_file() {
                continue;
            }
            let name = item.file_name();
            let fname = name.to_string_lossy();
            if is_lib_artifact_name(&fname, lib_name) {
                push_prefixed_entry(artifacts, &out_prefix, &name);
                if fname.ends_with(".d") {
                    dep_files.push(item.path());
                    unit_has_dep = true;
                }
            }
        }
    }
    if !unit_has_dep {
        artifacts.truncate(start_len);
        return false;
    }
    let fp_prefix = format!("build/{pkg_dir_name}/{hash_name}/fingerprint/");
    if let Ok(fp_entries) = fs::read_dir(fp_path) {
        for item in fp_entries.flatten() {
            if item.path().is_file() {
                push_prefixed_entry(artifacts, &fp_prefix, &item.file_name());
            }
        }
    }
    true
}

fn collect_new_layout_member_artifacts(
    prof_dir: &Path,
    member: &MemberInfo,
    artifacts: &mut Vec<String>,
    dep_files: &mut Vec<PathBuf>,
) -> usize {
    let build_dir = prof_dir.join("build");
    let pkg_dir = if build_dir.join(&member.pkg_name).is_dir() {
        build_dir.join(&member.pkg_name)
    } else if build_dir.join(&member.lib_name).is_dir() {
        build_dir.join(&member.lib_name)
    } else {
        return 0;
    };
    let pkg_dir_name = pkg_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| member.pkg_name.clone());

    let mut units = 0usize;
    let Ok(entries) = fs::read_dir(&pkg_dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let unit_path = entry.path();
        if !unit_path.is_dir() {
            continue;
        }
        let fp_path = unit_path.join("fingerprint");
        let out_path = unit_path.join("out");
        if !fp_path.is_dir() || !out_path.is_dir() || !fingerprint_dir_has_lib(&fp_path) {
            continue;
        }
        let hash_name = entry.file_name().to_string_lossy().into_owned();
        if collect_unit_artifacts(
            &pkg_dir_name,
            &hash_name,
            &fp_path,
            &out_path,
            &member.lib_name,
            artifacts,
            dep_files,
        ) {
            units += 1;
        }
    }
    units
}

fn collect_legacy_fp_files(dir_path: &Path, dir_name: &str, artifacts: &mut Vec<String>) {
    let prefix = format!(".fingerprint/{dir_name}/");
    if let Ok(sub) = fs::read_dir(dir_path) {
        for item in sub.flatten() {
            if item.path().is_file() {
                push_prefixed_entry(artifacts, &prefix, &item.file_name());
            }
        }
    }
}

fn collect_legacy_layout_member_artifacts(
    prof_dir: &Path,
    member: &MemberInfo,
    artifacts: &mut Vec<String>,
    dep_files: &mut Vec<PathBuf>,
) -> usize {
    let deps_dir = prof_dir.join("deps");
    let fp_dir = prof_dir.join(".fingerprint");
    if !deps_dir.is_dir() || !fp_dir.is_dir() {
        return 0;
    }
    if let Ok(entries) = fs::read_dir(&deps_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if is_lib_artifact_name(&name_str, &member.lib_name) {
                push_prefixed_entry(artifacts, "deps/", &name);
                if name_str.ends_with(".d") {
                    dep_files.push(entry.path());
                }
            }
        }
    }
    let mut fp_count = 0usize;
    if let Ok(entries) = fs::read_dir(&fp_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let dir_name = entry.file_name().to_string_lossy().into_owned();
            if !is_member_lib_fingerprint_dir(&dir_name, &path, &member.pkg_name, &member.lib_name) {
                continue;
            }
            fp_count += 1;
            collect_legacy_fp_files(&path, &dir_name, artifacts);
        }
    }
    fp_count
}

struct CollectedMemberArtifacts {
    artifacts: Vec<String>,
    tracked_files: BTreeSet<String>,
    env_deps: BTreeMap<String, Option<String>>,
}

fn collect_member_artifacts_and_deps(
    root: &Path,
    prof_dir: &Path,
    member: &MemberInfo,
) -> Option<CollectedMemberArtifacts> {
    let mut artifacts = Vec::new();
    let mut dep_files = Vec::new();
    let units = collect_new_layout_member_artifacts(prof_dir, member, &mut artifacts, &mut dep_files)
        + collect_legacy_layout_member_artifacts(prof_dir, member, &mut artifacts, &mut dep_files);
    if units == 0 || dep_files.is_empty() {
        return None;
    }

    let mut tracked_files = BTreeSet::new();
    let mut env_deps = BTreeMap::new();
    let cargo_toml_rel = if member.manifest_dir_rel.is_empty() {
        "Cargo.toml".to_string()
    } else {
        format!("{}/Cargo.toml", member.manifest_dir_rel)
    };
    tracked_files.insert(cargo_toml_rel);

    for d_path in &dep_files {
        let Ok(text) = fs::read_to_string(d_path) else {
            return None;
        };
        let Ok(parsed) = parse_dep_info(&text) else {
            return None;
        };
        for raw_p in parsed.files {
            let abs = if raw_p.is_absolute() {
                raw_p
            } else {
                root.join(&raw_p)
            };
            let canon = fs::canonicalize(&abs).unwrap_or(abs);
            if let Ok(rel) = canon.strip_prefix(root) {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if !rel_str.starts_with("target/") {
                    tracked_files.insert(rel_str);
                }
            } else if !is_toolchain_or_registry_path(&canon) {
                // External untracked dependency outside workspace: fail closed for this member.
                return None;
            }
        }
        for (k, v) in parsed.env_deps {
            if is_cargo_synthetic_env_var(&k) {
                continue;
            }
            if let Some(prev) = env_deps.get(&k)
                && prev != &v
            {
                return None;
            }
            env_deps.insert(k, v);
        }
    }

    artifacts.sort();
    artifacts.dedup();
    Some(CollectedMemberArtifacts {
        artifacts,
        tracked_files,
        env_deps,
    })
}

fn copy_file_recording_mtime(
    src_prof: &Path,
    dst_prof: &Path,
    rel_artifact: &str,
    mtimes: &mut BTreeMap<String, MtimeRecord>,
) -> Result<u64, String> {
    let src = src_prof.join(rel_artifact);
    let dst = dst_prof.join(rel_artifact);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    let meta = fs::metadata(&src).map_err(|e| format!("stat {}: {e}", src.display()))?;
    fs::copy(&src, &dst).map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
    if let Ok(rec) = read_file_mtime(&meta, &src) {
        set_file_mtime(&dst, &rec)?;
        mtimes.insert(rel_artifact.to_string(), rec);
    }
    Ok(meta.len())
}

fn set_file_mtime(path: &Path, r: &MtimeRecord) -> Result<(), String> {
    let file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .or_else(|_| fs::OpenOptions::new().read(true).open(path))
        .map_err(|e| format!("open {} for mtime: {e}", path.display()))?;
    file.set_modified(UNIX_EPOCH + Duration::new(r.sec, r.nsec))
        .map_err(|e| format!("set_modified {}: {e}", path.display()))
}

fn prune_stale_ws_seeds(env_key: &str, keep_name: &str) {
    let store = ws_seed_store_dir();
    let Ok(entries) = fs::read_dir(&store) else {
        return;
    };
    let prefix = format!("{env_key}-");
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name == keep_name {
            continue;
        }
        if name.starts_with(&prefix) && entry.path().is_dir() {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// Save library artifacts + BLAKE3/mtime manifest for all cacheable workspace members.
pub fn save_ws_seed(
    workspace_dir: &Path,
    from_target: Option<&Path>,
    profile: &str,
    env_key: &str,
    deps_hash: &str,
) -> Result<WsSeedSaveReport, String> {
    let t0 = Instant::now();
    let root = fs::canonicalize(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf());
    let source_target = from_target
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.join("target"));
    let src_prof = source_target.join(profile);
    if !src_prof.is_dir() {
        return Err(format!("missing target profile dir {}", src_prof.display()));
    }

    let members_info = load_workspace_members(&root)?;
    let global_files = capture_global_files(&root)?;

    let store = ws_seed_store_dir();
    fs::create_dir_all(&store).map_err(|e| format!("create ws-seed store: {e}"))?;
    let key_name = format!("{env_key}-{deps_hash}");
    let final_dir = store.join(&key_name);
    let staging = store.join(format!(".{key_name}.staging.{}", std::process::id()));
    if staging.exists() {
        let _ = fs::remove_dir_all(&staging);
    }
    let dst_prof = staging.join(profile);
    fs::create_dir_all(&dst_prof).map_err(|e| format!("create ws-seed staging: {e}"))?;

    let mut members_map = BTreeMap::new();
    let mut artifact_mtimes = BTreeMap::new();
    let mut saved_members = Vec::new();
    let mut skipped_members = Vec::new();
    let mut files_saved = 0usize;
    let mut seed_bytes = 0u64;

    for info in &members_info {
        if info.has_build_script {
            skipped_members.push(info.pkg_name.clone());
            continue;
        }
        let Some(CollectedMemberArtifacts {
            artifacts,
            tracked_files,
            env_deps,
        }) = collect_member_artifacts_and_deps(&root, &src_prof, info)
        else {
            skipped_members.push(info.pkg_name.clone());
            continue;
        };

        let mut digests = Vec::with_capacity(tracked_files.len());
        let mut digest_ok = true;
        for rel in &tracked_files {
            match digest_file(&root, rel) {
                Ok(d) => digests.push(d),
                Err(_) => {
                    digest_ok = false;
                    break;
                }
            }
        }
        if !digest_ok {
            skipped_members.push(info.pkg_name.clone());
            continue;
        }

        for rel_art in &artifacts {
            let sz = copy_file_recording_mtime(&src_prof, &dst_prof, rel_art, &mut artifact_mtimes)?;
            seed_bytes = seed_bytes.saturating_add(sz);
            files_saved += 1;
        }

        let src_dir = if info.manifest_dir_rel.is_empty() {
            root.join("src")
        } else {
            root.join(&info.manifest_dir_rel).join("src")
        };
        let src_listing = walk_dir_rel(&root, &src_dir);
        saved_members.push(info.pkg_name.clone());
        members_map.insert(
            info.pkg_name.clone(),
            MemberSeedEntry {
                pkg_name: info.pkg_name.clone(),
                lib_name: info.lib_name.clone(),
                manifest_dir: info.manifest_dir_rel.clone(),
                member_deps: info.member_deps.clone(),
                files: digests,
                src_listing,
                env_deps,
                artifacts,
            },
        );
    }

    let manifest = WsSeedManifest {
        version: MANIFEST_VERSION,
        workspace_root: root.to_string_lossy().into_owned(),
        profile: profile.to_string(),
        env_key: env_key.to_string(),
        deps_hash: deps_hash.to_string(),
        global_files,
        members: members_map,
        artifact_mtimes,
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| format!("serialize ws-manifest: {e}"))?;
    fs::write(staging.join(MANIFEST_FILE), &manifest_bytes)
        .map_err(|e| format!("write ws-manifest: {e}"))?;
    seed_bytes = seed_bytes.saturating_add(manifest_bytes.len() as u64);

    if final_dir.exists() {
        let _ = fs::remove_dir_all(&final_dir);
    }
    fs::rename(&staging, &final_dir).map_err(|e| {
        let _ = fs::remove_dir_all(&staging);
        format!("publish ws-seed {}: {e}", final_dir.display())
    })?;
    prune_stale_ws_seeds(env_key, &key_name);

    Ok(WsSeedSaveReport {
        seed_dir: final_dir,
        saved_members,
        skipped_members,
        files_saved,
        seed_bytes,
        total_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

fn verify_member_clean(root: &Path, entry: &MemberSeedEntry) -> bool {
    for (k, expected) in &entry.env_deps {
        if env::var(k).ok().as_ref() != expected.as_ref() {
            return false;
        }
    }
    let src_dir = if entry.manifest_dir.is_empty() {
        root.join("src")
    } else {
        root.join(&entry.manifest_dir).join("src")
    };
    if walk_dir_rel(root, &src_dir) != entry.src_listing {
        return false;
    }
    for fd in &entry.files {
        let full = root.join(&fd.rel_path);
        let Ok(meta) = fs::metadata(&full) else {
            return false;
        };
        if meta.len() != fd.size {
            return false;
        }
        let Ok(actual_hash) = hash_file(&full) else {
            return false;
        };
        if actual_hash != fd.blake3 {
            return false;
        }
    }
    true
}

fn propagate_dirtiness(
    members: &BTreeMap<String, MemberSeedEntry>,
    dirty: &mut BTreeSet<String>,
) {
    loop {
        let mut added = false;
        for (name, entry) in members {
            if dirty.contains(name) {
                continue;
            }
            if entry
                .member_deps
                .iter()
                .any(|dep| dirty.contains(dep) || !members.contains_key(dep))
            {
                dirty.insert(name.clone());
                added = true;
            }
        }
        if !added {
            break;
        }
    }
}

fn skip_restore(t0: Instant, reason: impl Into<String>) -> WsSeedRestoreReport {
    WsSeedRestoreReport {
        hit: false,
        skipped_reason: Some(reason.into()),
        total_ms: t0.elapsed().as_secs_f64() * 1000.0,
        ..WsSeedRestoreReport::default()
    }
}

/// Overlay verified unchanged workspace members from `ws-seed` into `into_target` (after `dep-seed`).
/// Fails closed (returns `hit=false`, modifies nothing) on any manifest/root/global mismatch.
pub fn restore_ws_seed(
    workspace_dir: &Path,
    into_target: Option<&Path>,
    profile: &str,
    env_key: &str,
    deps_hash: &str,
) -> WsSeedRestoreReport {
    let t0 = Instant::now();
    let root = fs::canonicalize(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf());
    let seed_dir = ws_seed_dir_for(env_key, deps_hash);
    let manifest_path = seed_dir.join(MANIFEST_FILE);
    if !manifest_path.is_file() {
        return skip_restore(t0, "ws-seed miss");
    }
    let Ok(raw) = fs::read(&manifest_path) else {
        return skip_restore(t0, "unreadable ws-manifest");
    };
    let Ok(manifest) = serde_json::from_slice::<WsSeedManifest>(&raw) else {
        return skip_restore(t0, "corrupt ws-manifest");
    };
    if manifest.version != MANIFEST_VERSION
        || manifest.profile != profile
        || manifest.env_key != env_key
        || manifest.deps_hash != deps_hash
    {
        return skip_restore(t0, "ws-seed key mismatch");
    }
    if manifest.workspace_root != root.to_string_lossy() {
        return skip_restore(t0, "workspace root path changed");
    }
    let Ok(cur_globals) = capture_global_files(&root) else {
        return skip_restore(t0, "failed hashing global build inputs");
    };
    if cur_globals != manifest.global_files {
        return skip_restore(t0, "global manifest/lockfile/config changed");
    }

    let mut dirty = BTreeSet::new();
    for (name, entry) in &manifest.members {
        if !verify_member_clean(&root, entry) {
            dirty.insert(name.clone());
        }
    }
    propagate_dirtiness(&manifest.members, &mut dirty);

    let dst_target = into_target
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.join("target"));
    let src_prof = seed_dir.join(profile);
    let dst_prof = dst_target.join(profile);
    if !src_prof.is_dir() || !dst_prof.is_dir() {
        return skip_restore(t0, "missing profile directory");
    }

    let mut restored_members = Vec::new();
    let mut files_restored = 0usize;
    let mut mtimes_restored = 0usize;

    for (name, entry) in &manifest.members {
        if dirty.contains(name) {
            continue;
        }
        if !entry.artifacts.iter().all(|a| src_prof.join(a).is_file()) {
            dirty.insert(name.clone());
            continue;
        }
        let mut member_ok = true;
        for rel_art in &entry.artifacts {
            let src = src_prof.join(rel_art);
            let dst = dst_prof.join(rel_art);
            if let Some(parent) = dst.parent()
                && fs::create_dir_all(parent).is_err()
            {
                member_ok = false;
                break;
            }
            if fs::copy(&src, &dst).is_err() {
                member_ok = false;
                break;
            }
            if let Some(mt) = manifest.artifact_mtimes.get(rel_art)
                && set_file_mtime(&dst, mt).is_err()
            {
                member_ok = false;
                break;
            }
            files_restored += 1;
        }
        if !member_ok {
            dirty.insert(name.clone());
            continue;
        }
        for fd in &entry.files {
            if set_file_mtime(&root.join(&fd.rel_path), &fd.mtime).is_ok() {
                mtimes_restored += 1;
            }
        }
        restored_members.push(name.clone());
    }

    let dirty_members: Vec<String> = dirty.into_iter().collect();
    WsSeedRestoreReport {
        hit: !restored_members.is_empty(),
        restored_members,
        dirty_members,
        skipped_reason: None,
        files_restored,
        mtimes_restored,
        total_ms: t0.elapsed().as_secs_f64() * 1000.0,
    }
}
