//! IO helpers for workspace build-input snapshots and compiler-truth `.d` dep-info ingestion.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::build_inputs::{
    BuildInputSnapshot, EmittedDepInfo, ParsedDepInfo, dep_info_path_from_rustc_args,
    filter_build_env, parse_dep_info, tracked_file_paths, tracked_target_dirs,
};
use crate::workspace::{
    CapturedRustc, CrateInfo, find_all_captured_rustc_for_pkg, read_file_stamp,
};

pub fn read_file_blake3(p: &Path) -> Option<[u8; 32]> {
    let bytes = fs::read(p).ok()?;
    Some(*blake3::hash(&bytes).as_bytes())
}

/// Snapshot BLAKE3 content hashes of all existing Cargo config files (`.cargo/config.toml` and
/// `.cargo/config`) in the workspace, crate manifests, ancestor directories, and `CARGO_HOME`.
pub fn snapshot_cargo_configs(
    root: &Path,
    crates: &BTreeMap<String, CrateInfo>,
) -> BTreeMap<PathBuf, [u8; 32]> {
    let mut candidates = Vec::new();
    let mut cur = Some(root);
    while let Some(dir) = cur {
        candidates.push(dir.join(".cargo/config.toml"));
        candidates.push(dir.join(".cargo/config"));
        cur = dir.parent();
    }
    for cinfo in crates.values() {
        if cinfo.manifest_dir != root {
            candidates.push(cinfo.manifest_dir.join(".cargo/config.toml"));
            candidates.push(cinfo.manifest_dir.join(".cargo/config"));
        }
    }
    if let Some(home) = std::env::var_os("CARGO_HOME")
        && !home.is_empty()
    {
        let h = PathBuf::from(home);
        candidates.push(h.join("config.toml"));
        candidates.push(h.join("config"));
    }
    candidates.sort();
    candidates.dedup();
    let mut out = BTreeMap::new();
    for path in candidates {
        if let Ok(bytes) = fs::read(&path) {
            out.insert(path, *blake3::hash(&bytes).as_bytes());
        }
    }
    out
}

pub(crate) fn read_sorted_dir_entries(dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(name) = entry.file_name().into_string() {
                names.push(name);
            }
        }
        names.sort();
    }
    names
}

pub fn collect_build_inputs(root: &Path, manifest_dirs: &[PathBuf]) -> BuildInputSnapshot {
    let cargo_home = std::env::var_os("CARGO_HOME").map(PathBuf::from);
    let mut files = BTreeMap::new();
    for path in tracked_file_paths(root, manifest_dirs, cargo_home.as_deref()) {
        let stamp = read_file_stamp(&path);
        files.insert(path, stamp);
    }

    let mut target_dirs = BTreeMap::new();
    for dir in tracked_target_dirs(manifest_dirs) {
        let entries = read_sorted_dir_entries(&dir);
        target_dirs.insert(dir, entries);
    }

    BuildInputSnapshot {
        files,
        dep_file_hashes: BTreeMap::new(),
        target_dirs,
        watched_dirs: BTreeMap::new(),
        watched_env: BTreeMap::new(),
        env: filter_build_env(std::env::vars()),
        dep_info_error: None,
    }
}

/// Union a single parsed `.d` dep-info record into `build_inputs`.
/// Returns `true` when any tracked file stamp, content hash, or watched env var was added or changed.
pub fn merge_parsed_dep_info(
    crates: &BTreeMap<String, CrateInfo>,
    file_to_crate: &BTreeMap<PathBuf, String>,
    cwd: &Path,
    parsed: &ParsedDepInfo,
    build_inputs: &mut BuildInputSnapshot,
    env_lookup: Option<&BTreeMap<String, String>>,
) -> bool {
    let mut changed = false;
    for raw_path in &parsed.files {
        let resolved = if raw_path.is_absolute() {
            raw_path.clone()
        } else {
            cwd.join(raw_path)
        };
        let canon = fs::canonicalize(&resolved).unwrap_or(resolved);
        let is_normal_tracked_rs = canon.extension().and_then(|s| s.to_str()) == Some("rs")
            && file_to_crate.get(&canon).is_some_and(|cname| {
                crates
                    .get(cname)
                    .is_none_or(|c| !c.shared_target_files.contains(&canon))
            });
        if !is_normal_tracked_rs {
            let stamp = read_file_stamp(&canon);
            let hash = read_file_blake3(&canon);
            if build_inputs.files.get(&canon) != Some(&stamp) {
                build_inputs.files.insert(canon.clone(), stamp);
                changed = true;
            }
            if build_inputs.dep_file_hashes.get(&canon) != Some(&hash) {
                build_inputs.dep_file_hashes.insert(canon, hash);
                changed = true;
            }
        }
    }
    for var in parsed.env_deps.keys() {
        let val = match env_lookup {
            Some(map) => map.get(var).cloned(),
            None => std::env::var(var).ok(),
        };
        if build_inputs.watched_env.get(var) != Some(&val) {
            build_inputs.watched_env.insert(var.clone(), val);
            changed = true;
        }
    }
    changed
}

/// Union freshly emitted direct-`rustc` or `carnage-driver` dep-info records into `build_inputs`.
/// Fails closed (`dep_info_error = Some(...)`) if any emitted dep-info record failed to read or parse.
/// Returns `true` if `build_inputs` changed.
pub fn merge_emitted_dep_infos_into_build_inputs(
    crates: &BTreeMap<String, CrateInfo>,
    file_to_crate: &BTreeMap<PathBuf, String>,
    emitted: &[EmittedDepInfo],
    build_inputs: &mut BuildInputSnapshot,
    env_lookup: Option<&BTreeMap<String, String>>,
) -> bool {
    let mut changed = false;
    for entry in emitted {
        match &entry.parsed {
            Ok(parsed) => {
                if merge_parsed_dep_info(
                    crates,
                    file_to_crate,
                    &entry.cwd,
                    parsed,
                    build_inputs,
                    env_lookup,
                ) {
                    changed = true;
                }
            }
            Err(err) => {
                if build_inputs.dep_info_error.as_deref() != Some(err.as_str()) {
                    build_inputs.dep_info_error = Some(err.clone());
                    changed = true;
                }
                break;
            }
        }
    }
    changed
}

fn read_and_parse_cap_dep_info(
    crate_name: &str,
    cap: &CapturedRustc,
) -> Result<ParsedDepInfo, String> {
    let Some(dep_path) = dep_info_path_from_rustc_args(&cap.args, &cap.cwd) else {
        return Err(format!(
            "captured rustc invocation for crate '{crate_name}' missing dep-info emit flags"
        ));
    };
    let Ok(dep_text) = fs::read_to_string(&dep_path) else {
        return Err(format!(
            "missing or unreadable dep-info file {}",
            dep_path.display()
        ));
    };
    parse_dep_info(&dep_text)
        .map_err(|e| format!("unparseable dep-info file {}: {e}", dep_path.display()))
}

fn try_merge_dep_info_into_build_inputs(
    crates: &BTreeMap<String, CrateInfo>,
    file_to_crate: &BTreeMap<PathBuf, String>,
    rustc_invocations: &BTreeMap<String, CapturedRustc>,
    build_inputs: &mut BuildInputSnapshot,
    env_lookup: Option<&BTreeMap<String, String>>,
) -> Result<bool, String> {
    let mut changed = false;
    for cinfo in crates.values() {
        let caps = find_all_captured_rustc_for_pkg(rustc_invocations, &cinfo.name, &cinfo.lib_name);
        for cap in caps {
            let parsed = read_and_parse_cap_dep_info(&cinfo.name, cap)?;
            if merge_parsed_dep_info(
                crates,
                file_to_crate,
                &cap.cwd,
                &parsed,
                build_inputs,
                env_lookup,
            ) {
                changed = true;
            }
        }
    }
    Ok(changed)
}

/// Read rustc `.d` dep-info files for all captured workspace targets and merge:
/// - non-`.rs` or non-tracked-`.rs` file dependencies into `build_inputs.files` +
///   `build_inputs.dep_file_hashes` (with content hash + missing-file state),
/// - `# env-dep:` keys into `build_inputs.watched_env`.
///
/// Fails closed (`build_inputs.dep_info_error = Some(...)`) if any captured workspace
/// target's `.d` file is missing or unparseable.
/// Returns `true` if `build_inputs` changed.
pub fn merge_dep_info_into_build_inputs(
    crates: &BTreeMap<String, CrateInfo>,
    file_to_crate: &BTreeMap<PathBuf, String>,
    rustc_invocations: &BTreeMap<String, CapturedRustc>,
    build_inputs: &mut BuildInputSnapshot,
    env_lookup: Option<&BTreeMap<String, String>>,
) -> bool {
    let prev_err = build_inputs.dep_info_error.take();
    if rustc_invocations.is_empty() {
        return prev_err.is_some();
    }
    match try_merge_dep_info_into_build_inputs(
        crates,
        file_to_crate,
        rustc_invocations,
        build_inputs,
        env_lookup,
    ) {
        Ok(changed) => changed || prev_err.is_some(),
        Err(err) => {
            let changed = prev_err.as_deref() != Some(err.as_str());
            build_inputs.dep_info_error = Some(err);
            changed
        }
    }
}

fn env_non_empty(env_lookup: Option<&BTreeMap<String, String>>, key: &str) -> Option<String> {
    let val = match env_lookup {
        Some(map) => map.get(key).cloned(),
        None => std::env::var(key).ok(),
    };
    val.filter(|s| !s.is_empty())
}

fn resolve_target_profile_dir(
    root: &Path,
    state_target_dir: &Path,
    env_lookup: Option<&BTreeMap<String, String>>,
) -> PathBuf {
    let target_dir = match env_non_empty(env_lookup, "CARGO_TARGET_DIR") {
        Some(raw) => {
            let p = PathBuf::from(raw);
            if p.is_absolute() { p } else { root.join(p) }
        }
        None => state_target_dir.to_path_buf(),
    };
    match env_non_empty(env_lookup, "CARGO_BUILD_TARGET") {
        Some(triple) => target_dir.join(triple).join("debug"),
        None => target_dir.join("debug"),
    }
}

fn push_normalized_stem(stems: &mut BTreeSet<String>, raw: &str) {
    if !raw.is_empty() {
        stems.insert(raw.replace('-', "_"));
    }
}

fn crate_target_dep_stems(cinfo: &CrateInfo) -> BTreeSet<String> {
    let mut stems = BTreeSet::new();
    push_normalized_stem(&mut stems, &cinfo.lib_name);
    push_normalized_stem(&mut stems, &cinfo.name);
    for p in &cinfo.integration_test_files {
        if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
            push_normalized_stem(&mut stems, stem);
        }
    }
    for p in &cinfo.rs_files {
        if p.parent().and_then(Path::file_name).and_then(|s| s.to_str()) == Some("bin")
            && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
        {
            push_normalized_stem(&mut stems, stem);
        }
    }
    for (name, _) in cinfo.explicit_manifest_targets("bin") {
        push_normalized_stem(&mut stems, &name);
    }
    for (name, _) in cinfo.explicit_manifest_targets("test") {
        push_normalized_stem(&mut stems, &name);
    }
    stems
}

fn collect_dir_d_files(dir: &Path, out: &mut BTreeSet<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("d") {
            out.insert(p);
        }
    }
}

fn collect_build_layout_dep_files(pkg_build_dir: &Path, out: &mut BTreeSet<PathBuf>) {
    let Ok(entries) = fs::read_dir(pkg_build_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let out_dir = entry.path().join("out");
        collect_dir_d_files(&out_dir, out);
    }
}

fn dep_file_matches_stems(path: &Path, stems: &BTreeSet<String>) -> bool {
    if path.extension().and_then(|s| s.to_str()) != Some("d") {
        return false;
    }
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    if stems.contains(stem) {
        return true;
    }
    stem.rsplit_once('-').is_some_and(|(prefix, hash)| {
        hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) && stems.contains(prefix)
    })
}

fn collect_matching_d_files(dir: &Path, stems: &BTreeSet<String>, out: &mut BTreeSet<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if dep_file_matches_stems(&p, stems) {
            out.insert(p);
        }
    }
}

fn read_and_parse_dep_file(dep_path: &Path) -> Result<ParsedDepInfo, String> {
    let Ok(dep_text) = fs::read_to_string(dep_path) else {
        return Err(format!(
            "missing or unreadable target dep-info file {}",
            dep_path.display()
        ));
    };
    parse_dep_info(&dep_text)
        .map_err(|e| format!("unparseable target dep-info file {}: {e}", dep_path.display()))
}

fn try_merge_target_dep_info_for_crate(
    root: &Path,
    profile_dir: &Path,
    cinfo: &CrateInfo,
    crates: &BTreeMap<String, CrateInfo>,
    file_to_crate: &BTreeMap<PathBuf, String>,
    build_inputs: &mut BuildInputSnapshot,
    env_lookup: Option<&BTreeMap<String, String>>,
) -> Result<bool, String> {
    let mut dep_files = BTreeSet::new();
    // Cargo 1.100+ build-dir layout: `<profile>/build/<pkg>/<hash>/out/*.d`
    collect_build_layout_dep_files(&profile_dir.join("build").join(&cinfo.name), &mut dep_files);
    // Classic Cargo layout: `<profile>/deps/<stem>-<hash>.d` and `<profile>/<stem>.d`
    let stems = crate_target_dep_stems(cinfo);
    collect_matching_d_files(&profile_dir.join("deps"), &stems, &mut dep_files);
    collect_matching_d_files(profile_dir, &stems, &mut dep_files);

    if dep_files.is_empty() {
        return Err(format!(
            "missing target dep-info files for crate '{}' in {}",
            cinfo.name,
            profile_dir.display()
        ));
    }

    let mut changed = false;
    for dep_path in dep_files {
        let parsed = read_and_parse_dep_file(&dep_path)?;
        if merge_parsed_dep_info(
            crates,
            file_to_crate,
            root,
            &parsed,
            build_inputs,
            env_lookup,
        ) {
            changed = true;
        }
    }
    Ok(changed)
}

/// Merge compiler-emitted `.d` dep-info files produced by `cargo test` inside `target/debug/`
/// (both Cargo 1.100+ `build/<pkg>/*/out/*.d` and classic `deps/*.d`, including `--test`
/// harnesses) into `build_inputs`. Fails closed (`dep_info_error = Some(...)`) if any tested
/// crate has no discoverable `.d` file or any `.d` file fails to parse.
/// Returns `true` if `build_inputs` changed.
pub fn merge_target_dep_info_into_build_inputs(
    root: &Path,
    state_target_dir: &Path,
    crates: &BTreeMap<String, CrateInfo>,
    file_to_crate: &BTreeMap<PathBuf, String>,
    crate_names: &[String],
    build_inputs: &mut BuildInputSnapshot,
    env_lookup: Option<&BTreeMap<String, String>>,
) -> bool {
    if crate_names.is_empty() {
        return false;
    }
    let profile_dir = resolve_target_profile_dir(root, state_target_dir, env_lookup);
    let mut changed = false;
    for cname in crate_names {
        let Some(cinfo) = crates.get(cname) else {
            continue;
        };
        match try_merge_target_dep_info_for_crate(
            root,
            &profile_dir,
            cinfo,
            crates,
            file_to_crate,
            build_inputs,
            env_lookup,
        ) {
            Ok(c) => {
                changed |= c;
            }
            Err(err) => {
                if build_inputs.dep_info_error.as_deref() != Some(err.as_str()) {
                    build_inputs.dep_info_error = Some(err);
                    changed = true;
                }
                break;
            }
        }
    }
    changed
}
