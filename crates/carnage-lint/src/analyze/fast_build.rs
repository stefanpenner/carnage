//! `fast` pack build-velocity ratchet rules for `build.rs`, `OUT_DIR`, and `include!`.
//!
//! Guides teams away from the four pathological patterns that force `carnage check` off
//! the fast path or cause excessive filesystem/reparse overhead:
//! 1. `fast <crate>::build_script_no_rerun`   — `build.rs` emits zero `rerun-if-*` directives.
//! 2. `fast <crate>::build_script_broad_watch` — `build.rs` watches `.`, `..`, `src/`, a symlink,
//!    or a directory tree with > 256 files.
//! 3. `fast <crate>::build_dep_shared_crate`  — a runtime crate is also pulled into another
//!    crate's `[build-dependencies]` transitive closure.
//! 4. `fast <crate>::dynamic_include`         — crate uses dynamic/unresolvable `include!(...)`
//!    or dynamic `#[path = ...]`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::rules_tiered::EffectiveToggles;
use crate::host::{LintCrate, LintHost, LintWorkspace};

const BROAD_WATCH_FILE_LIMIT: usize = 256;

const KNOWN_RERUN_EMITTERS: &[&str] = &[
    "tonic_build",
    "prost_build",
    "prost_wkt_build",
    "protobuf_codegen",
    "cc::Build",
    "bindgen",
    "cxx_build",
    "cmake",
    "pkg_config",
    "capnpc",
    "flatc",
];

fn count_dir_files_bounded(dir: &Path, limit: usize, count: &mut usize) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            return true;
        };
        if meta.file_type().is_symlink() {
            return true;
        }
        if meta.is_dir() {
            if count_dir_files_bounded(&p, limit, count) {
                return true;
            }
        } else if meta.is_file() {
            *count += 1;
            if *count > limit {
                return true;
            }
        }
    }
    false
}

fn path_has_symlink(path: &Path, stop_at: &Path) -> bool {
    let mut cur = path;
    loop {
        if let Ok(meta) = fs::symlink_metadata(cur)
            && meta.file_type().is_symlink()
        {
            return true;
        }
        if cur == stop_at {
            return false;
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => return false,
        }
    }
}

fn is_broad_watch_target(raw: &str, manifest_dir: &Path, ws_root: &Path) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let clean = trimmed.trim_end_matches(['/', '\\']);
    if matches!(clean, "." | ".." | "src" | "crates") {
        return true;
    }
    let rel = Path::new(trimmed);
    let resolved = if rel.is_absolute() {
        rel.to_path_buf()
    } else {
        manifest_dir.join(rel)
    };
    if path_has_symlink(&resolved, manifest_dir) {
        return true;
    }
    let Ok(meta) = fs::symlink_metadata(&resolved) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    if !meta.is_dir() {
        return false;
    }
    let canon = fs::canonicalize(&resolved).unwrap_or(resolved);
    let canon_manifest = fs::canonicalize(manifest_dir).unwrap_or_else(|_| manifest_dir.to_path_buf());
    let canon_ws = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
    let canon_src = canon_manifest.join("src");
    if canon == canon_manifest
        || canon == canon_ws
        || canon == canon_src
        || canon_manifest.starts_with(&canon)
    {
        return true;
    }
    let mut count = 0usize;
    count_dir_files_bounded(&canon, BROAD_WATCH_FILE_LIMIT, &mut count)
}

fn collect_static_rerun_paths(src: &str, out: &mut Vec<String>) {
    for prefix in ["cargo:rerun-if-changed=", "cargo::rerun-if-changed="] {
        let mut rest = src;
        while let Some(idx) = rest.find(prefix) {
            let after = &rest[idx + prefix.len()..];
            let end = after
                .find(['"', '\n', '\r', '{'])
                .unwrap_or(after.len());
            let candidate = after[..end].trim();
            if !candidate.is_empty() && !after[..end].contains('{') {
                out.push(candidate.to_string());
            }
            rest = &after[end..];
        }
    }
}

fn read_build_script_sources(info: &LintCrate, host: &dyn LintHost) -> Vec<String> {
    let mut paths: Vec<PathBuf> = info.build_script_paths.clone();
    let default_bs = info.manifest_dir.join("build.rs");
    if paths.is_empty() && default_bs.is_file() {
        paths.push(default_bs);
    }
    let mut extra = Vec::new();
    for bs in &paths {
        if let Some(parent) = bs.parent()
            && parent != info.manifest_dir
            && parent.is_dir()
        {
            let _ = host.collect_rs_files(parent, &mut extra);
        }
    }
    paths.extend(extra);
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .filter_map(|p| fs::read_to_string(p).ok())
        .collect()
}

fn audit_build_script_rules(
    state: &LintWorkspace,
    info: &LintCrate,
    crate_name: &str,
    host: &dyn LintHost,
    out: &mut BTreeSet<String>,
) {
    let has_build_script =
        !info.build_script_paths.is_empty() || info.manifest_dir.join("build.rs").is_file();
    if !has_build_script {
        return;
    }

    if let Some(stdout) = host.captured_build_script_stdout(&state.root, info) {
        let mut has_any_rerun = false;
        let mut has_broad = false;
        for raw_line in stdout.lines() {
            let line = raw_line.trim();
            if line.starts_with("cargo:rerun-if-env-changed=")
                || line.starts_with("cargo::rerun-if-env-changed=")
            {
                has_any_rerun = true;
                continue;
            }
            if let Some(p) = line
                .strip_prefix("cargo:rerun-if-changed=")
                .or_else(|| line.strip_prefix("cargo::rerun-if-changed="))
            {
                has_any_rerun = true;
                if is_broad_watch_target(p, &info.manifest_dir, &state.root) {
                    has_broad = true;
                }
            }
        }
        if !has_any_rerun {
            out.insert(format!("fast {crate_name}::build_script_no_rerun"));
        }
        if has_broad {
            out.insert(format!("fast {crate_name}::build_script_broad_watch"));
        }
        return;
    }

    // Cold workspace (no capture yet): inspect build script source statically with zero FPs on
    // crates delegating to known rerun-emitting codegen libraries.
    let sources = read_build_script_sources(info, host);
    if sources.is_empty() {
        return;
    }
    let mentions_rerun = sources.iter().any(|s| {
        s.contains("rerun-if-changed")
            || s.contains("rerun-if-env-changed")
            || KNOWN_RERUN_EMITTERS.iter().any(|em| s.contains(em))
    });
    if !mentions_rerun {
        out.insert(format!("fast {crate_name}::build_script_no_rerun"));
    }
    let mut static_paths = Vec::new();
    for s in &sources {
        collect_static_rerun_paths(s, &mut static_paths);
    }
    if static_paths
        .iter()
        .any(|p| is_broad_watch_target(p, &info.manifest_dir, &state.root))
    {
        out.insert(format!("fast {crate_name}::build_script_broad_watch"));
    }
}

fn is_shared_build_dep_crate(state: &LintWorkspace, info: &LintCrate, crate_name: &str) -> bool {
    if !state.has_build_rdeps(crate_name) {
        return false;
    }
    // A dedicated tiny `*_build` helper crate used ONLY in `[build-dependencies]` is good design.
    // Flag only when the crate is also a normal/runtime dependency of another workspace crate,
    // or is a multi-file runtime library (> 5 non-test `.rs` files).
    let has_non_build_rdep = state.crates.values().any(|other| {
        other.name != crate_name
            && other.deps.iter().any(|d| d == crate_name)
            && !other.build_deps.iter().any(|b| b == crate_name)
    });
    if has_non_build_rdep {
        return true;
    }
    let non_test_files = info
        .rs_files
        .iter()
        .filter(|p| {
            let rel = p
                .strip_prefix(&info.manifest_dir)
                .unwrap_or(p)
                .to_string_lossy();
            !rel.contains("tests") && !rel.ends_with("_test.rs") && !rel.ends_with("_tests.rs")
        })
        .count();
    non_test_files > 5
}

/// Emit the four `fast` build-velocity ratchet keys for one crate, respecting workspace and
/// per-crate `packs`, `enable`, and `disable` toggles.
pub(super) fn audit_fast_build_crate(
    state: &LintWorkspace,
    info: &LintCrate,
    crate_name: &str,
    fast_pack_active: bool,
    toggles: &EffectiveToggles,
    host: &dyn LintHost,
) -> BTreeSet<String> {
    let mut raw = BTreeSet::new();
    audit_build_script_rules(state, info, crate_name, host, &mut raw);
    if is_shared_build_dep_crate(state, info, crate_name) {
        raw.insert(format!("fast {crate_name}::build_dep_shared_crate"));
    }
    if host.crate_has_ast_dynamic_include_or_unresolved_path(&state.root, info) {
        raw.insert(format!("fast {crate_name}::dynamic_include"));
    }
    raw.into_iter()
        .filter(|key| (fast_pack_active || toggles.is_enabled_key(key)) && !toggles.is_disabled_key(key))
        .collect()
}
