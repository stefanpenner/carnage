use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::out_dir::OutDirContext;
use super::{CrateInfo, WorkspaceState, cache_dir};
use crate::gate::{FileFingerprint, crate_interface_svh_hex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedRustc {
    pub rustc: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub cwd: PathBuf,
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
            cap_matches_pkg(k, cap, pkg_name, lib_name) && !cap.env.contains_key("CARGO_BIN_NAME")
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
    pub fn capture_dir(root: &Path) -> PathBuf {
        cache_dir(root).join("rustc_args")
    }

    /// Computes a deterministic 16-char hex interface SVH for `crate_name` from its
    /// currently tracked `.rs` source fingerprints (`rs_files` + `.rs` `shared_target_files`).
    ///
    /// Fails closed (`None`) if `crate_name` is unknown, has no source files, or any `.rs`
    /// source file lacks a valid fingerprint.
    pub fn crate_interface_hash(&self, crate_name: &str) -> Option<String> {
        let cinfo = self.crates.get(crate_name)?;
        if cinfo.rs_files.is_empty() {
            return None;
        }
        let mut by_path: BTreeMap<&Path, &FileFingerprint> = BTreeMap::new();
        for f in cinfo.rs_files.iter().chain(
            cinfo
                .shared_target_files
                .iter()
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("rs")),
        ) {
            if let Some((k, fp)) = self.fingerprints.get_key_value(f) {
                by_path.insert(k.as_path(), fp);
            } else {
                let canon = fs::canonicalize(f).ok()?;
                let (k, fp) = self.fingerprints.get_key_value(&canon)?;
                by_path.insert(k.as_path(), fp);
            }
        }
        if by_path.is_empty() {
            return None;
        }
        let entries: Vec<(Cow<'_, str>, &FileFingerprint)> = by_path
            .into_iter()
            .map(|(path, fp)| {
                let rel = path.strip_prefix(&cinfo.manifest_dir).unwrap_or(path);
                (rel.to_string_lossy(), fp)
            })
            .collect();
        let refs: Vec<(&str, &FileFingerprint)> =
            entries.iter().map(|(s, fp)| (s.as_ref(), *fp)).collect();
        Some(crate_interface_svh_hex(&refs))
    }

    /// Records the current crate interface hashes as matching `<cache_dir>/capture-target`.
    /// Call this ONLY immediately after `capture-target` is actually built for `scope_closure`
    /// (or the full workspace when `None`).
    pub fn record_captured_interface_hashes(&mut self, scope_closure: Option<&BTreeSet<String>>) {
        match scope_closure {
            None => {
                let mut hashes = BTreeMap::new();
                for cname in self.crates.keys() {
                    if let Some(h) = self.crate_interface_hash(cname) {
                        hashes.insert(cname.clone(), h);
                    }
                }
                self.captured_interface_hashes = hashes;
            }
            Some(closure) => {
                let updates: Vec<(String, Option<String>)> = closure
                    .iter()
                    .map(|cname| (cname.clone(), self.crate_interface_hash(cname)))
                    .collect();
                for (cname, maybe_hash) in updates {
                    match maybe_hash {
                        Some(h) => {
                            self.captured_interface_hashes.insert(cname, h);
                        }
                        None => {
                            self.captured_interface_hashes.remove(&cname);
                        }
                    }
                }
            }
        }
    }

    /// Removes recorded capture hashes for `scope_closure` (or all crates when `None`) so
    /// dependents fail closed until the next capture-synced refresh. Returns `true` if any
    /// recorded hash was removed.
    pub fn invalidate_captured_interface_hashes(
        &mut self,
        scope_closure: Option<&BTreeSet<String>>,
    ) -> bool {
        match scope_closure {
            None => {
                let had_any = !self.captured_interface_hashes.is_empty();
                self.captured_interface_hashes.clear();
                had_any
            }
            Some(closure) => {
                let mut removed = false;
                for cname in closure {
                    if self.captured_interface_hashes.remove(cname).is_some() {
                        removed = true;
                    }
                }
                removed
            }
        }
    }

    /// True iff `crate_name`'s current interface hash does not match what was last built
    /// into `<cache_dir>/capture-target` (or either hash is unavailable -> fail closed).
    pub fn is_crate_capture_stale(&self, crate_name: &str) -> bool {
        match (
            self.captured_interface_hashes.get(crate_name),
            self.crate_interface_hash(crate_name),
        ) {
            (Some(captured), Some(current)) => captured != &current,
            _ => true,
        }
    }

    /// True iff any workspace crate's current interface has diverged from `capture-target`.
    pub fn has_any_stale_captured_crate(&self) -> bool {
        self.crates
            .keys()
            .any(|cname| self.is_crate_capture_stale(cname))
    }

    /// True iff any crate in `crates` has diverged from `capture-target`.
    pub fn has_stale_captured_crate_in(&self, crates: &BTreeSet<String>) -> bool {
        crates
            .iter()
            .any(|cname| self.is_crate_capture_stale(cname))
    }

    /// Declarative soundness invariant for direct `rustc` / `carnage-driver` replay:
    /// replay of `crate_name` is legal iff EVERY transitive workspace dependency `dep`
    /// satisfies `captured_interface_hashes.get(dep) == Some(&crate_interface_hash(dep))`.
    pub fn stale_extern_dep_for_crate(&self, crate_name: &str) -> Option<String> {
        self.transitive_deps(crate_name)
            .into_iter()
            .find(|dep| self.is_crate_capture_stale(dep))
    }

    pub fn stale_extern_dep_for_crates(&self, crates: &[String]) -> Option<(String, String)> {
        for cname in crates {
            if let Some(dep) = self.stale_extern_dep_for_crate(cname) {
                return Some((cname.clone(), dep));
            }
        }
        None
    }

    pub fn captured_rustc_for(&self, cinfo: &CrateInfo) -> Option<&CapturedRustc> {
        find_captured_rustc_for_pkg(&self.rustc_invocations, &cinfo.name, &cinfo.lib_name)
    }

    pub fn captured_rustc_all_for(&self, cinfo: &CrateInfo) -> Vec<&CapturedRustc> {
        find_all_captured_rustc_for_pkg(&self.rustc_invocations, &cinfo.name, &cinfo.lib_name)
    }

    pub fn captured_rustc_for_edited_files(
        &self,
        cinfo: &CrateInfo,
        edited_files: &[PathBuf],
    ) -> Vec<&CapturedRustc> {
        let all = self.captured_rustc_all_for(cinfo);
        if all.len() <= 1 || edited_files.is_empty() || cinfo.has_unresolved_refs {
            return all;
        }
        let canon_edited: Vec<PathBuf> = edited_files
            .iter()
            .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
            .collect();
        if canon_edited
            .iter()
            .any(|p| cinfo.shared_target_files.contains(p) || cinfo.is_integration_test_file(p))
        {
            return all;
        }
        let mut selected = Vec::new();
        for cap in &all {
            let Some(root_dir) = captured_rustc_root_dir(cap) else {
                selected.push(*cap);
                continue;
            };
            if canon_edited.iter().any(|p| p.starts_with(&root_dir)) {
                selected.push(*cap);
            }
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

    pub(crate) fn resolved_out_dir_for_crate(&self, cinfo: &CrateInfo) -> Option<PathBuf> {
        self.captured_rustc_for(cinfo)
            .and_then(|cap| OutDirContext::from_capture(cap, &cinfo.name, &cinfo.manifest_dir))
            .map(|ctx| ctx.out_dir)
    }
}
