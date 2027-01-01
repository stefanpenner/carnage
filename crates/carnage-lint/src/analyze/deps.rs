use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use super::*;

#[doc(hidden)]
pub struct DependencyAudit {
    pub transitive_deps: BTreeMap<String, BTreeSet<String>>,
    pub duplicates: BTreeSet<String>,
    pub dep_count: usize,
    pub proc_macro_deps: usize,
    pub dep_names: BTreeSet<String>,
    pub proc_macro_names: BTreeSet<String>,
    pub local_manifests: Vec<PathBuf>,
}

fn compile_time_host_triple() -> Option<&'static str> {
    if cfg!(all(target_arch = "aarch64", target_os = "macos")) {
        Some("aarch64-apple-darwin")
    } else if cfg!(all(target_arch = "x86_64", target_os = "macos")) {
        Some("x86_64-apple-darwin")
    } else if cfg!(all(
        target_arch = "x86_64",
        target_os = "linux",
        target_env = "gnu"
    )) {
        Some("x86_64-unknown-linux-gnu")
    } else if cfg!(all(
        target_arch = "aarch64",
        target_os = "linux",
        target_env = "gnu"
    )) {
        Some("aarch64-unknown-linux-gnu")
    } else if cfg!(all(
        target_arch = "x86_64",
        target_os = "windows",
        target_env = "msvc"
    )) {
        Some("x86_64-pc-windows-msvc")
    } else if cfg!(all(
        target_arch = "aarch64",
        target_os = "windows",
        target_env = "msvc"
    )) {
        Some("aarch64-pc-windows-msvc")
    } else {
        None
    }
}

#[doc(hidden)]
pub fn host_target_triple() -> Option<String> {
    if let Some(triple) = compile_time_host_triple() {
        return Some(triple.to_owned());
    }
    let out = Command::new("rustc").arg("-vV").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("host:"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

// Follow Cargo IDs through cycles and duplicate versions before projecting to package names.
#[doc(hidden)]
pub fn dependency_closures(
    metadata: &serde_json::Value,
    members: &BTreeSet<&str>,
) -> Option<BTreeMap<String, BTreeSet<String>>> {
    let mut names = BTreeMap::new();
    for package in metadata["packages"].as_array()? {
        names.insert(package["id"].as_str()?, package["name"].as_str()?);
    }
    let mut edges = BTreeMap::new();
    for node in metadata["resolve"]["nodes"].as_array()? {
        // Exclude dev-only edges from TCB closures so test frameworks (e.g. proptest -> libc)
        // never poison runtime native_dep / allowed_deps audits.
        let legacy_deps = node
            .get("dependencies")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(serde_json::Value::as_str)
                    .collect::<Option<Vec<_>>>()
            });
        let children = match (
            node.get("deps").and_then(serde_json::Value::as_array),
            legacy_deps,
        ) {
            (Some(deps), legacy) if !deps.is_empty() => {
                let legacy_set: Option<BTreeSet<&str>> = match legacy {
                    Some(Some(ids)) => Some(ids.into_iter().collect()),
                    Some(None) => return None,
                    None => None,
                };
                let mut seen_pkgs = BTreeSet::new();
                let mut out = Vec::with_capacity(deps.len());
                for dep in deps {
                    let pkg = dep.get("pkg")?.as_str()?;
                    seen_pkgs.insert(pkg);
                    let has_runtime_or_build = dep
                        .get("dep_kinds")
                        .and_then(serde_json::Value::as_array)
                        .is_none_or(|kinds| {
                            kinds.is_empty()
                                || kinds.iter().any(|k| {
                                    k.get("kind").and_then(serde_json::Value::as_str)
                                        != Some("dev")
                                })
                        });
                    if has_runtime_or_build {
                        out.push(pkg);
                    }
                }
                if let Some(legacy_ids) = legacy_set {
                    for id in legacy_ids {
                        if !seen_pkgs.contains(id) {
                            out.push(id);
                        }
                    }
                }
                out
            }
            (_, Some(Some(legacy))) => legacy,
            (Some(_), None) => Vec::new(),
            _ => return None,
        };
        edges.insert(node["id"].as_str()?, children);
    }
    let mut closures = BTreeMap::new();
    for &root in members {
        let mut seen = BTreeSet::from([root]);
        let mut pending = vec![root];
        let mut deps = BTreeSet::new();
        while let Some(id) = pending.pop() {
            for &child in edges.get(id)? {
                if seen.insert(child) {
                    deps.insert(names.get(child)?.to_string());
                    pending.push(child);
                }
            }
        }
        closures.insert(names.get(root)?.to_string(), deps);
    }
    Some(closures)
}

#[doc(hidden)]
pub fn parse_cargo_metadata(stdout: &[u8], has_tcb: bool) -> Option<DependencyAudit> {
    let val = serde_json::from_slice::<serde_json::Value>(stdout).ok()?;
    let member_ids: BTreeSet<&str> = val
        .get("workspace_members")?
        .as_array()?
        .iter()
        .map(serde_json::Value::as_str)
        .collect::<Option<_>>()?;

    let mut versions = BTreeMap::new();
    let mut duplicates = BTreeSet::new();
    let mut dep_count = 0usize;
    let mut proc_macro_deps = 0usize;
    let mut dep_names = BTreeSet::new();
    let mut proc_macro_names = BTreeSet::new();
    let mut local_manifests = Vec::new();
    for pkg in val.get("packages")?.as_array()? {
        if pkg.get("source").is_none_or(serde_json::Value::is_null)
            && let Some(mp) = pkg.get("manifest_path").and_then(serde_json::Value::as_str)
        {
            local_manifests.push(PathBuf::from(mp));
        }
        let id = pkg.get("id")?.as_str()?;
        if member_ids.contains(id) {
            continue;
        }
        dep_count += 1;
        let name = pkg.get("name")?.as_str()?;
        if let Some(version) = pkg.get("version").and_then(|v| v.as_str())
            && versions
                .insert(name, version)
                .is_some_and(|prev| prev != version)
        {
            duplicates.insert(name.to_owned());
        }
        dep_names.insert(name.to_owned());
        let mut is_proc_macro = false;
        for target in pkg.get("targets")?.as_array()? {
            is_proc_macro |= target
                .get("kind")?
                .as_array()?
                .iter()
                .any(|k| k == "proc-macro");
        }
        if is_proc_macro {
            proc_macro_deps += 1;
            proc_macro_names.insert(name.to_owned());
        }
    }
    Some(DependencyAudit {
        transitive_deps: if has_tcb {
            dependency_closures(&val, &member_ids)?
        } else {
            BTreeMap::new()
        },
        duplicates,
        dep_count,
        proc_macro_deps,
        dep_names,
        proc_macro_names,
        local_manifests,
    })
}

pub(super) fn run_cargo_metadata(workspace: &Path, extra_args: &[&str], has_tcb: bool) -> DependencyResult {
    let out = Command::new("cargo")
        .env("RUSTC_WRAPPER", "")
        .args(["metadata", "--format-version", "1"])
        .args(extra_args)
        .current_dir(workspace)
        .output()
        .map_err(|e| e.to_string())?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(format!("{}: {}", out.status, stderr.trim()));
    }
    parse_cargo_metadata(&out.stdout, has_tcb)
        .ok_or_else(|| format!("invalid dependency graph: {}", stderr.trim()))
}

pub(super) fn is_dep_table_header(header: &str) -> bool {
    matches!(
        header,
        "[dependencies]"
            | "[dev-dependencies]"
            | "[build-dependencies]"
            | "[workspace.dependencies]"
    ) || (header.starts_with("[target.")
        && (header.ends_with(".dependencies]")
            || header.ends_with(".dev-dependencies]")
            || header.ends_with(".build-dependencies]")))
}

pub(super) fn parse_cargo_toml_dep_names(raw: &str, out: &mut BTreeSet<String>) {
    let mut in_dep_section = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_dep_section = is_dep_table_header(trimmed);
            for prefix in [
                "[dependencies.",
                "[dev-dependencies.",
                "[build-dependencies.",
                "[workspace.dependencies.",
            ] {
                if let Some(rest) = trimmed
                    .strip_prefix(prefix)
                    .and_then(|s| s.strip_suffix(']'))
                {
                    let name = rest.trim().trim_matches('"').trim_matches('\'');
                    if !name.is_empty() {
                        out.insert(name.to_string());
                    }
                }
            }
            continue;
        }
        if in_dep_section && let Some((k, _)) = trimmed.split_once('=') {
            let name = k.trim().trim_matches('"').trim_matches('\'');
            if !name.is_empty() {
                out.insert(name.to_string());
            }
        }
    }
}

#[doc(hidden)]
pub fn parse_cargo_lock_dep_names(
    raw: &str,
    member_names: &BTreeSet<String>,
) -> (usize, BTreeSet<String>, BTreeSet<String>) {
    let mut versions = BTreeMap::new();
    let mut duplicates = BTreeSet::new();
    let mut current = None;
    let mut count = 0usize;
    let mut names = BTreeSet::new();
    let mut in_pkg = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            current = None;
            in_pkg = true;
            continue;
        }
        if trimmed.starts_with('[') {
            in_pkg = false;
            continue;
        }
        if let Some(version) = trimmed.strip_prefix("version = ")
            && let Some(name) = current.take()
            && versions
                .insert(name, version)
                .is_some_and(|prev| prev != version)
        {
            duplicates.insert(String::from(name));
        }
        if in_pkg && let Some(rest) = trimmed.strip_prefix("name = ") {
            let name = rest.trim().trim_matches('"');
            if !name.is_empty() && !member_names.contains(name) {
                count += 1;
                current = Some(name);
                names.insert(name.to_string());
            }
            in_pkg = false;
        }
    }
    (count, names, duplicates)
}

pub(super) fn parse_dependencies_fallback(workspace: &Path, state: &LintWorkspace) -> DependencyAudit {
    let member_names: BTreeSet<String> = state.crates.keys().cloned().collect();
    let lock_path = workspace.join("Cargo.lock");
    if let Ok(lock_raw) = fs::read_to_string(&lock_path) {
        let (dep_count, dep_names, duplicates) =
            parse_cargo_lock_dep_names(&lock_raw, &member_names);
        if dep_count > 0 {
            return DependencyAudit {
                duplicates,
                dep_count,
                proc_macro_deps: 0,
                dep_names,
                proc_macro_names: BTreeSet::new(),
                transitive_deps: BTreeMap::new(),
                local_manifests: Vec::new(),
            };
        }
    }

    let mut dep_names = BTreeSet::new();
    if let Ok(root_toml) = fs::read_to_string(workspace.join("Cargo.toml")) {
        parse_cargo_toml_dep_names(&root_toml, &mut dep_names);
    }
    for info in state.crates.values() {
        if let Ok(toml_raw) = fs::read_to_string(info.manifest_dir.join("Cargo.toml")) {
            parse_cargo_toml_dep_names(&toml_raw, &mut dep_names);
        }
    }
    dep_names.retain(|n| !member_names.contains(n));
    let dep_count = dep_names.len();
    DependencyAudit {
        duplicates: BTreeSet::new(),
        dep_count,
        proc_macro_deps: 0,
        dep_names,
        proc_macro_names: BTreeSet::new(),
        transitive_deps: BTreeMap::new(),
        local_manifests: Vec::new(),
    }
}

// Explicit dependency lists cover every target. Both attempts preserve the lock and closure requirements.
#[doc(hidden)]
pub fn offline_metadata(
    has_lock: bool,
    has_tcb: bool,
    all_targets_first: bool,
    run: &mut dyn FnMut(&[&str], bool) -> DependencyResult,
) -> DependencyResult {
    let mut flags = vec!["--offline"];
    if has_lock {
        flags.insert(0, "--locked");
    }
    let Some(host) = host_target_triple() else {
        return run(&flags, has_tcb);
    };
    let unfiltered = flags.len();
    flags.extend(["--filter-platform", &host]);
    let all = (&flags[..unfiltered], "all platforms");
    let local = (flags.as_slice(), host.as_str());
    let ((first, a), (second, b)) = if all_targets_first {
        (all, local)
    } else {
        (local, all)
    };
    run(first, has_tcb)
        .or_else(|err| run(second, has_tcb).map_err(|retry| format!("{a}: {err}\n{b}: {retry}")))
}

pub(super) fn query_dependencies(
    workspace: &Path,
    state: &LintWorkspace,
    has_tcb: bool,
    all_targets_first: bool,
) -> DependencyResult {
    let has_lock = workspace.join("Cargo.lock").exists();
    match offline_metadata(has_lock, has_tcb, all_targets_first, &mut |args, strict| {
        run_cargo_metadata(workspace, args, strict)
    }) {
        Ok(audit) => Ok(audit),
        Err(err) if has_tcb => Err(format!(
            "cargo metadata failed for workspace containing a TCB crate: {err}"
        )),
        Err(_) => Ok(parse_dependencies_fallback(workspace, state)),
    }
}

#[doc(hidden)]
pub fn audit_formal_workspace(workspace: &Path) -> std::io::Result<BTreeSet<String>> {
    use std::io::ErrorKind;

    let formal = workspace.join("formal");
    match fs::metadata(&formal) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
        Ok(meta) if !meta.is_dir() => return Ok(BTreeSet::new()),
        Ok(_) => return audit_formal_dir(workspace, "formal"),
    }
    let mut findings = BTreeSet::new();
    for &root in &proven::FORMAL_TLA_DIRS[1..] {
        let dir = workspace.join(root);
        match fs::metadata(&dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
            Ok(meta) if !meta.is_dir() => continue,
            Ok(_) => {}
        }
        findings.extend(audit_formal_dir(workspace, root)?);
    }
    Ok(findings)
}

fn audit_formal_dir(workspace: &Path, root: &str) -> std::io::Result<BTreeSet<String>> {
    use std::io::{Error, ErrorKind};
    fn optional_text(path: &Path) -> std::io::Result<Option<String>> {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
            Ok(_) => fs::read_to_string(path).map(Some),
        }
    }

    let formal = workspace.join(root);
    let canonical = root == "formal";
    let tla_dir = if canonical {
        formal.join("tla")
    } else {
        formal.to_owned()
    };
    let mut tla = BTreeSet::new();
    let mut cfg = BTreeSet::new();
    let mut lean = Vec::new();
    let mut pending = vec![formal.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            if kind.is_dir() {
                if canonical {
                    pending.push(path);
                }
                continue;
            }
            if !kind.is_file() {
                return Err(Error::other(
                    "expected a regular file or directory under formal",
                ));
            }
            match path.extension().and_then(|ext| ext.to_str()) {
                Some("lean") if canonical => {
                    let rel = path
                        .strip_prefix(workspace)
                        .ok()
                        .and_then(Path::to_str)
                        .ok_or_else(|| Error::other("invalid Lean path"))?;
                    lean.push((rel.to_owned(), fs::read_to_string(&path)?));
                }
                Some(ext @ ("tla" | "cfg")) if dir == tla_dir => {
                    let stem = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .ok_or_else(|| Error::other("invalid TLA file name"))?;
                    let stems = if ext == "tla" { &mut tla } else { &mut cfg };
                    stems.insert(stem.to_owned());
                }
                _ => {}
            }
        }
    }
    let verify = optional_text(&formal.join("verify.sh"))?;
    let mq = optional_text(&workspace.join(".mq.toml"))?;
    Ok(proven::audit_formal_artifacts_in(
        root,
        &tla,
        &cfg,
        verify.as_deref(),
        &lean,
        mq.as_deref(),
    ))
}

