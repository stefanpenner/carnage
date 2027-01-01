//! Single pure sans-IO `Scope` oracle shared by `gate`, `ci::scope`, and `impact`.
//!
//! Pure data in -> fail-closed `ScopeVerdict` out. Zero filesystem, git, or subprocess I/O.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Pure cache-base resolution shared across workspace caches and CGR1.
pub fn resolve_cache_base_dir(
    carnage_cache_dir: Option<&str>,
    xdg_cache_home: Option<&str>,
    home: Option<&str>,
    temp_dir: PathBuf,
) -> PathBuf {
    if let Some(v) = carnage_cache_dir
        && !v.is_empty()
    {
        return PathBuf::from(v);
    }
    if let Some(v) = xdg_cache_home
        && !v.is_empty()
    {
        return PathBuf::from(v).join("carnage");
    }
    if let Some(v) = home
        && !v.is_empty()
    {
        return PathBuf::from(v).join(".cache").join("carnage");
    }
    temp_dir.join("carnage")
}

pub use crate::gate::{
    FileFingerprint, GateDecision, check_fn_isolation_eligibility,
    check_sig_and_body_eligibility, check_test_isolation_eligibility, crate_interface_svh_hex,
    evaluate_gate, fingerprint_source,
};

/// File metadata stamp shared across workspace caches and build-input trackers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStamp {
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub len: u64,
}

// --- Exact `git-mq` JSON v1 impact wire types (`git-mq/src/core/impact.rs` + `engine/impact.rs`) ---

#[derive(Debug, Clone, Deserialize)]
pub struct GitMqFileChange {
    pub status: String,
    pub path: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GitMqChange {
    pub id: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub file_changes: Vec<GitMqFileChange>,
    /// Optional commit SHA for symbol-level `gate.rs` + `callgraph` diff analysis in 1 call.
    #[serde(default)]
    pub head_sha: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GitMqImpactRequest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub base_sha: String,
    #[serde(default)]
    pub changes: Vec<GitMqChange>,
}

fn default_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitMqItemImpact {
    pub mode: String,
    pub barrier_class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub affected: Vec<String>,
    pub verify: Vec<String>,
    pub fast_lane: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitMqImpactResponse {
    pub schema_version: u32,
    pub results: BTreeMap<String, GitMqItemImpact>,
}

/// Canonical fail-closed scope verdict shared across local checks, `carnage ci`, and `carnage impact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ScopeVerdict {
    DocsOnly {
        files: Vec<String>,
    },
    NoChange,
    TestOnly {
        crates: Vec<String>,
        changed_tests: Vec<String>,
    },
    BodyOnly {
        crates: Vec<String>,
        changed_fns: Vec<String>,
    },
    ScopedCrates {
        packages: Vec<String>,
        skipped_packages: Vec<String>,
        changed_files: Vec<String>,
        reason: Option<String>,
    },
    Full {
        reason: String,
    },
}

/// Pure metadata for one changed file entry in a workspace diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffEntryMeta {
    pub status: String,
    pub path: String,
    pub is_doc: bool,
    pub is_symlink: bool,
    pub is_build_script: bool,
    pub owner: Option<String>,
    pub is_proc_macro: bool,
    pub is_build_rdep: bool,
}

/// Output of validating non-doc Rust diff entries against all fail-closed build hazards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRustEdits {
    pub edited_crates: BTreeSet<String>,
    pub changed_files: Vec<String>,
    pub all_modified_only: bool,
}

/// Pure snapshot input to [`evaluate_workspace_scope`].
#[derive(Debug, Clone, Default)]
pub struct WorkspaceScopeInput {
    pub members: BTreeSet<String>,
    pub rdeps: BTreeMap<String, BTreeSet<String>>,
    pub entries: Vec<DiffEntryMeta>,
    pub allow_add_delete: bool,
    pub doc_referenced: bool,
    pub cross_crate_source_shared: bool,
    pub has_skipped_feature_unification: bool,
    /// Optional `(prev_src, curr_src)` pairs for modified Rust files when symbol-level narrowing is requested.
    pub modified_sources: Vec<(String, String, String)>,
}

/// Pure fail-closed preflight check shared by `ci::scope` and `impact`.
pub fn validate_preflight<'a>(
    event: &str,
    allow_local: bool,
    base_sha: Option<&'a str>,
    force_full: bool,
) -> Result<&'a str, String> {
    if force_full {
        return Err("forced full verification (--full)".into());
    }
    let event_ok = event == "pull_request" || (allow_local && event == "local");
    if !event_ok {
        return Err(format!("event={event} always runs full workspace"));
    }
    base_sha
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing base SHA; failing closed".into())
}

fn validate_one_rust_entry(
    entry: &DiffEntryMeta,
    allow_add_delete: bool,
) -> Result<Option<(&str, &str, bool)>, String> {
    if entry.is_doc {
        return Ok(None);
    }
    if !allow_add_delete && entry.status != "M" {
        return Err(format!(
            "file addition/deletion ({} {}) requires full workspace",
            entry.status, entry.path
        ));
    }
    if !entry.path.ends_with(".rs") {
        return Err(format!(
            "non-Rust build input ({}) requires full workspace",
            entry.path
        ));
    }
    if entry.is_symlink {
        return Err(format!(
            "symlink source file ({}) requires full workspace",
            entry.path
        ));
    }
    if entry.is_build_script || entry.path.ends_with("/build.rs") || entry.path == "build.rs" {
        return Err(format!(
            "build script ({}) requires full workspace",
            entry.path
        ));
    }
    let Some(owner) = entry.owner.as_deref() else {
        return Err(format!(
            "unowned Rust file ({}) requires full workspace",
            entry.path
        ));
    };
    if entry.is_proc_macro {
        return Err(format!(
            "proc-macro crate ({owner}) requires full workspace"
        ));
    }
    if entry.is_build_rdep {
        return Err(format!(
            "build-dependency crate ({owner}) requires full workspace"
        ));
    }
    Ok(Some((owner, entry.path.as_str(), entry.status == "M")))
}

/// Pure fail-closed validation of non-doc diff entries shared by `ci::scope` and `impact`.
///
/// Rejects non-Rust build inputs, symlinks, build scripts, unowned `.rs` files, proc-macro crates,
/// build-dependency crates, and (unless `allow_add_delete`) file additions or deletions.
pub fn validate_rust_entries(
    entries: &[DiffEntryMeta],
    allow_add_delete: bool,
) -> Result<ValidatedRustEdits, String> {
    let mut edited_crates = BTreeSet::new();
    let mut changed_files = Vec::new();
    let mut all_modified_only = true;

    for entry in entries {
        if let Some((owner, path, modified_only)) =
            validate_one_rust_entry(entry, allow_add_delete)?
        {
            all_modified_only &= modified_only;
            edited_crates.insert(owner.to_owned());
            changed_files.push(path.to_owned());
        }
    }

    if edited_crates.is_empty() {
        return Err("no Rust crates resolved; failing closed".into());
    }

    Ok(ValidatedRustEdits {
        edited_crates,
        changed_files,
        all_modified_only,
    })
}

/// Pure reverse-dependency BFS closure over workspace crate names.
pub fn reverse_dep_closure(
    seeds: &BTreeSet<String>,
    rdeps: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut visited = seeds.clone();
    let mut queue: VecDeque<String> = seeds.iter().cloned().collect();
    while let Some(cur) = queue.pop_front() {
        if let Some(nexts) = rdeps.get(&cur) {
            for next in nexts {
                if visited.insert(next.clone()) {
                    queue.push_back(next.clone());
                }
            }
        }
    }
    visited
}

/// Pure single-file AST diff classifier backed by [`fingerprint_source`] and [`evaluate_gate`].
pub fn classify_source_pair(prev_src: &str, curr_src: &str) -> GateDecision {
    let (Ok(prev_fp), Ok(curr_fp)) = (fingerprint_source(prev_src), fingerprint_source(curr_src))
    else {
        return GateDecision::Fallback {
            reason: "syntax parse failed".into(),
        };
    };
    evaluate_gate(&prev_fp, &curr_fp)
}

/// Monotone fail-closed join lattice over per-file [`GateDecision`] values.
///
/// Order: `NoChange < {BodyOnly, TestOnly} < Fallback`. Mixing `BodyOnly` and `TestOnly`
/// conservatively promotes to `Fallback`.
pub fn join_gate_decisions(decisions: &[GateDecision]) -> GateDecision {
    let mut changed_fns = Vec::new();
    let mut changed_tests = Vec::new();

    for decision in decisions {
        match decision {
            GateDecision::NoChange => {}
            GateDecision::BodyOnly { changed_fns: fns } => {
                changed_fns.extend(fns.iter().cloned());
            }
            GateDecision::TestOnly {
                changed_tests: tests,
            } => {
                changed_tests.extend(tests.iter().cloned());
            }
            GateDecision::Fallback { reason } => {
                return GateDecision::Fallback {
                    reason: reason.clone(),
                };
            }
        }
    }

    match (changed_fns.is_empty(), changed_tests.is_empty()) {
        (true, true) => GateDecision::NoChange,
        (false, true) => GateDecision::BodyOnly { changed_fns },
        (true, false) => GateDecision::TestOnly { changed_tests },
        (false, false) => GateDecision::Fallback {
            reason: "both production and test bodies changed".into(),
        },
    }
}

/// Pure end-to-end scope oracle unifying `gate`, `ci::scope`, and `impact`.
pub fn evaluate_workspace_scope(input: &WorkspaceScopeInput) -> ScopeVerdict {
    let doc_paths: Vec<String> = input
        .entries
        .iter()
        .filter(|e| e.is_doc)
        .map(|e| e.path.clone())
        .collect();
    if !doc_paths.is_empty() && input.doc_referenced {
        return ScopeVerdict::Full {
            reason: "changed doc file referenced by include_str!/include! macro".into(),
        };
    }
    if !input.entries.is_empty() && doc_paths.len() == input.entries.len() {
        return ScopeVerdict::DocsOnly { files: doc_paths };
    }

    let validated = match validate_rust_entries(&input.entries, input.allow_add_delete) {
        Ok(v) => v,
        Err(reason) => return ScopeVerdict::Full { reason },
    };
    if input.cross_crate_source_shared {
        return ScopeVerdict::Full {
            reason: "cross-crate #[path]/include! source sharing requires full workspace".into(),
        };
    }
    let closure = reverse_dep_closure(&validated.edited_crates, &input.rdeps);
    if input.has_skipped_feature_unification {
        return ScopeVerdict::Full {
            reason: "feature unification across skipped workspace crates".into(),
        };
    }

    let provided_paths: BTreeSet<&str> = input
        .modified_sources
        .iter()
        .map(|(path, _, _)| path.as_str())
        .collect();
    let complete_sources = !validated.changed_files.is_empty()
        && validated
            .changed_files
            .iter()
            .all(|path| provided_paths.contains(path.as_str()));

    if validated.all_modified_only && complete_sources {
        let decisions: Vec<GateDecision> = input
            .modified_sources
            .iter()
            .map(|(path, prev, curr)| match classify_source_pair(prev, curr) {
                GateDecision::Fallback { reason } => GateDecision::Fallback {
                    reason: format!("{path}: {reason}"),
                },
                other => other,
            })
            .collect();
        match join_gate_decisions(&decisions) {
            GateDecision::NoChange => return ScopeVerdict::NoChange,
            GateDecision::TestOnly { changed_tests } => {
                return ScopeVerdict::TestOnly {
                    crates: validated.edited_crates.into_iter().collect(),
                    changed_tests,
                };
            }
            GateDecision::BodyOnly { changed_fns } => {
                return ScopeVerdict::BodyOnly {
                    crates: validated.edited_crates.into_iter().collect(),
                    changed_fns,
                };
            }
            GateDecision::Fallback { reason } => {
                if closure.len() >= input.members.len() {
                    return ScopeVerdict::Full { reason };
                }
                return ScopeVerdict::ScopedCrates {
                    skipped_packages: input.members.difference(&closure).cloned().collect(),
                    packages: closure.into_iter().collect(),
                    changed_files: validated.changed_files,
                    reason: Some(reason),
                };
            }
        }
    }

    if closure.len() >= input.members.len() {
        return ScopeVerdict::Full {
            reason: "all workspace crates impacted".into(),
        };
    }

    ScopeVerdict::ScopedCrates {
        skipped_packages: input.members.difference(&closure).cloned().collect(),
        packages: closure.into_iter().collect(),
        changed_files: validated.changed_files,
        reason: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rs_entry(path: &str, owner: &str) -> DiffEntryMeta {
        DiffEntryMeta {
            status: "M".into(),
            path: path.into(),
            is_doc: false,
            is_symlink: false,
            is_build_script: false,
            owner: Some(owner.into()),
            is_proc_macro: false,
            is_build_rdep: false,
        }
    }

    #[test]
    fn preflight_enforces_event_base_and_force_full() {
        assert_eq!(validate_preflight("pull_request", false, Some("abc"), false), Ok("abc"));
        assert_eq!(validate_preflight("local", true, Some("abc"), false), Ok("abc"));
        assert!(validate_preflight("local", false, Some("abc"), false).is_err());
        assert!(validate_preflight("push", true, Some("abc"), false).is_err());
        assert!(validate_preflight("pull_request", true, None, false).is_err());
        assert!(validate_preflight("pull_request", true, Some(""), false).is_err());
        assert!(validate_preflight("pull_request", true, Some("abc"), true).is_err());
    }

    #[test]
    fn validate_rust_entries_fails_closed_on_every_hazard() {
        let ok = validate_rust_entries(&[rs_entry("crates/a/src/lib.rs", "a")], false).unwrap();
        assert_eq!(ok.edited_crates, BTreeSet::from(["a".to_string()]));
        assert!(ok.all_modified_only);

        let mut added = rs_entry("crates/a/src/new.rs", "a");
        added.status = "A".into();
        assert!(validate_rust_entries(&[added.clone()], false).is_err());
        assert!(!validate_rust_entries(&[added], true).unwrap().all_modified_only);

        let mut non_rs = rs_entry("Cargo.toml", "a");
        non_rs.path = "Cargo.toml".into();
        assert!(validate_rust_entries(&[non_rs], true).is_err());

        let mut symlink = rs_entry("crates/a/src/lib.rs", "a");
        symlink.is_symlink = true;
        assert!(validate_rust_entries(&[symlink], true).is_err());

        let mut build_rs = rs_entry("crates/a/build.rs", "a");
        build_rs.is_build_script = true;
        assert!(validate_rust_entries(&[build_rs], true).is_err());

        let mut unowned = rs_entry("orphan.rs", "a");
        unowned.owner = None;
        assert!(validate_rust_entries(&[unowned], true).is_err());

        let mut pm = rs_entry("crates/pm/src/lib.rs", "pm");
        pm.is_proc_macro = true;
        assert!(validate_rust_entries(&[pm], true).is_err());

        let mut bd = rs_entry("crates/bd/src/lib.rs", "bd");
        bd.is_build_rdep = true;
        assert!(validate_rust_entries(&[bd], true).is_err());
    }

    #[test]
    fn gate_join_lattice_is_monotone_and_fail_closed() {
        let body = GateDecision::BodyOnly {
            changed_fns: vec!["f".into()],
        };
        let test = GateDecision::TestOnly {
            changed_tests: vec!["t".into()],
        };
        let fb = GateDecision::Fallback {
            reason: "sig".into(),
        };

        assert_eq!(join_gate_decisions(&[GateDecision::NoChange]), GateDecision::NoChange);
        assert_eq!(join_gate_decisions(&[GateDecision::NoChange, body.clone()]), body);
        assert_eq!(join_gate_decisions(&[test.clone(), GateDecision::NoChange]), test);
        assert!(matches!(join_gate_decisions(&[body.clone(), test]), GateDecision::Fallback { .. }));
        assert_eq!(join_gate_decisions(&[body, fb.clone()]), fb);
    }

    #[test]
    fn evaluate_workspace_scope_unifies_docs_body_test_scoped_and_full() {
        let members = BTreeSet::from(["a".to_string(), "b".to_string(), "c".to_string()]);
        let rdeps = BTreeMap::from([("a".to_string(), BTreeSet::from(["b".to_string()]))]);

        let base_src = "pub fn f(x: i32) -> i32 { x + 1 }\n#[cfg(test)] mod tests { #[test] fn t() { assert_eq!(super::f(1), 2); } }\n";
        let body_src = "pub fn f(x: i32) -> i32 { x + 2 }\n#[cfg(test)] mod tests { #[test] fn t() { assert_eq!(super::f(1), 2); } }\n";
        let sig_src = "pub fn f(x: i64) -> i64 { x + 1 }\n#[cfg(test)] mod tests { #[test] fn t() { assert_eq!(super::f(1), 2); } }\n";

        let body_verdict = evaluate_workspace_scope(&WorkspaceScopeInput {
            members: members.clone(),
            rdeps: rdeps.clone(),
            entries: vec![rs_entry("crates/a/src/lib.rs", "a")],
            modified_sources: vec![("crates/a/src/lib.rs".into(), base_src.into(), body_src.into())],
            ..Default::default()
        });
        assert!(matches!(body_verdict, ScopeVerdict::BodyOnly { ref crates, .. } if crates == &["a"]));

        let scoped_verdict = evaluate_workspace_scope(&WorkspaceScopeInput {
            members: members.clone(),
            rdeps: rdeps.clone(),
            entries: vec![rs_entry("crates/a/src/lib.rs", "a")],
            modified_sources: vec![("crates/a/src/lib.rs".into(), base_src.into(), sig_src.into())],
            ..Default::default()
        });
        assert!(matches!(
            scoped_verdict,
            ScopeVerdict::ScopedCrates { ref packages, ref skipped_packages, .. }
            if packages == &["a", "b"] && skipped_packages == &["c"]
        ));

        let incomplete = evaluate_workspace_scope(&WorkspaceScopeInput {
            members: members.clone(),
            rdeps: rdeps.clone(),
            entries: vec![
                rs_entry("crates/a/src/lib.rs", "a"),
                rs_entry("crates/a/src/other.rs", "a"),
            ],
            modified_sources: vec![("crates/a/src/lib.rs".into(), base_src.into(), base_src.into())],
            ..Default::default()
        });
        assert!(
            matches!(incomplete, ScopeVerdict::ScopedCrates { ref packages, .. } if packages == &["a", "b"]),
            "missing source pair for second modified file must fail closed, got {incomplete:?}"
        );

        let full_verdict = evaluate_workspace_scope(&WorkspaceScopeInput {
            members,
            rdeps,
            entries: vec![rs_entry("crates/a/src/lib.rs", "a")],
            has_skipped_feature_unification: true,
            ..Default::default()
        });
        assert!(matches!(full_verdict, ScopeVerdict::Full { .. }));
    }
}
