//! CLI dispatch for `carnage _link` and `carnage cgr1 build|inspect|query`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use crate::cgr1::eval::{
    Cgr1Decision, Cgr1DiffEntry, Cgr1EditSummary, Cgr1EvalRequest, Cgr1EvalResult, evaluate_cgr1,
};
use crate::cgr1::linker::{run_link_capture, run_rustc_wrapper};
use crate::cgr1::oci::{
    ghcr_pull_cgr1, ghcr_push_cgr1, local_tree_cache_path, resolve_ghcr_repo, resolve_ghcr_token,
};
use crate::cgr1::producer::{
    Cgr1BuildOptions, build_cgr1_archive, compute_cgr1_build_digest,
    discover_cgr1_archive_for_tree, ensure_tree_sha,
};
use crate::cgr1::wire::{Cgr1Archive, Cgr1ByteSource};
use crate::gate::{FileFingerprint, GateDecision, evaluate_gate, fingerprint_source};
use crate::impact::format::{GitMqImpactRequest, GitMqImpactResponse, GitMqItemImpact};

/// Single-fd seek-only byte source (`R: Read + Seek`) with atomic inode snapshot isolation
/// and zero `std::fs::File` type references.
struct Cgr1ReadSeekSource<R: Read + Seek> {
    reader: R,
    len: u64,
}

impl<R: Read + Seek> Cgr1ByteSource for Cgr1ReadSeekSource<R> {
    fn total_len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let end = offset
            .checked_add(len as u64)
            .ok_or("CGR1 file offset overflow")?;
        if end > self.len {
            return Err(format!("CGR1 file read out of bounds ({end} > {})", self.len));
        }
        self.reader
            .seek(SeekFrom::Start(offset))
            .map_err(|e| format!("seek CGR1 to {offset}: {e}"))?;
        let mut buf = vec![0u8; len];
        self.reader
            .read_exact(&mut buf)
            .map_err(|e| format!("read CGR1 {len}B at {offset}: {e}"))?;
        Ok(buf)
    }
}

/// Opens an on-disk `CGR1` archive with ONE persistent seek-only file descriptor.
pub fn open_cgr1_file(path: &Path) -> Result<Cgr1Archive, String> {
    let mut handle = fs::OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|e| format!("open CGR1 {}: {e}", path.display()))?;
    let len = handle
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("seek end CGR1 {}: {e}", path.display()))?;
    Cgr1Archive::from_source(Box::new(Cgr1ReadSeekSource {
        reader: handle,
        len,
    }))
}

/// Reads multiple `(rev, rel)` Git blobs in ONE `git cat-file --batch` invocation.
fn git_cat_file_batch(root: &Path, keys: &[(String, String)]) -> BTreeMap<(String, String), Option<String>> {
    let mut out_map = BTreeMap::new();
    if keys.is_empty() {
        return out_map;
    }
    let Ok(mut child) = Command::new("git")
        .args(["cat-file", "--batch"])
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return out_map;
    };
    let mut out_bytes = Vec::new();
    let status = std::thread::scope(|s| {
        if let Some(mut stdin) = child.stdin.take() {
            s.spawn(move || {
                for (rev, rel) in keys {
                    if writeln!(stdin, "{rev}:{rel}").is_err() {
                        break;
                    }
                }
            });
        }
        if let Some(mut stdout) = child.stdout.take() {
            let _ = stdout.read_to_end(&mut out_bytes);
        }
        child.wait().ok()
    });
    if !status.is_some_and(|st| st.success()) {
        return out_map;
    }
    let buf = &out_bytes;
    let mut pos = 0usize;
    for key in keys {
        let Some(nl_rel) = buf[pos..].iter().position(|&b| b == b'\n') else {
            break;
        };
        let header = String::from_utf8_lossy(&buf[pos..pos + nl_rel]);
        pos += nl_rel + 1;
        if header.ends_with(" missing") {
            out_map.insert(key.clone(), None);
            continue;
        }
        let mut parts = header.split_whitespace();
        let _oid = parts.next();
        let kind = parts.next().unwrap_or("");
        let size: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        if pos + size > buf.len() {
            break;
        }
        let payload = if kind == "blob" {
            Some(String::from_utf8_lossy(&buf[pos..pos + size]).into_owned())
        } else {
            None
        };
        out_map.insert(key.clone(), payload);
        pos += size;
        if pos < buf.len() && buf[pos] == b'\n' {
            pos += 1;
        }
    }
    out_map
}

struct CachedFp {
    fp: FileFingerprint,
    has_span_macro: bool,
}

/// Reusable `CGR1` query session for `git-mq` batches and CI shadow checks.
/// Opens the archive ONCE (single fd + persistent shard cache), computes `build_digest` ONCE,
/// reads Git blobs via `git cat-file --batch`, and caches `SourceFingerprint`s across diffs.
pub struct Cgr1QuerySession {
    root: PathBuf,
    pub archive: Cgr1Archive,
    build_digest: [u8; 32],
    drift_cache: BTreeMap<String, Vec<Cgr1DiffEntry>>,
    fp_cache: BTreeMap<(String, String), Option<CachedFp>>,
}

impl Cgr1QuerySession {
    pub fn open(
        archive_path: &Path,
        ws_root: &Path,
        profile: &str,
        rustflags: &str,
    ) -> Result<Self, String> {
        let root = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
        let archive = open_cgr1_file(archive_path)?;
        let build_digest = compute_cgr1_build_digest(&root, profile, rustflags);
        Ok(Self {
            root,
            archive,
            build_digest,
            drift_cache: BTreeMap::new(),
            fp_cache: BTreeMap::new(),
        })
    }

    fn prefetch_fingerprints(&mut self, base_sha: &str, head_sha: &str, entries: &[(String, String)]) {
        let mut needed: Vec<(String, String)> = Vec::new();
        for (status, rel) in entries {
            if status != "M" || !rel.ends_with(".rs") {
                return;
            }
            let k_old = (base_sha.to_string(), rel.clone());
            let k_new = (head_sha.to_string(), rel.clone());
            if !self.fp_cache.contains_key(&k_old) {
                needed.push(k_old);
            }
            if !self.fp_cache.contains_key(&k_new) {
                needed.push(k_new);
            }
        }
        if needed.is_empty() {
            return;
        }
        needed.sort();
        needed.dedup();
        let blobs = git_cat_file_batch(&self.root, &needed);
fn source_has_macro_call(src: &str, name: &str) -> bool {
    if !src.contains(name) {
        return false;
    }
    let Ok(ts) = src.parse::<proc_macro2::TokenStream>() else {
        return true;
    };
    fn walk(stream: proc_macro2::TokenStream, name: &str) -> bool {
        let tts: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
        for (i, tt) in tts.iter().enumerate() {
            match tt {
                proc_macro2::TokenTree::Ident(id)
                    if {
                        let s = id.to_string();
                        s.strip_prefix("r#").unwrap_or(&s) == name
                    } && matches!(tts.get(i + 1), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '!') =>
                {
                    return true;
                }
                proc_macro2::TokenTree::Group(g) if walk(g.stream(), name) => return true,
                _ => {}
            }
        }
        false
    }
    walk(ts, name)
}

        for key in needed {
            let entry = blobs.get(&key).and_then(|opt| opt.as_deref()).and_then(|src| {
                let fp = fingerprint_source(src).ok()?;
                let has_span_macro =
                    source_has_macro_call(src, "line") || source_has_macro_call(src, "column");
                Some(CachedFp { fp, has_span_macro })
            });
            self.fp_cache.insert(key, entry);
        }
    }

    fn classify_diff(
        &mut self,
        base_sha: &str,
        head_sha: &str,
        pr_entries: &[(String, String)],
    ) -> Cgr1EditSummary {
        self.prefetch_fingerprints(base_sha, head_sha, pr_entries);
        let mut all_body_only = true;
        let mut all_test_only = true;
        let mut has_opaque_macro_edit = false;
        let mut edited_symbols = Vec::new();
        let mut edited_tests = Vec::new();

        for (status, rel) in pr_entries {
            if status != "M" || !rel.ends_with(".rs") {
                all_body_only = false;
                all_test_only = false;
                break;
            }
            let k_old = (base_sha.to_string(), rel.clone());
            let k_new = (head_sha.to_string(), rel.clone());
            let (Some(Some(old_c)), Some(Some(new_c))) =
                (self.fp_cache.get(&k_old), self.fp_cache.get(&k_new))
            else {
                all_body_only = false;
                all_test_only = false;
                break;
            };
            let (old_fp, new_fp) = (&old_c.fp, &new_c.fp);
            if old_fp.external_refs_hash != new_fp.external_refs_hash
                || old_c.has_span_macro
                || new_c.has_span_macro
            {
                has_opaque_macro_edit = true;
            }
            let owner_units: Vec<(crate::cgr1::Cgr1TargetKind, String, String)> = self
                .archive
                .dir
                .find_input_units(rel)
                .map(|uids| {
                    uids.iter()
                        .map(|&u| {
                            let ud = &self.archive.dir.units[u as usize];
                            (ud.target_kind, ud.crate_name.clone(), ud.target_name.clone())
                        })
                        .collect()
                })
                .unwrap_or_default();
            let owner_crates: BTreeSet<String> = owner_units
                .iter()
                .map(|(_, c, _)| c.clone())
                .collect();

            match evaluate_gate(old_fp, new_fp) {
                GateDecision::BodyOnly { changed_fns } => {
                    all_test_only = false;
                    for f in changed_fns {
                        if owner_units.is_empty() {
                            edited_symbols.push(f);
                        } else {
                            let mut seen = BTreeSet::new();
                            for (tkind, cname, tname) in &owner_units {
                                let q = qualified_symbol_for_unit_file(rel, *tkind, cname, tname, &f);
                                if seen.insert(q.clone()) {
                                    edited_symbols.push(q);
                                }
                            }
                        }
                    }
                }
                GateDecision::TestOnly { changed_tests } => {
                    all_body_only = false;
                    for t in changed_tests {
                        if owner_units.is_empty() {
                            edited_symbols.push(t.clone());
                            edited_tests.push((String::new(), t));
                        } else {
                            let mut seen = BTreeSet::new();
                            for (tkind, cname, tname) in &owner_units {
                                let q = qualified_symbol_for_unit_file(rel, *tkind, cname, tname, &t);
                                if seen.insert(q.clone()) {
                                    edited_symbols.push(q);
                                }
                            }
                            for c in &owner_crates {
                                edited_tests.push((c.clone(), t.clone()));
                            }
                        }
                    }
                }
                GateDecision::NoChange => {}
                GateDecision::Fallback { .. } => {
                    all_body_only = false;
                    all_test_only = false;
                    break;
                }
            }
        }

        Cgr1EditSummary {
            body_only_verified: all_body_only && !edited_symbols.is_empty(),
            test_only_verified: all_test_only && !edited_tests.is_empty(),
            edited_symbols,
            edited_tests,
            has_opaque_macro_edit,
        }
    }

    /// Evaluates one `(base_sha, head_sha, pr_entries)` diff using the cached archive, digest,
    /// tree_sha identity, drift diff, and blob fingerprints.
    pub fn evaluate_entries(
        &mut self,
        base_sha: &str,
        head_sha: &str,
        pr_entries: &[(String, String)],
    ) -> Cgr1EvalResult {
        let base_tree = match ensure_tree_sha(&self.root, base_sha) {
            Ok(t) => t,
            Err(e) => {
                return Cgr1EvalResult {
                    decision: Cgr1Decision::Full { reason: e },
                    shards_loaded: 0,
                };
            }
        };
        let head_tree = match ensure_tree_sha(&self.root, head_sha) {
            Ok(t) => t,
            Err(e) => {
                return Cgr1EvalResult {
                    decision: Cgr1Decision::Full { reason: e },
                    shards_loaded: 0,
                };
            }
        };

        let drift_changes = if self.archive.header.baseline_sha != base_tree {
            if let Some(cached) = self.drift_cache.get(&base_tree) {
                cached.clone()
            } else {
                // On shallow clones missing an older `latest` baseline tree, `read_tree_diff_entries`
                // returns Err and we inject a synthetic structural drift to fail closed to Full.
                let d: Vec<Cgr1DiffEntry> =
                    read_tree_diff_entries(&self.root, &self.archive.header.baseline_sha, &base_tree)
                        .unwrap_or_else(|_| vec![("A".into(), "Cargo.toml".into())])
                        .into_iter()
                        .map(|(status, path)| Cgr1DiffEntry { status, path })
                        .collect();
                self.drift_cache.insert(base_tree.clone(), d.clone());
                d
            }
        } else {
            Vec::new()
        };

        let edit_summary = self.classify_diff(&base_tree, &head_tree, pr_entries);
        let pr_changes = pr_entries
            .iter()
            .map(|(status, path)| Cgr1DiffEntry {
                status: status.clone(),
                path: path.clone(),
            })
            .collect();
        let req = Cgr1EvalRequest {
            expected_baseline_sha: base_tree,
            expected_build_digest: self.build_digest,
            drift_changes,
            pr_changes,
            edit_summary,
        };
        evaluate_cgr1(&mut self.archive, &req)
    }
}

/// Computes `(status, path)` diff entries directly between two Git tree/commit SHAs.
pub fn read_tree_diff_entries(
    root: &Path,
    base_rev: &str,
    head_rev: &str,
) -> Result<Vec<(String, String)>, String> {
    let out = Command::new("git")
        .args([
            "diff",
            "--name-status",
            "-z",
            "--no-renames",
            base_rev,
            head_rev,
        ])
        .current_dir(root)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("git diff {base_rev}..{head_rev}: {e}"))?;
    if !out.status.success() {
        return Err(format!("git diff {base_rev}..{head_rev} failed"));
    }
    let parts: Vec<&[u8]> = out
        .stdout
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .collect();
    if !parts.len().is_multiple_of(2) {
        return Err("malformed git diff output".into());
    }
    let mut res = Vec::with_capacity(parts.len() / 2);
    let mut it = parts.into_iter();
    while let (Some(st), Some(p)) = (it.next(), it.next()) {
        res.push((
            String::from_utf8_lossy(st).into_owned(),
            String::from_utf8_lossy(p).into_owned(),
        ));
    }
    Ok(res)
}

fn qualified_symbol_for_unit_file(
    rel: &str,
    tkind: crate::cgr1::Cgr1TargetKind,
    crate_name: &str,
    target_name: &str,
    fn_name: &str,
) -> String {
    match tkind {
        crate::cgr1::Cgr1TargetKind::Integration | crate::cgr1::Cgr1TargetKind::CustomHarness => {
            let root_ident = target_name.replace('-', "_");
            let after_tests = rel
                .split_once("/tests/")
                .map(|(_, r)| r)
                .or_else(|| rel.strip_prefix("tests/"));
            let Some(sub) = after_tests else {
                return format!("{root_ident}::{fn_name}");
            };
            let direct = format!("{target_name}.rs");
            if sub == direct {
                return format!("{root_ident}::{fn_name}");
            }
            let dir_prefix = format!("{target_name}/");
            let inner = sub.strip_prefix(&dir_prefix).unwrap_or(sub);
            qualify_subpath(&root_ident, inner, fn_name, true)
        }
        crate::cgr1::Cgr1TargetKind::Bin | crate::cgr1::Cgr1TargetKind::BinTest => {
            let root_ident = target_name.replace('-', "_");
            let after_src = rel
                .split_once("/src/")
                .map(|(_, r)| r)
                .or_else(|| rel.strip_prefix("src/"));
            let Some(sub) = after_src else {
                return format!("{root_ident}::{fn_name}");
            };
            let bin_file = format!("bin/{target_name}.rs");
            if sub == "main.rs" || sub == bin_file {
                return format!("{root_ident}::{fn_name}");
            }
            let bin_dir = format!("bin/{target_name}/");
            let inner = sub.strip_prefix(&bin_dir).unwrap_or(sub);
            qualify_subpath(&root_ident, inner, fn_name, true)
        }
        crate::cgr1::Cgr1TargetKind::Lib | crate::cgr1::Cgr1TargetKind::LibRlib => {
            let crate_ident = crate_name.replace('-', "_");
            let after_src = rel
                .split_once("/src/")
                .map(|(_, r)| r)
                .or_else(|| rel.strip_prefix("src/"));
            let Some(sub) = after_src else {
                return format!("{crate_ident}::{fn_name}");
            };
            qualify_subpath(&crate_ident, sub, fn_name, false)
        }
    }
}

fn qualify_subpath(root_ident: &str, sub: &str, fn_name: &str, is_main_root: bool) -> String {
    let comps: Vec<&str> = sub.split('/').filter(|c| !c.is_empty()).collect();
    let mut parts: Vec<&str> = vec![root_ident];
    for (i, c) in comps.iter().enumerate() {
        if i + 1 == comps.len() {
            let stem = c.strip_suffix(".rs").unwrap_or(c);
            let is_root_stem = if is_main_root {
                comps.len() == 1 && stem == "main"
            } else {
                comps.len() == 1 && stem == "lib"
            };
            if stem != "mod" && !is_root_stem {
                parts.push(stem);
            }
        } else {
            parts.push(c);
        }
    }
    parts.push(fn_name);
    parts.join("::")
}

/// Opt-in `git-mq` JSON v1 batch fast path (`CARNAGE_CGR1_GIT_MQ=1`).
/// Shares one `Cgr1QuerySession` (one fd, one `build_digest`, one drift diff, cached blobs/shards)
/// across all queued commits with zero `cargo metadata` and zero untouched-file parsing.
pub(crate) fn try_git_mq_batch_via_cgr1(
    root: &Path,
    req: &GitMqImpactRequest,
) -> Option<GitMqImpactResponse> {
    let enabled = env::var("CARNAGE_CGR1_GIT_MQ")
        .is_ok_and(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes"));
    if !enabled || req.changes.is_empty() {
        return None;
    }
    if req.changes.iter().any(|c| c.head_sha.is_none()) {
        return None;
    }
    let rustflags = env::var("CARNAGE_CI_RUSTFLAGS")
        .or_else(|_| env::var("RUSTFLAGS"))
        .unwrap_or_default();
    let profile = env::var("CARNAGE_CGR1_PROFILE").unwrap_or_else(|_| "debug".into());
    let base_tree = ensure_tree_sha(root, &req.base_sha).ok();
    let digest = compute_cgr1_build_digest(root, &profile, &rustflags);
    let archive_path =
        discover_cgr1_archive_for_tree(root, base_tree.as_deref(), Some(&digest), "", "")?;
    let mut session = Cgr1QuerySession::open(&archive_path, root, &profile, &rustflags).ok()?;
    let has_ratchet_file = root.join(".carnage/ratchet.txt").is_file();

    let mut results = BTreeMap::new();
    for change in &req.changes {
        let entries: Vec<(String, String)> = if !change.file_changes.is_empty() {
            change
                .file_changes
                .iter()
                .map(|fc| (fc.status.clone(), fc.path.clone()))
                .collect()
        } else {
            change
                .paths
                .iter()
                .map(|p| ("M".to_string(), p.clone()))
                .collect()
        };
        if entries.is_empty() {
            results.insert(
                change.id.clone(),
                GitMqItemImpact {
                    mode: "barrier".into(),
                    barrier_class: "structural".into(),
                    reason: Some("empty change list; failing closed".into()),
                    affected: Vec::new(),
                    verify: Vec::new(),
                    fast_lane: false,
                },
            );
            continue;
        }
        let any_unresolved_data_unit = session.archive.dir.units.iter().any(|u| {
            (u.flags & crate::cgr1::UNIT_FLAG_HAS_DATA_INCLUDE) != 0
                && (u.flags & crate::cgr1::UNIT_FLAG_INCOMPLETE) != 0
        });
        if !any_unresolved_data_unit
            && entries.iter().all(|(_, p)| {
                crate::ci::scope::is_non_code_path(p)
                    && session.archive.dir.find_input_units(p).is_none()
            })
        {
            let has_ratchet = entries.iter().any(|(_, p)| crate::ci::scope::is_ratchet_path(p));
            let ratchet_unsafe = has_ratchet
                && entries.iter().any(|(st, p)| {
                    if !crate::ci::scope::is_ratchet_path(p) {
                        return false;
                    }
                    let abs = root.join(p);
                    st == "D"
                        || !abs.is_file()
                        || fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_symlink())
                });
            if ratchet_unsafe {
                results.insert(
                    change.id.clone(),
                    GitMqItemImpact {
                        mode: "barrier".into(),
                        barrier_class: "structural".into(),
                        reason: Some("ratchet baseline removed or symlinked".into()),
                        affected: Vec::new(),
                        verify: Vec::new(),
                        fast_lane: false,
                    },
                );
                continue;
            }
            let verify = if has_ratchet {
                vec!["ratchet".into()]
            } else {
                Vec::new()
            };
            results.insert(
                change.id.clone(),
                GitMqItemImpact {
                    mode: "scoped".into(),
                    barrier_class: "none".into(),
                    reason: Some(if has_ratchet {
                        "ratchet-only change".into()
                    } else {
                        "non-code change".into()
                    }),
                    affected: Vec::new(),
                    verify,
                    fast_lane: true,
                },
            );
            continue;
        }

        let head = change.head_sha.as_deref().unwrap_or(&req.base_sha);
        let eval = session.evaluate_entries(&req.base_sha, head, &entries);
        let item = match eval.decision {
            Cgr1Decision::NoTargets => GitMqItemImpact {
                mode: "scoped".into(),
                barrier_class: "none".into(),
                reason: Some("no impacted targets".into()),
                affected: Vec::new(),
                verify: Vec::new(),
                fast_lane: true,
            },
            Cgr1Decision::Narrow {
                targets,
                affected_units,
                ..
            } => build_cgr1_git_mq_scoped(&targets, &affected_units, has_ratchet_file, true),
            Cgr1Decision::ScopedUnits {
                targets,
                affected_units,
                ..
            } => build_cgr1_git_mq_scoped(&targets, &affected_units, has_ratchet_file, false),
            Cgr1Decision::Full { reason } => GitMqItemImpact {
                mode: "barrier".into(),
                barrier_class: "structural".into(),
                reason: Some(reason),
                affected: Vec::new(),
                verify: Vec::new(),
                fast_lane: false,
            },
        };
        results.insert(change.id.clone(), item);
    }
    Some(GitMqImpactResponse {
        schema_version: 1,
        results,
    })
}

fn build_cgr1_git_mq_scoped(
    test_targets: &[String],
    affected_units: &[String],
    has_ratchet_file: bool,
    fast_lane: bool,
) -> GitMqItemImpact {
    let mut crates = BTreeSet::new();
    for u in affected_units {
        if let Some(c) = u.split(':').next()
            && !c.is_empty()
        {
            crates.insert(c.to_string());
        }
    }
    let mut verify = BTreeSet::new();
    for c in &crates {
        let mut clippy_lbl = String::from("clippy:");
        clippy_lbl.push_str(c);
        verify.insert(clippy_lbl);
        let mut doc_lbl = String::from("doc:");
        doc_lbl.push_str(c);
        verify.insert(doc_lbl);
    }
    for t in test_targets {
        verify.insert(t.clone());
    }
    if has_ratchet_file {
        verify.insert("ratchet".into());
    }
    GitMqItemImpact {
        mode: "scoped".into(),
        barrier_class: "none".into(),
        reason: None,
        affected: crates.into_iter().collect(),
        verify: verify.into_iter().collect(),
        fast_lane,
    }
}

/// Evaluates a Git diff (`base_sha..head_sha`) against an on-disk `CGR1` archive with ZERO
/// `cargo metadata` calls and ZERO untouched-file parsing.
pub fn query_cgr1_for_diff(
    archive_path: &Path,
    ws_root: &Path,
    base_sha: &str,
    head_sha: &str,
    profile: &str,
    rustflags: &str,
) -> Result<Cgr1EvalResult, String> {
    let mut session = Cgr1QuerySession::open(archive_path, ws_root, profile, rustflags)?;
    let base_tree = ensure_tree_sha(&session.root, base_sha)?;
    let head_tree = ensure_tree_sha(&session.root, head_sha)?;
    let pr_raw = read_tree_diff_entries(&session.root, &base_tree, &head_tree)?;
    Ok(session.evaluate_entries(&base_tree, &head_tree, &pr_raw))
}

/// Dispatches `carnage _link ...`, `carnage _rustc ...`, and `carnage cgr1 ...`.
pub fn maybe_run_cgr1_cli() -> Option<ExitCode> {
    let mut args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("carnage") {
        args.remove(1);
    }
    match args.get(1).map(String::as_str) {
        Some("_link") => Some(run_link_capture(&args[2..])),
        Some("_rustc") => Some(run_rustc_wrapper(&args[2..])),
        Some("cgr1") => Some(run_cgr1_subcommand(&args[2..])),
        _ => None,
    }
}

fn run_cgr1_subcommand(args: &[String]) -> ExitCode {
    let sub = args.first().map(String::as_str).unwrap_or("help");
    match sub {
        "build" => run_cgr1_build_cli(&args[1..]),
        "inspect" => run_cgr1_inspect_cli(&args[1..]),
        "query" => run_cgr1_query_cli(&args[1..]),
        "pull" => run_cgr1_pull_cli(&args[1..]),
        "push" => run_cgr1_push_cli(&args[1..]),
        _ => {
            eprintln!(
                "Usage:\n  carnage cgr1 build -w <ws> [--out <path>] [--profile debug|release] [--publish-mq]\n  carnage cgr1 inspect <archive> [--units] [--explain-file <rel>]\n  carnage cgr1 query <archive> -w <ws> --base <sha> --head <sha>\n  carnage cgr1 pull -w <ws> --base <rev> [--repo <owner/repo>] [--profile debug|release]\n  carnage cgr1 push <archive> -w <ws> [--repo <owner/repo>] [--profile debug|release]"
            );
            ExitCode::from(2)
        }
    }
}

fn run_cgr1_pull_cli(args: &[String]) -> ExitCode {
    let mut ws = PathBuf::from(".");
    let mut base = String::from("HEAD");
    let mut profile = String::from("debug");
    let mut rustflags = String::new();
    let mut repo_opt = resolve_ghcr_repo();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-w" | "--workspace" if i + 1 < args.len() => {
                ws = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--base" if i + 1 < args.len() => {
                base = args[i + 1].clone();
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                profile = args[i + 1].clone();
                i += 2;
            }
            "--rustflags" if i + 1 < args.len() => {
                rustflags = args[i + 1].clone();
                i += 2;
            }
            "--repo" if i + 1 < args.len() => {
                repo_opt = Some(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }
    let Some(repo) = repo_opt else {
        eprintln!("carnage cgr1 pull: missing --repo or GITHUB_REPOSITORY");
        return ExitCode::from(2);
    };
    let root = fs::canonicalize(&ws).unwrap_or(ws);
    let tree_sha = match ensure_tree_sha(&root, &base) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("carnage cgr1 pull: {e}");
            return ExitCode::from(1);
        }
    };
    let digest = compute_cgr1_build_digest(&root, &profile, &rustflags);
    let dest = local_tree_cache_path(&tree_sha, &digest);
    let token = resolve_ghcr_token();
    match ghcr_pull_cgr1(&repo, token.as_deref(), &tree_sha, digest, &dest) {
        Ok(Some(st)) => {
            println!(
                "CGR1 pull HIT: {} ({} bytes, {:.1} ms, local={}) -> {}",
                st.tag,
                st.bytes,
                st.elapsed_ms,
                st.from_local_cache,
                st.path.display()
            );
            ExitCode::SUCCESS
        }
        Ok(None) => {
            println!("CGR1 pull MISS: tree={tree_sha}");
            ExitCode::from(3)
        }
        Err(e) => {
            eprintln!("carnage cgr1 pull error: {e}");
            ExitCode::from(1)
        }
    }
}

fn run_cgr1_push_cli(args: &[String]) -> ExitCode {
    let Some(archive_str) = args.first() else {
        eprintln!("carnage cgr1 push: missing archive path");
        return ExitCode::from(2);
    };
    let mut ws = PathBuf::from(".");
    let mut profile = String::from("debug");
    let mut rustflags = String::new();
    let mut repo_opt = resolve_ghcr_repo();
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-w" | "--workspace" if i + 1 < args.len() => {
                ws = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                profile = args[i + 1].clone();
                i += 2;
            }
            "--rustflags" if i + 1 < args.len() => {
                rustflags = args[i + 1].clone();
                i += 2;
            }
            "--repo" if i + 1 < args.len() => {
                repo_opt = Some(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }
    let Some(repo) = repo_opt else {
        eprintln!("carnage cgr1 push: missing --repo or GITHUB_REPOSITORY");
        return ExitCode::from(2);
    };
    let Some(token) = resolve_ghcr_token() else {
        eprintln!("carnage cgr1 push: missing GITHUB_TOKEN / CARNAGE_CGR1_GHCR_TOKEN");
        return ExitCode::from(2);
    };
    let root = fs::canonicalize(&ws).unwrap_or(ws);
    let archive_path = Path::new(archive_str);
    let arch = match open_cgr1_file(archive_path) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("carnage cgr1 push: invalid archive: {e}");
            return ExitCode::from(1);
        }
    };
    let digest = compute_cgr1_build_digest(&root, &profile, &rustflags);
    match ghcr_push_cgr1(&repo, &token, &arch.header.baseline_sha, digest, archive_path) {
        Ok(st) => {
            println!(
                "CGR1 push OK: {} ({} bytes, {:.1} ms, skipped={})",
                st.tag, st.bytes, st.elapsed_ms, st.skipped_existing
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("carnage cgr1 push error: {e}");
            ExitCode::from(1)
        }
    }
}

fn run_cgr1_build_cli(args: &[String]) -> ExitCode {
    let mut ws = PathBuf::from(".");
    let mut opts = Cgr1BuildOptions::default();
    let mut json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-w" | "--workspace" if i + 1 < args.len() => {
                ws = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                opts.out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                opts.profile = args[i + 1].clone();
                i += 2;
            }
            "--publish-mq" => {
                opts.publish_mq = true;
                i += 1;
            }
            "--json" => {
                json = true;
                opts.quiet = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    match build_cgr1_archive(&ws, &opts) {
        Ok(rep) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "CGR1 built: {} ({} bytes, {} units, {} nodes, {} edges, {} listed tests, {} incomplete) in {:.1} ms",
                    rep.archive_path.display(),
                    rep.archive_bytes,
                    rep.units,
                    rep.total_nodes,
                    rep.total_edges,
                    rep.total_listed_tests,
                    rep.incomplete_units,
                    rep.elapsed_ms
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("carnage cgr1 build error: {e}");
            ExitCode::from(1)
        }
    }
}

fn run_cgr1_inspect_cli(args: &[String]) -> ExitCode {
    let Some(path_str) = args.first() else {
        eprintln!("carnage cgr1 inspect: missing archive path");
        return ExitCode::from(2);
    };
    let mut explain_file: Option<String> = None;
    let mut explain_sym: Option<String> = None;
    let mut list_units = false;
    let mut i = 1usize;
    while i < args.len() {
        if args[i] == "--explain-file" && i + 1 < args.len() {
            explain_file = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--explain-symbol" && i + 1 < args.len() {
            explain_sym = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--units" {
            list_units = true;
            i += 1;
        } else {
            i += 1;
        }
    }
    let mut archive = match open_cgr1_file(Path::new(path_str)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("invalid CGR1: {e}");
            return ExitCode::from(1);
        }
    };
    println!(
        "CGR1 v{} baseline={} units={} inputs={} bin_consumers={} dir_len={}B crc=0x{:08x}",
        archive.header.version,
        archive.header.baseline_sha,
        archive.header.unit_count,
        archive.dir.all_inputs.len(),
        archive.dir.bin_to_consumers.len(),
        archive.header.dir_len,
        archive.header.header_dir_crc
    );
    if list_units {
        for (idx, u) in archive.dir.units.iter().enumerate() {
            println!(
                "  [{idx:2}] {:40} kind={:?} flags=0x{:02x} inputs={} shard={}B",
                u.unit_key,
                u.target_kind,
                u.flags,
                u.inputs.len(),
                u.shard_len
            );
        }
    }
    if let Some(f) = &explain_file {
        match archive.dir.find_input_units(f) {
            Some(uids) => {
                let names: Vec<&str> = uids
                    .iter()
                    .map(|&u| archive.dir.units[u as usize].unit_key.as_str())
                    .collect();
                println!("owners({f}): {}", names.join(", "));
            }
            None => println!("owners({f}): <unindexed -> FailClosed Full>"),
        }
    }
    if let (Some(f), Some(sym)) = (explain_file.as_deref(), explain_sym.as_deref()) {
        let req = Cgr1EvalRequest {
            expected_baseline_sha: archive.header.baseline_sha.clone(),
            expected_build_digest: archive.header.build_digest,
            drift_changes: Vec::new(),
            pr_changes: vec![Cgr1DiffEntry {
                status: "M".into(),
                path: f.to_string(),
            }],
            edit_summary: Cgr1EditSummary {
                body_only_verified: true,
                test_only_verified: false,
                edited_symbols: vec![sym.to_string()],
                edited_tests: Vec::new(),
                has_opaque_macro_edit: false,
            },
        };
        let res = crate::cgr1::evaluate_cgr1(&mut archive, &req);
        println!("eval({f}::{sym}): {:#?}", res.decision);
    }
    ExitCode::SUCCESS
}

fn run_cgr1_query_cli(args: &[String]) -> ExitCode {
    let Some(path_str) = args.first() else {
        eprintln!("carnage cgr1 query: missing archive path");
        return ExitCode::from(2);
    };
    let mut ws = PathBuf::from(".");
    let mut base = String::from("HEAD~1");
    let mut head = String::from("HEAD");
    let mut profile = String::from("debug");
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-w" | "--workspace" if i + 1 < args.len() => {
                ws = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--base" if i + 1 < args.len() => {
                base = args[i + 1].clone();
                i += 2;
            }
            "--head" if i + 1 < args.len() => {
                head = args[i + 1].clone();
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                profile = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }
    match query_cgr1_for_diff(Path::new(path_str), &ws, &base, &head, &profile, "") {
        Ok(res) => {
            match res.decision {
                Cgr1Decision::NoTargets => println!("CGR1: no-targets (shards_loaded=0)"),
                Cgr1Decision::Narrow {
                    targets,
                    widened_units,
                    shards_loaded,
                    ..
                } => {
                    println!(
                        "CGR1: narrow (shards_loaded={shards_loaded}, widened={}) targets={}",
                        widened_units.len(),
                        targets.join(", ")
                    );
                }
                Cgr1Decision::ScopedUnits {
                    targets,
                    reason,
                    shards_loaded,
                    ..
                } => {
                    println!(
                        "CGR1: scoped-units (shards_loaded={shards_loaded}, reason={reason}) targets={}",
                        targets.join(", ")
                    );
                }
                Cgr1Decision::Full { reason } => {
                    println!("CGR1: full (reason={reason})");
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("carnage cgr1 query error: {e}");
            ExitCode::from(1)
        }
    }
}
