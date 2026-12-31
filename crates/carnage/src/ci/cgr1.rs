//! `CGR1` GHCR OCI selection, target-plan narrowing, and post-run indexing/splicing for `carnage ci`.
#![forbid(unsafe_code)]

use std::collections::{BTreeSet, VecDeque};
use std::env;
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::{CiOptions, CiPlan, env_bool, executor, scope};
use crate::cgr1::wire::{Cgr1Directory, Cgr1TargetKind};
use crate::seed;

pub(super) type Cgr1SpliceCtx = (PathBuf, String, String, Vec<String>);

/// Ensures non-full `CGR1` / `git-mq` target plans compile with `--workspace --no-run` whenever
/// skipped workspace members would otherwise drop unified features on the planned test crates.
pub(super) fn apply_feature_unification_guard(root: &Path, plan: &mut executor::TargetPlan) {
    if plan.full || !plan.has_tests() {
        return;
    }
    let planned_crates = plan.test_crates();
    if planned_crates.is_empty() {
        return;
    }
    match scope::load_workspace_graph(root, false) {
        Ok(ws) => {
            if planned_crates.len() < ws.members.len()
                && ws.has_skipped_feature_unification(&planned_crates)
            {
                plan.compile_workspace_for_features = true;
            }
        }
        Err(_) => {
            // Fail closed on metadata error: preserve workspace compilation features.
            plan.compile_workspace_for_features = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn try_cgr1_ghcr_select(
    root: &Path,
    opts: &CiOptions,
    resolved_rustflags: &str,
    digest: [u8; 32],
    with_ratchet: bool,
    target_plan: &mut executor::TargetPlan,
    silent: bool,
    gha: bool,
) -> (Option<PathBuf>, Option<Cgr1SpliceCtx>) {
    let Some(base) = opts.base_sha.as_deref() else {
        return (None, None);
    };
    let (Ok(base_tree), Ok(head_tree)) = (
        crate::cgr1::producer::ensure_tree_sha(root, base),
        crate::cgr1::producer::ensure_tree_sha(root, &opts.head_sha),
    ) else {
        return (None, None);
    };
    let pull_disabled = env_bool("CARNAGE_CGR1_DISABLE_PULL");
    let pull_res = if pull_disabled {
        Ok(None)
    } else if let Some(repo) = crate::cgr1::oci::resolve_ghcr_repo() {
        let dest = crate::cgr1::oci::local_tree_cache_path(&base_tree, &digest);
        let token = crate::cgr1::oci::resolve_ghcr_token();
        crate::cgr1::oci::ghcr_pull_cgr1(&repo, token.as_deref(), &base_tree, digest, &dest)
    } else {
        Ok(None)
    };
    match pull_res {
        Ok(Some(st)) => {
            let t_q = Instant::now();
            match crate::cgr1::producer::query_cgr1_for_diff(
                &st.path,
                root,
                &base_tree,
                &head_tree,
                &opts.profile,
                resolved_rustflags,
            ) {
                Ok(eval_res) => {
                    let q_ms = t_q.elapsed().as_secs_f64() * 1000.0;
                    if !silent {
                        let mark = if gha { "\x1b[1;32m✓\x1b[0m" } else { "✓" };
                        let kind = match &eval_res.decision {
                            crate::cgr1::Cgr1Decision::Narrow { targets, .. } => {
                                format!("narrow({} targets)", targets.len())
                            }
                            crate::cgr1::Cgr1Decision::ScopedUnits { targets, .. } => {
                                format!("scoped-units({} targets)", targets.len())
                            }
                            crate::cgr1::Cgr1Decision::NoTargets => "no-targets".into(),
                            crate::cgr1::Cgr1Decision::Full { reason } => format!("full({reason})"),
                        };
                        println!(
                            "{mark} CGR1 GHCR hit (tree={}, {} KB, pull={:.0} ms, query={:.1} ms, shards={}, {})",
                            &base_tree[..12],
                            st.bytes / 1024,
                            st.elapsed_ms,
                            q_ms,
                            eval_res.shards_loaded,
                            kind
                        );
                    }
                    let mut splice_ctx = None;
                    let diff_ents =
                        crate::cgr1::cli::read_tree_diff_entries(root, &base_tree, &head_tree).ok();
                    let edited_paths: Vec<String> = diff_ents
                        .as_ref()
                        .map(|ents| ents.iter().map(|(_, p)| p.clone()).collect())
                        .unwrap_or_default();
                    let base_arch = crate::cgr1::open_cgr1_file(&st.path).ok();
                    if !env_bool("CARNAGE_CGR1_SHADOW")
                        && let Some(cgr_plan) = target_plan_from_cgr1(
                            &eval_res.decision,
                            with_ratchet,
                            base_arch.as_ref().map(|a| &a.dir),
                            &edited_paths,
                        )
                    {
                        let can_splice = matches!(
                            eval_res.decision,
                            crate::cgr1::Cgr1Decision::Narrow { .. }
                        ) && diff_ents.as_ref().is_some_and(|ents| {
                            !ents.is_empty()
                                && ents.iter().all(|(s, p)| s == "M" && p.ends_with(".rs"))
                        }) && base_arch.as_ref().is_some_and(|arch| {
                            plan_compiles_all_owning_units(&cgr_plan, &arch.dir, &edited_paths)
                        });
                        *target_plan = cgr_plan;
                        if can_splice {
                            splice_ctx = Some((st.path.clone(), base_tree, head_tree, edited_paths));
                        }
                    }
                    (Some(st.path), splice_ctx)
                }
                Err(e) => {
                    if !silent {
                        println!("ℹ CGR1 query fallback ({e}) — running standard verification");
                    }
                    (Some(st.path), None)
                }
            }
        }
        Ok(None) => {
            if !silent {
                let why = if pull_disabled {
                    "disabled via CARNAGE_CGR1_DISABLE_PULL"
                } else {
                    "not cached in GHCR yet"
                };
                println!(
                    "ℹ CGR1 GHCR miss (tree={}, {why}) — fallback to standard verification",
                    &base_tree[..12]
                );
            }
            (None, None)
        }
        Err(e) => {
            if !silent {
                println!(
                    "ℹ CGR1 GHCR pull fallback (tree={}, {e}) — running standard verification",
                    &base_tree[..12]
                );
            }
            (None, None)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn publish_cgr1_after_run(
    root: &Path,
    opts: &CiOptions,
    plan: &CiPlan,
    cgr1_build_digest: Option<[u8; 32]>,
    cgr1_ghcr_enabled: bool,
    is_full_plan: bool,
    used_live_capture: bool,
    live_cgr1_session: Option<crate::cgr1::producer::Cgr1LiveCaptureSession>,
    cgr1_splice_ctx: Option<Cgr1SpliceCtx>,
    captured_json: &[u8],
    silent: bool,
) {
    let t_cgr = Instant::now();
    let head_tree = crate::cgr1::producer::ensure_tree_sha(root, &opts.head_sha).ok();
    let digest = cgr1_build_digest.unwrap_or_else(|| {
        crate::cgr1::producer::compute_cgr1_build_digest(
            root,
            &opts.profile,
            &plan.resolved_rustflags,
        )
    });
    let out_path = if opts.save_ws_seed && env_bool("CARNAGE_CGR1_SAVE") {
        seed::ws::ws_seed_dir_for(&plan.env_key, &plan.deps_hash).join("cgr1.bin")
    } else if let Some(ht) = &head_tree {
        crate::cgr1::oci::local_tree_cache_path(ht, &digest)
    } else {
        root.join("target/carnage-cgr1.bin")
    };
    let cgr_opts = crate::cgr1::producer::Cgr1BuildOptions {
        profile: opts.profile.clone(),
        rustflags: plan.resolved_rustflags.clone(),
        out_path: Some(out_path),
        carnage_bin: env::current_exe().ok(),
        publish_mq: false,
        quiet: silent,
    };
    let built_rep = if used_live_capture
        && let Some(session) = live_cgr1_session
    {
        if is_full_plan {
            Some(crate::cgr1::producer::finish_live_capture(
                session,
                root,
                &cgr_opts,
                captured_json,
                t_cgr,
            ))
        } else if let Some((base_arch, base_tree, h_tree, edited_files)) = cgr1_splice_ctx {
            Some(crate::cgr1::producer::splice_cgr1_archive(
                session,
                &base_arch,
                root,
                &base_tree,
                &h_tree,
                &edited_files,
                &cgr_opts,
                captured_json,
                t_cgr,
            ))
        } else {
            None
        }
    } else if opts.save_ws_seed && env_bool("CARNAGE_CGR1_SAVE") {
        Some(crate::cgr1::producer::build_cgr1_archive(root, &cgr_opts))
    } else {
        None
    };

    let Some(res) = built_rep else { return };
    match res {
        Ok(rep) => {
            if !silent {
                println!(
                    "✓ CGR1 indexed (tree={}, {} KB, {} units, {:.0} ms)",
                    &rep.baseline_sha[..rep.baseline_sha.len().min(12)],
                    rep.archive_bytes / 1024,
                    rep.units,
                    rep.elapsed_ms
                );
            }
            if cgr1_ghcr_enabled
                && !env_bool("CARNAGE_IS_FORK_PR")
                && let (Some(repo), Some(token)) = (
                    crate::cgr1::oci::resolve_ghcr_repo(),
                    crate::cgr1::oci::resolve_ghcr_token(),
                )
            {
                match crate::cgr1::oci::ghcr_push_cgr1(
                    &repo,
                    &token,
                    &rep.baseline_sha,
                    digest,
                    &rep.archive_path,
                ) {
                    Ok(pst) if !silent => println!(
                        "✓ CGR1 GHCR push ({}, {} KB, {:.0} ms, skipped={})",
                        pst.tag,
                        pst.bytes / 1024,
                        pst.elapsed_ms,
                        pst.skipped_existing
                    ),
                    Err(e) if !silent => eprintln!("⚠ CGR1 GHCR push skipped: {e}"),
                    _ => {}
                }
            }
        }
        Err(e) if !silent => {
            if is_full_plan {
                eprintln!("⚠ CGR1 save failed: {e}");
            } else {
                println!("ℹ CGR1 PR splice skipped ({e})");
            }
        }
        Err(_) => {}
    }
}

fn plan_compiles_unit(plan: &executor::TargetPlan, dir: &Cgr1Directory, uid: u32) -> bool {
    if plan.full {
        return true;
    }
    let Some(u) = dir.units.get(uid as usize) else {
        return false;
    };
    let pkg = &u.crate_name;
    match u.target_kind {
        Cgr1TargetKind::Lib => {
            plan.test_all.contains(pkg)
                || plan.test_lib_all.contains(pkg)
                || plan.test_lib_exact.contains_key(pkg)
        }
        Cgr1TargetKind::LibRlib => {
            if plan.test_all.contains(pkg)
                || plan.test_integ_all.iter().any(|(c, _)| c == pkg)
                || plan.test_integ_exact.keys().any(|(c, _)| c == pkg)
            {
                return true;
            }
            let mut visited = BTreeSet::new();
            let mut q = VecDeque::new();
            for &rdep in dir.unit_rdeps.neighbors(uid as usize) {
                if visited.insert(rdep) {
                    q.push_back(rdep);
                }
            }
            while let Some(r) = q.pop_front() {
                if let Some(ru) = dir.units.get(r as usize)
                    && ru.crate_name != *pkg
                    && plan_compiles_unit(plan, dir, r)
                {
                    return true;
                }
                for &nxt in dir.unit_rdeps.neighbors(r as usize) {
                    if visited.insert(nxt) {
                        q.push_back(nxt);
                    }
                }
            }
            false
        }
        Cgr1TargetKind::Integration | Cgr1TargetKind::CustomHarness => {
            plan.test_all.contains(pkg)
                || plan.test_integ_all.contains(&(pkg.clone(), u.target_name.clone()))
                || plan.test_integ_exact.contains_key(&(pkg.clone(), u.target_name.clone()))
        }
        Cgr1TargetKind::Bin | Cgr1TargetKind::BinTest => plan.test_all.contains(pkg),
    }
}

/// Returns true iff `plan` will compile every unit owning `edited_files` so partial PR splicing
/// can succeed without paying `RUSTC_WORKSPACE_WRAPPER` overhead on guaranteed-skip narrowed runs.
fn plan_compiles_all_owning_units(
    plan: &executor::TargetPlan,
    dir: &Cgr1Directory,
    edited_files: &[String],
) -> bool {
    if edited_files.is_empty() {
        return false;
    }
    let mut owning_uids = BTreeSet::new();
    for rel in edited_files {
        let Some(uids) = dir.find_input_units(rel) else {
            return false;
        };
        owning_uids.extend(uids.iter().copied());
    }
    !owning_uids.is_empty()
        && owning_uids
            .into_iter()
            .all(|uid| plan_compiles_unit(plan, dir, uid))
}

fn target_plan_from_cgr1(
    decision: &crate::cgr1::Cgr1Decision,
    with_ratchet: bool,
    dir: Option<&Cgr1Directory>,
    edited_files: &[String],
) -> Option<executor::TargetPlan> {
    let (is_narrow, targets, affected_units) = match decision {
        crate::cgr1::Cgr1Decision::NoTargets => return Some(executor::TargetPlan::default()),
        crate::cgr1::Cgr1Decision::Full { .. } => return None,
        crate::cgr1::Cgr1Decision::Narrow {
            targets,
            affected_units,
            ..
        } => (true, targets, affected_units),
        crate::cgr1::Cgr1Decision::ScopedUnits {
            targets,
            affected_units,
            ..
        } => (false, targets, affected_units),
    };
    let mut clippy_crates = BTreeSet::new();
    let mut doc_crates = BTreeSet::new();
    if is_narrow && let Some(d) = dir && !edited_files.is_empty() {
        let mut seed_uids = BTreeSet::new();
        for rel in edited_files {
            if let Some(uids) = d.find_input_units(rel) {
                for &uid in uids {
                    seed_uids.insert(uid);
                    if let Some(u) = d.units.get(uid as usize) {
                        clippy_crates.insert(u.crate_name.clone());
                        doc_crates.insert(u.crate_name.clone());
                    }
                }
            }
        }
        let mut q: VecDeque<u32> = seed_uids.iter().copied().collect();
        let mut seen = seed_uids;
        while let Some(u) = q.pop_front() {
            for &rdep in d.unit_rdeps.neighbors(u as usize) {
                if seen.insert(rdep) {
                    if let Some(ru) = d.units.get(rdep as usize) {
                        doc_crates.insert(ru.crate_name.clone());
                    }
                    q.push_back(rdep);
                }
            }
        }
        for t in targets {
            if let Some(rest) = t.strip_prefix("test:")
                && let Some((pkg, _)) = rest.split_once(':')
                && !pkg.is_empty()
            {
                clippy_crates.insert(pkg.to_string());
                doc_crates.insert(pkg.to_string());
            }
        }
    } else {
        for u in affected_units {
            if let Some(c) = u.split(':').next()
                && !c.is_empty()
            {
                clippy_crates.insert(c.to_string());
                doc_crates.insert(c.to_string());
            }
        }
    }
    let mut labels: Vec<String> = Vec::new();
    for c in &clippy_crates {
        let mut clippy_lbl = String::from("clippy:");
        clippy_lbl.push_str(c);
        labels.push(clippy_lbl);
    }
    for c in &doc_crates {
        let mut doc_lbl = String::from("doc:");
        doc_lbl.push_str(c);
        labels.push(doc_lbl);
    }
    labels.extend(targets.iter().cloned());
    if with_ratchet {
        labels.push("ratchet".into());
    }
    Some(executor::TargetPlan::parse(&labels))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cgr1::wire::{Cgr1InputRole, Cgr1UnitDir, Csr};

    fn sample_dir() -> Cgr1Directory {
        let units = vec![
            Cgr1UnitDir {
                unit_key: "upstream:rlib".into(),
                crate_name: "upstream".into(),
                target_kind: Cgr1TargetKind::LibRlib,
                target_name: "upstream".into(),
                flags: 0,
                inputs: vec![("crates/upstream/src/lib.rs".into(), Cgr1InputRole::Source)],
                shard_offset: 0,
                shard_len: 0,
                shard_crc: 0,
                shard_blake3: [0u8; 32],
            },
            Cgr1UnitDir {
                unit_key: "app:rlib".into(),
                crate_name: "app".into(),
                target_kind: Cgr1TargetKind::LibRlib,
                target_name: "app".into(),
                flags: 0,
                inputs: vec![("crates/app/src/lib.rs".into(), Cgr1InputRole::Source)],
                shard_offset: 0,
                shard_len: 0,
                shard_crc: 0,
                shard_blake3: [0u8; 32],
            },
            Cgr1UnitDir {
                unit_key: "app:test:it".into(),
                crate_name: "app".into(),
                target_kind: Cgr1TargetKind::Integration,
                target_name: "it".into(),
                flags: 0,
                inputs: vec![("crates/app/tests/it.rs".into(), Cgr1InputRole::Source)],
                shard_offset: 0,
                shard_len: 0,
                shard_crc: 0,
                shard_blake3: [0u8; 32],
            },
            Cgr1UnitDir {
                unit_key: "app:lib".into(),
                crate_name: "app".into(),
                target_kind: Cgr1TargetKind::Lib,
                target_name: "app".into(),
                flags: 0,
                inputs: vec![("crates/app/src/lib.rs".into(), Cgr1InputRole::Source)],
                shard_offset: 0,
                shard_len: 0,
                shard_crc: 0,
                shard_blake3: [0u8; 32],
            },
        ];
        Cgr1Directory {
            feature_unification_unsafe: false,
            units,
            unit_rdeps: Csr::from_adj(&[vec![1], vec![2], vec![], vec![]]),
            all_inputs: vec![
                "crates/app/src/lib.rs".into(),
                "crates/app/tests/it.rs".into(),
                "crates/upstream/src/lib.rs".into(),
            ],
            input_to_units: Csr::from_adj(&[vec![1, 3], vec![2], vec![0]]),
            bin_to_consumers: Vec::new(),
        }
    }

    #[test]
    fn splice_skips_wrapper_when_narrow_lib_plan_omits_rlib() {
        let dir = sample_dir();
        let lib_only = executor::TargetPlan::parse(&["test:app:lib::t_one".into()]);
        assert!(!plan_compiles_all_owning_units(
            &lib_only,
            &dir,
            &["crates/app/src/lib.rs".into()]
        ));
        let with_it = executor::TargetPlan::parse(&[
            "test:app:lib::t_one".into(),
            "test:app:it::t_it".into(),
        ]);
        assert!(plan_compiles_all_owning_units(
            &with_it,
            &dir,
            &["crates/app/src/lib.rs".into()]
        ));
        let it_edit = executor::TargetPlan::parse(&["test:app:it::t_it".into()]);
        assert!(plan_compiles_all_owning_units(
            &it_edit,
            &dir,
            &["crates/app/tests/it.rs".into()]
        ));
    }

    #[test]
    fn narrow_target_plan_excludes_untouched_upstream_crates() {
        let dir = sample_dir();
        let dec = crate::cgr1::Cgr1Decision::Narrow {
            targets: vec!["test:app:lib::t_one".into()],
            affected_units: vec!["upstream:rlib".into(), "app:lib".into(), "app:rlib".into()],
            widened_units: Vec::new(),
            shards_loaded: 2,
            witnesses: Vec::new(),
        };
        let plan =
            target_plan_from_cgr1(&dec, true, Some(&dir), &["crates/app/src/lib.rs".into()])
                .unwrap();
        assert!(plan.clippy_all.contains("app"));
        assert!(!plan.clippy_all.contains("upstream"));
        assert!(plan.doc_crates.contains("app"));
        assert!(!plan.doc_crates.contains("upstream"));
    }
}
