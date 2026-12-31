//! Pure zero-I/O `CGR1` evaluator mirroring `docs/specs/Cgr1.tla`.
//!
//! State machine: `Admit -> Drift -> InputRoles -> LazyShardLoad -> ReverseBFS -> Predict | Full`.
//! Every corruption, ambiguity, boundary, missing instance, or incomplete unit fails closed.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::cgr1::wire::{
    Cgr1Archive, Cgr1InputRole, Cgr1Node, Cgr1TargetKind, NODE_FLAG_BOUNDARY,
    NODE_FLAG_COLLAPSED_SECTION, NODE_FLAG_INIT_ROOT, NODE_FLAG_TEST, UNIT_FLAG_BOUNDARY,
    UNIT_FLAG_INCOMPLETE, UNIT_FLAG_SHARED_SECTION, blake3_bridge_id,
};

fn effective_bridge_id(node: &Cgr1Node) -> Option<[u8; 16]> {
    if node.bridge_id != [0u8; 16] {
        Some(node.bridge_id)
    } else if !node.sym_key.is_empty() {
        Some(blake3_bridge_id(&node.sym_key))
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgr1DiffEntry {
    pub status: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgr1EditSummary {
    pub body_only_verified: bool,
    pub test_only_verified: bool,
    /// Edited concrete symbol paths (`crate::mod::fn_name` or bare `fn_name`) from `syn` diff.
    pub edited_symbols: Vec<String>,
    /// Edited `#[test]` filter paths when `test_only_verified == true`.
    pub edited_tests: Vec<(String, String)>, // (crate_name, exact_test_name)
    /// True if any edited body added/changed an uncertified/opaque macro invocation.
    pub has_opaque_macro_edit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgr1EvalRequest {
    pub expected_baseline_sha: String,
    pub expected_build_digest: [u8; 32],
    pub drift_changes: Vec<Cgr1DiffEntry>,
    pub pr_changes: Vec<Cgr1DiffEntry>,
    pub edit_summary: Cgr1EditSummary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cgr1Decision {
    /// No Rust units impacted (e.g., docs-only / empty diff).
    NoTargets,
    /// Exact narrow prediction: specific test labels (`test:<crate>:<target>::<exact>` or whole unit).
    Narrow {
        targets: Vec<String>,
        affected_units: Vec<String>,
        widened_units: Vec<String>,
        shards_loaded: usize,
        witnesses: Vec<String>,
    },
    /// Unit-level closure (all tests in affected reverse-dependent units).
    ScopedUnits {
        targets: Vec<String>,
        affected_units: Vec<String>,
        reason: String,
        shards_loaded: usize,
    },
    /// Fail closed to full workspace verification.
    Full { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgr1EvalResult {
    pub decision: Cgr1Decision,
    pub shards_loaded: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgr1ShadowReport {
    pub predicted_targets: BTreeSet<String>,
    pub actual_failures: BTreeSet<String>,
    pub missed_failures: Vec<String>,
    pub ok: bool,
}

fn is_structural_path(path: &str) -> bool {
    path == "Cargo.toml"
        || path == "Cargo.lock"
        || path.ends_with("/Cargo.toml")
        || path == "build.rs"
        || path.ends_with("/build.rs")
        || path == ".cargo/config.toml"
        || path == "rust-toolchain.toml"
        || path == "rust-toolchain"
}

fn unit_whole_test_label(u: &crate::cgr1::wire::Cgr1UnitDir) -> Option<String> {
    match u.target_kind {
        Cgr1TargetKind::Lib => Some(format!("test:{}:lib", u.crate_name)),
        Cgr1TargetKind::Integration | Cgr1TargetKind::CustomHarness => {
            if u.target_name == "lib" || u.target_name == "all" {
                Some(format!("test:{}:all", u.crate_name))
            } else {
                Some(format!("test:{}:{}", u.crate_name, u.target_name))
            }
        }
        Cgr1TargetKind::BinTest => Some(format!("test:{}:all", u.crate_name)),
        Cgr1TargetKind::Bin | Cgr1TargetKind::LibRlib => None,
    }
}

fn unit_exact_test_label(u: &crate::cgr1::wire::Cgr1UnitDir, test_name: &str) -> String {
    match u.target_kind {
        Cgr1TargetKind::Lib | Cgr1TargetKind::LibRlib => {
            format!("test:{}:lib::{test_name}", u.crate_name)
        }
        Cgr1TargetKind::Integration => {
            if u.target_name == "lib" || u.target_name == "all" {
                format!("test:{}:all", u.crate_name)
            } else {
                format!("test:{}:{}::{test_name}", u.crate_name, u.target_name)
            }
        }
        Cgr1TargetKind::CustomHarness => {
            if u.target_name == "lib" || u.target_name == "all" {
                format!("test:{}:all", u.crate_name)
            } else {
                format!("test:{}:{}", u.crate_name, u.target_name)
            }
        }
        Cgr1TargetKind::Bin | Cgr1TargetKind::BinTest => format!("test:{}:all", u.crate_name),
    }
}

/// Transitive compile/link reverse-dependency closure (strictly `unit_rdeps`, excluding `uid`
/// itself and never traversing subprocess `Bin -> consumers` edges).
fn link_rdep_closure(archive: &Cgr1Archive, seed_uid: u32) -> BTreeSet<u32> {
    let mut visited = BTreeSet::new();
    let mut q: VecDeque<u32> = VecDeque::new();
    for &rdep in archive.dir.unit_rdeps.neighbors(seed_uid as usize) {
        if rdep != seed_uid && visited.insert(rdep) {
            q.push_back(rdep);
        }
    }
    while let Some(u) = q.pop_front() {
        for &rdep in archive.dir.unit_rdeps.neighbors(u as usize) {
            if rdep != seed_uid && visited.insert(rdep) {
                q.push_back(rdep);
            }
        }
    }
    visited
}

fn reverse_unit_closure(archive: &Cgr1Archive, seeds: &BTreeSet<u32>) -> BTreeSet<u32> {
    let mut visited = seeds.clone();
    let mut q: VecDeque<u32> = seeds.iter().copied().collect();
    while let Some(u) = q.pop_front() {
        for &rdep in archive.dir.unit_rdeps.neighbors(u as usize) {
            if visited.insert(rdep) {
                q.push_back(rdep);
            }
        }
        let ud = &archive.dir.units[u as usize];
        if ud.target_kind == Cgr1TargetKind::Bin {
            for &cons in archive.dir.consumers_for_bin(&ud.target_name) {
                if visited.insert(cons) {
                    q.push_back(cons);
                }
            }
        }
    }
    visited
}

fn symbol_matches_edit(node_demangled: &str, node_raw: &str, edited: &str) -> bool {
    if node_demangled == edited || node_raw == edited {
        return true;
    }
    if node_demangled.is_empty() {
        return false;
    }
    if edited.contains("::") {
        // Qualified edits (`crate::mod::fn` or `crate::mod::Type::method`) MUST match either
        // verbatim above or as an exact angle-bracketed inherent impl (`<crate::mod::Type>::method`).
        // Never allow arbitrary outer prefixes (`outer::crate::f`), trait impls (`<Type as Tr>::m`),
        // or generic instantiations (`<Type<i32>>::m`) to satisfy an edited symbol!
        if let Some((edited_owner, edited_method)) = edited.rsplit_once("::")
            && let Some(inner) = node_demangled.strip_prefix('<')
            && let Some((node_owner, node_method)) = inner.rsplit_once(">::")
            && !node_owner.contains(" as ")
            && !node_owner.contains('<')
            && !node_owner.contains('>')
            && node_owner == edited_owner
            && node_method == edited_method
        {
            return true;
        }
        return false;
    }
    // Unqualified bare edit name (no `::`): require a `::`-delimited suffix boundary.
    if let Some(prefix) = node_demangled.strip_suffix(edited)
        && prefix.ends_with("::")
    {
        return true;
    }
    false
}

fn collect_seed_and_data_units(
    archive: &Cgr1Archive,
    req: &Cgr1EvalRequest,
) -> Result<(BTreeSet<u32>, BTreeSet<u32>), String> {
    let mut seed_units = BTreeSet::new();
    let mut data_widen_units = BTreeSet::new();
    for entry in &req.drift_changes {
        if entry.status != "M" || is_structural_path(&entry.path) {
            return Err(format!("structural drift ({} {}) requires full workspace", entry.status, entry.path));
        }
        let Some(uids) = archive.dir.find_input_units(&entry.path) else {
            return Err(format!("unindexed drift input `{}`", entry.path));
        };
        for &uid in uids {
            seed_units.insert(uid);
            for (p, role) in &archive.dir.units[uid as usize].inputs {
                if p == &entry.path && *role == Cgr1InputRole::BuildScript {
                    return Err(format!("build script drift input `{}` edited", entry.path));
                }
            }
        }
    }
    for entry in &req.pr_changes {
        if entry.status != "M" || is_structural_path(&entry.path) {
            return Err(format!("structural PR change ({} {}) requires full workspace", entry.status, entry.path));
        }
        let Some(uids) = archive.dir.find_input_units(&entry.path) else {
            return Err(format!("unindexed PR input `{}`", entry.path));
        };
        for &uid in uids {
            seed_units.insert(uid);
            for (p, role) in &archive.dir.units[uid as usize].inputs {
                if p == &entry.path {
                    match role {
                        Cgr1InputRole::BuildScript => {
                            return Err(format!("build script input `{}` edited", entry.path));
                        }
                        Cgr1InputRole::IncludedData => {
                            data_widen_units.insert(uid);
                        }
                        Cgr1InputRole::Source | Cgr1InputRole::BinExe => {}
                    }
                }
            }
        }
    }
    Ok((seed_units, data_widen_units))
}

fn format_witness_run(lbl: &str) -> String {
    let mut s = String::with_capacity(lbl.len() + 24);
    s.push_str("CGR1 RUN ");
    s.push_str(lbl);
    s.push_str(" (reloc BFS)");
    s
}

struct BfsSeeds {
    widened: BTreeSet<u32>,
    global_sym_to_nodes: BTreeMap<[u8; 16], Vec<(u32, u32)>>,
    seed_nodes: Vec<(u32, u32)>,
    matched_edits: BTreeSet<usize>,
}

fn unit_crate_prefix(u: &crate::cgr1::wire::Cgr1UnitDir) -> String {
    let raw = match u.target_kind {
        Cgr1TargetKind::Lib | Cgr1TargetKind::LibRlib => &u.crate_name,
        Cgr1TargetKind::Integration
        | Cgr1TargetKind::CustomHarness
        | Cgr1TargetKind::Bin
        | Cgr1TargetKind::BinTest => &u.target_name,
    };
    let mut p = raw.replace('-', "_");
    p.push_str("::");
    p
}

fn collect_bfs_seeds(
    archive: &mut Cgr1Archive,
    req: &Cgr1EvalRequest,
    seed_units: &BTreeSet<u32>,
    closure_vec: &[u32],
) -> Result<BfsSeeds, String> {
    let mut widened: BTreeSet<u32> = BTreeSet::new();
    let mut global_sym_to_nodes: BTreeMap<[u8; 16], Vec<(u32, u32)>> = BTreeMap::new();
    let mut seed_nodes: Vec<(u32, u32)> = Vec::new();
    let mut matched_edits: BTreeSet<usize> = BTreeSet::new();
    let mut matched_per_seed_unit: BTreeMap<u32, BTreeSet<usize>> = BTreeMap::new();

    for &uid in closure_vec {
        let uflags = archive.dir.units[uid as usize].flags;
        let is_seed = seed_units.contains(&uid);
        let seed_prefix = if is_seed {
            unit_crate_prefix(&archive.dir.units[uid as usize])
        } else {
            String::new()
        };
        let Ok(shard) = archive.load_shard(uid) else {
            return Err("shard missing after load".into());
        };
        if !shard.unit_complete
            || (uflags & (UNIT_FLAG_INCOMPLETE | UNIT_FLAG_SHARED_SECTION | UNIT_FLAG_BOUNDARY)) != 0
        {
            widened.insert(uid);
        }
        for (nid, node) in shard.nodes.iter().enumerate() {
            if let Some(bid) = effective_bridge_id(node) {
                global_sym_to_nodes.entry(bid).or_default().push((uid, nid as u32));
            }
            for (ei, edited) in req.edit_summary.edited_symbols.iter().enumerate() {
                if symbol_matches_edit(&node.demangled_path, &node.sym_key, edited) {
                    if is_seed {
                        matched_edits.insert(ei);
                        if edited.starts_with(&seed_prefix) || !edited.contains("::") {
                            matched_per_seed_unit.entry(uid).or_default().insert(ei);
                        }
                    }
                    seed_nodes.push((uid, nid as u32));
                }
            }
        }
    }

    // Per-owner inlining guard (both single-file and multi-file edits): every owning `seed_unit`
    // must match every edited symbol belonging to its crate prefix (or all edited symbols if
    // unqualified / single-file), otherwise widen that `seed_unit` and its reverse closure.
    let single_file = req.pr_changes.len() == 1;
    for &suid in seed_units {
        let prefix = unit_crate_prefix(&archive.dir.units[suid as usize]);
        let expected_for_unit: usize = if single_file {
            req.edit_summary.edited_symbols.len()
        } else {
            let scoped = req
                .edit_summary
                .edited_symbols
                .iter()
                .filter(|s| s.starts_with(&prefix) || !s.contains("::"))
                .count();
            scoped.max(1)
        };
        let actual = matched_per_seed_unit.get(&suid).map_or(0, BTreeSet::len);
        if actual < expected_for_unit {
            widened.insert(suid);
        }
    }

    Ok(BfsSeeds {
        widened,
        global_sym_to_nodes,
        seed_nodes,
        matched_edits,
    })
}

fn run_lazy_shard_bfs(
    archive: &mut Cgr1Archive,
    req: &Cgr1EvalRequest,
    seed_units: &BTreeSet<u32>,
    closure: &BTreeSet<u32>,
    affected_units: Vec<String>,
) -> Cgr1EvalResult {
    let before_loaded = archive.loaded_shards_count;
    let closure_vec: Vec<u32> = closure.iter().copied().collect();
    for &uid in &closure_vec {
        if let Err(e) = archive.load_shard(uid) {
            return Cgr1EvalResult {
                decision: Cgr1Decision::Full { reason: format!("shard load failed for unit {uid}: {e}") },
                shards_loaded: archive.loaded_shards_count - before_loaded,
            };
        }
    }
    let newly_loaded = archive.loaded_shards_count - before_loaded;

    let BfsSeeds {
        mut widened,
        global_sym_to_nodes,
        seed_nodes,
        matched_edits,
    } = match collect_bfs_seeds(archive, req, seed_units, &closure_vec) {
        Ok(s) => s,
        Err(reason) => {
            return Cgr1EvalResult {
                decision: Cgr1Decision::Full { reason },
                shards_loaded: newly_loaded,
            };
        }
    };

    if req.edit_summary.edited_symbols.is_empty()
        || matched_edits.len() < req.edit_summary.edited_symbols.len()
    {
        return build_scoped_units_result(
            archive,
            closure,
            affected_units,
            "edited symbol missing from emitted object shards (possible inlining)",
            newly_loaded,
        );
    }

    let link_rdeps_by_uid: BTreeMap<u32, BTreeSet<u32>> = closure_vec
        .iter()
        .map(|&u| (u, link_rdep_closure(archive, u)))
        .collect();
    let mut visited: BTreeSet<(u32, u32)> = seed_nodes.iter().copied().collect();
    let mut q: VecDeque<(u32, u32)> = seed_nodes.into_iter().collect();
    let mut targets: BTreeSet<String> = BTreeSet::new();
    let mut witnesses: Vec<String> = Vec::new();

    while let Some((uid, nid)) = q.pop_front() {
        let Ok(shard) = archive.load_shard(uid) else {
            return Cgr1EvalResult {
                decision: Cgr1Decision::Full { reason: "shard disappeared during BFS".into() },
                shards_loaded: newly_loaded,
            };
        };
        let node = &shard.nodes[nid as usize];
        let (node_bridge, node_flags, node_test) =
            (effective_bridge_id(node), node.flags, node.test_name.clone());
        let listed_has = !node_test.is_empty()
            && shard.listed_tests.binary_search_by(|t| t.as_bytes().cmp(node_test.as_bytes())).is_ok();
        let intra_callers: Vec<u32> = shard.rev_edges.neighbors(nid as usize).to_vec();

        if (node_flags & (NODE_FLAG_BOUNDARY | NODE_FLAG_COLLAPSED_SECTION | NODE_FLAG_INIT_ROOT)) != 0 {
            widened.insert(uid);
        }
        if (node_flags & NODE_FLAG_TEST) != 0 {
            if listed_has {
                let lbl = unit_exact_test_label(&archive.dir.units[uid as usize], &node_test);
                if targets.insert(lbl.clone()) {
                    witnesses.push(format_witness_run(&lbl));
                }
            } else {
                widened.insert(uid);
            }
        }
        let ud = &archive.dir.units[uid as usize];
        if ud.target_kind == Cgr1TargetKind::Bin {
            for &cons in archive.dir.consumers_for_bin(&ud.target_name) {
                widened.insert(cons);
            }
        }
        for caller_nid in intra_callers {
            if visited.insert((uid, caller_nid)) {
                q.push_back((uid, caller_nid));
            }
        }
        if let Some(bid) = node_bridge
            && let Some(peers) = global_sym_to_nodes.get(&bid)
            && let Some(downstream) = link_rdeps_by_uid.get(&uid)
            && !downstream.is_empty()
        {
            for &(peer_uid, peer_nid) in peers {
                if downstream.contains(&peer_uid) && visited.insert((peer_uid, peer_nid)) {
                    q.push_back((peer_uid, peer_nid));
                }
            }
        }
    }

    append_edited_tests_and_widened(archive, req, &closure_vec, &mut widened, &mut targets, affected_units, newly_loaded, witnesses)
}

#[allow(clippy::too_many_arguments)]
fn append_edited_tests_and_widened(
    archive: &mut Cgr1Archive,
    req: &Cgr1EvalRequest,
    closure_vec: &[u32],
    widened: &mut BTreeSet<u32>,
    targets: &mut BTreeSet<String>,
    affected_units: Vec<String>,
    newly_loaded: usize,
    witnesses: Vec<String>,
) -> Cgr1EvalResult {
    for (cname, tname) in &req.edit_summary.edited_tests {
        let mut found_listed = false;
        for &uid in closure_vec {
            if !cname.is_empty() && archive.dir.units[uid as usize].crate_name != *cname {
                continue;
            }
            let is_listed = archive.load_shard(uid).is_ok_and(|shard| {
                shard.listed_tests.binary_search_by(|t| t.as_bytes().cmp(tname.as_bytes())).is_ok()
            });
            if is_listed {
                targets.insert(unit_exact_test_label(&archive.dir.units[uid as usize], tname));
                found_listed = true;
            }
        }
        if !found_listed {
            for &uid in closure_vec {
                if cname.is_empty() || archive.dir.units[uid as usize].crate_name == *cname {
                    widened.insert(uid);
                }
            }
        }
    }
    let widened_closure = reverse_unit_closure(archive, widened);
    let mut widened_units = Vec::new();
    for &wuid in &widened_closure {
        let ud = &archive.dir.units[wuid as usize];
        widened_units.push(ud.unit_key.clone());
        if let Some(lbl) = unit_whole_test_label(ud) {
            targets.insert(lbl);
        }
    }
    Cgr1EvalResult {
        decision: Cgr1Decision::Narrow {
            targets: targets.iter().cloned().collect(),
            affected_units,
            widened_units,
            shards_loaded: newly_loaded,
            witnesses,
        },
        shards_loaded: newly_loaded,
    }
}

/// Pure TCB `CGR1` evaluation. Loads ONLY shards belonging to `closure_units`.
pub fn evaluate_cgr1(archive: &mut Cgr1Archive, req: &Cgr1EvalRequest) -> Cgr1EvalResult {
    let full = |reason: String| Cgr1EvalResult {
        decision: Cgr1Decision::Full { reason },
        shards_loaded: 0,
    };
    if archive.header.build_digest != req.expected_build_digest {
        return full("CGR1 build digest mismatch (toolchain/profile/flags/lock drifted)".into());
    }
    if !req.expected_baseline_sha.is_empty()
        && archive.header.baseline_sha != req.expected_baseline_sha
        && req.drift_changes.is_empty()
    {
        return full("CGR1 baseline SHA mismatch without drift diff".into());
    }
    if archive.dir.feature_unification_unsafe {
        return full("CGR1 marked feature_unification_unsafe".into());
    }
    if req.pr_changes.is_empty() {
        return Cgr1EvalResult {
            decision: Cgr1Decision::NoTargets,
            shards_loaded: 0,
        };
    }

    let (seed_units, data_widen_units) = match collect_seed_and_data_units(archive, req) {
        Ok(v) => v,
        Err(reason) => return full(reason),
    };
    if seed_units.is_empty() {
        return full("no owning CGR1 units resolved".into());
    }
    let closure = reverse_unit_closure(archive, &seed_units);
    let affected_units: Vec<String> = closure
        .iter()
        .map(|&uid| archive.dir.units[uid as usize].unit_key.clone())
        .collect();

    let can_narrow = (req.edit_summary.body_only_verified || req.edit_summary.test_only_verified)
        && req.drift_changes.is_empty()
        && !req.edit_summary.has_opaque_macro_edit
        && data_widen_units.is_empty();
    if !can_narrow {
        let reason = if !data_widen_units.is_empty() {
            "edited file is read as IncludedData (e.g. include_str!)"
        } else if req.edit_summary.has_opaque_macro_edit {
            "edited body changed an opaque/uncertified macro"
        } else if !req.drift_changes.is_empty() {
            "stale baseline drift widened to reverse unit closure"
        } else {
            "interface or non-BodyOnly edit widened to reverse unit closure"
        };
        return build_scoped_units_result(archive, &closure, affected_units, reason, 0);
    }

    run_lazy_shard_bfs(archive, req, &seed_units, &closure, affected_units)
}

fn build_scoped_units_result(
    archive: &Cgr1Archive,
    closure: &BTreeSet<u32>,
    affected_units: Vec<String>,
    reason: &str,
    shards_loaded: usize,
) -> Cgr1EvalResult {
    if closure.len() >= archive.dir.units.len() {
        return Cgr1EvalResult {
            decision: Cgr1Decision::Full {
                reason: reason.to_string(),
            },
            shards_loaded,
        };
    }
    let mut targets = BTreeSet::new();
    for &uid in closure {
        if let Some(lbl) = unit_whole_test_label(&archive.dir.units[uid as usize]) {
            targets.insert(lbl);
        }
    }
    Cgr1EvalResult {
        decision: Cgr1Decision::ScopedUnits {
            targets: targets.into_iter().collect(),
            affected_units,
            reason: reason.to_string(),
            shards_loaded,
        },
        shards_loaded,
    }
}

/// Shadow-mode oracle check: verifies that every real failing test from a full run is covered
/// by the `CGR1` prediction (`actual_failures ⊆ predicted_targets`, respecting whole-unit/full).
pub fn compare_shadow_prediction(
    decision: &Cgr1Decision,
    actual_failures: &[String],
) -> Cgr1ShadowReport {
    let actual_set: BTreeSet<String> = actual_failures.iter().cloned().collect();
    let (predicted_set, covers_all) = match decision {
        Cgr1Decision::Full { .. } => (BTreeSet::from(["full".to_string()]), true),
        Cgr1Decision::NoTargets => (BTreeSet::new(), false),
        Cgr1Decision::Narrow { targets, .. } | Cgr1Decision::ScopedUnits { targets, .. } => {
            (targets.iter().cloned().collect(), false)
        }
    };
    let missed: Vec<String> = if covers_all {
        Vec::new()
    } else {
        actual_set
            .iter()
            .filter(|fail| !label_covered_by(&predicted_set, fail))
            .cloned()
            .collect()
    };
    Cgr1ShadowReport {
        predicted_targets: predicted_set,
        actual_failures: actual_set,
        ok: missed.is_empty(),
        missed_failures: missed,
    }
}

fn label_covered_by(predicted: &BTreeSet<String>, actual: &str) -> bool {
    if predicted.contains("full") || predicted.contains(actual) {
        return true;
    }
    // `test:<crate>:all` covers any `test:<crate>:*`; `test:<crate>:<target>` covers `test:<crate>:<target>::<fn>`.
    if let Some(rest) = actual.strip_prefix("test:")
        && let Some((pkg, _)) = rest.split_once(':')
        && predicted.contains(&format!("test:{pkg}:all"))
    {
        return true;
    }
    // Whole-target label is the prefix before the FIRST `::` (`test:<pkg>:<target>`).
    // Using `split_once` ensures an exact sibling test `test:p:lib::m` NEVER covers `test:p:lib::m::fails`.
    if let Some((prefix, _)) = actual.split_once("::")
        && predicted.contains(prefix)
    {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_matches_edit_handles_inherent_impls_and_rejects_decoys() {
        // Exact free fn match
        assert!(symbol_matches_edit("mycrate::leaf", "", "mycrate::leaf"));
        // Exact angle-bracket inherent impl match (ratatui `Gauge<'a>::render_gauge`)
        assert!(symbol_matches_edit(
            "<ratatui_widgets::gauge::Gauge>::render_gauge",
            "",
            "ratatui_widgets::gauge::Gauge::render_gauge"
        ));
        // Trait impl decoy MUST NOT match inherent impl edit!
        assert!(!symbol_matches_edit(
            "<ratatui_widgets::gauge::Gauge as core::fmt::Debug>::render_gauge",
            "",
            "ratatui_widgets::gauge::Gauge::render_gauge"
        ));
        // Generic instantiation decoy MUST NOT match concrete inherent impl edit!
        assert!(!symbol_matches_edit(
            "<ratatui_widgets::gauge::Gauge<i32>>::render_gauge",
            "",
            "ratatui_widgets::gauge::Gauge::render_gauge"
        ));
        // Outer-module prefix decoy MUST NOT match qualified edit (prevents inlining guard bypass)!
        assert!(!symbol_matches_edit(
            "outer::mycrate::leaf",
            "",
            "mycrate::leaf"
        ));
        assert!(!symbol_matches_edit(
            "<outer::mycrate::Foo>::m",
            "",
            "mycrate::Foo::m"
        ));
        // Bare unqualified edit matches boundary-delimited suffix
        assert!(symbol_matches_edit("mycrate::leaf", "", "leaf"));
        assert!(symbol_matches_edit("<mycrate::Foo>::leaf", "", "leaf"));
        assert!(!symbol_matches_edit("mycrate::my_leaf", "", "leaf"));
    }
}
