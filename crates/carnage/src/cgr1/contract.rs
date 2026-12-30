//! Pure zero-I/O reachability-preserving graph contraction for `CGR1` shards.
//!
//! Eliminates unpinned interior nodes (monomorphized stdlib/third-party helpers, vtable
//! intermediates, dead ends) while proving exact reachability preservation between every
//! pinned node (`workspace symbol`, `NODE_FLAG_TEST`, `INIT_ROOT`, `BOUNDARY`,
//! `COLLAPSED_SECTION`, `#[no_mangle]`, or cross-unit bridge symbol).
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::cgr1::wire::{
    Cgr1Node, Cgr1Shard, Csr, NODE_FLAG_BOUNDARY, NODE_FLAG_COLLAPSED_SECTION,
    NODE_FLAG_INIT_ROOT, NODE_FLAG_TEST, blake3_bridge_id,
};

const CONTRACTION_PRODUCT_CAP: usize = 32;
const PIN_FLAGS_MASK: u32 =
    NODE_FLAG_TEST | NODE_FLAG_BOUNDARY | NODE_FLAG_COLLAPSED_SECTION | NODE_FLAG_INIT_ROOT;

fn is_synthetic_or_runtime_raw(sym: &str) -> bool {
    // Only synthetic section/local tags (`$sec:`, `$local:`, `$collapsed_sec:`, `$shared_data:`)
    // and compiler/assembler labels (`.L*`, `l_anon.*`, `DW.ref.*`, `GCC_except_table*`) are
    // excluded from cross-unit bridging (preserving dotted `#[export_name = "a.b"]` exports).
    sym.is_empty()
        || sym.starts_with('$')
        || sym.starts_with(".L")
        || sym.starts_with("l_anon.")
        || sym.starts_with("L_anon.")
        || sym.starts_with("DW.ref.")
        || sym.starts_with("GCC_except_table")
}

fn contains_segment_for_crate(demangled: &str, crate_ident: &str) -> bool {
    if let Some(rest) = demangled.strip_prefix(crate_ident)
        && rest.starts_with("::")
    {
        return true;
    }
    if demangled.starts_with('<') && demangled.contains(crate_ident) {
        return true;
    }
    let bytes = demangled.as_bytes();
    let needle = crate_ident.as_bytes();
    let nlen = needle.len();
    if bytes.len() < nlen + 4 {
        return false;
    }
    let mut i = 0usize;
    while i + nlen + 4 <= bytes.len() {
        if bytes[i] == b':'
            && bytes[i + 1] == b':'
            && &bytes[i + 2..i + 2 + nlen] == needle
            && bytes[i + 2 + nlen] == b':'
            && bytes[i + 3 + nlen] == b':'
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns true iff `node` must remain pinned in the contracted shard.
pub fn is_pinned_node(
    node: &Cgr1Node,
    ws_crate_idents: &BTreeSet<String>,
    cross_unit_syms: &BTreeSet<String>,
    extra_pinned_bridges: &BTreeSet<[u8; 16]>,
) -> bool {
    if (node.flags & PIN_FLAGS_MASK) != 0 {
        return true;
    }
    if node.bridge_id != [0u8; 16] {
        return true;
    }
    if !node.sym_key.is_empty() {
        if cross_unit_syms.contains(&node.sym_key) {
            return true;
        }
        if !extra_pinned_bridges.is_empty()
            && extra_pinned_bridges.contains(&blake3_bridge_id(&node.sym_key))
        {
            return true;
        }
    }
    if !node.demangled_path.is_empty() {
        return ws_crate_idents
            .iter()
            .any(|c| contains_segment_for_crate(&node.demangled_path, c));
    }
    !is_synthetic_or_runtime_raw(&node.sym_key)
}

/// Computes the set of raw `sym_key`s appearing in 2 or more shards across the workspace.
pub fn compute_cross_unit_symbols(shards: &[Cgr1Shard]) -> BTreeSet<String> {
    let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
    for shard in shards {
        let mut seen_in_shard: BTreeSet<&str> = BTreeSet::new();
        for node in &shard.nodes {
            if !node.sym_key.is_empty()
                && !is_synthetic_or_runtime_raw(&node.sym_key)
                && seen_in_shard.insert(node.sym_key.as_str())
            {
                *counts.entry(node.sym_key.as_str()).or_insert(0) += 1;
            }
        }
    }
    counts
        .into_iter()
        .filter(|&(_, c)| c >= 2)
        .map(|(k, _)| k.to_string())
        .collect()
}

fn eliminate_vertices(
    n: usize,
    pinned: &[bool],
    out_adj: &mut [BTreeSet<u32>],
    in_adj: &mut [BTreeSet<u32>],
) -> Vec<bool> {
    let mut eliminated = vec![false; n];
    // Pass 1: eliminate 0-cost dead ends (in_deg == 0 or out_deg == 0) iteratively.
    let mut changed = true;
    while changed {
        changed = false;
        for v in 0..n {
            if pinned[v] || eliminated[v] {
                continue;
            }
            if in_adj[v].is_empty() || out_adj[v].is_empty() {
                let preds: Vec<u32> = std::mem::take(&mut in_adj[v]).into_iter().collect();
                let succs: Vec<u32> = std::mem::take(&mut out_adj[v]).into_iter().collect();
                for p in preds {
                    out_adj[p as usize].remove(&(v as u32));
                }
                for s in succs {
                    in_adj[s as usize].remove(&(v as u32));
                }
                eliminated[v] = true;
                changed = true;
            }
        }
    }

    // Pass 2: eliminate bounded-product interior chains (`in_deg * out_deg <= cap`).
    for v in 0..n {
        if pinned[v] || eliminated[v] {
            continue;
        }
        let prod = in_adj[v].len().saturating_mul(out_adj[v].len());
        if prod > CONTRACTION_PRODUCT_CAP {
            continue;
        }
        let preds: Vec<u32> = std::mem::take(&mut in_adj[v]).into_iter().collect();
        let succs: Vec<u32> = std::mem::take(&mut out_adj[v]).into_iter().collect();
        for &p in &preds {
            out_adj[p as usize].remove(&(v as u32));
        }
        for &s in &succs {
            in_adj[s as usize].remove(&(v as u32));
        }
        for &p in &preds {
            for &s in &succs {
                if p != s {
                    out_adj[p as usize].insert(s);
                    in_adj[s as usize].insert(p);
                }
            }
        }
        eliminated[v] = true;
    }

    // Pass 3: sweep any dead ends exposed by Pass 2.
    for v in 0..n {
        if !pinned[v] && !eliminated[v] && (in_adj[v].is_empty() || out_adj[v].is_empty()) {
            let preds: Vec<u32> = std::mem::take(&mut in_adj[v]).into_iter().collect();
            let succs: Vec<u32> = std::mem::take(&mut out_adj[v]).into_iter().collect();
            for p in preds {
                out_adj[p as usize].remove(&(v as u32));
            }
            for s in succs {
                in_adj[s as usize].remove(&(v as u32));
            }
            eliminated[v] = true;
        }
    }
    eliminated
}

/// Contracts a single shard while preserving 100% reachability between all pinned nodes.
/// Stamps `bridge_id` on every pinned linkable symbol before clearing `sym_key` so shards remain
/// algebraically composable under partial PR splicing.
pub fn contract_single_shard(
    shard: Cgr1Shard,
    ws_crate_idents: &BTreeSet<String>,
    cross_unit_syms: &BTreeSet<String>,
) -> Cgr1Shard {
    contract_single_shard_with_bridges(shard, ws_crate_idents, cross_unit_syms, &BTreeSet::new())
}

pub fn contract_single_shard_with_bridges(
    shard: Cgr1Shard,
    ws_crate_idents: &BTreeSet<String>,
    cross_unit_syms: &BTreeSet<String>,
    extra_pinned_bridges: &BTreeSet<[u8; 16]>,
) -> Cgr1Shard {
    let n = shard.nodes.len();
    if n == 0 {
        return shard;
    }
    let pinned: Vec<bool> = shard
        .nodes
        .iter()
        .map(|node| is_pinned_node(node, ws_crate_idents, cross_unit_syms, extra_pinned_bridges))
        .collect();

    let mut out_adj: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); n];
    let mut in_adj: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); n];
    for (u, out_row) in out_adj.iter_mut().enumerate().take(n) {
        for &w in shard.rev_edges.neighbors(u) {
            if (w as usize) < n && (w as usize) != u {
                out_row.insert(w);
                in_adj[w as usize].insert(u as u32);
            }
        }
    }

    let eliminated = eliminate_vertices(n, &pinned, &mut out_adj, &mut in_adj);
    let mut survivors: Vec<usize> = (0..n).filter(|&i| !eliminated[i]).collect();
    survivors.sort_by(|&a, &b| {
        shard.nodes[a]
            .demangled_path
            .as_bytes()
            .cmp(shard.nodes[b].demangled_path.as_bytes())
            .then_with(|| shard.nodes[a].sym_key.as_bytes().cmp(shard.nodes[b].sym_key.as_bytes()))
    });

    let mut old_to_new = vec![u32::MAX; n];
    for (new_idx, &old_idx) in survivors.iter().enumerate() {
        old_to_new[old_idx] = new_idx as u32;
    }

    let mut old_nodes: Vec<Option<Cgr1Node>> = shard.nodes.into_iter().map(Some).collect();
    let mut new_nodes = Vec::with_capacity(survivors.len());
    let mut new_adj: Vec<Vec<u32>> = Vec::with_capacity(survivors.len());

    for &old_idx in &survivors {
        if let Some(mut node) = old_nodes[old_idx].take() {
            if !pinned[old_idx] {
                // Unpinned Steiner hub node: keep graph topology only, strip all strings.
                node.demangled_path.clear();
                node.sym_key.clear();
                node.bridge_id = [0u8; 16];
            } else {
                // Always stamp 128-bit BLAKE3 bridge_id on every pinned linkable symbol BEFORE
                // clearing verbose `sym_key` so partial PR splices NEVER break cross-unit bridges.
                if node.bridge_id == [0u8; 16]
                    && !node.sym_key.is_empty()
                    && (!is_synthetic_or_runtime_raw(&node.sym_key)
                        || cross_unit_syms.contains(&node.sym_key)
                        || extra_pinned_bridges.contains(&blake3_bridge_id(&node.sym_key)))
                {
                    node.bridge_id = blake3_bridge_id(&node.sym_key);
                }
                if !node.demangled_path.is_empty() {
                    node.sym_key.clear();
                }
            }
            new_nodes.push(node);
        }
        let mut row: Vec<u32> = out_adj[old_idx]
            .iter()
            .filter_map(|&w| {
                let mapped = old_to_new[w as usize];
                (mapped != u32::MAX).then_some(mapped)
            })
            .collect();
        row.sort_unstable();
        row.dedup();
        new_adj.push(row);
    }

    Cgr1Shard {
        unit_key: shard.unit_key,
        unit_complete: shard.unit_complete,
        nodes: new_nodes,
        rev_edges: Csr::from_adj(&new_adj),
        listed_tests: shard.listed_tests,
    }
}

/// Contracts all shards in a workspace archive, keeping cross-unit bridges pinned.
pub fn contract_workspace_shards(
    shards: Vec<Cgr1Shard>,
    ws_crate_idents: &BTreeSet<String>,
) -> Vec<Cgr1Shard> {
    contract_workspace_shards_with_bridges(shards, ws_crate_idents, &BTreeSet::new())
}

/// Contracts shards while also pinning any node matching a retained shard's `bridge_id`
/// (used by `splice_cgr1_archive` so partial PR splices preserve 100% of cross-unit edges).
pub fn contract_workspace_shards_with_bridges(
    shards: Vec<Cgr1Shard>,
    ws_crate_idents: &BTreeSet<String>,
    extra_pinned_bridges: &BTreeSet<[u8; 16]>,
) -> Vec<Cgr1Shard> {
    let cross_unit_syms = compute_cross_unit_symbols(&shards);
    shards
        .into_iter()
        .map(|s| {
            contract_single_shard_with_bridges(
                s,
                ws_crate_idents,
                &cross_unit_syms,
                extra_pinned_bridges,
            )
        })
        .collect()
}
