use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::visit::Visit;
use syn::{Item, ItemMod, UseTree, Visibility};

use super::file_mod_prefix;
use crate::workspace::WorkspaceState;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolIndex {
    /// Exported symbol key (`"<crate>::<symbol>"`) -> blake3 hex hash of its signature.
    pub exported_hashes: BTreeMap<String, String>,
    /// Exported symbol key (`"<crate>::<symbol>"`) -> downstream crate names referencing it.
    pub reverse_refs: BTreeMap<String, BTreeSet<String>>,
    /// Upstream crate -> downstream crates that re-export (`pub use <dep>`) or wildcard-import
    /// (`use <dep>::*` / `use <dep>;`) it, so any changed/removed symbol fails closed to them.
    pub conservative_rdeps: BTreeMap<String, BTreeSet<String>>,
    /// Per-crate BLAKE3 hash of opaque interface surfaces (`impl`, `pub use`, `pub const`,
    /// `pub type`, `pub static`, `macro_rules!`, crate attrs, etc.) not individually tracked.
    #[serde(default)]
    pub opaque_hashes: BTreeMap<String, String>,
}

fn hash_signature(tokens: proc_macro2::TokenStream) -> String {
    blake3::hash(tokens.to_string().as_bytes()).to_hex().to_string()
}

fn is_pub(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Public(_))
}

fn qualify_symbol(crate_name: &str, mod_prefix: &str, name: &str) -> String {
    if mod_prefix.is_empty() {
        format!("{crate_name}::{name}")
    } else {
        format!("{crate_name}::{mod_prefix}::{name}")
    }
}

fn exported_fn_signature_hash(f: &syn::ItemFn) -> String {
    let mut tokens = proc_macro2::TokenStream::new();
    for attr in &f.attrs {
        attr.to_tokens(&mut tokens);
    }
    f.vis.to_tokens(&mut tokens);
    f.sig.to_tokens(&mut tokens);
    if crate::gate::check_fn_isolation_eligibility(f).is_err() {
        f.block.to_tokens(&mut tokens);
    }
    hash_signature(tokens)
}

fn collect_one_exported_symbol(
    crate_name: &str,
    item: &Item,
    mod_prefix: &str,
    out: &mut BTreeMap<String, String>,
    opaque: &mut blake3::Hasher,
) {
    match item {
        Item::Fn(f) if is_pub(&f.vis) => {
            let key = qualify_symbol(crate_name, mod_prefix, &f.sig.ident.to_string());
            out.insert(key, exported_fn_signature_hash(f));
        }
        Item::Fn(f) if crate::gate::check_fn_isolation_eligibility(f).is_ok() => {
            // Concrete private function bodies never affect downstream crates.
        }
        Item::Struct(s) if is_pub(&s.vis) => {
            let key = qualify_symbol(crate_name, mod_prefix, &s.ident.to_string());
            out.insert(key, hash_signature(s.to_token_stream()));
        }
        Item::Enum(e) if is_pub(&e.vis) => {
            let key = qualify_symbol(crate_name, mod_prefix, &e.ident.to_string());
            out.insert(key, hash_signature(e.to_token_stream()));
        }
        Item::Trait(t) if is_pub(&t.vis) => {
            let key = qualify_symbol(crate_name, mod_prefix, &t.ident.to_string());
            out.insert(key, hash_signature(t.to_token_stream()));
        }
        Item::Type(t) if is_pub(&t.vis) => {
            let key = qualify_symbol(crate_name, mod_prefix, &t.ident.to_string());
            out.insert(key, hash_signature(t.to_token_stream()));
        }
        Item::Const(c) if is_pub(&c.vis) => {
            let key = qualify_symbol(crate_name, mod_prefix, &c.ident.to_string());
            out.insert(key, hash_signature(c.to_token_stream()));
        }
        Item::Static(s) if is_pub(&s.vis) => {
            let key = qualify_symbol(crate_name, mod_prefix, &s.ident.to_string());
            out.insert(key, hash_signature(s.to_token_stream()));
        }
        Item::Mod(ItemMod {
            vis,
            ident,
            attrs,
            content: Some((_, sub)),
            ..
        }) if is_pub(vis) => {
            for attr in attrs {
                opaque.update(b"PUB_MOD_ATTR:");
                opaque.update(attr.to_token_stream().to_string().as_bytes());
            }
            let next = if mod_prefix.is_empty() {
                ident.to_string()
            } else {
                format!("{mod_prefix}::{ident}")
            };
            collect_exported_symbols(crate_name, sub, &next, out, opaque);
        }
        other => {
            opaque.update(b"OPAQUE:");
            opaque.update(mod_prefix.as_bytes());
            opaque.update(b":");
            opaque.update(other.to_token_stream().to_string().as_bytes());
            opaque.update(b"\n");
        }
    }
}

fn collect_exported_symbols(
    crate_name: &str,
    items: &[Item],
    mod_prefix: &str,
    out: &mut BTreeMap<String, String>,
    opaque: &mut blake3::Hasher,
) {
    for item in items {
        collect_one_exported_symbol(crate_name, item, mod_prefix, out, opaque);
    }
}

fn collect_use_refs(
    tree: &UseTree,
    prefix: &mut Vec<String>,
    norm_to_crate: &BTreeMap<String, String>,
    current_crate: &str,
    reverse_refs: &mut BTreeMap<String, BTreeSet<String>>,
    conservative_rdeps: &mut BTreeMap<String, BTreeSet<String>>,
) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_use_refs(
                &p.tree,
                prefix,
                norm_to_crate,
                current_crate,
                reverse_refs,
                conservative_rdeps,
            );
            prefix.pop();
        }
        UseTree::Name(n) => record_use_leaf_ref(
            prefix, &n.ident.to_string(), norm_to_crate, current_crate, reverse_refs, conservative_rdeps,
        ),
        UseTree::Rename(r) => record_use_leaf_ref(
            prefix, &r.ident.to_string(), norm_to_crate, current_crate, reverse_refs, conservative_rdeps,
        ),
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_refs(
                    item,
                    prefix,
                    norm_to_crate,
                    current_crate,
                    reverse_refs,
                    conservative_rdeps,
                );
            }
        }
        UseTree::Glob(_) => {
            // `use label::*;` — wildcard import: fail closed to this downstream crate!
            if let Some(first) = prefix.first()
                && let Some(owner) = norm_to_crate.get(first)
                && owner != current_crate
            {
                conservative_rdeps
                    .entry(owner.clone())
                    .or_default()
                    .insert(current_crate.to_string());
            }
        }
    }
}

fn record_use_leaf_ref(
    prefix: &[String],
    ident: &str,
    norm_to_crate: &BTreeMap<String, String>,
    current_crate: &str,
    reverse_refs: &mut BTreeMap<String, BTreeSet<String>>,
    conservative_rdeps: &mut BTreeMap<String, BTreeSet<String>>,
) {
    if ident == "self" {
        match prefix.len() {
            0 => {}
            1 => {
                if let Some(owner) = norm_to_crate.get(&prefix[0])
                    && owner != current_crate
                {
                    conservative_rdeps
                        .entry(owner.clone())
                        .or_default()
                        .insert(current_crate.to_string());
                }
            }
            n => {
                record_external_ref(
                    &prefix[..n - 1],
                    &prefix[n - 1],
                    norm_to_crate,
                    current_crate,
                    reverse_refs,
                );
            }
        }
        return;
    }
    if prefix.is_empty() {
        if let Some(owner) = norm_to_crate.get(ident)
            && owner != current_crate
        {
            conservative_rdeps.entry(owner.clone()).or_default().insert(current_crate.to_string());
        }
    } else {
        record_external_ref(prefix, ident, norm_to_crate, current_crate, reverse_refs);
    }
}

fn record_external_ref(
    prefix: &[String], sym: &str, norm_to_crate: &BTreeMap<String, String>,
    current_crate: &str, reverse_refs: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let Some(first) = prefix.first() else { return };
    let Some(owner) = norm_to_crate.get(first) else { return };
    if owner == current_crate { return; }
    let key = if prefix.len() > 1 {
        format!("{owner}::{}::{sym}", prefix[1..].join("::"))
    } else {
        format!("{owner}::{sym}")
    };
    reverse_refs.entry(key).or_default().insert(current_crate.to_string());
}

struct ExternalPathCollector<'a> {
    norm_to_crate: &'a BTreeMap<String, String>,
    current_crate: &'a str,
    reverse_refs: &'a mut BTreeMap<String, BTreeSet<String>>,
    conservative_rdeps: &'a mut BTreeMap<String, BTreeSet<String>>,
}

impl<'ast> Visit<'ast> for ExternalPathCollector<'_> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let mut prefix = Vec::new();
        collect_use_refs(&node.tree, &mut prefix, self.norm_to_crate, self.current_crate, self.reverse_refs, self.conservative_rdeps);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        if node.segments.len() >= 2 {
            let segs: Vec<String> = node.segments.iter().map(|s| s.ident.to_string()).collect();
            record_external_ref(&segs[..segs.len() - 1], &segs[segs.len() - 1], self.norm_to_crate, self.current_crate, self.reverse_refs);
        }
        syn::visit::visit_path(self, node);
    }
}

impl SymbolIndex {
    /// Stream one `.rs` file AST at a time so peak RAM stays O(largest file) instead of O(workspace).
    pub fn build(state: &WorkspaceState) -> Self {
        let mut norm_to_crate = BTreeMap::new();
        let mut conservative_rdeps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (crate_name, cinfo) in &state.crates {
            norm_to_crate.insert(crate_name.replace('-', "_"), crate_name.clone());
            if !cinfo.lib_name.is_empty() {
                norm_to_crate.insert(cinfo.lib_name.clone(), crate_name.clone());
            }
            // Renamed dependencies (`alias = { package = "dep", ... }`) fail closed to `crate_name`.
            for (alias, dep_pkg) in &cinfo.renamed_deps {
                norm_to_crate
                    .entry(alias.clone())
                    .or_insert_with(|| dep_pkg.clone());
                conservative_rdeps
                    .entry(dep_pkg.clone())
                    .or_default()
                    .insert(crate_name.clone());
            }
        }
        for crate_name in state.file_to_crate.values() {
            norm_to_crate
                .entry(crate_name.replace('-', "_"))
                .or_insert_with(|| crate_name.clone());
        }

        let mut exported_hashes = BTreeMap::new();
        let mut reverse_refs = BTreeMap::new();
        let mut opaque_hashers: BTreeMap<String, blake3::Hasher> = BTreeMap::new();

        for (path, crate_name) in &state.file_to_crate {
            if path.extension().and_then(|s| s.to_str()) != Some("rs")
                || state
                    .crates
                    .get(crate_name)
                    .is_some_and(|c| c.is_integration_test_file(path))
            {
                continue;
            }
            if let Ok(src) = fs::read_to_string(path)
                && let Ok(file) = syn::parse_file(&src)
            {
                let opaque = opaque_hashers.entry(crate_name.clone()).or_default();
                opaque.update(b"FILE:");
                opaque.update(path.to_string_lossy().as_bytes());
                opaque.update(b"\n");
                for attr in &file.attrs {
                    opaque.update(b"CRATE_ATTR:");
                    opaque.update(attr.to_token_stream().to_string().as_bytes());
                    opaque.update(b"\n");
                }
                let mod_prefix = file_mod_prefix(state.crates.get(crate_name), path);
                collect_exported_symbols(
                    crate_name,
                    &file.items,
                    &mod_prefix,
                    &mut exported_hashes,
                    opaque,
                );
                ExternalPathCollector {
                    norm_to_crate: &norm_to_crate,
                    current_crate: crate_name,
                    reverse_refs: &mut reverse_refs,
                    conservative_rdeps: &mut conservative_rdeps,
                }
                .visit_file(&file);
            }
        }
        let opaque_hashes = opaque_hashers
            .into_iter()
            .map(|(k, h)| (k, h.finalize().to_hex().to_string()))
            .collect();
        Self {
            exported_hashes,
            reverse_refs,
            conservative_rdeps,
            opaque_hashes,
        }
    }
}

/// Returns `true` if any crate's opaque interface surface (`impl`, `pub use`, `pub const`,
/// `pub type`, `macro_rules!`, crate attrs, etc.) changed between `old` and `new`.
pub fn has_opaque_symbol_change(old: &SymbolIndex, new: &SymbolIndex) -> bool {
    old.opaque_hashes != new.opaque_hashes
}

fn collect_symbol_reverse_refs(
    sym: &str,
    old: &SymbolIndex,
    new: &SymbolIndex,
    impacted: &mut BTreeSet<String>,
) {
    let mut cur = sym;
    while cur.contains("::") {
        for refs in [old.reverse_refs.get(cur), new.reverse_refs.get(cur)]
            .into_iter()
            .flatten()
        {
            impacted.extend(refs.iter().cloned());
        }
        let Some((parent, _)) = cur.rsplit_once("::") else {
            break;
        };
        cur = parent;
    }
}

/// Returns all crates that MUST be re-checked when exported symbols change between `old` and `new`.
pub fn impacted_crates_for_symbol_diff(old: &SymbolIndex, new: &SymbolIndex) -> BTreeSet<String> {
    let mut impacted = BTreeSet::new();
    for sym in new.exported_hashes.keys() {
        if !old.exported_hashes.contains_key(sym)
            && let Some((defining_crate, _)) = sym.split_once("::")
        {
            impacted.insert(defining_crate.to_string());
            for rdeps in [
                old.conservative_rdeps.get(defining_crate),
                new.conservative_rdeps.get(defining_crate),
            ]
            .into_iter()
            .flatten()
            {
                impacted.extend(rdeps.iter().cloned());
            }
            collect_symbol_reverse_refs(sym, old, new, &mut impacted);
        }
    }
    for (sym, old_hash) in &old.exported_hashes {
        if new.exported_hashes.get(sym) != Some(old_hash) {
            if let Some((defining_crate, _)) = sym.split_once("::") {
                impacted.insert(defining_crate.to_string());
                for rdeps in [
                    old.conservative_rdeps.get(defining_crate),
                    new.conservative_rdeps.get(defining_crate),
                ]
                .into_iter()
                .flatten()
                {
                    impacted.extend(rdeps.iter().cloned());
                }
            }
            collect_symbol_reverse_refs(sym, old, new, &mut impacted);
        }
    }
    impacted
}

