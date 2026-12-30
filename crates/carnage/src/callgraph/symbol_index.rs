use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::{Item, ItemMod, Token, UseTree, Visibility};

use super::file_mod_prefix;
use crate::workspace::WorkspaceState;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolIndex {
    /// Exported symbol key (`"<crate>::<symbol>"`) -> blake3 hex hash of its signature.
    pub exported_hashes: BTreeMap<String, String>,
    /// Exported symbol key (`"<crate>::<symbol>"`) -> downstream crate names referencing it.
    pub reverse_refs: BTreeMap<String, BTreeSet<String>>,
    /// Strict ancestor symbol keys (e.g. `"up::Color"` from `use up::Color::Red;` or `up::E::V`)
    /// -> downstream crate names; matched on exact symbol change without over-matching sibling adds.
    #[serde(default)]
    pub ancestor_refs: BTreeMap<String, BTreeSet<String>>,
    /// Upstream crate -> downstream crates that re-export (`pub use <dep>`) or wildcard-import
    /// (`use <dep>::*` / `use <dep>;`) it, so any changed/removed symbol fails closed to them.
    pub conservative_rdeps: BTreeMap<String, BTreeSet<String>>,
    /// Per-crate BLAKE3 hash of opaque interface surfaces (`impl`, `pub use`, `pub const`,
    /// `pub type`, `pub static`, `macro_rules!`, crate attrs, etc.) not individually tracked.
    #[serde(default)]
    pub opaque_hashes: BTreeMap<String, String>,
}

fn hash_signature(tokens: proc_macro2::TokenStream) -> String {
    blake3::hash(tokens.to_string().as_bytes())
        .to_hex()
        .to_string()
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

fn collect_exported_item(
    crate_name: &str,
    item: &Item,
    mod_prefix: &str,
    out: &mut BTreeMap<String, String>,
    opaque: &mut blake3::Hasher,
) {
    match item {
        Item::Fn(f) if is_pub(&f.vis) => {
            let mut tokens = proc_macro2::TokenStream::new();
            for attr in &f.attrs {
                attr.to_tokens(&mut tokens);
            }
            f.vis.to_tokens(&mut tokens);
            f.sig.to_tokens(&mut tokens);
            if crate::gate::check_fn_isolation_eligibility(f).is_err() {
                f.block.to_tokens(&mut tokens);
            }
            let key = qualify_symbol(crate_name, mod_prefix, &f.sig.ident.to_string());
            out.insert(key, hash_signature(tokens));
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
        collect_exported_item(crate_name, item, mod_prefix, out, opaque);
    }
}

fn collect_use_refs(
    tree: &UseTree,
    prefix: &mut Vec<String>,
    norm_to_crate: &BTreeMap<String, String>,
    current_crate: &str,
    reverse_refs: &mut BTreeMap<String, BTreeSet<String>>,
    ancestor_refs: &mut BTreeMap<String, BTreeSet<String>>,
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
                ancestor_refs,
                conservative_rdeps,
            );
            prefix.pop();
        }
        UseTree::Name(n) => record_use_leaf_ref(
            prefix,
            &n.ident.to_string(),
            norm_to_crate,
            current_crate,
            reverse_refs,
            ancestor_refs,
            conservative_rdeps,
        ),
        UseTree::Rename(r) => record_use_leaf_ref(
            prefix,
            &r.ident.to_string(),
            norm_to_crate,
            current_crate,
            reverse_refs,
            ancestor_refs,
            conservative_rdeps,
        ),
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_refs(
                    item,
                    prefix,
                    norm_to_crate,
                    current_crate,
                    reverse_refs,
                    ancestor_refs,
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
    ancestor_refs: &mut BTreeMap<String, BTreeSet<String>>,
    conservative_rdeps: &mut BTreeMap<String, BTreeSet<String>>,
) {
    if ident == "self" {
        if prefix.len() == 1 {
            if let Some(owner) = norm_to_crate.get(&prefix[0])
                && owner != current_crate
            {
                conservative_rdeps
                    .entry(owner.clone())
                    .or_default()
                    .insert(current_crate.to_string());
            }
        } else if prefix.len() >= 2 {
            record_external_ref(
                &prefix[..prefix.len() - 1],
                &prefix[prefix.len() - 1],
                norm_to_crate,
                current_crate,
                reverse_refs,
                ancestor_refs,
            );
        }
        return;
    }
    if prefix.is_empty() {
        if let Some(owner) = norm_to_crate.get(ident)
            && owner != current_crate
        {
            conservative_rdeps
                .entry(owner.clone())
                .or_default()
                .insert(current_crate.to_string());
        }
    } else {
        record_external_ref(
            prefix,
            ident,
            norm_to_crate,
            current_crate,
            reverse_refs,
            ancestor_refs,
        );
    }
}

fn insert_ref_entry(
    map: &mut BTreeMap<String, BTreeSet<String>>,
    key: String,
    current_crate: &str,
) {
    map.entry(key)
        .or_default()
        .insert(current_crate.to_string());
}

fn record_external_ref(
    prefix: &[String],
    sym: &str,
    norm_to_crate: &BTreeMap<String, String>,
    current_crate: &str,
    reverse_refs: &mut BTreeMap<String, BTreeSet<String>>,
    ancestor_refs: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let Some(first) = prefix.first() else { return };
    let Some(owner) = norm_to_crate.get(first) else {
        return;
    };
    if owner == current_crate {
        return;
    }
    let mut key = owner.clone();
    for seg in &prefix[1..] {
        key.push_str("::");
        key.push_str(seg);
        insert_ref_entry(ancestor_refs, key.clone(), current_crate);
    }
    key.push_str("::");
    key.push_str(sym);
    insert_ref_entry(reverse_refs, key, current_crate);
}

fn scan_macro_tokens_for_external_crates(
    stream: proc_macro2::TokenStream,
    norm_to_crate: &BTreeMap<String, String>,
    current_crate: &str,
    conservative_rdeps: &mut BTreeMap<String, BTreeSet<String>>,
) {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Ident(id) => {
                if let Some(owner) = norm_to_crate.get(&id.to_string())
                    && owner != current_crate
                {
                    conservative_rdeps
                        .entry(owner.clone())
                        .or_default()
                        .insert(current_crate.to_string());
                }
            }
            proc_macro2::TokenTree::Group(g) => {
                scan_macro_tokens_for_external_crates(
                    g.stream(),
                    norm_to_crate,
                    current_crate,
                    conservative_rdeps,
                );
            }
            _ => {}
        }
    }
}

fn is_pure_std_builtin_macro(name: &str) -> bool {
    matches!(
        name,
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "vec"
            | "format"
            | "format_args"
            | "println"
            | "eprintln"
            | "print"
            | "eprint"
            | "dbg"
            | "matches"
            | "panic"
            | "todo"
            | "unreachable"
            | "unimplemented"
            | "write"
            | "writeln"
            | "concat"
            | "stringify"
            | "cfg"
            | "env"
            | "option_env"
            | "file"
            | "line"
            | "column"
            | "module_path"
            | "include_str"
            | "include_bytes"
            | "compile_error"
            | "pin"
    )
}

fn is_std_root_name(name: &str) -> bool {
    matches!(name, "std" | "core" | "alloc")
}

fn has_macro_use_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| a.path().is_ident("macro_use"))
}

fn is_inert_builtin_attr_name(name: &str) -> bool {
    matches!(
        name,
        "allow"
            | "warn"
            | "deny"
            | "forbid"
            | "expect"
            | "cfg"
            | "doc"
            | "inline"
            | "cold"
            | "must_use"
            | "deprecated"
            | "repr"
            | "non_exhaustive"
            | "automatically_derived"
            | "no_mangle"
            | "export_name"
            | "link_section"
            | "used"
            | "track_caller"
            | "test"
            | "ignore"
            | "should_panic"
            | "path"
            | "recursion_limit"
            | "feature"
            | "no_std"
            | "no_main"
            | "macro_export"
    )
}

fn is_std_builtin_derive_name(name: &str) -> bool {
    matches!(
        name,
        "Debug"
            | "Clone"
            | "Copy"
            | "PartialEq"
            | "Eq"
            | "PartialOrd"
            | "Ord"
            | "Hash"
            | "Default"
    )
}

/// Returns `true` if `stream` contains any `Ident` immediately followed by `Punct('!', Alone)`
/// or any `Punct('#', _)` (attributes inside macro args), recursively across groups.
/// Keeps `!flag`, `a != b`, and `println!("ok")` fast while failing closed on nested macros
/// and attribute-in-macro-arg bypasses with zero path-offset parsing.
fn tokens_contain_ident_bang_or_hash(stream: proc_macro2::TokenStream) -> bool {
    let mut prev_was_ident = false;
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Ident(_) => prev_was_ident = true,
            proc_macro2::TokenTree::Punct(p) => {
                if p.as_char() == '#'
                    || (prev_was_ident
                        && p.as_char() == '!'
                        && p.spacing() == proc_macro2::Spacing::Alone)
                {
                    return true;
                }
                prev_was_ident = false;
            }
            proc_macro2::TokenTree::Group(g) => {
                prev_was_ident = false;
                if tokens_contain_ident_bang_or_hash(g.stream()) {
                    return true;
                }
            }
            proc_macro2::TokenTree::Literal(_) => prev_was_ident = false,
        }
    }
    false
}

fn tokens_contain_bang(stream: proc_macro2::TokenStream) -> bool {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Punct(p) if p.as_char() == '!' => return true,
            proc_macro2::TokenTree::Group(g) if tokens_contain_bang(g.stream()) => return true,
            _ => {}
        }
    }
    false
}

fn is_safe_inert_meta(meta: &syn::Meta, deferred_std_derives: &mut Vec<String>) -> bool {
    let path = meta.path();
    if path.leading_colon.is_some() || path.segments.len() != 1 {
        return false;
    }
    let name = path.segments[0].ident.to_string();
    if name == "derive" {
        let syn::Meta::List(list) = meta else {
            return false;
        };
        if tokens_contain_bang(list.tokens.clone()) {
            return false;
        }
        let Ok(derives) =
            list.parse_args_with(Punctuated::<syn::Path, Token![,]>::parse_terminated)
        else {
            return false;
        };
        for p in &derives {
            if p.leading_colon.is_some() || p.segments.len() != 1 {
                return false;
            }
            let d = p.segments[0].ident.to_string();
            if !is_std_builtin_derive_name(&d) {
                return false;
            }
            deferred_std_derives.push(d);
        }
        return true;
    }
    if name == "cfg_attr" {
        let syn::Meta::List(list) = meta else {
            return false;
        };
        let Ok(metas) = list.parse_args_with(Punctuated::<syn::Meta, Token![,]>::parse_terminated)
        else {
            return false;
        };
        return metas.len() >= 2
            && metas
                .iter()
                .skip(1)
                .all(|m| is_safe_inert_meta(m, deferred_std_derives));
    }
    is_inert_builtin_attr_name(&name) && !tokens_contain_ident_bang_or_hash(meta.to_token_stream())
}

#[derive(Default)]
struct MacroShadowState {
    shadowed_names: BTreeSet<String>,
    shadowed_derives: BTreeSet<String>,
    shadowed_extern_roots: BTreeSet<String>,
    has_wildcard_macro_scope: bool,
}

struct StdMacroInvocation {
    root: Option<String>,
    name: String,
}

fn collect_symbol_macro_shadows_in_use(
    tree: &UseTree,
    prefix: &mut Vec<String>,
    shadows: &mut MacroShadowState,
) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_symbol_macro_shadows_in_use(&p.tree, prefix, shadows);
            prefix.pop();
        }
        UseTree::Rename(r) => {
            let rename = r.rename.to_string();
            if is_pure_std_builtin_macro(&rename) || is_std_root_name(&rename) {
                shadows.shadowed_names.insert(rename.clone());
            }
            if is_std_builtin_derive_name(&rename) {
                shadows.shadowed_derives.insert(rename);
            }
        }
        UseTree::Name(n) => {
            let name = n.ident.to_string();
            let from_std = prefix
                .first()
                .is_some_and(|s| is_std_root_name(s) && !shadows.shadowed_extern_roots.contains(s));
            if (is_pure_std_builtin_macro(&name) && !from_std) || is_std_root_name(&name) {
                shadows.shadowed_names.insert(name.clone());
            }
            if is_std_builtin_derive_name(&name) && !from_std {
                shadows.shadowed_derives.insert(name);
            }
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_symbol_macro_shadows_in_use(item, prefix, shadows);
            }
        }
        UseTree::Glob(_) => {
            let is_crate_internal_root = prefix.len() == 1
                && matches!(prefix[0].as_str(), "super" | "self" | "crate");
            if !is_crate_internal_root {
                shadows.has_wildcard_macro_scope = true;
            }
        }
    }
}

fn classify_std_builtin_macro_path(path: &syn::Path) -> Option<StdMacroInvocation> {
    match path.segments.len() {
        1 if path.leading_colon.is_none() => {
            let name = path.segments[0].ident.to_string();
            is_pure_std_builtin_macro(&name).then_some(StdMacroInvocation { root: None, name })
        }
        2 if path.leading_colon.is_some() => {
            let root = path.segments[0].ident.to_string();
            let name = path.segments[1].ident.to_string();
            (is_std_root_name(&root) && is_pure_std_builtin_macro(&name)).then_some(
                StdMacroInvocation {
                    root: Some(root),
                    name,
                },
            )
        }
        _ => None,
    }
}

fn is_std_macro_invocation_safe(inv: &StdMacroInvocation, shadows: &MacroShadowState) -> bool {
    if let Some(root) = &inv.root {
        !shadows.shadowed_extern_roots.contains(root)
    } else {
        !shadows.has_wildcard_macro_scope && !shadows.shadowed_names.contains(&inv.name)
    }
}

fn mark_all_deps_conservative(
    current_crate: &str,
    current_deps: &[String],
    conservative_rdeps: &mut BTreeMap<String, BTreeSet<String>>,
) {
    for dep in current_deps {
        if dep != current_crate {
            conservative_rdeps
                .entry(dep.clone())
                .or_default()
                .insert(current_crate.to_string());
        }
    }
}

struct ExternalPathCollector<'a> {
    norm_to_crate: &'a BTreeMap<String, String>,
    current_crate: &'a str,
    current_deps: &'a [String],
    reverse_refs: &'a mut BTreeMap<String, BTreeSet<String>>,
    ancestor_refs: &'a mut BTreeMap<String, BTreeSet<String>>,
    conservative_rdeps: &'a mut BTreeMap<String, BTreeSet<String>>,
    macro_shadows: &'a mut MacroShadowState,
    deferred_std_macros: &'a mut Vec<StdMacroInvocation>,
    deferred_std_derives: &'a mut Vec<String>,
}

impl<'ast> Visit<'ast> for ExternalPathCollector<'_> {
    fn visit_file(&mut self, node: &'ast syn::File) {
        if has_macro_use_attr(&node.attrs) {
            self.macro_shadows.has_wildcard_macro_scope = true;
        }
        syn::visit::visit_file(self, node);
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        if !is_safe_inert_meta(&node.meta, self.deferred_std_derives) {
            mark_all_deps_conservative(
                self.current_crate,
                self.current_deps,
                self.conservative_rdeps,
            );
        }
        syn::visit::visit_attribute(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if has_macro_use_attr(&node.attrs) {
            self.macro_shadows.has_wildcard_macro_scope = true;
        }
        let name = node.ident.to_string();
        if is_std_root_name(&name) {
            self.macro_shadows.shadowed_names.insert(name);
        }
        syn::visit::visit_item_mod(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let mut prefix = Vec::new();
        collect_use_refs(
            &node.tree,
            &mut prefix,
            self.norm_to_crate,
            self.current_crate,
            self.reverse_refs,
            self.ancestor_refs,
            self.conservative_rdeps,
        );
        collect_symbol_macro_shadows_in_use(&node.tree, &mut Vec::new(), self.macro_shadows);
        syn::visit::visit_item_use(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        self.macro_shadows.has_wildcard_macro_scope = true;
        if let Some((_, rename)) = &node.rename {
            let rname = rename.to_string();
            if is_std_root_name(&rname) {
                self.macro_shadows.shadowed_extern_roots.insert(rname);
            }
        }
        if let Some(owner) = self.norm_to_crate.get(&node.ident.to_string())
            && owner != self.current_crate
        {
            self.conservative_rdeps
                .entry(owner.clone())
                .or_default()
                .insert(self.current_crate.to_string());
        }
        syn::visit::visit_item_extern_crate(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if has_macro_use_attr(&node.attrs) {
            self.macro_shadows.has_wildcard_macro_scope = true;
        }
        if let Some(id) = &node.ident {
            let name = id.to_string();
            if is_pure_std_builtin_macro(&name) {
                self.macro_shadows.shadowed_names.insert(name);
            }
        }
        syn::visit::visit_item_macro(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        scan_macro_tokens_for_external_crates(
            node.tokens.clone(),
            self.norm_to_crate,
            self.current_crate,
            self.conservative_rdeps,
        );
        if !node.path.is_ident("macro_rules") {
            let safe_std = classify_std_builtin_macro_path(&node.path)
                .filter(|_| !tokens_contain_ident_bang_or_hash(node.tokens.clone()));
            if let Some(inv) = safe_std {
                self.deferred_std_macros.push(inv);
            } else {
                mark_all_deps_conservative(
                    self.current_crate,
                    self.current_deps,
                    self.conservative_rdeps,
                );
            }
        }
        syn::visit::visit_macro(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        if node.segments.len() >= 2 {
            let segs: Vec<String> = node.segments.iter().map(|s| s.ident.to_string()).collect();
            record_external_ref(
                &segs[..segs.len() - 1],
                &segs[segs.len() - 1],
                self.norm_to_crate,
                self.current_crate,
                self.reverse_refs,
                self.ancestor_refs,
            );
        }
        syn::visit::visit_path(self, node);
    }
}

impl SymbolIndex {
    /// Stream one `.rs` file AST at a time so peak RAM stays O(largest file) instead of O(workspace).
    pub fn build(state: &WorkspaceState) -> Self {
        let mut norm_to_crate = BTreeMap::new();
        let mut conservative_rdeps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut crate_macro_shadows: BTreeMap<String, MacroShadowState> = BTreeMap::new();

        for (crate_name, cinfo) in &state.crates {
            norm_to_crate.insert(crate_name.replace('-', "_"), crate_name.clone());
            if !cinfo.lib_name.is_empty() {
                norm_to_crate.insert(cinfo.lib_name.clone(), crate_name.clone());
            }
            for dep in &cinfo.deps {
                let norm = dep.replace('-', "_");
                if is_std_root_name(&norm) {
                    let shadows = crate_macro_shadows.entry(crate_name.clone()).or_default();
                    shadows.shadowed_extern_roots.insert(norm.clone());
                    shadows.shadowed_names.insert(norm);
                }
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
                if is_std_root_name(alias) {
                    let shadows = crate_macro_shadows.entry(crate_name.clone()).or_default();
                    shadows.shadowed_extern_roots.insert(alias.clone());
                    shadows.shadowed_names.insert(alias.clone());
                }
            }
        }
        for crate_name in state.file_to_crate.values() {
            norm_to_crate
                .entry(crate_name.replace('-', "_"))
                .or_insert_with(|| crate_name.clone());
        }

        let mut exported_hashes = BTreeMap::new();
        let mut reverse_refs = BTreeMap::new();
        let mut ancestor_refs = BTreeMap::new();
        let mut opaque_hashers: BTreeMap<String, blake3::Hasher> = BTreeMap::new();
        let mut deferred_std_macros: BTreeMap<String, Vec<StdMacroInvocation>> = BTreeMap::new();
        let mut deferred_std_derives: BTreeMap<String, Vec<String>> = BTreeMap::new();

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
                let current_deps = state
                    .crates
                    .get(crate_name)
                    .map(|c| c.deps.as_slice())
                    .unwrap_or(&[]);
                let shadows = crate_macro_shadows.entry(crate_name.clone()).or_default();
                let deferred = deferred_std_macros.entry(crate_name.clone()).or_default();
                let derives = deferred_std_derives.entry(crate_name.clone()).or_default();
                ExternalPathCollector {
                    norm_to_crate: &norm_to_crate,
                    current_crate: crate_name,
                    current_deps,
                    reverse_refs: &mut reverse_refs,
                    ancestor_refs: &mut ancestor_refs,
                    conservative_rdeps: &mut conservative_rdeps,
                    macro_shadows: shadows,
                    deferred_std_macros: deferred,
                    deferred_std_derives: derives,
                }
                .visit_file(&file);
            }
        }
        for (crate_name, invocations) in &deferred_std_macros {
            let Some(shadows) = crate_macro_shadows.get(crate_name) else {
                continue;
            };
            if invocations
                .iter()
                .any(|inv| !is_std_macro_invocation_safe(inv, shadows))
                && let Some(cinfo) = state.crates.get(crate_name)
            {
                mark_all_deps_conservative(crate_name, &cinfo.deps, &mut conservative_rdeps);
            }
        }
        for (crate_name, derives) in &deferred_std_derives {
            let Some(shadows) = crate_macro_shadows.get(crate_name) else {
                continue;
            };
            let unsafe_derive = derives.iter().any(|d| {
                shadows.has_wildcard_macro_scope
                    || !shadows.shadowed_extern_roots.is_empty()
                    || shadows.shadowed_derives.contains(d)
            });
            if unsafe_derive
                && let Some(cinfo) = state.crates.get(crate_name)
            {
                mark_all_deps_conservative(crate_name, &cinfo.deps, &mut conservative_rdeps);
            }
        }
        let opaque_hashes = opaque_hashers
            .into_iter()
            .map(|(k, h)| (k, h.finalize().to_hex().to_string()))
            .collect();
        Self {
            exported_hashes,
            reverse_refs,
            ancestor_refs,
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

fn collect_impacted_for_symbol(
    sym: &str,
    old: &SymbolIndex,
    new: &SymbolIndex,
    impacted: &mut BTreeSet<String>,
) {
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
    for refs in [old.ancestor_refs.get(sym), new.ancestor_refs.get(sym)]
        .into_iter()
        .flatten()
    {
        impacted.extend(refs.iter().cloned());
    }
    let mut candidate = sym;
    loop {
        for refs in [
            old.reverse_refs.get(candidate),
            new.reverse_refs.get(candidate),
        ]
        .into_iter()
        .flatten()
        {
            impacted.extend(refs.iter().cloned());
        }
        let Some((parent, _)) = candidate.rsplit_once("::") else {
            break;
        };
        if !parent.contains("::") {
            break;
        }
        candidate = parent;
    }
}

/// Returns all crates that MUST be re-checked when exported symbols change between `old` and `new`.
pub fn impacted_crates_for_symbol_diff(old: &SymbolIndex, new: &SymbolIndex) -> BTreeSet<String> {
    let mut impacted = BTreeSet::new();
    for sym in new.exported_hashes.keys() {
        if !old.exported_hashes.contains_key(sym) {
            collect_impacted_for_symbol(sym, old, new, &mut impacted);
        }
    }
    for (sym, old_hash) in &old.exported_hashes {
        if new.exported_hashes.get(sym) != Some(old_hash) {
            collect_impacted_for_symbol(sym, old, new, &mut impacted);
        }
    }
    impacted
}
