//! Pure, sans-IO crate-wide purity graph for call-graph-scoped `HotRunner` test gating.
//!
//! Respects Rust module visibility: private (`Visibility::Inherited`) impure helpers inside a
//! sibling submodule only taint their defining file and its descendants, while non-private items
//! (`pub`, `pub(crate)`, `pub(super)`, `pub(in ...)`, trait impls) and crate-root items propagate
//! across the crate and into downstream workspace crates.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use syn::visit::Visit;
use syn::{Attribute, Block, File, Item, ItemFn, UseTree, Visibility};

use super::{
    ImpurityVisitor, TestImpurity, TestKind, classify_use_path, is_cfg_test_attr,
    scan_macro_tokens, test_fn_kind_with_local_macros, unraw,
};

struct IdentCollector {
    idents: BTreeSet<String>,
}

impl IdentCollector {
    fn new() -> Self {
        Self {
            idents: BTreeSet::new(),
        }
    }

    fn scan_tokens(&mut self, stream: proc_macro2::TokenStream) {
        for tt in stream {
            match tt {
                proc_macro2::TokenTree::Ident(id) => {
                    self.idents.insert(unraw(&id));
                }
                proc_macro2::TokenTree::Group(g) => {
                    self.scan_tokens(g.stream());
                }
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for IdentCollector {
    fn visit_attribute(&mut self, _attr: &'ast Attribute) {
        // Ignore doc comments and attributes.
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        for seg in &path.segments {
            self.idents.insert(unraw(&seg.ident));
        }
        syn::visit::visit_path(self, path);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.idents.insert(unraw(&node.method));
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        for seg in &mac.path.segments {
            self.idents.insert(unraw(&seg.ident));
        }
        self.scan_tokens(mac.tokens.clone());
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        fn walk_tree(tree: &UseTree, out: &mut BTreeSet<String>) {
            match tree {
                UseTree::Path(p) => {
                    out.insert(unraw(&p.ident));
                    walk_tree(&p.tree, out);
                }
                UseTree::Name(n) => {
                    out.insert(unraw(&n.ident));
                }
                UseTree::Rename(r) => {
                    out.insert(unraw(&r.ident));
                    out.insert(unraw(&r.rename));
                }
                UseTree::Group(g) => {
                    for item in &g.items {
                        walk_tree(item, out);
                    }
                }
                UseTree::Glob(_) => {}
            }
        }
        walk_tree(&node.tree, &mut self.idents);
    }
}

fn collect_use_aliases_and_impure_bindings(
    tree: &UseTree,
    prefix: &mut Vec<String>,
    aliases: &mut BTreeMap<String, BTreeSet<String>>,
    bound_names: &mut BTreeSet<String>,
    impure_bindings: &mut BTreeSet<String>,
    has_impure_glob: &mut bool,
) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(unraw(&p.ident));
            collect_use_aliases_and_impure_bindings(
                &p.tree,
                prefix,
                aliases,
                bound_names,
                impure_bindings,
                has_impure_glob,
            );
            prefix.pop();
        }
        UseTree::Name(n) => {
            let ident = unraw(&n.ident);
            let mut full = prefix.clone();
            if ident != "self" {
                full.push(ident);
            }
            if let Some(bound) = full.last() {
                bound_names.insert(bound.clone());
                if classify_use_path(&full, false).is_some() {
                    impure_bindings.insert(bound.clone());
                }
            }
        }
        UseTree::Rename(r) => {
            let orig = unraw(&r.ident);
            let alias = unraw(&r.rename);
            let mut full = prefix.clone();
            if orig != "self" {
                full.push(orig.clone());
            }
            if alias != "_" && orig != "self" && alias != orig {
                aliases.entry(alias.clone()).or_default().insert(orig);
            }
            if alias != "_" {
                bound_names.insert(alias.clone());
                if classify_use_path(&full, false).is_some() {
                    impure_bindings.insert(alias);
                }
            }
        }
        UseTree::Glob(_) => {
            if matches!(
                prefix.last().map(String::as_str),
                Some("process" | "env" | "fs" | "net")
            ) {
                *has_impure_glob = true;
            }
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_aliases_and_impure_bindings(
                    item,
                    prefix,
                    aliases,
                    bound_names,
                    impure_bindings,
                    has_impure_glob,
                );
            }
        }
    }
}

fn block_effect_impurity(block: &Block) -> Option<TestImpurity> {
    let mut visitor = ImpurityVisitor {
        found: None,
        check_custom_macros: false,
        allowed_local_macros: None,
        root_scope_only: false,
        termination_only: false,
    };
    visitor.visit_block(block);
    visitor.found
}

fn expr_effect_impurity(expr: &syn::Expr) -> Option<TestImpurity> {
    let mut visitor = ImpurityVisitor {
        found: None,
        check_custom_macros: false,
        allowed_local_macros: None,
        root_scope_only: false,
        termination_only: false,
    };
    visitor.visit_expr(expr);
    visitor.found
}

fn self_type_last_ident(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(tp) => tp.path.segments.last().map(|s| unraw(&s.ident)),
        syn::Type::Reference(r) => self_type_last_ident(&r.elem),
        syn::Type::Group(g) => self_type_last_ident(&g.elem),
        syn::Type::Paren(p) => self_type_last_ident(&p.elem),
        _ => None,
    }
}

fn expand_aliases(
    idents: &mut BTreeSet<String>,
    aliases: &BTreeMap<String, BTreeSet<String>>,
) {
    if aliases.is_empty() {
        return;
    }
    let mut queue: VecDeque<String> = idents
        .iter()
        .filter(|id| aliases.contains_key(*id))
        .cloned()
        .collect();
    while let Some(sym) = queue.pop_front() {
        if let Some(targets) = aliases.get(&sym) {
            for orig in targets {
                if idents.insert(orig.clone()) && aliases.contains_key(orig) {
                    queue.push_back(orig.clone());
                }
            }
        }
    }
}

fn is_common_ctor_or_std_method(name: &str) -> bool {
    matches!(
        name,
        "new"
            | "default"
            | "with_capacity"
            | "from"
            | "try_from"
            | "into"
            | "try_into"
            | "clone"
            | "drop"
            | "fmt"
            | "deref"
            | "deref_mut"
            | "index"
            | "index_mut"
            | "eq"
            | "ne"
            | "cmp"
            | "partial_cmp"
            | "hash"
            | "get"
            | "set"
            | "len"
            | "is_empty"
            | "iter"
            | "next"
            | "push"
            | "pop"
            | "clear"
    )
}

fn is_vis_shared(vis: &Visibility, is_crate_root: bool) -> bool {
    is_crate_root || !matches!(vis, Visibility::Inherited)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SymNode {
    Shared(String),
    Local(PathBuf, String),
}

struct GraphBuilder {
    shared_impure: BTreeSet<String>,
    file_impure: BTreeMap<PathBuf, BTreeSet<String>>,
    /// `(file, sym)` pairs visible outside their defining file (non-private, trait impl,
    /// `pub use` re-export, or defined in `src/lib.rs`).
    exported_in_file: BTreeSet<(PathBuf, String)>,
    /// Per-file `use orig as alias` map (`alias -> {orig}`).
    file_aliases: BTreeMap<PathBuf, BTreeMap<String, BTreeSet<String>>>,
    /// Cross-file `pub use orig as alias` map (`alias -> {orig}`).
    shared_aliases: BTreeMap<String, BTreeSet<String>>,
    /// Within-file reverse edges: `(file, callee_ident) -> {caller_ident in same file}`.
    local_edges: BTreeMap<(PathBuf, String), BTreeSet<String>>,
    /// Cross-file reverse edges: `callee_ident -> {(caller_file, caller_ident)}`.
    shared_edges: BTreeMap<String, BTreeSet<(PathBuf, String)>>,
    opaque_files: BTreeSet<PathBuf>,
    /// True if an implicit std/compiler trait impl on a primitive or blanket generic type
    /// (`impl<T> Display for T`, `impl Default for ...`, etc.) can execute impure effects.
    crate_opaque: bool,
    /// `(file, idents)` for implicit std/compiler trait impls on primitive or generic `Self`
    /// types; if any referenced ident becomes impure during closure, `crate_opaque` becomes true.
    implicit_trait_edges: Vec<(PathBuf, BTreeSet<String>)>,
    /// True if the crate defines a `type Result` alias whose `Ok` type is not `()` or its first
    /// type parameter (e.g. `type Result<E> = core::result::Result<ExitCode, E>`).
    has_non_unit_result_alias: bool,
    /// Struct/enum names in the crate carrying `#[derive(... Copy ...)]` with strictly
    /// unshadowed primitive fields (guaranteed by rustc to contain no `UnsafeCell`).
    pod_copy_types: BTreeSet<String>,
    /// Names bound by any `type`, `struct`, `enum`, `union`, or `use` in the crate, used to
    /// prevent shadowed primitive types from being whitelisted as immutable POD statics.
    shadowed_names: BTreeSet<String>,
    /// Type names declared in this crate (`struct`/`enum`/`union`/`type`) so trait impls on
    /// external/std types (`String`, `Vec`, `Option`, etc.) are treated as non-local `Self`.
    local_type_defs: BTreeSet<String>,
    local_macro_counts: BTreeMap<String, usize>,
    nonlocal_use_names: BTreeSet<String>,
    pure_local_macros: BTreeSet<String>,
}

fn attr_derives_copy(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        if !attr.path().is_ident("derive") {
            continue;
        }
        if let syn::Meta::List(list) = &attr.meta {
            for tt in list.tokens.clone() {
                if let proc_macro2::TokenTree::Ident(id) = tt
                    && unraw(&id) == "Copy"
                {
                    return true;
                }
            }
        }
    }
    false
}

fn is_primitive_pod_type(ty: &syn::Type, shadowed_names: &BTreeSet<String>) -> bool {
    match ty {
        syn::Type::Reference(r) => {
            r.mutability.is_none() && is_primitive_pod_type(&r.elem, shadowed_names)
        }
        syn::Type::Slice(s) => is_primitive_pod_type(&s.elem, shadowed_names),
        syn::Type::Array(a) => is_primitive_pod_type(&a.elem, shadowed_names),
        syn::Type::Tuple(t) => t.elems.iter().all(|e| is_primitive_pod_type(e, shadowed_names)),
        syn::Type::Group(g) => is_primitive_pod_type(&g.elem, shadowed_names),
        syn::Type::Paren(p) => is_primitive_pod_type(&p.elem, shadowed_names),
        syn::Type::Path(tp) if tp.qself.is_none() => {
            // Require a single unshadowed primitive segment so `shadow::u32` or a locally
            // shadowed primitive alias can never whitelist an `Atomic*` static.
            if tp.path.leading_colon.is_some() || tp.path.segments.len() != 1 {
                return false;
            }
            let Some(seg) = tp.path.segments.first() else {
                return false;
            };
            if !matches!(seg.arguments, syn::PathArguments::None) {
                return false;
            }
            let name = unraw(&seg.ident);
            if shadowed_names.contains(&name) {
                return false;
            }
            matches!(
                name.as_str(),
                "bool"
                    | "char"
                    | "str"
                    | "i8"
                    | "i16"
                    | "i32"
                    | "i64"
                    | "i128"
                    | "isize"
                    | "u8"
                    | "u16"
                    | "u32"
                    | "u64"
                    | "u128"
                    | "usize"
                    | "f32"
                    | "f64"
            )
        }
        _ => false,
    }
}

fn collect_use_bound_names(tree: &syn::UseTree, counts: &mut BTreeMap<String, usize>) {
    match tree {
        syn::UseTree::Path(p) => collect_use_bound_names(&p.tree, counts),
        syn::UseTree::Group(g) => {
            for sub in &g.items {
                collect_use_bound_names(sub, counts);
            }
        }
        syn::UseTree::Name(n) => {
            let name = unraw(&n.ident);
            if name != "self" {
                *counts.entry(name).or_insert(0) += 1;
            }
        }
        syn::UseTree::Rename(r) => {
            let name = unraw(&r.rename);
            if name != "_" {
                *counts.entry(name).or_insert(0) += 1;
            }
        }
        syn::UseTree::Glob(_) => {}
    }
}

fn collect_type_and_use_bindings(
    items: &[Item],
    type_counts: &mut BTreeMap<String, usize>,
    local_type_defs: &mut BTreeSet<String>,
) {
    for item in items {
        match item {
            Item::Struct(s) => {
                let name = unraw(&s.ident);
                local_type_defs.insert(name.clone());
                *type_counts.entry(name).or_insert(0) += 1;
            }
            Item::Enum(e) => {
                let name = unraw(&e.ident);
                local_type_defs.insert(name.clone());
                *type_counts.entry(name).or_insert(0) += 1;
            }
            Item::Type(t) => {
                *type_counts.entry(unraw(&t.ident)).or_insert(0) += 1;
            }
            Item::Union(u) => {
                let name = unraw(&u.ident);
                local_type_defs.insert(name.clone());
                *type_counts.entry(name).or_insert(0) += 1;
            }
            Item::Use(u) => {
                collect_use_bound_names(&u.tree, type_counts);
            }
            Item::Mod(m) => {
                if let Some((_, sub)) = &m.content {
                    collect_type_and_use_bindings(sub, type_counts, local_type_defs);
                }
            }
            _ => {}
        }
    }
}

fn collect_pod_copy_candidates(
    items: &[Item],
    shadowed_names: &BTreeSet<String>,
    candidates: &mut BTreeSet<String>,
) {
    for item in items {
        match item {
            Item::Struct(s) => {
                let name = unraw(&s.ident);
                if attr_derives_copy(&s.attrs)
                    && s.generics.params.is_empty()
                    && s.fields
                        .iter()
                        .all(|f| is_primitive_pod_type(&f.ty, shadowed_names))
                {
                    candidates.insert(name);
                }
            }
            Item::Enum(e) => {
                let name = unraw(&e.ident);
                if attr_derives_copy(&e.attrs)
                    && e.generics.params.is_empty()
                    && e.variants.iter().all(|v| {
                        v.fields
                            .iter()
                            .all(|f| is_primitive_pod_type(&f.ty, shadowed_names))
                    })
                {
                    candidates.insert(name);
                }
            }
            Item::Mod(m) => {
                if let Some((_, sub)) = &m.content {
                    collect_pod_copy_candidates(sub, shadowed_names, candidates);
                }
            }
            _ => {}
        }
    }
}

fn is_immutable_pod_type(
    ty: &syn::Type,
    pod_copy_types: &BTreeSet<String>,
    shadowed_names: &BTreeSet<String>,
) -> bool {
    match ty {
        syn::Type::Reference(r) => {
            r.mutability.is_none()
                && is_immutable_pod_type(&r.elem, pod_copy_types, shadowed_names)
        }
        syn::Type::Slice(s) => is_immutable_pod_type(&s.elem, pod_copy_types, shadowed_names),
        syn::Type::Array(a) => is_immutable_pod_type(&a.elem, pod_copy_types, shadowed_names),
        syn::Type::Tuple(t) => t
            .elems
            .iter()
            .all(|e| is_immutable_pod_type(e, pod_copy_types, shadowed_names)),
        syn::Type::Group(g) => is_immutable_pod_type(&g.elem, pod_copy_types, shadowed_names),
        syn::Type::Paren(p) => is_immutable_pod_type(&p.elem, pod_copy_types, shadowed_names),
        syn::Type::Path(tp) if tp.qself.is_none() => {
            if is_primitive_pod_type(ty, shadowed_names) {
                return true;
            }
            // Reject global/external paths (`::std::...`, `std::...`, `core::...`, `other_crate::...`)
            // so a local `struct AtomicUsize(u32)` can never whitelist `std::sync::atomic::AtomicUsize`.
            if tp.path.leading_colon.is_some() {
                return false;
            }
            if tp.path.segments.len() > 1 {
                let first = tp
                    .path
                    .segments
                    .first()
                    .map(|s| unraw(&s.ident))
                    .unwrap_or_default();
                if !matches!(first.as_str(), "crate" | "super" | "self") {
                    return false;
                }
            }
            let Some(last) = tp.path.segments.last() else {
                return false;
            };
            if !matches!(last.arguments, syn::PathArguments::None) {
                return false;
            }
            pod_copy_types.contains(&unraw(&last.ident))
        }
        _ => false,
    }
}

fn is_provably_immutable_pod_static(
    st: &syn::ItemStatic,
    pod_copy_types: &BTreeSet<String>,
    shadowed_names: &BTreeSet<String>,
) -> bool {
    matches!(st.mutability, syn::StaticMutability::None)
        && is_immutable_pod_type(&st.ty, pod_copy_types, shadowed_names)
        && expr_effect_impurity(&st.expr).is_none()
}

fn type_has_direct_impurity(ty: &syn::Type) -> bool {
    let mut vis = ImpurityVisitor {
        found: None,
        check_custom_macros: false,
        allowed_local_macros: None,
        root_scope_only: false,
        termination_only: false,
    };
    vis.visit_type(ty);
    vis.found.is_some()
}

fn self_ty_is_external_path(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Group(g) => self_ty_is_external_path(&g.elem),
        syn::Type::Paren(p) => self_ty_is_external_path(&p.elem),
        syn::Type::Path(tp) if tp.qself.is_none() => {
            if tp.path.leading_colon.is_some() {
                return true;
            }
            if tp.path.segments.len() > 1 {
                let first = tp
                    .path
                    .segments
                    .first()
                    .map(|s| unraw(&s.ident))
                    .unwrap_or_default();
                return !matches!(first.as_str(), "crate" | "super" | "self");
            }
            false
        }
        _ => true,
    }
}

fn self_ty_is_primitive_or_generic(ty: &syn::Type, generics: &syn::Generics) -> bool {
    match ty {
        syn::Type::Group(g) => self_ty_is_primitive_or_generic(&g.elem, generics),
        syn::Type::Paren(p) => self_ty_is_primitive_or_generic(&p.elem, generics),
        syn::Type::Path(tp) if tp.qself.is_none() => {
            let Some(last) = tp.path.segments.last() else {
                return true;
            };
            let name = unraw(&last.ident);
            let is_prim = matches!(
                name.as_str(),
                "bool"
                    | "char"
                    | "str"
                    | "i8"
                    | "i16"
                    | "i32"
                    | "i64"
                    | "i128"
                    | "isize"
                    | "u8"
                    | "u16"
                    | "u32"
                    | "u64"
                    | "u128"
                    | "usize"
                    | "f32"
                    | "f64"
            );
            let is_generic = tp.path.segments.len() == 1
                && generics
                    .type_params()
                    .any(|p| unraw(&p.ident) == name);
            is_prim || is_generic
        }
        _ => true,
    }
}

fn is_implicit_std_trait_name(name: &str) -> bool {
    matches!(
        name,
        "Drop"
            | "Default"
            | "Display"
            | "Debug"
            | "Clone"
            | "PartialEq"
            | "Eq"
            | "PartialOrd"
            | "Ord"
            | "Hash"
            | "From"
            | "Into"
            | "TryFrom"
            | "TryInto"
            | "Deref"
            | "DerefMut"
            | "Index"
            | "IndexMut"
            | "Add"
            | "Sub"
            | "Mul"
            | "Div"
            | "Rem"
            | "Neg"
            | "Not"
            | "BitAnd"
            | "BitOr"
            | "BitXor"
            | "Shl"
            | "Shr"
            | "Iterator"
            | "IntoIterator"
            | "AsRef"
            | "AsMut"
            | "Borrow"
            | "BorrowMut"
            | "FromStr"
            | "ToString"
            | "ToOwned"
    )
}

fn is_standard_unit_or_pass_through_result_alias(t: &syn::ItemType) -> bool {
    let first_type_param = t.generics.type_params().next().map(|p| unraw(&p.ident));
    let syn::Type::Path(tp) = t.ty.as_ref() else {
        return false;
    };
    let Some(last) = tp.path.segments.last() else {
        return false;
    };
    if unraw(&last.ident) != "Result" {
        return false;
    }
    let syn::PathArguments::AngleBracketed(ab) = &last.arguments else {
        return false;
    };
    let Some(syn::GenericArgument::Type(ok_ty)) = ab.args.first() else {
        return false;
    };
    match ok_ty {
        syn::Type::Tuple(tup) if tup.elems.is_empty() => true,
        syn::Type::Path(ok_tp) if ok_tp.qself.is_none() && ok_tp.path.segments.len() == 1 => {
            let Some(seg) = ok_tp.path.segments.first() else {
                return false;
            };
            first_type_param.as_deref() == Some(unraw(&seg.ident).as_str())
        }
        _ => false,
    }
}

impl GraphBuilder {
    fn new(
        upstream_impure: &BTreeSet<String>,
        pod_copy_types: BTreeSet<String>,
        shadowed_names: BTreeSet<String>,
        local_type_defs: BTreeSet<String>,
        local_macro_counts: BTreeMap<String, usize>,
        nonlocal_use_names: BTreeSet<String>,
    ) -> Self {
        Self {
            shared_impure: upstream_impure.clone(),
            file_impure: BTreeMap::new(),
            exported_in_file: BTreeSet::new(),
            file_aliases: BTreeMap::new(),
            shared_aliases: BTreeMap::new(),
            local_edges: BTreeMap::new(),
            shared_edges: BTreeMap::new(),
            opaque_files: BTreeSet::new(),
            crate_opaque: false,
            implicit_trait_edges: Vec::new(),
            has_non_unit_result_alias: false,
            pod_copy_types,
            shadowed_names,
            local_type_defs,
            local_macro_counts,
            nonlocal_use_names,
            pure_local_macros: BTreeSet::new(),
        }
    }

    fn mark_impure(&mut self, path: &Path, name: &str, shared: bool) {
        self.file_impure
            .entry(path.to_path_buf())
            .or_default()
            .insert(name.to_string());
        if shared {
            self.exported_in_file
                .insert((path.to_path_buf(), name.to_string()));
            self.shared_impure.insert(name.to_string());
        }
    }

    fn record_def(&mut self, path: &Path, name: &str, shared: bool, idents: BTreeSet<String>) {
        if shared {
            self.exported_in_file
                .insert((path.to_path_buf(), name.to_string()));
        }
        for id in idents {
            if id != name {
                self.local_edges
                    .entry((path.to_path_buf(), id.clone()))
                    .or_default()
                    .insert(name.to_string());
                self.shared_edges
                    .entry(id)
                    .or_default()
                    .insert((path.to_path_buf(), name.to_string()));
            }
        }
    }

    fn scan_fn(&mut self, path: &Path, f: &ItemFn, is_root: bool, _in_cfg_test: bool) {
        // Record every function, including `#[test]` functions, so a pure-looking test that
        // calls another impure `#[test]` function inherits its taint.
        let name = unraw(&f.sig.ident);
        let shared = is_vis_shared(&f.vis, is_root);
        if block_effect_impurity(&f.block).is_some() {
            self.mark_impure(path, &name, shared);
        }
        let mut col = IdentCollector::new();
        col.visit_signature(&f.sig);
        col.visit_block(&f.block);
        self.record_def(path, &name, shared, col.idents);
    }

    fn scan_impl(&mut self, path: &Path, imp_blk: &syn::ItemImpl, is_root: bool) {
        let is_trait = imp_blk.trait_.is_some();
        let trait_name = imp_blk
            .trait_
            .as_ref()
            .and_then(|(_, tp, _)| tp.segments.last().map(|s| unraw(&s.ident)));
        let self_ty_name = self_type_last_ident(&imp_blk.self_ty);
        let non_concrete_self = is_trait
            && (self_ty_is_primitive_or_generic(&imp_blk.self_ty, &imp_blk.generics)
                || self_ty_is_external_path(&imp_blk.self_ty)
                || !self_ty_name
                    .as_deref()
                    .is_some_and(|n| self.local_type_defs.contains(n)));
        let implicit_trait = trait_name
            .as_deref()
            .is_some_and(is_implicit_std_trait_name);
        if is_trait && let Some(ref tr) = trait_name {
            if !non_concrete_self && let Some(ref ty) = self_ty_name {
                // Local type inherits any taint from impure default methods on `tr`.
                self.record_def(path, ty, true, BTreeSet::from([tr.clone()]));
            } else if non_concrete_self {
                // Non-local/std/primitive/generic impls (`impl Evil for String {}`,
                // `impl Evil for str {}`) mark the crate opaque iff `tr` itself is impure.
                self.implicit_trait_edges
                    .push((path.to_path_buf(), BTreeSet::from([tr.clone()])));
            }
        }
        for ii in &imp_blk.items {
            match ii {
                syn::ImplItem::Fn(m) => {
                    let mname = unraw(&m.sig.ident);
                    let taint_self = is_trait || is_common_ctor_or_std_method(&mname);
                    let shared = is_trait || is_vis_shared(&m.vis, is_root);
                    let mut col = IdentCollector::new();
                    col.visit_signature(&m.sig);
                    col.visit_block(&m.block);
                    let impure = block_effect_impurity(&m.block).is_some();
                    if is_trait {
                        if let Some(ref ty) = self_ty_name
                            && !non_concrete_self
                        {
                            if impure {
                                self.mark_impure(path, ty, true);
                            }
                            self.record_def(path, ty, true, col.idents.clone());
                        }
                        if let Some(ref tr) = trait_name {
                            if impure {
                                self.mark_impure(path, tr, true);
                            }
                            self.record_def(path, tr, true, col.idents.clone());
                        }
                        if !is_common_ctor_or_std_method(&mname) {
                            if impure {
                                self.mark_impure(path, &mname, true);
                            }
                            self.record_def(path, &mname, true, col.idents.clone());
                        }
                        if non_concrete_self
                            && (implicit_trait || is_common_ctor_or_std_method(&mname))
                        {
                            if impure {
                                self.crate_opaque = true;
                            } else if !col.idents.is_empty() {
                                self.implicit_trait_edges
                                    .push((path.to_path_buf(), col.idents));
                            }
                        }
                    } else {
                        let target = if taint_self {
                            self_ty_name.as_deref().unwrap_or(mname.as_str())
                        } else {
                            mname.as_str()
                        };
                        if impure {
                            self.mark_impure(path, target, shared);
                        }
                        self.record_def(path, target, shared, col.idents);
                    }
                }
                syn::ImplItem::Const(c) => {
                    let cname = unraw(&c.ident);
                    let shared = is_trait || is_vis_shared(&c.vis, is_root);
                    let mut col = IdentCollector::new();
                    col.visit_expr(&c.expr);
                    let impure = expr_effect_impurity(&c.expr).is_some();
                    if impure {
                        self.mark_impure(path, &cname, shared);
                        if is_trait && let Some(ref ty) = self_ty_name && !non_concrete_self {
                            self.mark_impure(path, ty, true);
                        }
                        if let Some(ref tr) = trait_name {
                            self.mark_impure(path, tr, true);
                        }
                    }
                    if is_trait && let Some(ref ty) = self_ty_name && !non_concrete_self {
                        self.record_def(path, ty, true, col.idents.clone());
                    }
                    if let Some(ref tr) = trait_name {
                        self.record_def(path, tr, true, col.idents.clone());
                    }
                    self.record_def(path, &cname, shared, col.idents);
                }
                _ => {}
            }
        }
    }

    fn scan_trait(&mut self, path: &Path, tr: &syn::ItemTrait, is_root: bool) {
        let tr_name = unraw(&tr.ident);
        let shared = is_vis_shared(&tr.vis, is_root);
        for ti in &tr.items {
            match ti {
                syn::TraitItem::Fn(m) => {
                    let Some(ref body) = m.default else {
                        continue;
                    };
                    let mname = unraw(&m.sig.ident);
                    let target = if is_common_ctor_or_std_method(&mname) {
                        tr_name.as_str()
                    } else {
                        mname.as_str()
                    };
                    if block_effect_impurity(body).is_some() {
                        self.mark_impure(path, target, shared);
                    }
                    let mut col = IdentCollector::new();
                    col.visit_signature(&m.sig);
                    col.visit_block(body);
                    self.record_def(path, target, shared, col.idents);
                }
                syn::TraitItem::Const(c) => {
                    let Some((_, ref expr)) = c.default else {
                        continue;
                    };
                    let cname = unraw(&c.ident);
                    if expr_effect_impurity(expr).is_some() {
                        self.mark_impure(path, &cname, shared);
                    }
                    let mut col = IdentCollector::new();
                    col.visit_expr(expr);
                    self.record_def(path, &cname, shared, col.idents);
                }
                _ => {}
            }
        }
    }

    fn scan_type_def(&mut self, path: &Path, item: &Item, is_root: bool) {
        match item {
            Item::Type(t) => {
                let name = unraw(&t.ident);
                let shared = is_vis_shared(&t.vis, is_root);
                if name == "Result" && !is_standard_unit_or_pass_through_result_alias(t) {
                    self.has_non_unit_result_alias = true;
                }
                if type_has_direct_impurity(&t.ty) {
                    self.mark_impure(path, &name, shared);
                }
                let mut col = IdentCollector::new();
                col.visit_type(&t.ty);
                self.record_def(path, &name, shared, col.idents);
            }
            Item::Struct(s) => {
                let name = unraw(&s.ident);
                let shared = is_vis_shared(&s.vis, is_root);
                if s.fields.iter().any(|f| type_has_direct_impurity(&f.ty)) {
                    self.mark_impure(path, &name, shared);
                }
                let mut col = IdentCollector::new();
                col.visit_fields(&s.fields);
                self.record_def(path, &name, shared, col.idents);
            }
            Item::Enum(e) => {
                let name = unraw(&e.ident);
                let shared = is_vis_shared(&e.vis, is_root);
                if e.variants
                    .iter()
                    .any(|v| v.fields.iter().any(|f| type_has_direct_impurity(&f.ty)))
                {
                    self.mark_impure(path, &name, shared);
                }
                let mut col = IdentCollector::new();
                for v in &e.variants {
                    col.visit_fields(&v.fields);
                }
                self.record_def(path, &name, shared, col.idents);
            }
            Item::Union(u) => {
                let name = unraw(&u.ident);
                let shared = is_vis_shared(&u.vis, is_root);
                if u.fields.named.iter().any(|f| type_has_direct_impurity(&f.ty)) {
                    self.mark_impure(path, &name, shared);
                }
                let mut col = IdentCollector::new();
                col.visit_fields_named(&u.fields);
                self.record_def(path, &name, shared, col.idents);
            }
            _ => {}
        }
    }

    fn scan_items(&mut self, path: &Path, items: &[Item], is_root: bool, in_cfg_test: bool) {
        for item in items {
            match item {
                Item::Static(st) => {
                    let name = unraw(&st.ident);
                    let shared = is_vis_shared(&st.vis, is_root);
                    let mut col = IdentCollector::new();
                    col.visit_expr(&st.expr);
                    self.record_def(path, &name, shared, col.idents);
                    if !is_provably_immutable_pod_static(
                        st,
                        &self.pod_copy_types,
                        &self.shadowed_names,
                    ) {
                        self.mark_impure(path, &name, shared);
                    }
                }
                Item::Type(_) | Item::Struct(_) | Item::Enum(_) | Item::Union(_) => {
                    self.scan_type_def(path, item, is_root);
                }
                Item::Fn(f) => self.scan_fn(path, f, is_root, in_cfg_test),
                Item::Const(c) => {
                    let name = unraw(&c.ident);
                    let shared = is_vis_shared(&c.vis, is_root);
                    if expr_effect_impurity(&c.expr).is_some() {
                        self.mark_impure(path, &name, shared);
                    }
                    let mut col = IdentCollector::new();
                    col.visit_expr(&c.expr);
                    self.record_def(path, &name, shared, col.idents);
                }
                Item::Impl(imp_blk) => self.scan_impl(path, imp_blk, is_root),
                Item::Trait(tr) => self.scan_trait(path, tr, is_root),
                Item::Macro(m) => {
                    if let Some(id) = &m.ident {
                        let name = unraw(id);
                        let is_exported = !in_cfg_test
                            && (is_root
                                || m.attrs.iter().any(|a| a.path().is_ident("macro_export")));
                        if scan_macro_tokens(m.mac.tokens.clone(), false, false).is_some() {
                            self.mark_impure(path, &name, is_exported);
                        } else if self.local_macro_counts.get(&name).copied() == Some(1)
                            && !self.nonlocal_use_names.contains(&name)
                            && !self.shared_impure.contains(&name)
                        {
                            self.pure_local_macros.insert(name.clone());
                        }
                        let mut col = IdentCollector::new();
                        col.scan_tokens(m.mac.tokens.clone());
                        self.record_def(path, &name, is_exported, col.idents);
                    } else if !in_cfg_test {
                        self.opaque_files.insert(path.to_path_buf());
                    }
                }
                Item::Use(u) => {
                    let shared = is_vis_shared(&u.vis, is_root);
                    let mut prefix = Vec::with_capacity(4);
                    let mut bound = BTreeSet::new();
                    let mut impure_bound = BTreeSet::new();
                    let mut has_impure_glob = false;
                    let file_alias_map = self.file_aliases.entry(path.to_path_buf()).or_default();
                    collect_use_aliases_and_impure_bindings(
                        &u.tree,
                        &mut prefix,
                        file_alias_map,
                        &mut bound,
                        &mut impure_bound,
                        &mut has_impure_glob,
                    );
                    if shared {
                        for name in &bound {
                            self.exported_in_file
                                .insert((path.to_path_buf(), name.clone()));
                        }
                        if let Some(map) = self.file_aliases.get(path) {
                            for (alias, targets) in map {
                                if bound.contains(alias) {
                                    self.shared_aliases
                                        .entry(alias.clone())
                                        .or_default()
                                        .extend(targets.iter().cloned());
                                }
                            }
                        }
                    }
                    for name in impure_bound {
                        self.mark_impure(path, &name, shared);
                    }
                    if has_impure_glob && !in_cfg_test {
                        self.opaque_files.insert(path.to_path_buf());
                    }
                }
                Item::Mod(m) => {
                    let mod_is_test = in_cfg_test || m.attrs.iter().any(is_cfg_test_attr);
                    if let Some((_, sub_items)) = &m.content {
                        self.scan_items(path, sub_items, false, mod_is_test);
                    }
                }
                _ => {}
            }
        }
    }

    fn build_reverse_aliases(&self) -> ReverseAliases {
        let mut shared: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (alias, targets) in &self.shared_aliases {
            for orig in targets {
                shared
                    .entry(orig.clone())
                    .or_default()
                    .insert(alias.clone());
            }
        }
        let mut file: BTreeMap<(PathBuf, String), BTreeSet<String>> = BTreeMap::new();
        for (path, map) in &self.file_aliases {
            for (alias, targets) in map {
                for orig in targets {
                    file.entry((path.clone(), orig.clone()))
                        .or_default()
                        .insert(alias.clone());
                }
            }
        }
        ReverseAliases { shared, file }
    }

    fn finish(mut self) -> CratePurityGraph {
        let ReverseAliases {
            shared: reverse_shared_aliases,
            file: reverse_file_aliases,
        } = self.build_reverse_aliases();
        let mut queue: VecDeque<SymNode> = VecDeque::new();
        for sym in &self.shared_impure {
            queue.push_back(SymNode::Shared(sym.clone()));
        }
        for (path, syms) in &self.file_impure {
            for sym in syms {
                queue.push_back(SymNode::Local(path.clone(), sym.clone()));
            }
        }

        while let Some(node) = queue.pop_front() {
            match node {
                SymNode::Local(path, sym) => {
                    if self.exported_in_file.contains(&(path.clone(), sym.clone()))
                        && self.shared_impure.insert(sym.clone())
                    {
                        queue.push_back(SymNode::Shared(sym.clone()));
                    }
                    if let Some(aliases) = reverse_file_aliases.get(&(path.clone(), sym.clone())) {
                        for alias in aliases {
                            if self
                                .file_impure
                                .entry(path.clone())
                                .or_default()
                                .insert(alias.clone())
                            {
                                queue.push_back(SymNode::Local(path.clone(), alias.clone()));
                            }
                        }
                    }
                    if let Some(callers) = self.local_edges.get(&(path.clone(), sym)) {
                        for caller in callers {
                            if self
                                .file_impure
                                .entry(path.clone())
                                .or_default()
                                .insert(caller.clone())
                            {
                                queue.push_back(SymNode::Local(path.clone(), caller.clone()));
                            }
                        }
                    }
                }
                SymNode::Shared(sym) => {
                    if let Some(aliases) = reverse_shared_aliases.get(&sym) {
                        for alias in aliases {
                            if self.shared_impure.insert(alias.clone()) {
                                queue.push_back(SymNode::Shared(alias.clone()));
                            }
                        }
                    }
                    if let Some(callers) = self.shared_edges.get(&sym) {
                        for (cpath, caller) in callers {
                            if self
                                .file_impure
                                .entry(cpath.clone())
                                .or_default()
                                .insert(caller.clone())
                            {
                                queue.push_back(SymNode::Local(cpath.clone(), caller.clone()));
                            }
                        }
                    }
                }
            }
        }

        let crate_opaque = self.crate_opaque
            || self.implicit_trait_edges.iter().any(|(path, idents)| {
                idents.iter().any(|id| {
                    self.shared_impure.contains(id)
                        || self.file_impure.get(path).is_some_and(|s| s.contains(id))
                })
            });

        let mut pure_local_macros = self.pure_local_macros;
        pure_local_macros.retain(|name| {
            !self.shared_impure.contains(name)
                && !self.file_impure.values().any(|s| s.contains(name))
        });

        CratePurityGraph {
            shared_impure: self.shared_impure,
            file_impure: self.file_impure,
            file_aliases: self.file_aliases,
            shared_aliases: self.shared_aliases,
            opaque_files: self.opaque_files,
            crate_opaque,
            has_non_unit_result_alias: self.has_non_unit_result_alias,
            pure_local_macros,
        }
    }
}

struct ReverseAliases {
    shared: BTreeMap<String, BTreeSet<String>>,
    file: BTreeMap<(PathBuf, String), BTreeSet<String>>,
}

/// Pure, sans-IO crate-wide purity graph used by `HotRunner` to scope impurity to
/// reachable callees without letting private helpers in one sibling file taint
/// unrelated pure submodules.
#[derive(Debug, Clone, Default)]
pub struct CratePurityGraph {
    shared_impure: BTreeSet<String>,
    file_impure: BTreeMap<PathBuf, BTreeSet<String>>,
    file_aliases: BTreeMap<PathBuf, BTreeMap<String, BTreeSet<String>>>,
    shared_aliases: BTreeMap<String, BTreeSet<String>>,
    opaque_files: BTreeSet<PathBuf>,
    crate_opaque: bool,
    has_non_unit_result_alias: bool,
    pure_local_macros: BTreeSet<String>,
}

impl CratePurityGraph {
    /// Analyze all parsed `.rs` files in a crate together with any upstream workspace
    /// crate impure symbols, computing the conservative visibility-respecting closure.
    /// The first entry (or any file named `lib.rs`) is treated as the crate root whose
    /// private items are visible to all descendant submodules.
    pub fn analyze(files: &[(PathBuf, &File)], upstream_impure: &BTreeSet<String>) -> Self {
        let mut type_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut local_type_defs: BTreeSet<String> = BTreeSet::new();
        let mut local_macro_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut nonlocal_use_names: BTreeSet<String> = BTreeSet::new();
        for (_, file) in files {
            collect_type_and_use_bindings(&file.items, &mut type_counts, &mut local_type_defs);
            super::collect_local_macro_counts_and_nonlocal_uses(
                file,
                &mut local_macro_counts,
                &mut nonlocal_use_names,
            );
        }
        let shadowed_names: BTreeSet<String> = type_counts.keys().cloned().collect();
        let mut pod_candidates = BTreeSet::new();
        for (_, file) in files {
            collect_pod_copy_candidates(&file.items, &shadowed_names, &mut pod_candidates);
        }
        // Only whitelist Copy POD type names that are uniquely defined in the crate (and not
        // also imported/renamed via `use`) so a pure `#[derive(Copy)] struct S(u8)` can never
        // whitelist an `AtomicUsize` alias or duplicate type in another module.
        let pod_copy_types: BTreeSet<String> = pod_candidates
            .into_iter()
            .filter(|name| type_counts.get(name).copied() == Some(1))
            .collect();
        let mut builder = GraphBuilder::new(
            upstream_impure,
            pod_copy_types,
            shadowed_names,
            local_type_defs,
            local_macro_counts,
            nonlocal_use_names,
        );
        for (idx, (path, file)) in files.iter().enumerate() {
            let is_root = idx == 0
                || path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n == "lib.rs");
            builder.scan_items(path, &file.items, is_root, false);
        }
        builder.finish()
    }

    pub fn impure_symbols(&self) -> &BTreeSet<String> {
        &self.shared_impure
    }

    pub fn has_non_unit_result_alias(&self) -> bool {
        self.has_non_unit_result_alias
    }

    fn is_ident_impure_in(&self, scope_files: &[PathBuf], id: &str) -> bool {
        if self.shared_impure.contains(id) {
            return true;
        }
        scope_files.iter().any(|f| {
            self.file_impure.get(f).is_some_and(|s| s.contains(id))
        })
    }

    fn aliases_for(&self, scope_files: &[PathBuf]) -> BTreeMap<String, BTreeSet<String>> {
        let mut merged = self.shared_aliases.clone();
        for f in scope_files {
            if let Some(m) = self.file_aliases.get(f) {
                for (k, v) in m {
                    merged.entry(k.clone()).or_default().extend(v.iter().cloned());
                }
            }
        }
        merged
    }

    /// Check whether a `#[cfg(test)]` module's local items (non-`#[test]` helpers,
    /// `use` imports, `static`s, nested out-of-line `mod`) are free of local impurities
    /// and do not reference any transitively impure reachable symbol.
    pub fn test_mod_is_pure(
        &self,
        scope_files: &[PathBuf],
        mod_attrs: Option<&[Attribute]>,
        mod_items: &[Item],
    ) -> bool {
        if self.crate_opaque || scope_files.iter().any(|f| self.opaque_files.contains(f)) {
            return false;
        }
        if let Some(attrs) = mod_attrs {
            let has_cfg_test = attrs.iter().any(is_cfg_test_attr);
            let all_allowed = attrs.iter().all(|a| {
                is_cfg_test_attr(a)
                    || a.path().is_ident("allow")
                    || a.path().is_ident("warn")
                    || a.path().is_ident("doc")
            });
            if !has_cfg_test || !all_allowed {
                return false;
            }
        }
        let mut mod_vis = ImpurityVisitor {
            found: None,
            check_custom_macros: false,
            allowed_local_macros: None,
            root_scope_only: false,
            termination_only: false,
        };
        let mut local_aliases = self.aliases_for(scope_files);
        let mut helper_idents = IdentCollector::new();
        for sub in mod_items {
            match sub {
                Item::Mod(nested) if nested.content.is_none() => return false,
                Item::Static(_) => return false,
                Item::Fn(_) => {
                    // Individual `#[test]` functions and test helpers are checked per-test via
                    // `test_fn_is_pure` (helpers are already tracked in `file_impure`), so one
                    // impure helper in a test module only taints tests that call it.
                    continue;
                }
                Item::Use(u) => {
                    mod_vis.visit_item_use(u);
                    if mod_vis.found.is_some() {
                        return false;
                    }
                    let mut prefix = Vec::with_capacity(4);
                    let mut dummy_bound = BTreeSet::new();
                    let mut dummy_impure = BTreeSet::new();
                    let mut has_impure_glob = false;
                    collect_use_aliases_and_impure_bindings(
                        &u.tree,
                        &mut prefix,
                        &mut local_aliases,
                        &mut dummy_bound,
                        &mut dummy_impure,
                        &mut has_impure_glob,
                    );
                    if has_impure_glob || !dummy_impure.is_empty() {
                        return false;
                    }
                }
                other => {
                    mod_vis.visit_item(other);
                    if mod_vis.found.is_some() {
                        return false;
                    }
                    helper_idents.visit_item(other);
                }
            }
        }
        expand_aliases(&mut helper_idents.idents, &local_aliases);
        !helper_idents
            .idents
            .iter()
            .any(|id| self.is_ident_impure_in(scope_files, id))
    }

    /// Classify and check a single `#[test]` function inside a pure test module, returning
    /// its executable [`TestKind`] when pure (including unqualified calls to pure local
    /// `macro_rules!`) and free of transitive impurities.
    pub fn pure_test_fn_kind(
        &self,
        scope_files: &[PathBuf],
        mod_items: &[Item],
        test_fn: &ItemFn,
    ) -> Option<TestKind> {
        if self.crate_opaque {
            return None;
        }
        let kind = test_fn_kind_with_local_macros(test_fn, Some(&self.pure_local_macros)).ok()?;
        let mut local_aliases = self.aliases_for(scope_files);
        for sub in mod_items {
            if let Item::Use(u) = sub {
                let mut prefix = Vec::with_capacity(4);
                let mut dummy_bound = BTreeSet::new();
                let mut dummy_impure = BTreeSet::new();
                let mut dummy_glob = false;
                collect_use_aliases_and_impure_bindings(
                    &u.tree,
                    &mut prefix,
                    &mut local_aliases,
                    &mut dummy_bound,
                    &mut dummy_impure,
                    &mut dummy_glob,
                );
            }
        }
        let mut col = IdentCollector::new();
        col.visit_block(&test_fn.block);
        expand_aliases(&mut col.idents, &local_aliases);
        if col
            .idents
            .iter()
            .any(|id| self.is_ident_impure_in(scope_files, id))
        {
            return None;
        }
        Some(kind)
    }

    /// Check whether a single `#[test]` function inside a pure test module is pure
    /// and does not transitively reach any impure symbol in the crate graph.
    pub fn test_fn_is_pure(
        &self,
        scope_files: &[PathBuf],
        mod_items: &[Item],
        test_fn: &ItemFn,
    ) -> bool {
        self.pure_test_fn_kind(scope_files, mod_items, test_fn).is_some()
    }

    /// Revalidate a patched production function body before `HotRunner` executes it.
    pub fn patch_fn_is_pure(&self, scope_files: &[PathBuf], item_fn: &ItemFn) -> bool {
        if self.crate_opaque || scope_files.iter().any(|f| self.opaque_files.contains(f)) {
            return false;
        }
        if block_effect_impurity(&item_fn.block).is_some() {
            return false;
        }
        let mut col = IdentCollector::new();
        col.visit_block(&item_fn.block);
        let aliases = self.aliases_for(scope_files);
        expand_aliases(&mut col.idents, &aliases);
        !col.idents
            .iter()
            .any(|id| self.is_ident_impure_in(scope_files, id))
    }
}

#[cfg(test)]
#[path = "graph_tests.rs"]
mod tests;
