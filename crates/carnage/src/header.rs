use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use quote::ToTokens;
use syn::visit::Visit;
use syn::{ImplItem, Item};

use crate::gate::{
    FileFingerprint, check_fn_isolation_eligibility, check_sig_and_body_eligibility,
    crate_interface_svh_hex, fingerprint_source,
};

/// Exact count of `rustc` `DefId`s allocated inside a concrete function body that can be
/// preserved identically across stripped `.rmeta` and unstripped `.rlib` compilations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TurbineBodyStubSpec {
    pub closures: usize,
    pub anon_consts: usize,
}

fn is_zero_defid_std_macro(name: &str) -> bool {
    matches!(
        name,
        "format"
            | "matches"
            | "vec"
            | "write"
            | "writeln"
            | "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "eprintln"
            | "println"
            | "eprint"
            | "print"
            | "unreachable"
            | "panic"
            | "todo"
            | "unimplemented"
    )
}

fn token_stream_is_defid_free(
    stream: proc_macro2::TokenStream,
    shadowed_macros: &BTreeSet<String>,
) -> bool {
    let tts: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    for (i, tt) in tts.iter().enumerate() {
        match tt {
            proc_macro2::TokenTree::Punct(p) if p.as_char() == '|' => {
                return false;
            }
            proc_macro2::TokenTree::Punct(p)
                if p.as_char() == ':'
                    && matches!(
                        tts.get(i + 1),
                        Some(proc_macro2::TokenTree::Punct(next)) if next.as_char() == '<'
                    ) =>
            {
                // Turbofish (`::<4>`, `::<{ ... }>`) can allocate a Phase-1 AnonConst DefId.
                return false;
            }
            proc_macro2::TokenTree::Ident(id) => {
                let s = id.to_string();
                if matches!(
                    s.as_str(),
                    "fn" | "struct"
                        | "enum"
                        | "union"
                        | "trait"
                        | "impl"
                        | "const"
                        | "static"
                        | "type"
                        | "mod"
                        | "use"
                        | "extern"
                        | "async"
                        | "macro_rules"
                        | "gen"
                ) {
                    return false;
                }
                if s == "for"
                    && matches!(
                        tts.get(i + 1),
                        Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '<'
                    )
                {
                    // Higher-ranked `for<'a>` allocates a Phase-1 LifetimeParam DefId.
                    return false;
                }
                if s == "as"
                    && tts[i + 1..].iter().take_while(|t| {
                        !matches!(
                            t,
                            proc_macro2::TokenTree::Punct(p)
                                if matches!(p.as_char(), ',' | ';')
                        )
                    }).any(|t| {
                        matches!(t, proc_macro2::TokenTree::Punct(p) if p.as_char() == '<')
                    })
                {
                    // `x as Foo<4>` can allocate an AnonConst DefId in the target type.
                    return false;
                }
                if matches!(
                    tts.get(i + 1),
                    Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '!'
                ) && (!is_zero_defid_std_macro(&s) || shadowed_macros.contains(&s))
                {
                    return false;
                }
            }
            proc_macro2::TokenTree::Group(g) => {
                if g.delimiter() == proc_macro2::Delimiter::Brace {
                    // Fail closed on blocks / struct literals inside macro args.
                    return false;
                }
                if g.delimiter() == proc_macro2::Delimiter::Bracket
                    && g.stream().into_iter().any(|t| {
                        matches!(t, proc_macro2::TokenTree::Punct(p) if p.as_char() == ';')
                    })
                {
                    return false;
                }
                if !token_stream_is_defid_free(g.stream(), shadowed_macros) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

const SHADOWED_ALL_SENTINEL: &str = "*";

fn is_tracked_std_macro_name(name: &str) -> bool {
    is_zero_defid_std_macro(name) || crate::gate::is_pure_std_body_macro_name(name)
}

fn collect_shadowed_std_macros_in_use(
    tree: &syn::UseTree,
    prefix: &mut Vec<String>,
    out: &mut BTreeSet<String>,
) {
    match tree {
        syn::UseTree::Path(p) => {
            let raw = p.ident.to_string();
            prefix.push(raw.strip_prefix("r#").unwrap_or(&raw).to_string());
            collect_shadowed_std_macros_in_use(&p.tree, prefix, out);
            prefix.pop();
        }
        syn::UseTree::Name(n) => {
            let from_std = prefix
                .first()
                .is_some_and(|s| matches!(s.as_str(), "std" | "core" | "alloc"));
            let raw = n.ident.to_string();
            let name = raw.strip_prefix("r#").unwrap_or(&raw);
            if !from_std && is_tracked_std_macro_name(name) {
                out.insert(name.to_string());
            }
        }
        syn::UseTree::Rename(r) => {
            let raw = r.rename.to_string();
            let name = raw.strip_prefix("r#").unwrap_or(&raw);
            if is_tracked_std_macro_name(name) {
                out.insert(name.to_string());
            }
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_shadowed_std_macros_in_use(item, prefix, out);
            }
        }
        syn::UseTree::Glob(_) => {
            // An external glob import (`use other_crate::*;`) can shadow std macros.
            let trusted_root = prefix.first().is_some_and(|s| {
                matches!(s.as_str(), "std" | "core" | "alloc" | "crate" | "self" | "super")
            });
            if !trusted_root {
                out.insert(SHADOWED_ALL_SENTINEL.to_string());
            }
        }
    }
}

struct ShadowedStdMacroCollector<'a> {
    out: &'a mut BTreeSet<String>,
}

impl<'ast> Visit<'ast> for ShadowedStdMacroCollector<'_> {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if attr.path().is_ident("macro_use") {
            self.out.insert(SHADOWED_ALL_SENTINEL.to_string());
        }
        syn::visit::visit_attribute(self, attr);
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let mut prefix = Vec::new();
        collect_shadowed_std_macros_in_use(&node.tree, &mut prefix, self.out);
        syn::visit::visit_item_use(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if let Some(id) = &node.ident {
            let raw = id.to_string();
            let name = raw.strip_prefix("r#").unwrap_or(&raw);
            if is_tracked_std_macro_name(name) {
                self.out.insert(name.to_string());
            }
        }
        syn::visit::visit_item_macro(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        let raw = node
            .rename
            .as_ref()
            .map(|(_, id)| id.to_string())
            .unwrap_or_else(|| node.ident.to_string());
        let name = raw.strip_prefix("r#").unwrap_or(&raw);
        if matches!(name, "std" | "core" | "alloc") {
            self.out.insert(SHADOWED_ALL_SENTINEL.to_string());
        }
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let raw = node.ident.to_string();
        let name = raw.strip_prefix("r#").unwrap_or(&raw);
        if matches!(name, "std" | "core" | "alloc") {
            self.out.insert(SHADOWED_ALL_SENTINEL.to_string());
        }
        syn::visit::visit_item_mod(self, node);
    }
}

fn collect_shadowed_std_macros(file: &syn::File) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    ShadowedStdMacroCollector { out: &mut out }.visit_file(file);
    out
}

struct TurbineStubAnalyzer<'a> {
    ok: bool,
    spec: TurbineBodyStubSpec,
    shadowed_macros: &'a BTreeSet<String>,
}

impl<'ast> Visit<'ast> for TurbineStubAnalyzer<'_> {
    fn visit_item(&mut self, _: &'ast Item) {
        self.ok = false;
    }

    fn visit_stmt(&mut self, stmt: &'ast syn::Stmt) {
        if !self.ok {
            return;
        }
        match stmt {
            syn::Stmt::Item(_) => self.ok = false,
            syn::Stmt::Macro(m) => {
                if !self.macro_is_zero_defid(&m.mac) {
                    self.ok = false;
                }
            }
            _ => syn::visit::visit_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        if !self.ok {
            return;
        }
        match expr {
            syn::Expr::Closure(c) => {
                if c.asyncness.is_some() || c.constness.is_some() || c.lifetimes.is_some() {
                    self.ok = false;
                    return;
                }
                self.spec.closures += 1;
                syn::visit::visit_expr_closure(self, c);
            }
            syn::Expr::Repeat(r) => {
                self.spec.anon_consts += 1;
                syn::visit::visit_expr_repeat(self, r);
            }
            syn::Expr::Macro(m) => {
                if !self.macro_is_zero_defid(&m.mac) {
                    self.ok = false;
                }
            }
            syn::Expr::Async(_)
            | syn::Expr::Const(_)
            | syn::Expr::TryBlock(_)
            | syn::Expr::Verbatim(_)
            | syn::Expr::Yield(_) => {
                self.ok = false;
            }
            _ => syn::visit::visit_expr(self, expr),
        }
    }

    fn visit_type(&mut self, ty: &'ast syn::Type) {
        if !self.ok {
            return;
        }
        match ty {
            syn::Type::Array(a) => {
                self.spec.anon_consts += 1;
                syn::visit::visit_type_array(self, a);
            }
            syn::Type::ImplTrait(_) | syn::Type::Macro(_) | syn::Type::Verbatim(_) => {
                self.ok = false;
            }
            _ => syn::visit::visit_type(self, ty),
        }
    }

    fn visit_pat(&mut self, pat: &'ast syn::Pat) {
        if !self.ok {
            return;
        }
        match pat {
            syn::Pat::Const(_) | syn::Pat::Macro(_) | syn::Pat::Verbatim(_) => {
                self.ok = false;
            }
            _ => syn::visit::visit_pat(self, pat),
        }
    }

    fn visit_bound_lifetimes(&mut self, _: &'ast syn::BoundLifetimes) {
        // Higher-ranked `for<'a>` binders allocate Phase-1 LifetimeParam DefIds.
        self.ok = false;
    }

    fn visit_generic_argument(&mut self, arg: &'ast syn::GenericArgument) {
        if !self.ok {
            return;
        }
        match arg {
            syn::GenericArgument::Const(_) => self.spec.anon_consts += 1,
            syn::GenericArgument::AssocConst(_) => {
                self.ok = false;
                return;
            }
            _ => {}
        }
        syn::visit::visit_generic_argument(self, arg);
    }

    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if !self.ok {
            return;
        }
        let p = attr.path();
        if !(p.is_ident("allow")
            || p.is_ident("warn")
            || p.is_ident("deny")
            || p.is_ident("expect")
            || p.is_ident("doc")
            || p.is_ident("cold"))
        {
            self.ok = false;
        }
    }
}

impl TurbineStubAnalyzer<'_> {
    fn macro_is_zero_defid(&self, mac: &syn::Macro) -> bool {
        if self.shadowed_macros.contains(SHADOWED_ALL_SENTINEL) {
            return false;
        }
        if mac.path.segments.len() != 1 {
            return false;
        }
        let Some(seg) = mac.path.segments.last() else {
            return false;
        };
        let name = seg.ident.to_string();
        is_zero_defid_std_macro(&name)
            && !self.shadowed_macros.contains(&name)
            && token_stream_is_defid_free(mac.tokens.clone(), self.shadowed_macros)
    }
}

/// Analyze a concrete function body for Bazel Turbine SVH stripping, returning the exact
/// counts of closure and anon-const `DefId`s that must be preserved in the stub, or `None`
/// when the body contains constructs whose `DefId` count cannot be preserved syntactically.
pub fn analyze_turbine_body_stub(
    block: &syn::Block,
    shadowed_macros: &BTreeSet<String>,
) -> Option<TurbineBodyStubSpec> {
    let mut analyzer = TurbineStubAnalyzer {
        ok: true,
        spec: TurbineBodyStubSpec::default(),
        shadowed_macros,
    };
    analyzer.visit_block(block);
    analyzer.ok.then_some(analyzer.spec)
}

fn build_turbine_stub_block(spec: TurbineBodyStubSpec, loop_stub: &syn::Block) -> Option<syn::Block> {
    if spec.closures == 0 && spec.anon_consts == 0 {
        return Some(loop_stub.clone());
    }
    let mut src = String::with_capacity(16 + spec.closures * 15 + spec.anon_consts * 16);
    src.push_str("{ ");
    for _ in 0..spec.closures {
        src.push_str("let _ = || {}; ");
    }
    for _ in 0..spec.anon_consts {
        src.push_str("let _: [(); 0]; ");
    }
    src.push_str("loop {} }");
    syn::parse_str(&src).ok()
}

/// Returns `true` iff `block` allocates zero `rustc` `LocalDefId` / `DefIndex` entries.
#[allow(dead_code)]
pub fn block_is_def_index_free(block: &syn::Block) -> bool {
    let empty = BTreeSet::new();
    analyze_turbine_body_stub(block, &empty) == Some(TurbineBodyStubSpec::default())
}

/// Strip eligible concrete function bodies in a Rust source file to `{ loop {} }` and
/// normalize token formatting so any edit inside a concrete function body (including
/// adding/removing lines or comments) produces byte-for-byte identical stripped source.
///
/// Fails closed: if `syn::parse_file` fails (syntax error), returns `None` so the caller
/// passes the original file verbatim to `rustc`.
pub fn strip_concrete_bodies(src: &str) -> Option<String> {
    strip_concrete_bodies_with_mode(src, false)
}

/// Turbine SVH variant of [`strip_concrete_bodies`] for linkable `.rmeta` + `.rlib` early cutoff:
/// - Strips concrete inherent, free, and non-generic trait-impl bodies using `DefId`-counted stubs
///   (`let _ = || {};` and `let _: [(); 0];`) so every subsequent item's `DefIndex` stays identical
///   between stripped `.rmeta` and unstripped `.rlib`.
/// - Keeps all private items/uses/consts intact so child modules and `DefIndex` numbering match.
pub fn strip_concrete_bodies_turbine(src: &str) -> Option<String> {
    strip_concrete_bodies_with_mode(src, true)
}

fn strip_concrete_bodies_with_mode(src: &str, turbine_svh: bool) -> Option<String> {
    let mut file = syn::parse_file(src).ok()?;
    // Files invoking or importing `line!()` / `column!()` are sensitive to whitespace/column shifts;
    // return verbatim source so header fingerprints never lose column/line precision!
    if crate::gate::has_source_location_macro(&file) {
        return Some(src.to_string());
    }
    let stub_block: syn::Block = syn::parse_str("{ loop {} }").ok()?;
    let shadowed_macros = collect_shadowed_std_macros(&file);

    file.items.retain(|item| !is_cfg_test_item(item));
    if !has_tait(&file.items) {
        for item in &mut file.items {
            strip_item_bodies(item, &stub_block, turbine_svh, &shadowed_macros);
        }
    }

    // In Turbine SVH mode, never drop private items: dropping an item shifts subsequent
    // DefIndex values vs the unstripped `.rlib` and can break child module private imports.
    if turbine_svh {
        return Some(file.to_token_stream().to_string());
    }

    // Collect identifiers referenced in any remaining (unstripped) item bodies/signatures
    // so we can safely drop unreferenced private `fn` helpers and unreferenced private
    // inline `mod` blocks (multiplying RBE early-cutoff hit rate on commits that add or
    // refactor private helpers/modules without touching `pub` APIs).
    // Never drop private `use` items when any unstripped body/macro remains, because a
    // private `use some::Trait;` can be required for method resolution without mentioning
    // the trait identifier in the body.
    let allow_drop_private_use = !items_have_unstripped_body(&file.items);
    let mut kept: Vec<bool> = file
        .items
        .iter()
        .map(|item| droppable_item_ident(item, allow_drop_private_use, &shadowed_macros).is_none())
        .collect();
    loop {
        let kept_tokens: String = file
            .items
            .iter()
            .zip(kept.iter())
            .filter(|(_, is_kept)| **is_kept)
            .map(|(item, _)| item.to_token_stream().to_string())
            .collect::<Vec<_>>()
            .join(" ");
        let mut changed = false;
        for (item, is_kept) in file.items.iter().zip(kept.iter_mut()) {
            if !*is_kept
                && let Some(name) =
                    droppable_item_ident(item, allow_drop_private_use, &shadowed_macros)
                && kept_tokens.contains(&name)
            {
                *is_kept = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut keep_iter = kept.into_iter();
    file.items.retain(|_| keep_iter.next().unwrap_or(true));

    Some(file.to_token_stream().to_string())
}

fn is_stub_loop_block(block: &syn::Block) -> bool {
    block.stmts.len() == 1
        && matches!(
            &block.stmts[0],
            syn::Stmt::Expr(syn::Expr::Loop(el), None)
                if el.attrs.is_empty() && el.label.is_none() && el.body.stmts.is_empty()
        )
}

fn items_have_unstripped_body(items: &[Item]) -> bool {
    items.iter().any(|item| match item {
        Item::Fn(f) => !is_stub_loop_block(&f.block),
        Item::Impl(ii) => ii.items.iter().any(|sub| match sub {
            ImplItem::Fn(m) => !is_stub_loop_block(&m.block),
            ImplItem::Const(_) | ImplItem::Macro(_) => true,
            _ => false,
        }),
        Item::Trait(t) => t.items.iter().any(|sub| match sub {
            syn::TraitItem::Fn(m) => m.default.is_some(),
            syn::TraitItem::Const(c) => c.default.is_some(),
            syn::TraitItem::Macro(_) => true,
            _ => false,
        }),
        Item::Mod(m) => m
            .content
            .as_ref()
            .is_some_and(|(_, sub)| items_have_unstripped_body(sub)),
        Item::Const(_) | Item::Static(_) | Item::Macro(_) => true,
        _ => false,
    })
}

fn droppable_private_use_ident(item: &Item) -> Option<String> {
    let Item::Use(u) = item else {
        return None;
    };
    if !matches!(u.vis, syn::Visibility::Inherited) || !has_only_doc_or_allow_attrs(&u.attrs) {
        return None;
    }
    fn leaf_ident(tree: &syn::UseTree) -> Option<String> {
        match tree {
            syn::UseTree::Path(p) => leaf_ident(&p.tree),
            syn::UseTree::Name(n) => {
                let s = n.ident.to_string();
                if s == "self" { None } else { Some(s) }
            }
            syn::UseTree::Rename(r) => {
                let s = r.rename.to_string();
                if s == "_" { None } else { Some(s) }
            }
            syn::UseTree::Glob(_) | syn::UseTree::Group(_) => None,
        }
    }
    leaf_ident(&u.tree)
}

fn droppable_item_ident(
    item: &Item,
    allow_drop_private_use: bool,
    shadowed_macros: &BTreeSet<String>,
) -> Option<String> {
    if let Item::Fn(f) = item
        && is_droppable_private_fn(item, shadowed_macros)
    {
        return Some(f.sig.ident.to_string());
    }
    if let Item::Mod(m) = item
        && is_droppable_private_mod(item)
    {
        return Some(m.ident.to_string());
    }
    if let Item::Const(c) = item
        && matches!(c.vis, syn::Visibility::Inherited)
        && c.ident != "_"
        && has_only_doc_or_allow_attrs(&c.attrs)
    {
        let mut checker = ModBlockLeakChecker { leaked: false };
        checker.visit_type(&c.ty);
        checker.visit_expr(&c.expr);
        if !checker.leaked {
            return Some(c.ident.to_string());
        }
    }
    if allow_drop_private_use
        && let Some(use_ident) = droppable_private_use_ident(item)
    {
        return Some(use_ident);
    }
    None
}

fn is_droppable_private_fn(item: &Item, shadowed_macros: &BTreeSet<String>) -> bool {
    if let Item::Fn(f) = item {
        let mut sig_checker = ModBlockLeakChecker { leaked: false };
        sig_checker.visit_signature(&f.sig);
        matches!(f.vis, syn::Visibility::Inherited)
            && !sig_checker.leaked
            && check_fn_isolation_eligibility(f).is_ok()
            && (shadowed_macros.is_empty() || !block_invokes_any_macro(&f.block))
            && !f.attrs.iter().any(|a| {
                a.path().is_ident("no_mangle")
                    || a.path().is_ident("export_name")
                    || a.path().is_ident("test")
            })
    } else {
        false
    }
}

fn has_only_doc_or_allow_attrs(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .all(|a| a.path().is_ident("doc") || a.path().is_ident("allow"))
}

fn has_tait(items: &[Item]) -> bool {
    crate::gate::has_tait(items)
}

struct ModBlockLeakChecker {
    leaked: bool,
}

impl<'ast> Visit<'ast> for ModBlockLeakChecker {
    fn visit_item(&mut self, item: &'ast Item) {
        if self.leaked {
            return;
        }
        if !mod_item_is_privately_droppable(item) {
            self.leaked = true;
        }
    }

    fn visit_macro(&mut self, _mac: &'ast syn::Macro) {
        self.leaked = true;
    }
}

fn mod_item_is_privately_droppable(item: &Item) -> bool {
    let check_sub_leaks = |item: &Item| -> bool {
        let mut checker = ModBlockLeakChecker { leaked: false };
        syn::visit::visit_item(&mut checker, item);
        !checker.leaked
    };
    match item {
        Item::Const(x) => {
            matches!(x.vis, syn::Visibility::Inherited)
                && x.ident != "_"
                && has_only_doc_or_allow_attrs(&x.attrs)
                && check_sub_leaks(item)
        }
        Item::Enum(x) => {
            matches!(x.vis, syn::Visibility::Inherited)
                && has_only_doc_or_allow_attrs(&x.attrs)
                && check_sub_leaks(item)
        }
        Item::Fn(x) => {
            matches!(x.vis, syn::Visibility::Inherited)
                && has_only_doc_or_allow_attrs(&x.attrs)
                && check_sub_leaks(item)
        }
        Item::Mod(x) => is_droppable_private_mod_ref(x),
        Item::Struct(x) => {
            matches!(x.vis, syn::Visibility::Inherited)
                && has_only_doc_or_allow_attrs(&x.attrs)
                && check_sub_leaks(item)
        }
        Item::Trait(x) => {
            matches!(x.vis, syn::Visibility::Inherited)
                && has_only_doc_or_allow_attrs(&x.attrs)
                && check_sub_leaks(item)
        }
        Item::TraitAlias(x) => {
            matches!(x.vis, syn::Visibility::Inherited)
                && has_only_doc_or_allow_attrs(&x.attrs)
                && check_sub_leaks(item)
        }
        Item::Type(x) => {
            matches!(x.vis, syn::Visibility::Inherited)
                && has_only_doc_or_allow_attrs(&x.attrs)
                && check_sub_leaks(item)
        }
        Item::Union(x) => {
            matches!(x.vis, syn::Visibility::Inherited)
                && has_only_doc_or_allow_attrs(&x.attrs)
                && check_sub_leaks(item)
        }
        Item::Use(x) => {
            matches!(x.vis, syn::Visibility::Inherited) && has_only_doc_or_allow_attrs(&x.attrs)
        }
        // Fail closed on Item::Impl, Item::Static, Item::ForeignMod, Item::Macro, etc.
        _ => false,
    }
}

fn is_droppable_private_mod_ref(m: &syn::ItemMod) -> bool {
    if !matches!(m.vis, syn::Visibility::Inherited) || m.unsafety.is_some() || !m.attrs.is_empty() {
        return false;
    }
    let Some((_, ref items)) = m.content else {
        return false;
    };
    items.iter().all(mod_item_is_privately_droppable)
}

fn is_droppable_private_mod(item: &Item) -> bool {
    matches!(item, Item::Mod(m) if is_droppable_private_mod_ref(m))
}

fn is_cfg_test_item(item: &Item) -> bool {
    let attrs = match item {
        Item::Fn(x) => &x.attrs,
        Item::Mod(x) => &x.attrs,
        Item::Struct(x) => &x.attrs,
        Item::Enum(x) => &x.attrs,
        Item::Impl(x) => &x.attrs,
        Item::Use(x) => &x.attrs,
        Item::Const(x) => &x.attrs,
        Item::Static(x) => &x.attrs,
        Item::Type(x) => &x.attrs,
        _ => return false,
    };
    attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && matches!(&a.meta, syn::Meta::List(list) if list.tokens.to_string().trim() == "test")
    })
}

struct BodyMacroFinder(bool);

impl<'ast> Visit<'ast> for BodyMacroFinder {
    fn visit_macro(&mut self, _: &'ast syn::Macro) {
        self.0 = true;
    }
}

fn block_invokes_any_macro(block: &syn::Block) -> bool {
    let mut f = BodyMacroFinder(false);
    f.visit_block(block);
    f.0
}

fn strip_block_for_mode(
    block: &syn::Block,
    stub_block: &syn::Block,
    turbine_svh: bool,
    shadowed_macros: &BTreeSet<String>,
) -> Option<syn::Block> {
    if !turbine_svh {
        if !shadowed_macros.is_empty() && block_invokes_any_macro(block) {
            return None;
        }
        return Some(stub_block.clone());
    }
    let spec = analyze_turbine_body_stub(block, shadowed_macros)?;
    build_turbine_stub_block(spec, stub_block)
}

fn strip_item_bodies(
    item: &mut Item,
    stub_block: &syn::Block,
    turbine_svh: bool,
    shadowed_macros: &BTreeSet<String>,
) {
    match item {
        Item::Fn(item_fn) => {
            if check_fn_isolation_eligibility(item_fn).is_ok()
                && !shadowed_macros.contains(SHADOWED_ALL_SENTINEL)
                && let Some(replacement) =
                    strip_block_for_mode(&item_fn.block, stub_block, turbine_svh, shadowed_macros)
            {
                *item_fn.block = replacement;
            }
        }
        Item::Impl(item_impl) => {
            // Mirror `gate::is_eligible_inherent_impl` in strict lockstep for inherent impls
            // (including lifetime-only `impl<'a> Type<'a>` and benign lint/doc attrs), plus
            // concrete non-generic trait impl methods in Turbine SVH mode.
            let impl_eligible = if item_impl.trait_.is_none() {
                crate::gate::is_eligible_inherent_impl(item_impl).is_some()
            } else {
                turbine_svh
                    && item_impl.defaultness.is_none()
                    && item_impl.unsafety.is_none()
                    && crate::gate::has_only_benign_impl_attrs(&item_impl.attrs)
                    && item_impl.generics.params.is_empty()
                    && item_impl.generics.where_clause.is_none()
            };
            if impl_eligible {
                for impl_item in &mut item_impl.items {
                    if let ImplItem::Fn(m) = impl_item
                        && m.defaultness.is_none()
                        && check_sig_and_body_eligibility(&m.vis, &m.attrs, &m.sig, &m.block)
                            .is_ok()
                        && let Some(replacement) = strip_block_for_mode(
                            &m.block,
                            stub_block,
                            turbine_svh,
                            shadowed_macros,
                        )
                    {
                        m.block = replacement;
                    }
                }
            }
        }
        Item::Mod(item_mod) => {
            if item_mod.unsafety.is_none()
                && item_mod.attrs.is_empty()
                && let Some((_, ref mut sub_items)) = item_mod.content
                && !has_tait(sub_items)
            {
                for sub in sub_items {
                    strip_item_bodies(sub, stub_block, turbine_svh, shadowed_macros);
                }
            }
        }
        _ => {}
    }
}

/// Extracts a single string literal from a macro's token stream (e.g. `include_str!("../a")`).
fn parse_single_str_lit(tokens: proc_macro2::TokenStream) -> Option<String> {
    syn::parse2::<syn::LitStr>(tokens).ok().map(|s| s.value())
}

/// Extracts a leading parent-relative directory literal from `concat!("../dir/", ...)`.
fn parse_concat_parent_dir_prefix(tokens: proc_macro2::TokenStream) -> Option<String> {
    let mac = syn::parse2::<syn::Macro>(tokens).ok()?;
    if !mac.path.is_ident("concat") {
        return None;
    }
    let first_tt = mac.tokens.into_iter().next()?;
    let lit = syn::parse2::<syn::LitStr>(proc_macro2::TokenStream::from(first_tt)).ok()?;
    let val = lit.value();
    if !(val.starts_with("../") || val.starts_with("..\\")) {
        return None;
    }
    let split_pos = val.rfind(['/', '\\'])?;
    Some(val[..=split_pos].to_string())
}

fn token_stream_contains_parent_rel(stream: proc_macro2::TokenStream) -> bool {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Literal(lit) => {
                let s = lit.to_string();
                if s.contains("../") || s.contains("..\\") {
                    return true;
                }
            }
            proc_macro2::TokenTree::Group(g)
                if token_stream_contains_parent_rel(g.stream()) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn hash_one_dir_file(
    base: &Path,
    p: &Path,
    key_prefix: &str,
    asset_out: &mut Vec<(String, String)>,
) -> Result<(), String> {
    let rel = p
        .strip_prefix(base)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/");
    let bytes = fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?;
    asset_out.push((
        format!("{key_prefix}/{rel}"),
        blake3::hash(&bytes).to_hex().to_string(),
    ));
    Ok(())
}

fn hash_dir_assets_recursive(
    base: &Path,
    dir: &Path,
    key_prefix: &str,
    asset_out: &mut Vec<(String, String)>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read entry {}: {e}", dir.display()))?;
        let p = entry.path();
        if p.is_dir() {
            hash_dir_assets_recursive(base, &p, key_prefix, asset_out)?;
        } else {
            hash_one_dir_file(base, &p, key_prefix, asset_out)?;
        }
    }
    Ok(())
}

struct ExternalInputCollector<'a> {
    file_dir: &'a Path,
    rel_file: &'a str,
    asset_out: &'a mut Vec<(String, String)>,
    included_rs: &'a mut BTreeSet<PathBuf>,
    has_parent_ref: bool,
    err: Option<String>,
}

impl ExternalInputCollector<'_> {
    fn hash_external_file(&mut self, rel_target: &str, tag: &str) -> Option<PathBuf> {
        let target = self.file_dir.join(rel_target);
        match fs::read(&target) {
            Ok(bytes) => {
                self.asset_out.push((
                    format!("__{tag}:{}:{rel_target}", self.rel_file),
                    blake3::hash(&bytes).to_hex().to_string(),
                ));
                Some(fs::canonicalize(&target).unwrap_or(target))
            }
            Err(e) => {
                self.err = Some(format!(
                    "resolve {tag} {rel_target} from {}: {e}",
                    self.rel_file
                ));
                None
            }
        }
    }

    fn inspect_macro(&mut self, mac: &syn::Macro) {
        if self.err.is_some() {
            return;
        }
        let Some(ident) = mac.path.segments.last().map(|s| s.ident.to_string()) else {
            return;
        };
        match ident.as_str() {
            "env" | "option_env" => {
                let Some(key) = parse_single_str_lit(mac.tokens.clone()) else {
                    self.err = Some(format!("dynamic {ident}! in {}", self.rel_file));
                    return;
                };
                let val = std::env::var(&key).ok();
                let digest = match val {
                    Some(v) => format!("some:{}", blake3::hash(v.as_bytes()).to_hex()),
                    None => "none".to_string(),
                };
                self.asset_out.push((format!("__env:{key}"), digest));
            }
            "include" => {
                let Some(rel_target) = parse_single_str_lit(mac.tokens.clone()) else {
                    self.err = Some(format!("dynamic include! in {}", self.rel_file));
                    return;
                };
                if rel_target.contains("../") || rel_target.contains("..\\") {
                    self.has_parent_ref = true;
                }
                if let Some(canon) = self.hash_external_file(&rel_target, "include") {
                    self.included_rs.insert(canon);
                }
            }
            "include_str" | "include_bytes" => {
                if !token_stream_contains_parent_rel(mac.tokens.clone()) {
                    return;
                }
                self.has_parent_ref = true;
                if let Some(rel_target) = parse_single_str_lit(mac.tokens.clone()) {
                    self.hash_external_file(&rel_target, &ident);
                } else if let Some(dir_prefix) = parse_concat_parent_dir_prefix(mac.tokens.clone())
                {
                    let dir_path = self.file_dir.join(&dir_prefix);
                    let key_prefix = format!("__{ident}_dir:{}:{dir_prefix}", self.rel_file);
                    if let Err(e) =
                        hash_dir_assets_recursive(&dir_path, &dir_path, &key_prefix, self.asset_out)
                    {
                        self.err = Some(e);
                    }
                } else {
                    self.err = Some(format!(
                        "dynamic parent-relative {ident}! in {}",
                        self.rel_file
                    ));
                }
            }
            _ => {}
        }
    }
}

impl<'ast> Visit<'ast> for ExternalInputCollector<'_> {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if self.err.is_some() {
            return;
        }
        if attr.path().is_ident("path")
            && let syn::Meta::NameValue(nv) = &attr.meta
            && let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
        {
            let val = s.value();
            if val.contains("../") || val.contains("..\\") {
                self.has_parent_ref = true;
                if let Some(target_path) = self.hash_external_file(&val, "path_mod") {
                    // Fail closed if the external `#[path]` file declares out-of-line submodules
                    // whose transitive files are not hashed here.
                    let ok = fs::read_to_string(&target_path)
                        .ok()
                        .and_then(|s| syn::parse_file(&s).ok())
                        .is_some_and(|f| {
                            !f.items.iter().any(|i| {
                                !is_cfg_test_item(i)
                                    && matches!(i, Item::Mod(m) if m.content.is_none())
                            })
                        });
                    if !ok {
                        self.err = Some(format!(
                            "external #[path] file {} has out-of-line submodules or failed to parse",
                            target_path.display()
                        ));
                    }
                }
            }
        }
        syn::visit::visit_attribute(self, attr);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.inspect_macro(mac);
        syn::visit::visit_macro(self, mac);
    }
}

struct ParentRefFinder(bool);

impl<'ast> Visit<'ast> for ParentRefFinder {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if self.0 {
            return;
        }
        if attr.path().is_ident("path")
            && let syn::Meta::NameValue(nv) = &attr.meta
            && let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
        {
            let val = s.value();
            if val.contains("../") || val.contains("..\\") {
                self.0 = true;
                return;
            }
        }
        syn::visit::visit_attribute(self, attr);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if self.0 {
            return;
        }
        if let Some(ident) = mac.path.segments.last().map(|s| s.ident.to_string())
            && matches!(ident.as_str(), "include_str" | "include_bytes" | "include")
            && token_stream_contains_parent_rel(mac.tokens.clone())
        {
            self.0 = true;
            return;
        }
        syn::visit::visit_macro(self, mac);
    }
}

/// Returns `true` only when a non-`#[cfg(test)]` AST item contains a parent-relative path
/// (`../` or `..\`) inside `include_str!`, `include_bytes!`, `include!`, or `#[path = ...]`.
/// Ignores ordinary string literals like `name.starts_with("../")` and `#[cfg(test)]` items.
fn has_parent_relative_ref(src: &str) -> bool {
    let Ok(mut file) = syn::parse_file(src) else {
        return true;
    };
    file.items.retain(|item| !is_cfg_test_item(item));
    let mut finder = ParentRefFinder(false);
    finder.visit_file(&file);
    finder.0
}

fn copy_and_strip_tree_inner(
    src_dir: &Path,
    dst_dir: &Path,
    turbine_svh: bool,
    allow_parent_refs: bool,
    included_rs: &BTreeSet<PathBuf>,
) -> Result<(), String> {
    let entries = fs::read_dir(src_dir).map_err(|e| format!("read {}: {e}", src_dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let dst = dst_dir.join(entry.file_name());
        if path.is_dir() {
            fs::create_dir_all(&dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
            copy_and_strip_tree_inner(&path, &dst, turbine_svh, allow_parent_refs, included_rs)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            if !allow_parent_refs && has_parent_relative_ref(&raw) {
                return Err(format!("parent-relative path in {}", path.display()));
            }
            let canon = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            let out = if included_rs.contains(&canon) {
                raw
            } else {
                strip_concrete_bodies_with_mode(&raw, turbine_svh).unwrap_or(raw)
            };
            fs::write(&dst, out).map_err(|e| format!("write {}: {e}", dst.display()))?;
        } else {
            let _ = fs::copy(&path, &dst);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn symlink_ancestor_siblings(orig_dir: &Path, shadow_dir: &Path) -> Result<(), String> {
    let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    let mut cur = orig_dir.to_path_buf();
    while let Some(child_name) = cur.file_name().map(|s| s.to_os_string()) {
        let parent = cur.parent().unwrap_or_else(|| Path::new(""));
        let real_parent = if parent.as_os_str().is_empty() {
            cwd.clone()
        } else {
            cwd.join(parent)
        };
        let shadow_parent = if parent.as_os_str().is_empty() {
            shadow_dir.to_path_buf()
        } else {
            shadow_dir.join(parent)
        };
        fs::create_dir_all(&shadow_parent)
            .map_err(|e| format!("mkdir {}: {e}", shadow_parent.display()))?;
        let entries = fs::read_dir(&real_parent)
            .map_err(|e| format!("read {}: {e}", real_parent.display()))?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name == child_name {
                continue;
            }
            let link_path = shadow_parent.join(&name);
            if !link_path.exists() && link_path.symlink_metadata().is_err() {
                let target = real_parent.join(&name);
                let _ = std::os::unix::fs::symlink(&target, &link_path);
            }
        }
        cur = parent.to_path_buf();
    }
    Ok(())
}

#[cfg(not(unix))]
fn symlink_ancestor_siblings(_orig_dir: &Path, _shadow_dir: &Path) -> Result<(), String> {
    Err("mirrored shadow symlinks unsupported on non-unix".to_string())
}

fn can_mirror_relative_dir(orig_dir: &Path) -> bool {
    orig_dir.is_relative()
        && orig_dir.components().next().is_some()
        && orig_dir
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
}

/// Builds the stripped shadow tree for `orig_root`, returning `(shadow_root, remap_arg)`.
/// For relative Bazel paths (`crates/foo/src/lib.rs`), mirrors the directory path inside
/// `shadow_dir` and symlinks ancestor siblings so `#[path = "../../..."]` and
/// `include_str!("../../../...")` resolve cleanly inside Bazel sandboxes and RBE workers.
fn prepare_shadow_tree(
    orig_root: &Path,
    orig_dir: &Path,
    file_name: &std::ffi::OsStr,
    shadow_dir: &Path,
    turbine_svh: bool,
    included_rs: &BTreeSet<PathBuf>,
) -> Result<(PathBuf, String), String> {
    if cfg!(unix) && can_mirror_relative_dir(orig_dir) {
        let shadow_src_dir = shadow_dir.join(orig_dir);
        fs::create_dir_all(&shadow_src_dir)
            .map_err(|e| format!("mkdir {}: {e}", shadow_src_dir.display()))?;
        symlink_ancestor_siblings(orig_dir, shadow_dir)?;
        copy_and_strip_tree_inner(orig_dir, &shadow_src_dir, turbine_svh, true, included_rs)?;
        let shadow_root = shadow_dir.join(orig_root);
        let remap = format!("--remap-path-prefix={}/=", shadow_dir.display());
        return Ok((shadow_root, remap));
    }
    fs::create_dir_all(shadow_dir).map_err(|e| format!("mkdir {}: {e}", shadow_dir.display()))?;
    copy_and_strip_tree_inner(orig_dir, shadow_dir, turbine_svh, false, included_rs)?;
    let shadow_root = shadow_dir.join(file_name);
    let remap = format!(
        "--remap-path-prefix={}={}",
        shadow_dir.display(),
        orig_dir.display()
    );
    Ok((shadow_root, remap))
}

/// Returns `true` when `rules_rust`'s `process_wrapper` args (before `--`) include
/// `--rustc-quit-on-rmeta true` (or `--rustc-quit-on-rmeta=true`), which is how
/// `rules_rust 0.75.0` (`rustc.bzl:1974`) signals a `RustcMetadata`-only action even
/// when `--emit=dep-info,metadata,link` is passed to `rustc`.
fn has_quit_on_rmeta(pw_args: &[String]) -> bool {
    let mut i = 0;
    while i < pw_args.len() {
        if pw_args[i] == "--rustc-quit-on-rmeta=true" {
            return true;
        }
        if pw_args[i] == "--rustc-quit-on-rmeta"
            && pw_args.get(i + 1).map(String::as_str) == Some("true")
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` only when `rustc_args` requests `--emit=metadata` and does NOT emit `link`
/// (or `obj`/`asm`/`llvm-bc`/`llvm-ir`), ensuring full codegen/link actions never get stripped bodies.
fn is_metadata_only_emit(rustc_args: &[String]) -> bool {
    let mut has_metadata = false;
    let mut i = 0;
    while i < rustc_args.len() {
        let val = if let Some(v) = rustc_args[i].strip_prefix("--emit=") {
            Some(v)
        } else if rustc_args[i] == "--emit" {
            i += 1;
            rustc_args.get(i).map(String::as_str)
        } else {
            None
        };
        if let Some(emit_list) = val {
            for kind in emit_list.split(',') {
                let kind = kind.split('=').next().unwrap_or(kind).trim();
                match kind {
                    "metadata" => has_metadata = true,
                    "link" | "obj" | "asm" | "llvm-bc" | "llvm-ir" | "mir" => return false,
                    _ => {}
                }
            }
        }
        i += 1;
    }
    has_metadata
}

fn push_turbine_header_fingerprint(
    path: &Path,
    rel: &str,
    raw: &str,
    rs_out: &mut Vec<(String, FileFingerprint)>,
    asset_out: &mut Vec<(String, String)>,
) -> Result<(), String> {
    let turbine_hdr = strip_concrete_bodies_turbine(raw)
        .ok_or_else(|| format!("strip turbine header {}", path.display()))?;
    let fp = fingerprint_source(&turbine_hdr)
        .map_err(|e| format!("fingerprint {}: {e}", path.display()))?;
    asset_out.push((
        format!("__turbine_hdr:{rel}"),
        blake3::hash(turbine_hdr.as_bytes()).to_hex().to_string(),
    ));
    rs_out.push((rel.to_string(), fp));
    Ok(())
}

fn collect_tree_fingerprints(
    root: &Path,
    dir: &Path,
    rs_out: &mut Vec<(String, FileFingerprint)>,
    asset_out: &mut Vec<(String, String)>,
    included_rs: &mut BTreeSet<PathBuf>,
    has_parent_ref: &mut bool,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read entry in {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_tree_fingerprints(root, &path, rs_out, asset_out, included_rs, has_parent_ref)?;
        } else {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if path.extension().and_then(|s| s.to_str()) == Some("rs") {
                let raw = fs::read_to_string(&path)
                    .map_err(|e| format!("read {}: {e}", path.display()))?;
                let mut parsed = syn::parse_file(&raw)
                    .map_err(|e| format!("parse {}: {e}", path.display()))?;
                parsed.items.retain(|item| !is_cfg_test_item(item));
                let file_dir = path.parent().unwrap_or(dir);
                let mut collector = ExternalInputCollector {
                    file_dir,
                    rel_file: &rel,
                    asset_out,
                    included_rs,
                    has_parent_ref: false,
                    err: None,
                };
                collector.visit_file(&parsed);
                if let Some(err) = collector.err {
                    return Err(err);
                }
                if collector.has_parent_ref {
                    *has_parent_ref = true;
                }
                push_turbine_header_fingerprint(&path, &rel, &raw, rs_out, asset_out)?;
            } else {
                let bytes = fs::read(&path)
                    .map_err(|e| format!("read asset {}: {e}", path.display()))?;
                asset_out.push((rel, blake3::hash(&bytes).to_hex().to_string()));
            }
        }
    }
    Ok(())
}

/// Fingerprints all `.rs` files (and non-`.rs` assets) in `src_dir` using `gate::fingerprint_source`
/// (failing closed on any I/O, parse, `../`, or `env!`/`include!` macro) and returns the
/// deterministic 16-char lowercase hex interface SVH via `gate::crate_interface_svh_hex`.
#[allow(dead_code)]
pub fn compute_tree_interface_svh_hex(src_dir: &Path) -> Result<String, String> {
    compute_tree_interface_svh_hex_with_args(src_dir, &[])
}

fn is_codegen_only_c_flag(val: &str) -> bool {
    let key = val.split('=').next().unwrap_or(val).trim();
    matches!(
        key,
        "opt-level"
            | "codegen-units"
            | "debuginfo"
            | "embed-bitcode"
            | "linker"
            | "strip"
            | "lto"
            | "incremental"
            | "extra-filename"
            | "metadata"
    )
}

fn expand_paramfiles(rustc_args: &[String]) -> Vec<String> {
    let mut expanded = Vec::with_capacity(rustc_args.len());
    for a in rustc_args {
        if let Some(pf_path) = a.strip_prefix('@')
            && let Ok(raw) = fs::read_to_string(pf_path)
        {
            for line in raw.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    expanded.push(trimmed.to_string());
                }
            }
            continue;
        }
        expanded.push(a.clone());
    }
    expanded
}

/// Extracts top-level symbol names imported or referenced from `dep_crate_ident` across
/// `consumer_srcs`. Fails closed (`None`) on parse errors or glob imports (`use dep::*;`).
pub fn extract_consumer_used_symbols(
    consumer_srcs: &[&str],
    dep_crate_ident: &str,
) -> Option<BTreeSet<String>> {
    struct ConsumerVisitor<'a> {
        dep: &'a str,
        used: BTreeSet<String>,
        glob_or_ambiguous: bool,
    }

    impl<'a> ConsumerVisitor<'a> {
        fn collect_use_tree(&mut self, tree: &syn::UseTree, matched_dep: bool) {
            match tree {
                syn::UseTree::Path(p) => {
                    let ident = p.ident.to_string();
                    if matched_dep {
                        self.used.insert(ident);
                    } else if ident == self.dep {
                        self.collect_use_tree(&p.tree, true);
                    }
                }
                syn::UseTree::Name(n) => {
                    if matched_dep {
                        self.used.insert(n.ident.to_string());
                    }
                }
                syn::UseTree::Rename(r) => {
                    if matched_dep {
                        self.used.insert(r.ident.to_string());
                    }
                }
                syn::UseTree::Glob(_) => {
                    if matched_dep {
                        self.glob_or_ambiguous = true;
                    }
                }
                syn::UseTree::Group(g) => {
                    for sub in &g.items {
                        self.collect_use_tree(sub, matched_dep);
                    }
                }
            }
        }
    }

    impl<'ast, 'a> Visit<'ast> for ConsumerVisitor<'a> {
        fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
            self.collect_use_tree(&node.tree, false);
        }

        fn visit_path(&mut self, node: &'ast syn::Path) {
            let mut segs = node.segments.iter();
            if let Some(first) = segs.next()
                && first.ident == self.dep
                && let Some(second) = segs.next()
            {
                self.used.insert(second.ident.to_string());
            }
            syn::visit::visit_path(self, node);
        }
    }

    let mut visitor = ConsumerVisitor {
        dep: dep_crate_ident,
        used: BTreeSet::new(),
        glob_or_ambiguous: false,
    };
    for src in consumer_srcs {
        let parsed = syn::parse_file(src).ok()?;
        visitor.visit_file(&parsed);
        if visitor.glob_or_ambiguous {
            return None;
        }
    }
    Some(visitor.used)
}

fn top_level_item_ident(item: &Item) -> Option<String> {
    match item {
        Item::Fn(i) => Some(i.sig.ident.to_string()),
        Item::Struct(i) => Some(i.ident.to_string()),
        Item::Enum(i) => Some(i.ident.to_string()),
        Item::Trait(i) => Some(i.ident.to_string()),
        Item::Type(i) => Some(i.ident.to_string()),
        Item::Const(i) => Some(i.ident.to_string()),
        Item::Static(i) => Some(i.ident.to_string()),
        Item::Mod(i) => Some(i.ident.to_string()),
        _ => None,
    }
}

/// Prunes unreferenced `pub` items from `src` for a specific consumer's `used_symbols`
/// (after stripping concrete bodies), keeping all transitive type/trait dependencies and
/// `impl` blocks for kept types/traits. Fails closed (`None`) on parse errors.
pub fn prune_pub_items_for_consumer(src: &str, used_symbols: &BTreeSet<String>) -> Option<String> {
    let stripped = strip_concrete_bodies(src)?;
    let mut file = syn::parse_file(&stripped).ok()?;

    let mut kept: Vec<bool> = file
        .items
        .iter()
        .map(|item| match item {
            Item::Use(_) | Item::ExternCrate(_) | Item::Macro(_) => true,
            Item::Impl(_) => false,
            _ => top_level_item_ident(item)
                .map(|name| used_symbols.contains(&name))
                .unwrap_or(true),
        })
        .collect();

    loop {
        let kept_names: BTreeSet<String> = file
            .items
            .iter()
            .zip(kept.iter())
            .filter(|(_, is_kept)| **is_kept)
            .filter_map(|(item, _)| top_level_item_ident(item))
            .collect();
        let kept_tokens: String = file
            .items
            .iter()
            .zip(kept.iter())
            .filter(|(_, is_kept)| **is_kept)
            .map(|(item, _)| item.to_token_stream().to_string())
            .collect::<Vec<_>>()
            .join(" ");

        let mut changed = false;
        for (item, is_kept) in file.items.iter().zip(kept.iter_mut()) {
            if *is_kept {
                continue;
            }
            match item {
                Item::Impl(imp) => {
                    let ty_tokens = imp.self_ty.to_token_stream().to_string();
                    let tr_tokens = imp
                        .trait_
                        .as_ref()
                        .map(|(_, p, _)| p.to_token_stream().to_string())
                        .unwrap_or_default();
                    if kept_names
                        .iter()
                        .any(|n| ty_tokens.contains(n.as_str()) || tr_tokens.contains(n.as_str()))
                    {
                        *is_kept = true;
                        changed = true;
                    }
                }
                _ => {
                    if let Some(name) = top_level_item_ident(item)
                        && kept_tokens.contains(&name)
                    {
                        *is_kept = true;
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    let mut keep_iter = kept.into_iter();
    file.items.retain(|_| keep_iter.next().unwrap_or(true));
    Some(file.to_token_stream().to_string())
}

/// Computes a pinned crate-identity SVH (`hash(crate_name, target, edition, cfg)`) so a
/// consumer-filtered `.rmeta` and the full `.rlib` share the same SVH with zero `E0460`.
pub fn compute_pinned_crate_svh_hex(rustc_args: &[String]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"CARNAGE_SVH_PINNED_V1:\n");
    let expanded = expand_paramfiles(rustc_args);
    let mut i = 0;
    while i < expanded.len() {
        let a = &expanded[i];
        match a.as_str() {
            "--crate-name" | "--edition" | "--target" | "--cfg" => {
                if let Some(val) = expanded.get(i + 1) {
                    hasher.update(a.as_bytes());
                    hasher.update(b"=");
                    hasher.update(val.as_bytes());
                    hasher.update(b"\n");
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    let hex = hasher.finalize().to_hex();
    hex[..16].to_string()
}

fn hash_one_pw_env_file(p: &str, assets: &mut Vec<(String, String)>) -> Result<(), String> {
    let bytes = fs::read(p).map_err(|e| format!("read --env-file {p}: {e}"))?;
    assets.push((
        format!("__pw_env_file:{p}"),
        blake3::hash(&bytes).to_hex().to_string(),
    ));
    Ok(())
}

fn hash_pw_env_files(pw_args: &[String], assets: &mut Vec<(String, String)>) -> Result<(), String> {
    let mut i = 0;
    while i < pw_args.len() {
        let env_path = if let Some(v) = pw_args[i].strip_prefix("--env-file=") {
            Some(v)
        } else if pw_args[i] == "--env-file" {
            i += 1;
            pw_args.get(i).map(String::as_str)
        } else {
            None
        };
        if let Some(p) = env_path {
            hash_one_pw_env_file(p, assets)?;
        }
        i += 1;
    }
    Ok(())
}

struct TreeSvhPlan {
    svh_hex: String,
    included_rs: BTreeSet<PathBuf>,
}

fn compute_tree_svh_plan(
    src_dir: &Path,
    pw_args: &[String],
    rustc_args: &[String],
) -> Result<TreeSvhPlan, String> {
    let mut rs_fps = Vec::new();
    let mut assets = Vec::new();
    let mut included_rs = BTreeSet::new();
    let mut has_parent_ref = false;
    collect_tree_fingerprints(
        src_dir,
        src_dir,
        &mut rs_fps,
        &mut assets,
        &mut included_rs,
        &mut has_parent_ref,
    )?;
    if has_parent_ref && !(cfg!(unix) && can_mirror_relative_dir(src_dir)) {
        return Err(format!(
            "parent-relative ref in {} requires relative mirrored shadow tree",
            src_dir.display()
        ));
    }
    hash_pw_env_files(pw_args, &mut assets)?;
    let refs: Vec<(&str, &FileFingerprint)> = rs_fps
        .iter()
        .map(|(rel, fp)| (rel.as_str(), fp))
        .collect();
    let base_svh = crate_interface_svh_hex(&refs);

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"CARNAGE_SVH_V2:");
    hasher.update(base_svh.as_bytes());
    hasher.update(b"\n");

    assets.sort_by(|a, b| a.0.cmp(&b.0));
    assets.dedup();
    for (rel, digest) in &assets {
        hasher.update(b"ASSET:");
        hasher.update(rel.as_bytes());
        hasher.update(b"=");
        hasher.update(digest.as_bytes());
        hasher.update(b"\n");
    }

    // Expand `@paramfile` arguments so Action A (`RustcMetadata`) and Action B (`Rustc`)
    // hash the exact same interface-affecting flags and `--extern` dependency digests.
    let expanded_args = expand_paramfiles(rustc_args);
    let mut i = 0;
    while i < expanded_args.len() {
        let a = &expanded_args[i];
        match a.as_str() {
            "--cfg" | "--edition" | "--target" | "--crate-name" | "--crate-type" | "-C" => {
                if let Some(val) = expanded_args.get(i + 1) {
                    if !(a == "-C" && is_codegen_only_c_flag(val)) {
                        hasher.update(b"FLAG:");
                        hasher.update(a.as_bytes());
                        hasher.update(b"=");
                        hasher.update(val.as_bytes());
                        hasher.update(b"\n");
                    }
                    i += 2;
                    continue;
                }
            }
            "--extern" => {
                if let Some(spec) = expanded_args.get(i + 1) {
                    hasher.update(b"EXTERN:");
                    if let Some((name, path_str)) = spec.split_once('=') {
                        hasher.update(name.as_bytes());
                        hasher.update(b"=");
                        let dep_bytes = fs::read(path_str)
                            .map_err(|e| format!("read --extern {path_str}: {e}"))?;
                        hasher.update(blake3::hash(&dep_bytes).to_hex().as_bytes());
                    } else {
                        hasher.update(spec.as_bytes());
                    }
                    hasher.update(b"\n");
                    i += 2;
                    continue;
                }
            }
            _ => {
                if let Some(c_val) = a.strip_prefix("-C") {
                    if !c_val.is_empty() && !is_codegen_only_c_flag(c_val) {
                        hasher.update(b"FLAG:-C=");
                        hasher.update(c_val.as_bytes());
                        hasher.update(b"\n");
                    }
                } else if a.starts_with("--cfg=")
                    || a.starts_with("--edition=")
                    || a.starts_with("--target=")
                    || a.starts_with("--crate-name=")
                    || a.starts_with("--crate-type=")
                {
                    hasher.update(b"FLAG:");
                    hasher.update(a.as_bytes());
                    hasher.update(b"\n");
                } else if let Some(spec) = a.strip_prefix("--extern=") {
                    hasher.update(b"EXTERN:");
                    if let Some((name, path_str)) = spec.split_once('=') {
                        hasher.update(name.as_bytes());
                        hasher.update(b"=");
                        let dep_bytes = fs::read(path_str)
                            .map_err(|e| format!("read --extern {path_str}: {e}"))?;
                        hasher.update(blake3::hash(&dep_bytes).to_hex().as_bytes());
                    } else {
                        hasher.update(spec.as_bytes());
                    }
                    hasher.update(b"\n");
                }
            }
        }
        i += 1;
    }

    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest.as_bytes()[..8]);
    let mut v = u64::from_le_bytes(bytes);
    if v == 0 {
        v = 1;
    }
    Ok(TreeSvhPlan {
        svh_hex: format!("{v:016x}"),
        included_rs,
    })
}

/// Computes the deterministic interface SVH incorporating `.rs` interface hashes, non-`.rs`
/// assets in `src_dir`, external `#[path]`/`include*!`/`env!` inputs, and interface-affecting
/// `rustc` CLI flags + `--extern` dependency digests.
pub fn compute_tree_interface_svh_hex_with_args(
    src_dir: &Path,
    rustc_args: &[String],
) -> Result<String, String> {
    compute_tree_svh_plan(src_dir, &[], rustc_args).map(|p| p.svh_hex)
}

fn turbine_svh_enabled() -> bool {
    std::env::var("CARNAGE_TURBINE_SVH").ok().as_deref() == Some("1")
}

fn resolve_turbine_plan(
    orig_dir: &Path,
    pw_args: &[String],
    rustc_args: &[String],
    enabled: bool,
) -> Option<TreeSvhPlan> {
    if !enabled {
        return None;
    }
    if std::env::var("CARNAGE_SVH_PINNED").ok().as_deref() == Some("1") {
        return Some(TreeSvhPlan {
            svh_hex: compute_pinned_crate_svh_hex(rustc_args),
            included_rs: BTreeSet::new(),
        });
    }
    compute_tree_svh_plan(orig_dir, pw_args, rustc_args).ok()
}

fn extract_crate_name_from_args(rustc_args: &[String]) -> Option<String> {
    let expanded = expand_paramfiles(rustc_args);
    let mut i = 0;
    while i < expanded.len() {
        if expanded[i] == "--crate-name" {
            return expanded.get(i + 1).cloned();
        }
        if let Some(val) = expanded[i].strip_prefix("--crate-name=") {
            return Some(val.to_string());
        }
        i += 1;
    }
    None
}

fn apply_consumer_filter_if_configured(shadow_root_rs: &Path, rustc_args: &[String]) {
    let Ok(filter_for) = std::env::var("CARNAGE_FILTER_FOR") else {
        return;
    };
    let paths: Vec<&str> = filter_for
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if paths.is_empty() {
        return;
    }
    let Some(crate_name) = extract_crate_name_from_args(rustc_args) else {
        return;
    };
    let mut consumer_owned = Vec::with_capacity(paths.len());
    for p in paths {
        let Ok(raw) = fs::read_to_string(p) else {
            return;
        };
        consumer_owned.push(raw);
    }
    let consumer_refs: Vec<&str> = consumer_owned.iter().map(String::as_str).collect();
    let Some(used) = extract_consumer_used_symbols(&consumer_refs, &crate_name) else {
        return;
    };
    let Ok(root_src) = fs::read_to_string(shadow_root_rs) else {
        return;
    };
    if let Some(pruned) = prune_pub_items_for_consumer(&root_src, &used) {
        let _ = fs::write(shadow_root_rs, pruned);
    }
}

/// Computes the exact list of `#[test]` function names whose bodies changed between
/// `old_src` and `new_src`. Returns `None` (fail-closed -> run full test suite) if any
/// non-test production code changed or if either file fails to parse.
#[allow(dead_code)]
pub fn compute_changed_test_filter(old_src: &str, new_src: &str) -> Option<Vec<String>> {
    fn collect_tests(items: &[Item], out: &mut std::collections::BTreeMap<String, String>) {
        for item in items {
            match item {
                Item::Fn(f) if f.attrs.iter().any(|a| a.path().is_ident("test")) => {
                    out.insert(f.sig.ident.to_string(), f.to_token_stream().to_string());
                }
                Item::Mod(m) => {
                    if let Some((_, sub)) = &m.content {
                        collect_tests(sub, out);
                    }
                }
                _ => {}
            }
        }
    }

    fn strip_tests_for_skeleton(items: &mut Vec<Item>) {
        items.retain(|item| match item {
            Item::Fn(f) => !f.attrs.iter().any(|a| a.path().is_ident("test")),
            Item::Mod(m) => !is_cfg_test_item(&Item::Mod(m.clone())),
            _ => true,
        });
        for item in items.iter_mut() {
            if let Item::Mod(m) = item
                && let Some((_, sub)) = &mut m.content
            {
                strip_tests_for_skeleton(sub);
            }
        }
    }

    let mut old_ast = syn::parse_file(old_src).ok()?;
    let mut new_ast = syn::parse_file(new_src).ok()?;

    let mut old_tests = std::collections::BTreeMap::new();
    let mut new_tests = std::collections::BTreeMap::new();
    collect_tests(&old_ast.items, &mut old_tests);
    collect_tests(&new_ast.items, &mut new_tests);

    strip_tests_for_skeleton(&mut old_ast.items);
    strip_tests_for_skeleton(&mut new_ast.items);
    if old_ast.to_token_stream().to_string() != new_ast.to_token_stream().to_string() {
        return None;
    }

    let mut changed = Vec::new();
    for (name, new_body) in &new_tests {
        if old_tests.get(name) != Some(new_body) {
            changed.push(name.clone());
        }
    }
    Some(changed)
}

fn find_src_dir_from_args(rustc_args: &[String], search_start: usize) -> Option<PathBuf> {
    if let Some(rs_arg) = rustc_args
        .iter()
        .skip(search_start)
        .find(|a| !a.starts_with('-') && a.ends_with(".rs"))
    {
        return Path::new(rs_arg).parent().map(Path::to_path_buf);
    }
    let pf_arg = rustc_args
        .iter()
        .skip(search_start)
        .find(|a| a.starts_with('@'))?;
    let raw_pf = fs::read_to_string(&pf_arg[1..]).ok()?;
    let rs_line = raw_pf
        .lines()
        .find(|l| !l.starts_with('-') && l.ends_with(".rs"))?;
    Path::new(rs_line).parent().map(Path::to_path_buf)
}

/// `carnage header -- <rustc> <rustc_args...>`
///
/// Hermetic Rust header compiler ("Bazel Turbine for Rust"):
/// Strips eligible concrete function bodies in a temporary shadow tree, invokes `rustc`
/// with `--remap-path-prefix` so embedded spans/paths match the original crate, and
/// emits a deterministic `.rmeta` whose SHA-256 digest is invariant under concrete
/// function-body edits.
pub fn run_header_wrapper(args: &[String]) -> ExitCode {
    run_header_wrapper_inner(args, turbine_svh_enabled())
}

fn run_header_wrapper_inner(args: &[String], turbine_svh: bool) -> ExitCode {
    if args.is_empty()
        || args[0] == "-h"
        || args[0] == "--help"
    {
        println!("usage: carnage header -- <rustc> <rustc_args...>");
        println!("Hermetic Rust header compiler: strips concrete fn bodies for deterministic .rmeta early cutoff.");
        return if args.is_empty() {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }
    let rest = if args.first().map(String::as_str) == Some("--") {
        &args[1..]
    } else {
        args
    };
    if rest.is_empty() {
        eprintln!("usage: carnage header -- <rustc> <rustc_args...>");
        return ExitCode::from(2);
    }
    let rustc = &rest[0];
    let rustc_args = &rest[1..];

    // Support both direct `carnage header -- rustc <args...>` and `rules_rust`
    // `carnage header -- <process_wrapper> <pw_args...> -- <rustc> <rustc_args...>`.
    let dd_pos = rustc_args.iter().position(|a| a == "--");
    let pw_args = match dd_pos {
        Some(i) => &rustc_args[..i],
        None => &[],
    };
    let search_start = dd_pos.map(|i| i + 2).unwrap_or(0);

    // Only strip bodies on metadata-only actions:
    // (a) rules_rust `process_wrapper --rustc-quit-on-rmeta true -- ...`, OR
    // (b) direct `rustc --emit=metadata` (without `link`/codegen).
    let is_metadata_only =
        has_quit_on_rmeta(pw_args) || is_metadata_only_emit(&rustc_args[search_start..]);
    if !is_metadata_only {
        let svh = if turbine_svh {
            find_src_dir_from_args(rustc_args, search_start)
                .and_then(|dir| resolve_turbine_plan(&dir, pw_args, &rustc_args[search_start..], true))
                .map(|p| p.svh_hex)
        } else {
            None
        };
        return exec_passthrough_with_svh(rustc, rustc_args, svh.as_deref());
    }

    // Locate the crate root `.rs` argument (direct or inside a `@paramfile`).
    let rs_idx = rustc_args
        .iter()
        .enumerate()
        .skip(search_start)
        .find(|(_, a)| !a.starts_with('-') && a.ends_with(".rs"))
        .map(|(i, _)| i);
    let Some(rs_idx) = rs_idx else {
        // Check if `rules_rust` passed rustc args inside a `@paramfile`.
        if let Some((pf_idx, pf_arg)) = rustc_args
            .iter()
            .enumerate()
            .skip(search_start)
            .find(|(_, a)| a.starts_with('@'))
        {
            return run_header_with_paramfile(
                rustc,
                pw_args,
                rustc_args,
                pf_idx,
                &pf_arg[1..],
                turbine_svh,
            );
        }
        // Probe call (e.g. --version / --print): pass through unchanged.
        return exec_passthrough(rustc, rustc_args);
    };

    let orig_root = PathBuf::from(&rustc_args[rs_idx]);
    let Some(orig_dir) = orig_root.parent() else {
        return exec_passthrough(rustc, rustc_args);
    };
    let Some(file_name) = orig_root.file_name() else {
        return exec_passthrough(rustc, rustc_args);
    };

    let plan = resolve_turbine_plan(orig_dir, pw_args, &rustc_args[search_start..], turbine_svh);
    if turbine_svh && plan.is_none() {
        return exec_passthrough(rustc, rustc_args);
    }
    let svh = plan.as_ref().map(|p| p.svh_hex.as_str());
    let empty_included = BTreeSet::new();
    let included_rs = plan
        .as_ref()
        .map(|p| &p.included_rs)
        .unwrap_or(&empty_included);

    // Build an isolated temp shadow directory for the stripped source tree.
    let shadow_dir = std::env::temp_dir().join(format!(
        "carnage_header_{}_{}",
        std::process::id(),
        blake3::hash(orig_root.to_string_lossy().as_bytes()).to_hex()
    ));
    let _ = fs::remove_dir_all(&shadow_dir);
    let Ok((shadow_root, remap_arg)) = prepare_shadow_tree(
        &orig_root,
        orig_dir,
        file_name,
        &shadow_dir,
        turbine_svh,
        included_rs,
    ) else {
        let _ = fs::remove_dir_all(&shadow_dir);
        return exec_passthrough(rustc, rustc_args);
    };

    apply_consumer_filter_if_configured(&shadow_root, &rustc_args[search_start..]);

    let mut new_args = rustc_args.to_vec();
    new_args[rs_idx] = shadow_root.to_string_lossy().into_owned();
    new_args.push("--cap-lints=allow".to_string());
    new_args.push(remap_arg);

    let code = exec_passthrough_with_svh(rustc, &new_args, svh);
    let _ = fs::remove_dir_all(&shadow_dir);
    code
}

fn run_header_with_paramfile(
    rustc: &str,
    pw_args: &[String],
    rustc_args: &[String],
    pf_idx: usize,
    pf_path: &str,
    turbine_svh: bool,
) -> ExitCode {
    let Ok(raw_pf) = fs::read_to_string(pf_path) else {
        return exec_passthrough(rustc, rustc_args);
    };
    let mut lines: Vec<String> = raw_pf.lines().map(str::to_string).collect();
    let Some(rs_line_idx) = lines
        .iter()
        .position(|l| !l.starts_with('-') && l.ends_with(".rs"))
    else {
        return exec_passthrough(rustc, rustc_args);
    };
    let orig_root = PathBuf::from(&lines[rs_line_idx]);
    let (Some(orig_dir), Some(file_name)) = (orig_root.parent(), orig_root.file_name()) else {
        return exec_passthrough(rustc, rustc_args);
    };

    let plan = resolve_turbine_plan(orig_dir, pw_args, &lines, turbine_svh);
    if turbine_svh && plan.is_none() {
        return exec_passthrough(rustc, rustc_args);
    }
    let svh = plan.as_ref().map(|p| p.svh_hex.as_str());
    let empty_included = BTreeSet::new();
    let included_rs = plan
        .as_ref()
        .map(|p| &p.included_rs)
        .unwrap_or(&empty_included);

    let shadow_dir = std::env::temp_dir().join(format!(
        "carnage_header_pf_{}_{}",
        std::process::id(),
        blake3::hash(orig_root.to_string_lossy().as_bytes()).to_hex()
    ));
    let _ = fs::remove_dir_all(&shadow_dir);
    let Ok((shadow_root, remap_arg)) = prepare_shadow_tree(
        &orig_root,
        orig_dir,
        file_name,
        &shadow_dir,
        turbine_svh,
        included_rs,
    ) else {
        let _ = fs::remove_dir_all(&shadow_dir);
        return exec_passthrough(rustc, rustc_args);
    };

    lines[rs_line_idx] = shadow_root.to_string_lossy().into_owned();
    lines.push("--cap-lints=allow".to_string());
    lines.push(remap_arg);
    let shadow_pf = shadow_dir.join("__carnage_params");
    if fs::write(&shadow_pf, lines.join("\n") + "\n").is_err() {
        let _ = fs::remove_dir_all(&shadow_dir);
        return exec_passthrough(rustc, rustc_args);
    }

    let mut new_args = rustc_args.to_vec();
    new_args[pf_idx] = format!("@{}", shadow_pf.display());
    let code = exec_passthrough_with_svh(rustc, &new_args, svh);
    let _ = fs::remove_dir_all(&shadow_dir);
    code
}

fn exec_passthrough(rustc: &str, args: &[String]) -> ExitCode {
    exec_passthrough_with_svh(rustc, args, None)
}

fn exec_passthrough_with_svh(rustc: &str, args: &[String], svh_hex: Option<&str>) -> ExitCode {
    let mut cmd = Command::new(rustc);
    cmd.args(args);
    if let Some(svh) = svh_hex {
        cmd.env("CARNAGE_SVH_HEX", svh);
    }
    match cmd.status() {
        Ok(s) => ExitCode::from(s.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("carnage header failed to exec {rustc}: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve_rustc() -> String {
        let raw = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
        if Path::new(&raw).exists() {
            return raw;
        }
        // Under Bazel test sandboxes, `$(RUSTC)` is an execpath (`bazel-out/.../external/<repo>/...`).
        if let Some((_, rest)) = raw.split_once("external/") {
            let candidate = PathBuf::from("..").join(rest);
            if candidate.exists() {
                return candidate.to_string_lossy().into_owned();
            }
        }
        raw
    }

    #[test]
    fn header_rmeta_sha256_is_identical_across_body_edits_and_changes_on_sig_edit() {
        let base = std::env::temp_dir().join(format!("carnage_turbine_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let out_dir = base.join("out");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        let lib_rs = src_dir.join("lib.rs");
        let rmeta_v1 = out_dir.join("libdemo_v1.rmeta");
        let rmeta_v2 = out_dir.join("libdemo_v2.rmeta");
        let rmeta_v3 = out_dir.join("libdemo_v3.rmeta");

        let rustc = resolve_rustc();
        let emit = |out: &Path| {
            let args = vec![
                rustc.clone(),
                "--crate-name".to_string(),
                "demo".to_string(),
                "--edition".to_string(),
                "2021".to_string(),
                "--crate-type".to_string(),
                "lib".to_string(),
                "--emit=metadata".to_string(),
                "-o".to_string(),
                out.to_string_lossy().into_owned(),
                lib_rs.to_string_lossy().into_owned(),
            ];
            assert_eq!(run_header_wrapper(&args), ExitCode::SUCCESS);
            blake3::hash(&fs::read(out).unwrap()).to_hex().to_string()
        };

        // v1: initial implementation
        fs::write(
            &lib_rs,
            "pub struct Counter(u64);\nimpl Counter {\n    pub fn next(&self, x: u64) -> u64 { self.0 + x }\n}\npub fn add(a: i64, b: i64) -> i64 { a + b }\n",
        )
        .unwrap();
        let h1 = emit(&rmeta_v1);

        // v2: 10-line body edit + comments + brand new private helper fn + #[cfg(test)] module
        fs::write(
            &lib_rs,
            "pub struct Counter(u64);\nimpl Counter {\n    pub fn next(&self, x: u64) -> u64 {\n        // multi-line body change\n        let tmp = self.0.wrapping_add(x);\n        helper(tmp)\n    }\n}\nfn helper(v: u64) -> u64 { v.wrapping_mul(3) ^ 0xdeadbeef }\npub fn add(a: i64, b: i64) -> i64 {\n    let s = a.saturating_add(b);\n    s.saturating_add(42)\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn checks_add() { assert_eq!(add(1, 2), 3); }\n}\n",
        )
        .unwrap();
        let h2 = emit(&rmeta_v2);

        // v3: signature edit (i64 -> u64)
        fs::write(
            &lib_rs,
            "pub struct Counter(u64);\nimpl Counter {\n    pub fn next(&self, x: u64) -> u64 { self.0 + x }\n}\npub fn add(a: u64, b: u64) -> u64 { a + b }\n",
        )
        .unwrap();
        let h3 = emit(&rmeta_v3);

        assert_eq!(h1, h2, "concrete body edit must produce IDENTICAL .rmeta digest (Bazel/RBE early cutoff!)");
        assert_ne!(h1, h3, "signature edit must change .rmeta digest");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn header_supports_rules_rust_process_wrapper_double_dash_forwarding() {
        let base = std::env::temp_dir().join(format!(
            "carnage_turbine_pw_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let out_dir = base.join("out");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        let lib_rs = src_dir.join("lib.rs");
        fs::write(&lib_rs, "pub fn one_line(x: usize) -> usize { x + 180 }\n").unwrap();
        let rmeta = out_dir.join("libpw.rmeta");

        // Simulate `rules_rust` process_wrapper invocation using `/usr/bin/env -- <rustc> ...`
        let rustc = resolve_rustc();
        let args = vec![
            "--".to_string(),
            "/usr/bin/env".to_string(),
            "--".to_string(),
            rustc,
            "--crate-name".to_string(),
            "pw_demo".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--emit=metadata".to_string(),
            "-o".to_string(),
            rmeta.to_string_lossy().into_owned(),
            lib_rs.to_string_lossy().into_owned(),
        ];
        assert_eq!(run_header_wrapper(&args), ExitCode::SUCCESS);
        assert!(rmeta.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn header_passes_through_when_emitting_link() {
        assert!(is_metadata_only_emit(&[
            "--emit=metadata".to_string(),
        ]));
        assert!(is_metadata_only_emit(&[
            "--emit=dep-info,metadata".to_string(),
        ]));
        assert!(!is_metadata_only_emit(&[
            "--emit=dep-info,metadata,link".to_string(),
        ]));
        assert!(!is_metadata_only_emit(&["--emit=link".to_string()]));
        assert!(!is_metadata_only_emit(&[]));
    }

    #[test]
    fn header_allows_rules_rust_quit_on_rmeta_with_emit_link() {
        let pw_args = vec![
            "--rustc-quit-on-rmeta".to_string(),
            "true".to_string(),
        ];
        assert!(has_quit_on_rmeta(&pw_args));
        assert!(has_quit_on_rmeta(&[
            "--rustc-quit-on-rmeta=true".to_string()
        ]));
        assert!(!has_quit_on_rmeta(&[
            "--rustc-quit-on-rmeta".to_string(),
            "false".to_string(),
        ]));

        // End-to-end: simulate `process_wrapper --rustc-quit-on-rmeta true -- rustc --emit=dep-info,metadata,link`
        // via a tiny shell shim that skips `--rustc-quit-on-rmeta true --` and runs rustc --emit=metadata.
        let base = std::env::temp_dir().join(format!(
            "carnage_turbine_quit_rmeta_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let out_dir = base.join("out");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        let lib_rs = src_dir.join("lib.rs");
        fs::write(&lib_rs, "pub fn answer(x: u64) -> u64 { x + 42 }\n").unwrap();
        let rmeta = out_dir.join("libqrm.rmeta");
        let rustc = resolve_rustc();

        let args = vec![
            "--".to_string(),
            "/bin/sh".to_string(),
            "-c".to_string(),
            "shift 2; exec \"$@\"".to_string(),
            "--rustc-quit-on-rmeta".to_string(),
            "true".to_string(),
            "--".to_string(),
            rustc,
            "--crate-name".to_string(),
            "qrm".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--emit=dep-info,metadata,link".to_string(),
            "--out-dir".to_string(),
            out_dir.to_string_lossy().into_owned(),
            lib_rs.to_string_lossy().into_owned(),
        ];
        assert_eq!(run_header_wrapper(&args), ExitCode::SUCCESS);
        assert!(rmeta.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn header_falls_back_cleanly_on_parent_relative_include_str() {
        let base = std::env::temp_dir().join(format!(
            "carnage_turbine_parent_inc_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let out_dir = base.join("out");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        fs::write(base.join("data.txt"), "hello-starlift").unwrap();
        let lib_rs = src_dir.join("lib.rs");
        fs::write(
            &lib_rs,
            "pub const DATA: &str = include_str!(\"../data.txt\");\npub fn len() -> usize { DATA.len() }\n",
        )
        .unwrap();
        let rmeta = out_dir.join("libparent_inc.rmeta");
        let rustc = resolve_rustc();

        let args = vec![
            rustc,
            "--crate-name".to_string(),
            "parent_inc".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--emit=metadata".to_string(),
            "-o".to_string(),
            rmeta.to_string_lossy().into_owned(),
            lib_rs.to_string_lossy().into_owned(),
        ];
        assert_eq!(run_header_wrapper(&args), ExitCode::SUCCESS);
        assert!(rmeta.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn header_handles_rules_rust_quit_on_rmeta_with_paramfile() {
        let base = std::env::temp_dir().join(format!(
            "carnage_turbine_paramfile_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let out_dir = base.join("out");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        let lib_rs = src_dir.join("lib.rs");
        let params_path = base.join("rustc.params");
        let rmeta_v1 = out_dir.join("libpf_v1.rmeta");
        let rmeta_v2 = out_dir.join("libpf_v2.rmeta");
        let rustc = resolve_rustc();

        let run_once = |rmeta_out: &Path| {
            let params_content = format!(
                "--crate-name\npf_demo\n--edition\n2021\n--crate-type\nlib\n--emit=metadata\n-o\n{}\n{}\n",
                rmeta_out.display(),
                lib_rs.display()
            );
            fs::write(&params_path, params_content).unwrap();
            let args = vec![
                "--".to_string(),
                "/bin/sh".to_string(),
                "-c".to_string(),
                "shift 2; exec \"$@\"".to_string(),
                "--rustc-quit-on-rmeta".to_string(),
                "true".to_string(),
                "--".to_string(),
                rustc.clone(),
                format!("@{}", params_path.display()),
            ];
            assert_eq!(run_header_wrapper(&args), ExitCode::SUCCESS);
            blake3::hash(&fs::read(rmeta_out).unwrap()).to_hex().to_string()
        };

        fs::write(&lib_rs, "pub fn calc(x: u64) -> u64 { x + 1 }\n").unwrap();
        let h1 = run_once(&rmeta_v1);

        fs::write(
            &lib_rs,
            "pub fn calc(x: u64) -> u64 {\n    // body edit inside @paramfile\n    x.wrapping_add(99)\n}\n",
        )
        .unwrap();
        let h2 = run_once(&rmeta_v2);

        assert_eq!(h1, h2, "@paramfile concrete body edit must produce identical .rmeta SHA-256");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cfg_test_stripping_only_matches_exact_cfg_test() {
        let src = r#"
#[cfg(test)]
mod unit_tests {
    fn helper() {}
}
#[cfg(not(test))]
pub fn prod_only() -> usize { 1 }
#[cfg(any(test, feature = "x"))]
pub fn any_test_or_x() -> usize { 2 }
#[cfg(feature = "testing")]
pub fn feature_testing() -> usize { 3 }
"#;
        let stripped = strip_concrete_bodies(src).expect("valid rust");
        assert!(!stripped.contains("unit_tests"), "exact #[cfg(test)] must be stripped");
        assert!(stripped.contains("prod_only"), "#[cfg(not(test))] must be preserved");
        assert!(stripped.contains("any_test_or_x"), "#[cfg(any(test, ...))] must be preserved");
        assert!(stripped.contains("feature_testing"), "#[cfg(feature = \"testing\")] must be preserved");
    }

    #[test]
    fn parent_relative_check_ignores_ordinary_string_literals() {
        let normal = r#"pub fn check_target_name(name: &str) -> bool { !name.starts_with("../") }"#;
        assert!(!has_parent_relative_ref(normal));

        let inc = r#"pub const X: &str = include_str!("../data.txt");"#;
        assert!(has_parent_relative_ref(inc));

        let mod_path = r#"#[path = "../shared.rs"] mod shared;"#;
        assert!(has_parent_relative_ref(mod_path));
    }

    #[test]
    fn inherent_impl_soundness_rejects_apit_no_mangle_and_nested_impl() {
        let src = r#"
pub struct S;
impl S {
    pub fn concrete(&self, x: i64) -> i64 {
        let marker_concrete = x + 1;
        marker_concrete
    }
    pub fn with_apit(&self, s: impl AsRef<str>) -> usize {
        let marker_apit = s.as_ref().len();
        marker_apit
    }
    #[no_mangle]
    pub fn exported(&self) -> i64 {
        let marker_no_mangle = 42;
        marker_no_mangle
    }
    pub fn with_nested_impl(&self) -> i64 {
        struct Local;
        impl Default for Local {
            fn default() -> Self { Local }
        }
        let marker_nested_impl = 7;
        marker_nested_impl
    }
}
"#;
        let stripped = strip_concrete_bodies(src).expect("valid rust");
        assert!(
            !stripped.contains("marker_concrete"),
            "concrete inherent method must be stripped"
        );
        assert!(
            stripped.contains("marker_apit"),
            "inherent method with APIT (`impl AsRef<str>`) must NOT be stripped"
        );
        assert!(
            stripped.contains("marker_no_mangle"),
            "inherent method with #[no_mangle] must NOT be stripped"
        );
        assert!(
            stripped.contains("marker_nested_impl"),
            "inherent method with nested `impl` in body must NOT be stripped"
        );
    }

    #[test]
    fn unreferenced_private_inline_mod_is_dropped_and_referenced_is_kept() {
        let unref_v1 = r#"
pub fn api(x: i64) -> i64 {
    x + 1
}
mod scratch_internal {
    fn helper_a(v: i64) -> i64 { v + 1 }
    const K: i64 = 10;
}
"#;
        let unref_v2 = r#"
pub fn api(x: i64) -> i64 {
    x + 2
}
mod scratch_internal {
    fn helper_a(v: i64) -> i64 { v * 99 }
    fn helper_b(v: i64) -> i64 { v - 3 }
    const K: i64 = 42;
}
"#;
        let s1 = strip_concrete_bodies(unref_v1).expect("valid rust");
        let s2 = strip_concrete_bodies(unref_v2).expect("valid rust");
        assert_eq!(
            s1, s2,
            "unreferenced private inline mod edits must yield identical stripped source"
        );
        assert!(
            !s1.contains("scratch_internal"),
            "unreferenced private inline mod must be dropped"
        );

        let referenced = r#"
pub const fn api(x: i64) -> i64 {
    kept_internal::VAL + x
}
mod kept_internal {
    const VAL: i64 = 7;
}
"#;
        let s_ref = strip_concrete_bodies(referenced).expect("valid rust");
        assert!(
            s_ref.contains("kept_internal"),
            "referenced private inline mod must be kept"
        );

        let unsafe_mods = r#"
pub fn api(x: i64) -> i64 { x }
mod with_impl {
    struct Local;
    impl Local { fn f(&self) {} }
}
mod with_export {
    #[no_mangle]
    fn sym() {}
}
mod with_pub_item {
    pub(super) const Z: i64 = 1;
}
"#;
        let s_unsafe = strip_concrete_bodies(unsafe_mods).expect("valid rust");
        assert!(s_unsafe.contains("with_impl"), "mod with impl must NOT be dropped");
        assert!(s_unsafe.contains("with_export"), "mod with #[no_mangle] must NOT be dropped");
        assert!(s_unsafe.contains("with_pub_item"), "mod with non-private item must NOT be dropped");
    }

    #[test]
    fn compute_tree_interface_svh_hex_and_header_wrapper_wiring() {
        let base = std::env::temp_dir().join(format!(
            "carnage_tree_svh_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let sub_dir = src_dir.join("sub");
        fs::create_dir_all(&sub_dir).unwrap();

        let lib_rs = src_dir.join("lib.rs");
        let sub_rs = sub_dir.join("mod.rs");
        fs::write(&lib_rs, "mod sub;\npub fn add(a: i64, b: i64) -> i64 { a + b }\n").unwrap();
        fs::write(&sub_rs, "pub fn mul(a: i64, b: i64) -> i64 { a * b }\n").unwrap();

        let svh1 = compute_tree_interface_svh_hex(&src_dir).expect("valid tree");
        assert_eq!(svh1.len(), 16);

        // Concrete body edit -> identical SVH
        fs::write(&sub_rs, "pub fn mul(a: i64, b: i64) -> i64 { a.wrapping_mul(b) }\n").unwrap();
        let svh2 = compute_tree_interface_svh_hex(&src_dir).expect("valid tree");
        assert_eq!(svh1, svh2, "concrete body edit must preserve tree interface SVH");

        // Verify run_header_wrapper_inner passes CARNAGE_SVH_HEX when turbine_svh=true
        // for both metadata-only (shadow-stripped) and link (passthrough) invocations.
        let capture_meta = base.join("svh_meta.txt");
        let args_meta = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!(
                "printf '%s|%s' \"$CARNAGE_SVH_HEX\" \"$3\" > {}",
                capture_meta.display()
            ),
            "--".to_string(),
            "rustc".to_string(),
            "--emit=metadata".to_string(),
            lib_rs.to_string_lossy().into_owned(),
        ];
        assert_eq!(run_header_wrapper_inner(&args_meta, true), ExitCode::SUCCESS);
        let meta_out = fs::read_to_string(&capture_meta).unwrap();
        let (meta_svh, meta_rs) = meta_out.split_once('|').unwrap();
        assert_eq!(
            meta_svh, svh1,
            "metadata action must pass exact CARNAGE_SVH_HEX"
        );
        assert!(
            meta_rs.contains("carnage_header_"),
            "metadata action must pass shadow-stripped .rs path, got: {meta_rs}"
        );

        let capture_link = base.join("svh_link.txt");
        let args_link = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!(
                "printf '%s|%s' \"$CARNAGE_SVH_HEX\" \"$3\" > {}",
                capture_link.display()
            ),
            "--".to_string(),
            "rustc".to_string(),
            "--emit=link".to_string(),
            lib_rs.to_string_lossy().into_owned(),
        ];
        assert_eq!(run_header_wrapper_inner(&args_link, true), ExitCode::SUCCESS);
        let link_out = fs::read_to_string(&capture_link).unwrap();
        let (link_svh, link_rs) = link_out.split_once('|').unwrap();
        assert_eq!(
            link_svh, svh1,
            "link action must pass the exact same CARNAGE_SVH_HEX"
        );
        assert_eq!(
            link_rs,
            lib_rs.to_string_lossy(),
            "link action must keep original .rs path"
        );

        // Signature edit -> different SVH
        fs::write(&sub_rs, "pub fn mul(a: u64, b: u64) -> u64 { a * b }\n").unwrap();
        let svh3 = compute_tree_interface_svh_hex(&src_dir).expect("valid tree");
        assert_ne!(svh1, svh3, "signature edit must change tree interface SVH");

        // Parse error -> fail closed
        fs::write(&sub_rs, "pub fn broken( {").unwrap();
        assert!(
            compute_tree_interface_svh_hex(&src_dir).is_err(),
            "parse error must fail closed"
        );

        // Non-.rs asset edit changes SVH; --cfg flag edit changes SVH; env!() fails closed.
        fs::write(&sub_rs, "pub fn mul(a: i64, b: i64) -> i64 { a * b }\n").unwrap();
        fs::write(src_dir.join("data.txt"), "v1").unwrap();
        let svh_asset1 = compute_tree_interface_svh_hex(&src_dir).unwrap();
        fs::write(src_dir.join("data.txt"), "v2").unwrap();
        let svh_asset2 = compute_tree_interface_svh_hex(&src_dir).unwrap();
        assert_ne!(svh_asset1, svh_asset2, "asset change must change SVH");

        let svh_cfg1 = compute_tree_interface_svh_hex_with_args(
            &src_dir,
            &["--cfg".into(), "feature=\"a\"".into()],
        )
        .unwrap();
        let svh_cfg2 = compute_tree_interface_svh_hex_with_args(
            &src_dir,
            &["--cfg".into(), "feature=\"b\"".into()],
        )
        .unwrap();
        assert_ne!(svh_cfg1, svh_cfg2, "--cfg change must change SVH");

        // Literal `env!()` is hashed from the action environment and keeps SVH valid.
        fs::write(&sub_rs, "pub fn ver() -> &'static str { env!(\"CARGO_PKG_VERSION\") }\n").unwrap();
        assert!(
            compute_tree_interface_svh_hex(&src_dir).is_ok(),
            "literal env! macro should hash env var into SVH"
        );

        // Dynamic `include!(concat!(...))` cannot be resolved statically and must fail closed.
        fs::write(&sub_rs, "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n").unwrap();
        assert!(
            compute_tree_interface_svh_hex(&src_dir).is_err(),
            "dynamic include! macro must fail closed for static SVH"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn private_mod_with_const_impl_or_proc_macro_is_not_dropped() {
        let src = r#"
pub struct S;
mod sneaky_const {
    const _: () = {
        impl Default for super::S {
            fn default() -> Self { super::S }
        }
    };
}
mod sneaky_attr {
    #[ctor_like]
    fn init() {}
}
pub fn api() -> S { S }
"#;
        let out = strip_concrete_bodies(src).unwrap();
        assert!(out.contains("sneaky_const"), "const impl mod must not be dropped: {out}");
        assert!(out.contains("sneaky_attr"), "proc-macro mod must not be dropped: {out}");
    }

    #[test]
    fn action_a_and_action_b_paramfiles_compute_identical_carnage_svh_hex() {
        let base = std::env::temp_dir().join(format!(
            "carnage_svh_parity_pf_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let lib_rs = src_dir.join("lib.rs");
        fs::write(&lib_rs, "pub fn answer(x: u64) -> u64 { x + 1 }\n").unwrap();

        let pf_a = base.join("action_a.params");
        let pf_b = base.join("action_b.params");
        fs::write(
            &pf_a,
            format!(
                "--crate-name\ndemo\n--edition=2021\n--crate-type=lib\n-Copt-level=0\n-Ccodegen-units=1\n--emit=dep-info,metadata,link\n{}\n",
                lib_rs.display()
            ),
        )
        .unwrap();
        fs::write(
            &pf_b,
            format!(
                "--crate-name\ndemo\n--edition=2021\n--crate-type=lib\n-Copt-level=3\n-Ccodegen-units=16\n-Cdebuginfo=2\n-Clto=thin\n--emit=dep-info,link\n{}\n",
                lib_rs.display()
            ),
        )
        .unwrap();

        let out_a = base.join("svh_a.txt");
        let out_b = base.join("svh_b.txt");
        let args_a = vec![
            "--".to_string(),
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!("printf '%s' \"$CARNAGE_SVH_HEX\" > {}", out_a.display()),
            "--rustc-quit-on-rmeta".to_string(),
            "true".to_string(),
            "--".to_string(),
            "rustc".to_string(),
            format!("@{}", pf_a.display()),
        ];
        let args_b = vec![
            "--".to_string(),
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!("printf '%s' \"$CARNAGE_SVH_HEX\" > {}", out_b.display()),
            "--".to_string(),
            "rustc".to_string(),
            format!("@{}", pf_b.display()),
        ];
        assert_eq!(run_header_wrapper_inner(&args_a, true), ExitCode::SUCCESS);
        assert_eq!(run_header_wrapper_inner(&args_b, true), ExitCode::SUCCESS);

        let svh_a = fs::read_to_string(&out_a).unwrap();
        let svh_b = fs::read_to_string(&out_b).unwrap();
        assert_eq!(svh_a.len(), 16, "Action A SVH must be 16 hex chars: {svh_a:?}");
        assert_eq!(
            svh_a, svh_b,
            "Action A (RustcMetadata) and Action B (Rustc) must compute identical CARNAGE_SVH_HEX"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn extract_consumer_used_symbols_fails_closed_on_glob_import() {
        let consumer_ok = r#"
            use win32_core::{Handle, NtStatus};
            pub fn run() -> u32 { win32_core::check_handle(Handle(1)) }
        "#;
        let used = extract_consumer_used_symbols(&[consumer_ok], "win32_core").unwrap();
        assert!(used.contains("Handle"));
        assert!(used.contains("NtStatus"));
        assert!(used.contains("check_handle"));

        let consumer_glob = "use win32_core::*; pub fn f() {}";
        assert!(
            extract_consumer_used_symbols(&[consumer_glob], "win32_core").is_none(),
            "glob import must fail closed to None"
        );
    }

    #[test]
    fn prune_pub_items_for_consumer_drops_unused_and_keeps_transitive_deps() {
        let crate_a_v1 = r#"
            pub struct Inner(pub u32);
            pub struct Handle(pub Inner);
            impl Handle {
                pub fn raw(&self) -> u32 { self.0.0 }
            }
            pub fn check_handle(h: Handle) -> u32 { h.raw() }
            pub fn unused_audio_api(x: i32) -> i32 { x + 1 }
            pub struct UnusedComObj { pub id: u64 }
        "#;
        let crate_a_v2_unused_sig_edit = r#"
            pub struct Inner(pub u32);
            pub struct Handle(pub Inner);
            impl Handle {
                pub fn raw(&self) -> u32 { self.0.0 }
            }
            pub fn check_handle(h: Handle) -> u32 { h.raw() }
            pub fn unused_audio_api(x: i64, y: &str) -> Result<i64, String> { Ok(x) }
            pub struct UnusedComObj { pub id: u128, pub name: String }
        "#;
        let crate_a_v3_used_sig_edit = r#"
            pub struct Inner(pub u32);
            pub struct Handle(pub Inner);
            impl Handle {
                pub fn raw(&self) -> u32 { self.0.0 }
            }
            pub fn check_handle(h: Handle, extra: bool) -> u32 { h.raw() }
            pub fn unused_audio_api(x: i32) -> i32 { x + 1 }
            pub struct UnusedComObj { pub id: u64 }
        "#;

        let consumer_b = "use win32_core::check_handle; pub fn f(h: win32_core::Handle) -> u32 { check_handle(h) }";
        let used = extract_consumer_used_symbols(&[consumer_b], "win32_core").unwrap();

        let p1 = prune_pub_items_for_consumer(crate_a_v1, &used).unwrap();
        let p2 = prune_pub_items_for_consumer(crate_a_v2_unused_sig_edit, &used).unwrap();
        let p3 = prune_pub_items_for_consumer(crate_a_v3_used_sig_edit, &used).unwrap();

        assert!(p1.contains("struct Inner"), "transitive type dep Inner must be kept");
        assert!(p1.contains("impl Handle"), "impl block for kept type Handle must be kept");
        assert!(!p1.contains("unused_audio_api"), "unused pub fn must be pruned");
        assert!(!p1.contains("UnusedComObj"), "unused pub struct must be pruned");
        assert_eq!(p1, p2, "editing unused pub fn/struct must produce bit-identical pruned header");
        assert_ne!(p1, p3, "editing used pub fn signature must change pruned header");
    }

    #[test]
    fn pinned_svh_matches_across_pruned_rmeta_and_full_rlib_args() {
        let args_rmeta = vec![
            "--crate-name".into(),
            "win32_core".into(),
            "--edition".into(),
            "2021".into(),
            "--emit=metadata".into(),
        ];
        let args_rlib = vec![
            "--crate-name".into(),
            "win32_core".into(),
            "--edition".into(),
            "2021".into(),
            "-C".into(),
            "opt-level=3".into(),
            "--emit=link".into(),
        ];
        let s1 = compute_pinned_crate_svh_hex(&args_rmeta);
        let s2 = compute_pinned_crate_svh_hex(&args_rlib);
        assert_eq!(s1.len(), 16);
        assert_eq!(s1, s2, "pinned SVH must match across pruned .rmeta and full .rlib");
    }

    #[test]
    fn compute_changed_test_filter_narrows_test_edits_and_fails_closed_on_prod_edit() {
        let v1 = r#"
            pub fn add(a: i32, b: i32) -> i32 { a + b }
            #[cfg(test)]
            mod tests {
                use super::*;
                #[test]
                fn test_one() { assert_eq!(add(1, 1), 2); }
                #[test]
                fn test_two() { assert_eq!(add(2, 2), 4); }
            }
        "#;
        let v2_test_only = r#"
            pub fn add(a: i32, b: i32) -> i32 { a + b }
            #[cfg(test)]
            mod tests {
                use super::*;
                #[test]
                fn test_one() { assert_eq!(add(1, 2), 3); }
                #[test]
                fn test_two() { assert_eq!(add(2, 2), 4); }
            }
        "#;
        let v3_prod_edit = r#"
            pub fn add(a: i32, b: i32) -> i32 { a.wrapping_add(b) }
            #[cfg(test)]
            mod tests {
                use super::*;
                #[test]
                fn test_one() { assert_eq!(add(1, 1), 2); }
                #[test]
                fn test_two() { assert_eq!(add(2, 2), 4); }
            }
        "#;

        assert_eq!(
            compute_changed_test_filter(v1, v2_test_only),
            Some(vec!["test_one".to_string()])
        );
        assert_eq!(
            compute_changed_test_filter(v1, v3_prod_edit),
            None,
            "production edit must fail closed to None (run full suite)"
        );
    }

    #[test]
    fn unreferenced_private_use_is_dropped_while_pub_use_and_sig_use_are_kept() {
        let v1 = r#"
            use std::path::PathBuf;
            use std::io::Write as _;
            pub use std::fmt::Display;

            pub fn check_path(p: PathBuf) -> bool { p.exists() }
        "#;
        let v2_with_body_only_use = r#"
            use std::path::PathBuf;
            use std::collections::HashMap;
            use std::io::Write as _;
            pub use std::fmt::Display;

            pub fn check_path(p: PathBuf) -> bool {
                let _m: HashMap<u8, u8> = HashMap::new();
                p.exists()
            }
        "#;
        let s1 = strip_concrete_bodies(v1).unwrap();
        let s2 = strip_concrete_bodies(v2_with_body_only_use).unwrap();
        assert_eq!(s1, s2, "body-only private use must not change stripped header");
        assert!(s1.contains("PathBuf"), "signature-referenced use must be kept");
        assert!(s1.contains("Write as _"), "trait-in-scope `as _` use must be kept");
        assert!(s1.contains("pub use std :: fmt :: Display"), "pub use must be kept");
    }

    #[test]
    fn unreferenced_private_const_is_dropped_while_pub_and_sig_const_are_kept() {
        let v1 = r#"
            const BUF_LEN: usize = 16;
            pub const API_VER: u32 = 1;
            pub fn make_buf() -> [u8; BUF_LEN] { [0; BUF_LEN] }
        "#;
        let v2_with_body_const = r#"
            const BUF_LEN: usize = 16;
            const BODY_ONLY_MAGIC: u8 = 0x42;
            pub const API_VER: u32 = 1;
            pub fn make_buf() -> [u8; BUF_LEN] { [BODY_ONLY_MAGIC; BUF_LEN] }
        "#;
        let s1 = strip_concrete_bodies(v1).unwrap();
        let s2 = strip_concrete_bodies(v2_with_body_const).unwrap();
        assert_eq!(s1, s2, "body-only private const must not change stripped header");
        assert!(s1.contains("BUF_LEN"), "signature-referenced const must be kept");
        assert!(s1.contains("pub const API_VER"), "pub const must be kept");
    }

    #[test]
    fn private_trait_use_is_kept_when_unstripped_generic_body_remains() {
        let src = r#"
            use std::fmt::Write;

            pub fn render_generic<T: core::fmt::Display>(val: T) -> String {
                let mut out = String::new();
                let _ = write!(out, "{val}");
                out
            }
        "#;
        let stripped = strip_concrete_bodies(src).unwrap();
        assert!(
            stripped.contains("use std :: fmt :: Write ;"),
            "trait use required by unstripped generic body must be kept:\n{stripped}"
        );
    }

    #[test]
    fn turbine_mode_strips_multi_statement_def_index_free_bodies_and_preserves_def_allocating_bodies()
    {
        let v1 = r#"
            use std::collections::BTreeMap;
            const PRIV_MAGIC: u64 = 7;
            fn helper(x: u64) -> u64 {
                let mut acc = x + PRIV_MAGIC;
                if acc > 10 {
                    acc = acc.wrapping_mul(3);
                } else {
                    acc = acc.wrapping_add(1);
                }
                for i in 0..4u64 {
                    acc = acc.wrapping_add(i);
                }
                match acc & 3 {
                    0 => acc,
                    _ => acc ^ 1,
                }
            }
            pub fn with_closure(v: &[u64]) -> Vec<u64> {
                v.iter().map(|x| x + 1).collect()
            }
            pub fn with_repeat() -> u8 {
                let buf = [0u8; 16];
                buf[0]
            }
            pub fn with_macro(x: u64) -> Vec<u64> {
                vec![x, x + 1]
            }
            pub fn with_inner_const(x: u64) -> u64 {
                const K: u64 = 9;
                x + K
            }
            pub fn after_all(x: u64) -> u64 {
                let y = helper(x);
                y.wrapping_add(2)
            }
        "#;
        let v2_multi_stmt_edit = r#"
            use std::collections::BTreeMap;
            const PRIV_MAGIC: u64 = 7;
            fn helper(x: u64) -> u64 {
                let mut total = x.wrapping_add(99);
                while total > 50 {
                    total -= 10;
                }
                total
            }
            pub fn with_closure(v: &[u64]) -> Vec<u64> {
                v.iter().map(|x| x + 1).collect()
            }
            pub fn with_repeat() -> u8 {
                let buf = [0u8; 16];
                buf[0]
            }
            pub fn with_macro(x: u64) -> Vec<u64> {
                vec![x, x + 1]
            }
            pub fn with_inner_const(x: u64) -> u64 {
                const K: u64 = 9;
                x + K
            }
            pub fn after_all(x: u64) -> u64 {
                let a = helper(x);
                let b = a.wrapping_mul(5);
                b
            }
        "#;

        let s1 = strip_concrete_bodies_turbine(v1).unwrap();
        let s2 = strip_concrete_bodies_turbine(v2_multi_stmt_edit).unwrap();
        assert_eq!(
            s1, s2,
            "multi-statement DefIndex-free edits must produce identical Turbine headers"
        );
        // Private items must be preserved in Turbine mode (no DefIndex shift, child module imports intact).
        assert!(s1.contains("use std :: collections :: BTreeMap ;"));
        assert!(s1.contains("const PRIV_MAGIC : u64 = 7 ;"));
        assert!(s1.contains("fn helper (x : u64) -> u64 { loop { } }"));
        assert!(s1.contains("pub fn after_all (x : u64) -> u64 { loop { } }"));
        // DefId-counted bodies strip to exact closure / anon-const stubs; zero-DefId std macros strip to `{ loop {} }`.
        assert!(
            s1.contains("pub fn with_closure (v : & [u64]) -> Vec < u64 > { let _ = | | { } ; loop { } }"),
            "1-closure body must strip to 1-closure DefId stub, got:\n{s1}"
        );
        assert!(
            s1.contains("pub fn with_repeat () -> u8 { let _ : [() ; 0] ; loop { } }"),
            "1-repeat body must strip to 1-anon-const DefId stub, got:\n{s1}"
        );
        assert!(
            s1.contains("pub fn with_macro (x : u64) -> Vec < u64 > { loop { } }"),
            "zero-DefId vec! body must strip to loop stub, got:\n{s1}"
        );
        // Inner items cannot be DefId-counted syntactically and must remain verbatim.
        assert!(s1.contains("const K : u64 = 9"), "inner item body must not be stripped");
    }

    #[test]
    fn turbine_mode_strips_concrete_trait_impl_and_fails_closed_on_shadowed_or_closure_in_macro() {
        let v1 = r#"
            pub struct Foo(pub u64);
            impl core::fmt::Display for Foo {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    write!(f, "v1={}", self.0)
                }
            }
            pub fn closure_body_edit(v: &[u64]) -> Vec<u64> {
                v.iter().map(|x| x + 1).collect()
            }
            pub fn closure_inside_macro(v: &[u64]) {
                assert!(v.iter().any(|x| *x > 0));
            }
            pub fn repeat_inside_vec() -> Vec<[u8; 4]> {
                vec![[0u8; 4]]
            }
        "#;
        let v2 = r#"
            pub struct Foo(pub u64);
            impl core::fmt::Display for Foo {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    let doubled = self.0.wrapping_mul(2);
                    write!(f, "v2={}", doubled)
                }
            }
            pub fn closure_body_edit(v: &[u64]) -> Vec<u64> {
                let mut out = Vec::new();
                for item in v.iter().map(|x| x.wrapping_mul(9)) {
                    out.push(item);
                }
                out
            }
            pub fn closure_inside_macro(v: &[u64]) {
                assert!(v.iter().any(|x| *x > 0));
            }
            pub fn repeat_inside_vec() -> Vec<[u8; 4]> {
                vec![[0u8; 4]]
            }
        "#;
        let s1 = strip_concrete_bodies_turbine(v1).unwrap();
        let s2 = strip_concrete_bodies_turbine(v2).unwrap();
        assert_eq!(
            s1, s2,
            "concrete trait impl and same-count closure body edits must yield identical Turbine headers"
        );
        assert!(s1.contains("assert !"), "closure inside macro args must fail closed");
        assert!(s1.contains("vec ! [[0u8 ; 4]]"), "nested array repeat inside macro must fail closed");

        // Shadowing `format!` via local `macro_rules! format` must fail closed.
        let shadowed = r#"
            macro_rules! format { ($e:expr) => { $e }; }
            pub fn uses_shadowed(x: u64) -> u64 { format!(x + 1) }
        "#;
        let ss = strip_concrete_bodies_turbine(shadowed).unwrap();
        assert!(
            ss.contains("format ! (x + 1)"),
            "shadowed std macro name must fail closed, got:\n{ss}"
        );

        // Adversarial Phase-1 DefId allocators must fail closed:
        // - `for<'a>` HRTB lifetimes (allocates LifetimeParam DefId)
        // - `async || {}` (allocates 2 DefIds in Edition 2024)
        // - turbofish const generic inside std macro (`assert_eq!(id::<4>(), 4)`)
        let adversarial = r#"
            pub fn with_hrtb() {
                let _: Option<for<'a> fn(&'a u64) -> &'a u64> = None;
            }
            pub fn with_async_closure() {
                let _ = async || {};
            }
            pub fn with_turbofish_in_macro() {
                assert_eq!(id::<4>(), 4);
            }
        "#;
        let sa = strip_concrete_bodies_turbine(adversarial).unwrap();
        assert!(sa.contains("for < 'a >"), "HRTB inside body must fail closed, got:\n{sa}");
        assert!(sa.contains("async | |"), "async closure must fail closed, got:\n{sa}");
        assert!(sa.contains("id ::< 4 >"), "turbofish inside macro must fail closed, got:\n{sa}");

        // External glob import (`use external_dep::*;`) can shadow std macros and must fail closed.
        let glob_shadowed = r#"
            use external_dep::*;
            pub fn with_glob_shadowed_format(x: u64) -> String {
                format!("{x}")
            }
        "#;
        let sg = strip_concrete_bodies_turbine(glob_shadowed).unwrap();
        assert!(
            sg.contains("format ! (\"{x}\")"),
            "std macro under external glob import must fail closed, got:\n{sg}"
        );
    }

    #[test]
    fn turbine_svh_falls_back_to_passthrough_when_svh_unavailable_and_changes_on_new_closure() {
        let base = std::env::temp_dir().join(format!(
            "carnage_turbine_defindex_svh_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let lib_rs = src_dir.join("lib.rs");

        // 1. Multi-statement DefIndex-free edit keeps SVH identical; adding a closure changes SVH.
        fs::write(
            &lib_rs,
            "pub fn f(x: u64) -> u64 { let a = x + 1; if a > 2 { a } else { 0 } }\npub fn g() -> u64 { 1 }\n",
        )
        .unwrap();
        let svh1 = compute_tree_interface_svh_hex(&src_dir).unwrap();
        fs::write(
            &lib_rs,
            "pub fn f(x: u64) -> u64 { let b = x * 3; b + 9 }\npub fn g() -> u64 { 1 }\n",
        )
        .unwrap();
        let svh2 = compute_tree_interface_svh_hex(&src_dir).unwrap();
        assert_eq!(svh1, svh2, "multi-statement DefIndex-free body edit must keep SVH");

        fs::write(
            &lib_rs,
            "pub fn f(x: u64) -> u64 { let c = |y: u64| y + 1; c(x) }\npub fn g() -> u64 { 1 }\n",
        )
        .unwrap();
        let svh3 = compute_tree_interface_svh_hex(&src_dir).unwrap();
        assert_ne!(
            svh1, svh3,
            "introducing a closure (new DefIndex) must change Turbine SVH"
        );

        // 2. When dynamic include!(concat!(...)) prevents SVH derivation, turbine_svh=true must
        //    pass through the original path verbatim.
        fs::write(
            &lib_rs,
            "include!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\"));\npub fn ver() -> u64 { 1 }\n",
        )
        .unwrap();
        let capture = base.join("passthrough.txt");
        let args = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!(
                "printf '%s|%s' \"$CARNAGE_SVH_HEX\" \"$3\" > {}",
                capture.display()
            ),
            "--".to_string(),
            "rustc".to_string(),
            "--emit=metadata".to_string(),
            lib_rs.to_string_lossy().into_owned(),
        ];
        assert_eq!(run_header_wrapper_inner(&args, true), ExitCode::SUCCESS);
        let out = fs::read_to_string(&capture).unwrap();
        let (svh_out, rs_out) = out.split_once('|').unwrap();
        assert!(svh_out.is_empty(), "unavailable SVH must not set CARNAGE_SVH_HEX");
        assert_eq!(
            rs_out,
            lib_rs.to_string_lossy(),
            "unavailable SVH in turbine mode must pass through original source unstripped"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn turbine_mirrored_shadow_supports_parent_path_include_and_env_and_ignores_cfg_test() {
        // 1. Ordinary string literals near `path` identifiers and `#[cfg(test)]` parent refs
        //    must not trigger `has_parent_relative_ref`.
        let false_pos = r#"
            fn zip_slip_paths() {
                for bad in ["", "../evil.exe", "a/../../evil.exe"] {
                    let _ = bad;
                }
            }
            #[cfg(test)]
            #[path = "../tests/unit.rs"]
            mod unit_tests;
        "#;
        assert!(
            !has_parent_relative_ref(false_pos),
            "ordinary strings and #[cfg(test)] #[path] must not trigger parent-ref rejection"
        );

        // 2. Relative-path crate with external `#[path = "../../other/helper.rs"]`,
        //    `include_str!("../data.txt")`, literal `include!("frag.rs")`, and
        //    `env!("CARGO_PKG_VERSION")` compiles cleanly via mirrored shadow tree and
        //    keeps SVH + `.rmeta` identical across concrete body edits while invalidating
        //    SVH when external files change.
        let rel_base = PathBuf::from(format!(
            "target/carnage_mirrored_turbine_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&rel_base);
        let crate_a_src = rel_base.join("crates/crate_a/src");
        let crate_b_src = rel_base.join("crates/crate_b/src");
        let out_dir = rel_base.join("out");
        fs::create_dir_all(&crate_a_src).unwrap();
        fs::create_dir_all(&crate_b_src).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        fs::write(
            crate_b_src.join("helper.rs"),
            "pub fn ext_magic() -> u64 { 42 }\n",
        )
        .unwrap();
        fs::write(rel_base.join("crates/crate_a/data.txt"), "v1-data").unwrap();
        fs::write(crate_a_src.join("frag.rs"), "pub const FRAG: u64 = 7;\n").unwrap();

        let lib_rs = crate_a_src.join("lib.rs");
        let write_lib = |body: &str| {
            fs::write(
                &lib_rs,
                format!(
                    r#"
#[path = "../../crate_b/src/helper.rs"]
pub mod helper;
include!("frag.rs");
pub const DATA: &str = include_str!("../data.txt");
pub fn ver() -> Option<&'static str> {{ option_env!("CARGO_PKG_VERSION") }}
pub fn compute(v: &[u64]) -> Vec<u64> {{
    {body}
}}
"#
                ),
            )
            .unwrap();
        };

        write_lib("v.iter().map(|x| x + helper::ext_magic() + FRAG).collect()");
        let svh1 = compute_tree_interface_svh_hex(&crate_a_src).unwrap();

        let rustc = resolve_rustc();
        let run_meta = |out_name: &str| {
            let out_rmeta = out_dir.join(out_name);
            let args = vec![
                rustc.clone(),
                "--crate-name".to_string(),
                "crate_a".to_string(),
                "--edition".to_string(),
                "2021".to_string(),
                "--crate-type".to_string(),
                "lib".to_string(),
                "--emit=metadata".to_string(),
                "-o".to_string(),
                out_rmeta.to_string_lossy().into_owned(),
                lib_rs.to_string_lossy().into_owned(),
            ];
            assert_eq!(run_header_wrapper_inner(&args, true), ExitCode::SUCCESS);
            blake3::hash(&fs::read(&out_rmeta).unwrap())
                .to_hex()
                .to_string()
        };
        let meta1 = run_meta("libcrate_a_v1.rmeta");

        // Edit body of `compute` keeping 1 closure -> SVH and `.rmeta` stay identical.
        write_lib("let d = DATA.len() as u64; v.iter().map(|x| x.wrapping_mul(3) + d).collect()");
        let svh2 = compute_tree_interface_svh_hex(&crate_a_src).unwrap();
        let meta2 = run_meta("libcrate_a_v2.rmeta");
        assert_eq!(svh1, svh2, "body edit must keep SVH identical");
        assert_eq!(meta1, meta2, "body edit must keep mirrored .rmeta identical");

        // Editing external `#[path]` target, `data.txt`, or `frag.rs` must change SVH.
        fs::write(
            crate_b_src.join("helper.rs"),
            "pub fn ext_magic() -> u64 { 99 }\n",
        )
        .unwrap();
        let svh3 = compute_tree_interface_svh_hex(&crate_a_src).unwrap();
        assert_ne!(svh1, svh3, "external #[path] edit must invalidate SVH");

        fs::write(rel_base.join("crates/crate_a/data.txt"), "v2-data").unwrap();
        let svh4 = compute_tree_interface_svh_hex(&crate_a_src).unwrap();
        assert_ne!(svh3, svh4, "external include_str! edit must invalidate SVH");

        fs::write(crate_a_src.join("frag.rs"), "pub const FRAG: u64 = 8;\n").unwrap();
        let svh5 = compute_tree_interface_svh_hex(&crate_a_src).unwrap();
        assert_ne!(svh4, svh5, "include! fragment edit must invalidate SVH");

        let _ = fs::remove_dir_all(&rel_base);
    }
}
