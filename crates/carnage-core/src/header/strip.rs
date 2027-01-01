use std::collections::BTreeSet;

use quote::ToTokens;
use syn::visit::Visit;
use syn::{ImplItem, Item};

use crate::gate::{check_fn_isolation_eligibility, check_sig_and_body_eligibility};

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

pub(super) fn strip_concrete_bodies_with_mode(src: &str, turbine_svh: bool) -> Option<String> {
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

pub(super) fn is_cfg_test_item(item: &Item) -> bool {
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

