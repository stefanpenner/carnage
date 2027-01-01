mod fingerprint;

pub use fingerprint::{crate_interface_svh_hex, evaluate_gate, fingerprint_source};

use std::collections::{BTreeMap, BTreeSet};
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::visit::Visit;
use syn::{Attribute, Block, File, Item, ItemFn, ReturnType, Signature, Type, Visibility};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFingerprint {
    /// BLAKE3 hash of all crate/module interface surfaces (everything outside isolated private fn bodies).
    pub interface_hash: String,
    /// Map from qualified function name -> BLAKE3 hash of its body tokens.
    pub private_bodies: BTreeMap<String, String>,
    /// Map from qualified function name -> canonical signature string (for diagnostics / codegen).
    pub private_sigs: BTreeMap<String, String>,
    /// Map from qualified `#[test]` function name -> BLAKE3 hash of its body tokens.
    #[serde(default)]
    pub test_bodies: BTreeMap<String, String>,
    /// BLAKE3 hash of all external-file references (`use` items, `#[path]`/`#[cfg_attr]` attrs,
    /// and macro invocations in any position) so unchanged external refs skip workspace re-parses.
    #[serde(default)]
    pub external_refs_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateDecision {
    NoChange,
    BodyOnly {
        changed_fns: Vec<String>,
    },
    TestOnly {
        changed_tests: Vec<String>,
    },
    Fallback {
        reason: String,
    },
}

/// Checks whether a `syn::Type` contains any `impl Trait` (RPIT / APIT) anywhere.
struct ImplTraitFinder {
    found: bool,
}

impl<'ast> Visit<'ast> for ImplTraitFinder {
    fn visit_type_impl_trait(&mut self, _node: &'ast syn::TypeImplTrait) {
        self.found = true;
    }
}

fn has_impl_trait_in_sig(sig: &Signature) -> bool {
    let mut finder = ImplTraitFinder { found: false };
    finder.visit_signature(sig);
    finder.found
}

/// Checks whether a signature contains any `Type::Macro` (e.g. `fn f() -> my_rpit!()`)
/// which could expand to `impl Trait` or generic bounds.
struct MacroTypeFinder {
    found: bool,
}

impl<'ast> Visit<'ast> for MacroTypeFinder {
    fn visit_type_macro(&mut self, _node: &'ast syn::TypeMacro) {
        self.found = true;
    }
}

fn has_macro_type_in_sig(sig: &Signature) -> bool {
    let mut finder = MacroTypeFinder { found: false };
    finder.visit_signature(sig);
    finder.found
}

pub(crate) fn has_tait(items: &[Item]) -> bool {
    items.iter().any(|item| match item {
        Item::Type(t) => {
            let mut finder = ImplTraitFinder { found: false };
            finder.visit_type(&t.ty);
            finder.found
        }
        Item::Impl(ii) => ii.items.iter().any(|sub| match sub {
            syn::ImplItem::Type(t) => {
                let mut finder = ImplTraitFinder { found: false };
                finder.visit_type(&t.ty);
                finder.found
            }
            _ => false,
        }),
        Item::Mod(m) => m.content.as_ref().is_some_and(|(_, sub)| has_tait(sub)),
        _ => false,
    })
}

fn is_benign_nested_attr(attr: &Attribute) -> bool {
    let path = attr.path();
    path.is_ident("doc") || path.is_ident("allow") || path.is_ident("expect") || path.is_ident("warn")
}

fn strip_raw_ident_str(s: &str) -> &str {
    s.strip_prefix("r#").unwrap_or(s)
}

fn macro_tokens_contain_body_leak(
    stream: proc_macro2::TokenStream,
    strict_test: bool,
    allow_asset_macros: bool,
    shadowed_std: Option<&BTreeSet<String>>,
    shadowed_std_crates: Option<&BTreeSet<String>>,
) -> bool {
    if allow_asset_macros && shadowed_std.is_some_and(|s| s.contains("*")) {
        return true;
    }
    let tts: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    for (i, tt) in tts.iter().enumerate() {
        match tt {
            proc_macro2::TokenTree::Ident(id) => {
                let s = id.to_string();
                let name = strip_raw_ident_str(&s);
                if matches!(
                    name,
                    "impl" | "static" | "extern" | "pub" | "macro_rules" | "mod" | "trait" | "use"
                        | "no_mangle" | "export_name" | "link_section" | "global_allocator"
                ) {
                    return true;
                }
                if strict_test
                    && matches!(name, "fn" | "struct" | "enum" | "union" | "const" | "type")
                {
                    return true;
                }
                if matches!(tts.get(i + 1), Some(proc_macro2::TokenTree::Punct(q)) if q.as_char() == '!') {
                    let is_shadowed = shadowed_std
                        .is_some_and(|s| s.contains("*") || s.contains(name));
                    let allowed_pure = is_pure_std_body_macro_name(name) && !is_shadowed;
                    let allowed_asset = allow_asset_macros
                        && matches!(name, "include_bytes" | "include_str")
                        && !is_shadowed;
                    if !(allowed_pure || allowed_asset) {
                        return true;
                    }
                    if i >= 3
                        && matches!(tts.get(i - 1), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == ':')
                        && matches!(tts.get(i - 2), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == ':')
                        && let Some(proc_macro2::TokenTree::Ident(prev)) = tts.get(i - 3)
                    {
                        let p_raw = prev.to_string();
                        let p_name = strip_raw_ident_str(&p_raw);
                        if !matches!(p_name, "std" | "core" | "alloc")
                            || shadowed_std_crates.is_some_and(|c| c.contains(p_name))
                        {
                            return true;
                        }
                    }
                }
            }
            proc_macro2::TokenTree::Punct(p)
                if p.as_char() == '#'
                    && matches!(
                        tts.get(i + 1),
                        Some(proc_macro2::TokenTree::Group(g))
                            if g.delimiter() == proc_macro2::Delimiter::Bracket
                    ) =>
            {
                return true;
            }
            // Reject ANY metavariable `$` inside local macro bodies (prevents `$m $b ($x)` assembly),
            // and reject `$ident!` macro invocations inside macro arguments.
            proc_macro2::TokenTree::Punct(p)
                if p.as_char() == '$'
                    && (allow_asset_macros
                        || (matches!(tts.get(i + 1), Some(proc_macro2::TokenTree::Ident(_)))
                            && matches!(tts.get(i + 2), Some(proc_macro2::TokenTree::Punct(q)) if q.as_char() == '!'))) =>
            {
                return true;
            }
            proc_macro2::TokenTree::Group(g)
                if macro_tokens_contain_body_leak(
                    g.stream(),
                    strict_test,
                    allow_asset_macros,
                    shadowed_std,
                    shadowed_std_crates,
                ) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

pub(super) fn strip_raw_ident(ident: &syn::Ident) -> String {
    let s = ident.to_string();
    strip_raw_ident_str(&s).to_string()
}

/// Returns true if all attributes on an `impl` block are strictly benign lint/doc attrs
/// (rejecting `#[cfg]`, `#[cfg_attr]`, and proc macros).
pub(crate) fn has_only_benign_impl_attrs(attrs: &[Attribute]) -> bool {
    attrs.iter().all(|attr| {
        let path = attr.path();
        path.is_ident("allow")
            || path.is_ident("expect")
            || path.is_ident("warn")
            || path.is_ident("doc")
            || path.is_ident("deprecated")
    })
}

/// Canonicalizes a concrete inherent-impl `Self` type path (stripping whitespace, `r#`, and
/// lifetime-only generic args such as `Gauge<'a>` -> `Gauge` or `sub::Foo<'a>` -> `sub::Foo`).
/// Fails closed (`None`) on non-path types, `qself`, leading `::`, `crate`/`super`/`self` roots,
/// macros, or any type/const/assoc generic arguments.
pub(crate) fn canonical_concrete_impl_self_ty(ty: &Type) -> Option<String> {
    let Type::Path(tp) = ty else {
        return None;
    };
    if tp.qself.is_some() || tp.path.leading_colon.is_some() || tp.path.segments.is_empty() {
        return None;
    }
    let mut parts = Vec::with_capacity(tp.path.segments.len());
    for (idx, seg) in tp.path.segments.iter().enumerate() {
        let ident = strip_raw_ident(&seg.ident);
        if !ident.is_ascii() {
            return None;
        }
        if idx == 0 && matches!(ident.as_str(), "crate" | "super" | "self" | "Self") {
            return None;
        }
        match &seg.arguments {
            syn::PathArguments::None => {}
            syn::PathArguments::AngleBracketed(ab) => {
                if !ab
                    .args
                    .iter()
                    .all(|arg| matches!(arg, syn::GenericArgument::Lifetime(_)))
                {
                    return None;
                }
            }
            syn::PathArguments::Parenthesized(_) => return None,
        }
        parts.push(ident);
    }
    Some(parts.join("::"))
}

/// Returns the canonical `Self` type path if `item_impl` is an eligible concrete inherent `impl`
/// block (including lifetime-only `impl<'a> Type<'a>` with optional lifetime-only `where` clauses
/// and benign lint/doc attrs), or `None` if it must fail closed into the interface hash.
pub(crate) fn is_eligible_inherent_impl(item_impl: &syn::ItemImpl) -> Option<String> {
    if item_impl.trait_.is_some()
        || item_impl.defaultness.is_some()
        || item_impl.unsafety.is_some()
        || !has_only_benign_impl_attrs(&item_impl.attrs)
        || has_non_lifetime_generics(&item_impl.generics)
    {
        return None;
    }
    canonical_concrete_impl_self_ty(&item_impl.self_ty)
}

pub(crate) fn is_pure_std_body_macro_name(name: &str) -> bool {
    matches!(
        name,
        "assert" | "assert_eq" | "assert_ne" | "debug_assert" | "debug_assert_eq"
            | "debug_assert_ne" | "vec" | "format" | "format_args" | "print" | "println"
            | "eprint" | "eprintln" | "write" | "writeln" | "panic" | "todo" | "unimplemented"
            | "unreachable" | "matches" | "dbg" | "stringify" | "concat" | "cfg" | "env"
            | "option_env" | "file" | "line" | "column" | "module_path" | "compile_error"
    )
}

fn local_macro_body_is_leak_free(
    stream: proc_macro2::TokenStream,
    shadowed_std: &BTreeSet<String>,
    shadowed_std_crates: &BTreeSet<String>,
) -> bool {
    !macro_tokens_contain_body_leak(
        stream,
        false,
        true,
        Some(shadowed_std),
        Some(shadowed_std_crates),
    )
}

pub(super) struct FileMacroContext {
    shadowed_std: BTreeSet<String>,
    shadowed_std_crates: BTreeSet<String>,
    safe_local_macros: BTreeSet<String>,
    unsafe_local_macros: BTreeSet<String>,
}

struct FileMacroPass1<'a> {
    shadowed_std: &'a mut BTreeSet<String>,
    shadowed_std_crates: &'a mut BTreeSet<String>,
    imported_names: &'a mut BTreeSet<String>,
    in_nested_mod: bool,
    local_defs: Vec<(String, proc_macro2::TokenStream)>,
}

impl<'ast> Visit<'ast> for FileMacroPass1<'_> {
    fn visit_item_use(&mut self, u: &'ast syn::ItemUse) {
        let mut prefix = Vec::new();
        collect_shadowed_std_macros_in_use(
            &u.tree,
            &mut prefix,
            self.shadowed_std,
            self.shadowed_std_crates,
            self.imported_names,
        );
    }

    fn visit_item_extern_crate(&mut self, e: &'ast syn::ItemExternCrate) {
        let name = e
            .rename
            .as_ref()
            .map(|(_, id)| strip_raw_ident(id))
            .unwrap_or_else(|| strip_raw_ident(&e.ident));
        if matches!(name.as_str(), "std" | "core" | "alloc") {
            self.shadowed_std_crates.insert(name);
        }
    }

    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        let name = strip_raw_ident(&m.ident);
        if matches!(name.as_str(), "std" | "core" | "alloc") {
            self.shadowed_std_crates.insert(name);
        }
        let prev = self.in_nested_mod;
        self.in_nested_mod = true;
        syn::visit::visit_item_mod(self, m);
        self.in_nested_mod = prev;
    }

    fn visit_item_macro(&mut self, m: &'ast syn::ItemMacro) {
        if let Some(id) = &m.ident {
            let name = strip_raw_ident(id);
            if is_pure_std_body_macro_name(&name)
                || matches!(name.as_str(), "include_bytes" | "include_str")
            {
                self.shadowed_std.insert(name.clone());
            }
            if self.in_nested_mod {
                self.imported_names.insert(name);
            } else {
                self.local_defs.push((name, m.mac.tokens.clone()));
            }
        }
    }
}

pub(super) fn collect_file_macro_context(file: &File) -> FileMacroContext {
    let mut shadowed_std = BTreeSet::new();
    let mut shadowed_std_crates = BTreeSet::new();
    let mut imported_names = BTreeSet::new();
    let mut pass1 = FileMacroPass1 {
        shadowed_std: &mut shadowed_std,
        shadowed_std_crates: &mut shadowed_std_crates,
        imported_names: &mut imported_names,
        in_nested_mod: false,
        local_defs: Vec::new(),
    };
    pass1.visit_file(file);
    let local_defs = pass1.local_defs;

    let mut safe_local_macros = BTreeSet::new();
    let mut unsafe_local_macros = imported_names;
    for (name, tokens) in local_defs {
        if is_pure_std_body_macro_name(&name)
            || matches!(name.as_str(), "include_bytes" | "include_str")
            || unsafe_local_macros.contains(&name)
        {
            unsafe_local_macros.insert(name);
        } else if local_macro_body_is_leak_free(tokens, &shadowed_std, &shadowed_std_crates) {
            safe_local_macros.insert(name);
        } else {
            unsafe_local_macros.insert(name);
        }
    }
    for bad in &unsafe_local_macros {
        safe_local_macros.remove(bad);
    }
    FileMacroContext {
        shadowed_std,
        shadowed_std_crates,
        safe_local_macros,
        unsafe_local_macros,
    }
}

fn is_allowed_body_macro_path(
    path: &syn::Path,
    macro_ctx: Option<&FileMacroContext>,
    allow_safe_local: bool,
) -> bool {
    let segs: Vec<String> = path
        .segments
        .iter()
        .map(|s| strip_raw_ident(&s.ident))
        .collect();
    let Some(last) = segs.last() else {
        return false;
    };
    if is_pure_std_body_macro_name(last) {
        if segs.len() == 1 && path.leading_colon.is_none() {
            return !macro_ctx
                .is_some_and(|c| c.shadowed_std.contains("*") || c.shadowed_std.contains(last));
        }
        if segs.len() >= 2 && matches!(segs[0].as_str(), "std" | "core" | "alloc") {
            return !macro_ctx.is_some_and(|c| c.shadowed_std_crates.contains(&segs[0]));
        }
        return false;
    }
    allow_safe_local
        && segs.len() == 1
        && path.leading_colon.is_none()
        && macro_ctx.is_some_and(|c| {
            c.safe_local_macros.contains(last) && !c.unsafe_local_macros.contains(last)
        })
}

fn collect_shadowed_std_macros_in_use(
    tree: &syn::UseTree,
    prefix: &mut Vec<String>,
    out: &mut BTreeSet<String>,
    shadowed_crates: &mut BTreeSet<String>,
    imported_names: &mut BTreeSet<String>,
) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(strip_raw_ident(&p.ident));
            collect_shadowed_std_macros_in_use(&p.tree, prefix, out, shadowed_crates, imported_names);
            prefix.pop();
        }
        syn::UseTree::Name(n) => {
            let from_std = prefix
                .first()
                .is_some_and(|s| matches!(s.as_str(), "std" | "core" | "alloc"));
            let name = strip_raw_ident(&n.ident);
            if matches!(name.as_str(), "std" | "core" | "alloc") {
                shadowed_crates.insert(name.clone());
            }
            if !from_std {
                imported_names.insert(name.clone());
                if is_pure_std_body_macro_name(&name)
                    || matches!(name.as_str(), "include_bytes" | "include_str")
                {
                    out.insert(name);
                }
            }
        }
        syn::UseTree::Rename(r) => {
            let name = strip_raw_ident(&r.rename);
            if matches!(name.as_str(), "std" | "core" | "alloc") {
                shadowed_crates.insert(name.clone());
            }
            imported_names.insert(name.clone());
            if is_pure_std_body_macro_name(&name)
                || matches!(name.as_str(), "include_bytes" | "include_str")
            {
                out.insert(name);
            }
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_shadowed_std_macros_in_use(item, prefix, out, shadowed_crates, imported_names);
            }
        }
        syn::UseTree::Glob(_) => {
            let trusted = prefix.first().is_some_and(|s| {
                matches!(s.as_str(), "std" | "core" | "alloc" | "crate" | "self" | "super")
            });
            if !trusted {
                out.insert("*".to_string());
            }
        }
    }
}

/// Checks whether a function body contains nested items that could leak to metadata/exports
/// (e.g., `pub` items, `macro_rules!`, `#[no_mangle]`, `#[export_name]`).
struct BodyLeakFinder<'a> {
    reason: Option<&'static str>,
    macro_ctx: Option<&'a FileMacroContext>,
}

impl<'ast> Visit<'ast> for BodyLeakFinder<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if self.reason.is_some() {
            return;
        }
        match item {
            Item::Macro(_) => {
                self.reason = Some("nested macro inside body");
                return;
            }
            Item::Static(_) => {
                self.reason = Some("nested static inside body");
                return;
            }
            Item::Const(c) => {
                if !matches!(c.vis, Visibility::Inherited) {
                    self.reason = Some("nested pub const inside body");
                    return;
                }
                if !c
                    .attrs
                    .iter()
                    .all(|a| is_benign_nested_attr(a) || a.path().is_ident("cfg"))
                {
                    self.reason = Some("nested attributed const inside body");
                    return;
                }
            }
            Item::ForeignMod(_) => {
                self.reason = Some("nested extern block inside body");
                return;
            }
            Item::Type(_) => {
                self.reason = Some("nested type alias inside body");
                return;
            }
            Item::Fn(f) => {
                if !matches!(f.vis, Visibility::Inherited) {
                    self.reason = Some("nested pub fn inside body");
                    return;
                }
                if has_export_or_inline_attr(&f.attrs) {
                    self.reason = Some("nested export/inline attr inside body");
                    return;
                }
            }
            Item::Struct(syn::ItemStruct { vis, attrs, .. })
            | Item::Enum(syn::ItemEnum { vis, attrs, .. })
            | Item::Trait(syn::ItemTrait { vis, attrs, .. })
            | Item::TraitAlias(syn::ItemTraitAlias { vis, attrs, .. })
            | Item::Union(syn::ItemUnion { vis, attrs, .. }) => {
                if !matches!(vis, Visibility::Inherited) {
                    self.reason = Some("nested pub type/trait inside body");
                    return;
                }
                if !attrs.iter().all(is_benign_nested_attr) {
                    self.reason = Some("nested attributed type/trait inside body");
                    return;
                }
            }
            Item::Mod(m) => {
                if m.content.is_none() {
                    self.reason = Some("out-of-line mod inside body");
                    return;
                }
                if !matches!(m.vis, Visibility::Inherited) {
                    self.reason = Some("nested pub mod inside body");
                    return;
                }
                if !m.attrs.iter().all(is_benign_nested_attr) {
                    self.reason = Some("nested attributed mod inside body");
                    return;
                }
            }
            Item::Impl(_) => {
                // Local impls of foreign traits can affect coherence!
                self.reason = Some("nested impl inside body");
                return;
            }
            _ => {}
        }
        syn::visit::visit_item(self, item);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if self.reason.is_some() {
            return;
        }
        // Fail closed on any non-std / shadowed / source-location / asset-including macro inside
        // a body (prevents hidden `impl`, `#[no_mangle]`, `column!()`, `line!()`, `include*!()`).
        if !is_allowed_body_macro_path(&mac.path, self.macro_ctx, true) {
            self.reason = Some("non-std, shadowed, or leaky macro inside body");
            return;
        }
        if macro_tokens_contain_body_leak(
            mac.tokens.clone(),
            false,
            false,
            self.macro_ctx.map(|c| &c.shadowed_std),
            self.macro_ctx.map(|c| &c.shadowed_std_crates),
        ) {
            self.reason = Some("nested item/export/attr/macro inside macro tokens in body");
            return;
        }
        syn::visit::visit_macro(self, mac);
    }
}

fn has_export_or_inline_attr(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        let path = attr.path();
        if path.is_ident("doc")
            || path.is_ident("allow")
            || path.is_ident("expect")
            || path.is_ident("warn")
            || path.is_ident("cfg")
            || path.is_ident("must_use")
            || path.is_ident("cold")
            || path.is_ident("deprecated")
        {
            continue;
        }
        if path.is_ident("inline") {
            // Only `#[inline(never)]` is safe for body isolation; `#[inline]` or `#[inline(always)]` leaks!
            let tokens = attr.meta.to_token_stream().to_string();
            let compact: String = tokens.chars().filter(|c| !c.is_whitespace()).collect();
            if compact == "inline(never)" {
                continue;
            }
            return true;
        }
        // Any other attribute (`#[no_mangle]`, `#[export_name]`, `#[cfg_attr]`, `#[track_caller]`,
        // `#[link_section]`, `#[target_feature]`, `#[test]`, proc macros) -> fail closed.
        return true;
    }
    false
}

fn has_non_lifetime_generics(generics: &syn::Generics) -> bool {
    if generics
        .params
        .iter()
        .any(|p| !matches!(p, syn::GenericParam::Lifetime(_)))
    {
        return true;
    }
    if let Some(wc) = &generics.where_clause
        && wc
            .predicates
            .iter()
            .any(|p| !matches!(p, syn::WherePredicate::Lifetime(_)))
    {
        return true;
    }
    false
}

/// Returns `Ok(())` if a function/method signature + attrs + body is strictly eligible
/// for body-only isolation, or `Err(reason)` if edits must invalidate the interface hash.
pub fn check_sig_and_body_eligibility(
    vis: &Visibility,
    attrs: &[Attribute],
    sig: &Signature,
    block: &Block,
) -> Result<(), &'static str> {
    check_sig_and_body_eligibility_with_macros(vis, attrs, sig, block, None)
}

pub(super) fn check_sig_and_body_eligibility_with_macros(
    _vis: &Visibility,
    attrs: &[Attribute],
    sig: &Signature,
    block: &Block,
    macro_ctx: Option<&FileMacroContext>,
) -> Result<(), &'static str> {
    if !sig.ident.to_string().is_ascii() {
        return Err("non-ASCII identifier");
    }
    if sig.constness.is_some() {
        return Err("const fn");
    }
    if sig.asyncness.is_some() {
        return Err("async fn");
    }
    if has_non_lifetime_generics(&sig.generics) {
        return Err("generic fn");
    }
    if has_impl_trait_in_sig(sig) {
        return Err("impl Trait / RPIT in signature");
    }
    if has_macro_type_in_sig(sig) {
        return Err("macro type in signature");
    }
    if let ReturnType::Type(_, ty) = &sig.output
        && matches!(ty.as_ref(), Type::Infer(_)) {
            return Err("inferred return type");
        }
    if has_export_or_inline_attr(attrs) {
        return Err("disallowed attribute on fn");
    }
    let mut leak = BodyLeakFinder {
        reason: None,
        macro_ctx,
    };
    leak.visit_block(block);
    if let Some(r) = leak.reason {
        return Err(r);
    }
    Ok(())
}

/// Strict body leak finder for isolated `#[test]` functions: rejects ANY nested item
/// (macros, impls, statics, pub items, helpers, uses, etc.) and non-std/location/asset macros.
struct TestBodyLeakFinder<'a> {
    reason: Option<&'static str>,
    macro_ctx: Option<&'a FileMacroContext>,
}

impl<'ast> Visit<'ast> for TestBodyLeakFinder<'_> {
    fn visit_item(&mut self, _item: &'ast Item) {
        if self.reason.is_none() {
            self.reason = Some("nested item inside test body");
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if self.reason.is_some() {
            return;
        }
        if !is_allowed_body_macro_path(&mac.path, self.macro_ctx, false) {
            self.reason = Some("non-std, shadowed, or leaky macro inside test body");
            return;
        }
        if macro_tokens_contain_body_leak(
            mac.tokens.clone(),
            true,
            false,
            self.macro_ctx.map(|c| &c.shadowed_std),
            self.macro_ctx.map(|c| &c.shadowed_std_crates),
        ) {
            self.reason = Some("nested item/attr/macro inside macro tokens in test body");
            return;
        }
        syn::visit::visit_macro(self, mac);
    }
}

fn is_cfg_test_attr(attr: &Attribute) -> bool {
    if !attr.path().is_ident("cfg") {
        return false;
    }
    let tokens = attr.meta.to_token_stream().to_string();
    let compact: String = tokens.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "cfg(test)"
}

pub(super) fn is_cfg_test_mod(item_mod: &syn::ItemMod) -> bool {
    if item_mod.content.is_none()
        || item_mod.unsafety.is_some()
        || !item_mod.ident.to_string().is_ascii()
        || !matches!(item_mod.vis, Visibility::Inherited)
    {
        return false;
    }
    let mut saw_cfg_test = false;
    for attr in &item_mod.attrs {
        if is_cfg_test_attr(attr) {
            saw_cfg_test = true;
        } else if attr.path().is_ident("doc") || attr.path().is_ident("allow") {
            continue;
        } else {
            return false;
        }
    }
    saw_cfg_test
}

/// Returns `Ok(())` if a `#[test]` function is strictly eligible for test-only body isolation.
/// Rejects `#[should_panic]`, `#[ignore]`, `async`, `const`, `unsafe`, non-Rust ABI,
/// generics, arguments, RPIT/inferred return, or any nested items/asset macros in the body.
pub fn check_test_isolation_eligibility(item_fn: &ItemFn) -> Result<(), &'static str> {
    check_test_isolation_eligibility_with_macros(item_fn, None)
}

pub(super) fn check_test_isolation_eligibility_with_macros(
    item_fn: &ItemFn,
    macro_ctx: Option<&FileMacroContext>,
) -> Result<(), &'static str> {
    if !item_fn.sig.ident.to_string().is_ascii() {
        return Err("non-ASCII test identifier");
    }
    if !matches!(item_fn.vis, Visibility::Inherited) {
        return Err("non-private #[test] fn may be called by other tests");
    }
    let mut saw_plain_test = false;
    for attr in &item_fn.attrs {
        if attr.path().is_ident("test") && matches!(attr.meta, syn::Meta::Path(_)) {
            saw_plain_test = true;
        } else if attr.path().is_ident("doc") || attr.path().is_ident("allow") {
            continue;
        } else {
            return Err("disallowed attribute on test fn");
        }
    }
    if !saw_plain_test {
        return Err("not a plain #[test] fn");
    }
    let sig = &item_fn.sig;
    if sig.constness.is_some() {
        return Err("const test fn");
    }
    if sig.asyncness.is_some() {
        return Err("async test fn");
    }
    if sig.unsafety.is_some() {
        return Err("unsafe test fn");
    }
    if sig.abi.is_some() {
        return Err("non-Rust ABI test fn");
    }
    if !sig.generics.params.is_empty() || sig.generics.where_clause.is_some() {
        return Err("generic test fn");
    }
    if !sig.inputs.is_empty() {
        return Err("test fn with parameters");
    }
    if has_impl_trait_in_sig(sig) {
        return Err("impl Trait in test fn signature");
    }
    if has_macro_type_in_sig(sig) {
        return Err("macro type in test fn signature");
    }
    if let ReturnType::Type(_, ty) = &sig.output
        && matches!(ty.as_ref(), Type::Infer(_))
    {
        return Err("inferred return type on test fn");
    }
    let mut leak = TestBodyLeakFinder {
        reason: None,
        macro_ctx,
    };
    leak.visit_block(&item_fn.block);
    if let Some(r) = leak.reason {
        return Err(r);
    }
    Ok(())
}

pub fn check_fn_isolation_eligibility(item_fn: &ItemFn) -> Result<(), &'static str> {
    check_sig_and_body_eligibility(&item_fn.vis, &item_fn.attrs, &item_fn.sig, &item_fn.block)
}

fn hash_bytes(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

pub(super) fn hash_block(block: &Block) -> String {
    let s = block.to_token_stream().to_string();
    hash_bytes(s.as_bytes())
}

struct ExternalRefHasher {
    hasher: blake3::Hasher,
}

impl<'ast> Visit<'ast> for ExternalRefHasher {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        self.hasher.update(b"USE:");
        self.hasher
            .update(node.to_token_stream().to_string().as_bytes());
        self.hasher.update(b"\n");
        syn::visit::visit_item_use(self, node);
    }

    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if attr.path().is_ident("path") || attr.path().is_ident("cfg_attr") {
            self.hasher.update(b"ATTR:");
            self.hasher
                .update(attr.to_token_stream().to_string().as_bytes());
            self.hasher.update(b"\n");
        }
        syn::visit::visit_attribute(self, attr);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.hasher.update(b"MAC:");
        self.hasher
            .update(mac.to_token_stream().to_string().as_bytes());
        self.hasher.update(b"\n");
        syn::visit::visit_macro(self, mac);
    }
}

fn token_stream_has_loc_macro(stream: proc_macro2::TokenStream) -> bool {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Ident(id) => {
                let s = id.to_string();
                let name = strip_raw_ident_str(&s);
                // Catch `line!`/`column!`/`stringify!` (direct or indirect) and `Location::caller`.
                if matches!(name, "line" | "column" | "stringify" | "Location") {
                    return true;
                }
            }
            proc_macro2::TokenTree::Group(g) if token_stream_has_loc_macro(g.stream()) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

struct SourceLocationMacroFinder {
    found: bool,
}

fn use_tree_mentions_loc_macro(tree: &syn::UseTree) -> bool {
    match tree {
        syn::UseTree::Path(p) => {
            matches!(strip_raw_ident(&p.ident).as_str(), "line" | "column" | "stringify" | "Location")
                || use_tree_mentions_loc_macro(&p.tree)
        }
        syn::UseTree::Name(n) => {
            matches!(strip_raw_ident(&n.ident).as_str(), "line" | "column" | "stringify" | "Location")
        }
        syn::UseTree::Rename(r) => {
            matches!(strip_raw_ident(&r.ident).as_str(), "line" | "column" | "stringify" | "Location")
        }
        syn::UseTree::Group(g) => g.items.iter().any(use_tree_mentions_loc_macro),
        syn::UseTree::Glob(_) => false,
    }
}

impl<'ast> Visit<'ast> for SourceLocationMacroFinder {
    fn visit_item_use(&mut self, u: &'ast syn::ItemUse) {
        if !self.found && use_tree_mentions_loc_macro(&u.tree) {
            self.found = true;
        }
    }

    fn visit_path(&mut self, p: &'ast syn::Path) {
        if self.found {
            return;
        }
        if p.segments.iter().any(|s| {
            let raw = s.ident.to_string();
            matches!(strip_raw_ident_str(&raw), "Location" | "track_caller")
        }) {
            self.found = true;
            return;
        }
        syn::visit::visit_path(self, p);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if self.found {
            return;
        }
        if let Some(seg) = mac.path.segments.last() {
            let s = seg.ident.to_string();
            if matches!(strip_raw_ident_str(&s), "line" | "column" | "stringify") {
                self.found = true;
                return;
            }
        }
        if token_stream_has_loc_macro(mac.tokens.clone()) {
            self.found = true;
            return;
        }
        syn::visit::visit_macro(self, mac);
    }
}

pub(crate) fn has_source_location_macro(file: &File) -> bool {
    let mut finder = SourceLocationMacroFinder { found: false };
    finder.visit_file(file);
    finder.found
}


