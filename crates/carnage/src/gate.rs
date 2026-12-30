pub(crate) mod span {
    include!("gate/span.rs");
}

use std::collections::BTreeMap;
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::visit::Visit;
use syn::{Attribute, Block, File, Item, ItemFn, ReturnType, Signature, Type, Visibility};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFingerprint {
    /// BLAKE3 hash of raw source bytes. Byte-identical files short-circuit to `NoChange`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_hash: String,
    /// BLAKE3 hash of all crate/module interface surfaces (everything outside isolated private fn bodies).
    pub interface_hash: String,
    /// Map from qualified function name -> BLAKE3 hash of its body tokens (+ Rule B spans).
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
    /// Rule A: non-zero span digest when non-isolated items contain calls, operator/control-flow
    /// desugars, macros, or non-inert attrs. Checked unconditionally whenever `source_hash` changes.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub interface_call_span_hash: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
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

fn has_tait(items: &[Item]) -> bool {
    items.iter().any(|item| match item {
        Item::Type(t) => {
            let mut finder = ImplTraitFinder { found: false };
            finder.visit_type(&t.ty);
            finder.found
        }
        Item::Mod(m) => m.content.as_ref().is_some_and(|(_, sub)| has_tait(sub)),
        _ => false,
    })
}

/// Checks whether a function body contains nested items that could leak to metadata/exports
/// (e.g., `pub` items, `macro_rules!`, `#[no_mangle]`, `#[export_name]`).
struct BodyLeakFinder {
    reason: Option<&'static str>,
}

impl<'ast> Visit<'ast> for BodyLeakFinder {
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
            Item::Const(c) if !matches!(c.vis, Visibility::Inherited) => {
                self.reason = Some("nested pub const inside body");
                return;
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
            Item::Struct(s) if !matches!(s.vis, Visibility::Inherited) => {
                self.reason = Some("nested pub struct inside body");
                return;
            }
            Item::Enum(e) if !matches!(e.vis, Visibility::Inherited) => {
                self.reason = Some("nested pub enum inside body");
                return;
            }
            Item::Trait(t) if !matches!(t.vis, Visibility::Inherited) => {
                self.reason = Some("nested pub trait inside body");
                return;
            }
            Item::Union(u) if !matches!(u.vis, Visibility::Inherited) => {
                self.reason = Some("nested pub union inside body");
                return;
            }
            Item::Mod(m) if m.content.is_none() => {
                self.reason = Some("out-of-line mod inside body");
                return;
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
        // Fail closed on body macros that can pull external assets (`include_str!`) or expand items.
        let ident = mac.path.segments.last().map(|s| s.ident.to_string());
        if matches!(
            ident.as_deref(),
            Some("include" | "include_str" | "include_bytes" | "macro_rules")
        ) {
            self.reason = Some("asset or item-generating macro inside body");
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
    _vis: &Visibility,
    attrs: &[Attribute],
    sig: &Signature,
    block: &Block,
) -> Result<(), &'static str> {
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
    let mut leak = BodyLeakFinder { reason: None };
    leak.visit_block(block);
    if let Some(r) = leak.reason {
        return Err(r);
    }
    Ok(())
}

/// Strict body leak finder for isolated `#[test]` functions: rejects ANY nested item
/// (macros, impls, statics, pub items, helpers, uses, etc.) and asset-including macros.
struct TestBodyLeakFinder {
    reason: Option<&'static str>,
}

impl<'ast> Visit<'ast> for TestBodyLeakFinder {
    fn visit_item(&mut self, _item: &'ast Item) {
        if self.reason.is_none() {
            self.reason = Some("nested item inside test body");
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if self.reason.is_some() {
            return;
        }
        let ident = mac.path.segments.last().map(|s| s.ident.to_string());
        if matches!(
            ident.as_deref(),
            Some("include" | "include_str" | "include_bytes" | "macro_rules")
        ) {
            self.reason = Some("asset or item-generating macro inside test body");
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

fn is_cfg_test_mod(item_mod: &syn::ItemMod) -> bool {
    if item_mod.content.is_none() || !matches!(item_mod.vis, Visibility::Inherited) {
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
    if let ReturnType::Type(_, ty) = &sig.output
        && matches!(ty.as_ref(), Type::Infer(_))
    {
        return Err("inferred return type on test fn");
    }
    let mut leak = TestBodyLeakFinder { reason: None };
    leak.visit_block(&item_fn.block);
    if let Some(r) = leak.reason {
        return Err(r);
    }
    Ok(())
}

pub fn check_fn_isolation_eligibility(item_fn: &ItemFn) -> Result<(), &'static str> {
    check_sig_and_body_eligibility(&item_fn.vis, &item_fn.attrs, &item_fn.sig, &item_fn.block)
}

fn hash_block(block: &Block) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(block.to_token_stream().to_string().as_bytes());
    span::hash_block_spans(block, &mut hasher);
    hasher.finalize().to_hex().to_string()
}

struct HashCtx {
    iface_hasher: blake3::Hasher,
    call_hasher: blake3::Hasher,
    has_non_iso_calls: bool,
    private_bodies: BTreeMap<String, String>,
    private_sigs: BTreeMap<String, String>,
    test_bodies: BTreeMap<String, String>,
}

impl HashCtx {
    fn new() -> Self {
        Self {
            iface_hasher: blake3::Hasher::new(),
            call_hasher: blake3::Hasher::new(),
            has_non_iso_calls: false,
            private_bodies: BTreeMap::new(),
            private_sigs: BTreeMap::new(),
            test_bodies: BTreeMap::new(),
        }
    }

    fn record_non_isolated_item(&mut self, tag: &[u8], item: &Item) {
        self.iface_hasher.update(tag);
        self.iface_hasher
            .update(item.to_token_stream().to_string().as_bytes());
        span::hash_span_sensitive_item(item, &mut self.iface_hasher);
        self.iface_hasher.update(b"\n");
        span::hash_non_isolated_span_risk_item(
            item,
            &mut self.call_hasher,
            &mut self.has_non_iso_calls,
        );
    }

    fn record_isolated_test(&mut self, qual_name: String, item_fn: &ItemFn) {
        self.iface_hasher.update(b"ISOLATED_TEST:");
        for attr in &item_fn.attrs {
            self.iface_hasher
                .update(attr.to_token_stream().to_string().as_bytes());
            span::hash_span_sensitive_attr(attr, &mut self.iface_hasher);
        }
        self.iface_hasher
            .update(item_fn.vis.to_token_stream().to_string().as_bytes());
        self.iface_hasher.update(b" ");
        self.iface_hasher
            .update(item_fn.sig.to_token_stream().to_string().as_bytes());
        span::hash_span_sensitive_sig(&item_fn.sig, &mut self.iface_hasher);
        self.iface_hasher.update(b"\n");

        self.test_bodies.insert(qual_name, hash_block(&item_fn.block));
    }

    fn record_isolated_fn(
        &mut self,
        tag: &[u8],
        qual_name: String,
        attrs: &[Attribute],
        vis: &Visibility,
        sig: &Signature,
        block: &Block,
    ) {
        self.iface_hasher.update(tag);
        for attr in attrs {
            self.iface_hasher
                .update(attr.to_token_stream().to_string().as_bytes());
            span::hash_span_sensitive_attr(attr, &mut self.iface_hasher);
        }
        self.iface_hasher
            .update(vis.to_token_stream().to_string().as_bytes());
        self.iface_hasher.update(b" ");
        let sig_str = sig.to_token_stream().to_string();
        self.iface_hasher.update(sig_str.as_bytes());
        span::hash_span_sensitive_sig(sig, &mut self.iface_hasher);
        self.iface_hasher.update(b"\n");

        self.private_bodies.insert(qual_name.clone(), hash_block(block));
        self.private_sigs.insert(qual_name, sig_str);
    }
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

/// Computes a deterministic `FileFingerprint` for Rust source code.
/// Fails closed (returns `Err`) if the file does not parse as valid Rust.
pub fn fingerprint_source(source: &str) -> Result<FileFingerprint, String> {
    let source_hash = blake3::hash(source.as_bytes()).to_hex().to_string();
    let file: File = syn::parse_file(source).map_err(|e| format!("parse error: {e}"))?;

    let mut ctx = HashCtx::new();

    // Hash crate-level inner attributes (#![...]). If any crate attr is non-inert
    // (e.g. inner proc-macro or Meta::NameValue with `!`), hash full file spans.
    for attr in &file.attrs {
        ctx.iface_hasher.update(b"CRATE_ATTR:");
        ctx.iface_hasher
            .update(attr.to_token_stream().to_string().as_bytes());
        span::hash_span_sensitive_attr(attr, &mut ctx.iface_hasher);
        ctx.iface_hasher.update(b"\n");
    }
    if span::has_non_inert_attr(&file.attrs) {
        ctx.iface_hasher.update(b"CRATE_FILE_SPAN:");
        span::hash_token_stream_spans(file.to_token_stream(), &mut ctx.iface_hasher);
        ctx.iface_hasher.update(b"\n");
    }

    hash_items(&file.items, "", false, &mut ctx);

    let mut ext_hasher = ExternalRefHasher {
        hasher: blake3::Hasher::new(),
    };
    ext_hasher.visit_file(&file);

    let interface_call_span_hash = if ctx.has_non_iso_calls {
        span::digest_u64(&ctx.call_hasher)
    } else {
        0
    };

    Ok(FileFingerprint {
        source_hash,
        interface_hash: ctx.iface_hasher.finalize().to_hex().to_string(),
        private_bodies: ctx.private_bodies,
        private_sigs: ctx.private_sigs,
        test_bodies: ctx.test_bodies,
        external_refs_hash: ext_hasher.hasher.finalize().to_hex().to_string(),
        interface_call_span_hash,
    })
}

fn qual_name_in(mod_prefix: &str, ident: &syn::Ident) -> String {
    if mod_prefix.is_empty() {
        ident.to_string()
    } else {
        format!("{mod_prefix}::{ident}")
    }
}

fn hash_items(items: &[Item], mod_prefix: &str, in_cfg_test: bool, ctx: &mut HashCtx) {
    // Fail closed on modules declaring TAIT (`type X = impl Trait`), since any sibling body
    // may define the hidden opaque type.
    if has_tait(items) {
        for item in items {
            ctx.record_non_isolated_item(b"TAIT_MOD_ITEM:", item);
        }
        return;
    }
    for item in items {
        if in_cfg_test {
            match item {
                Item::Fn(item_fn) if check_test_isolation_eligibility(item_fn).is_ok() => {
                    let qual = qual_name_in(mod_prefix, &item_fn.sig.ident);
                    ctx.record_isolated_test(qual, item_fn);
                }
                Item::Mod(item_mod)
                    if (matches!(item_mod.vis, Visibility::Inherited)
                        && item_mod.attrs.is_empty()
                        && item_mod.content.is_some())
                        || is_cfg_test_mod(item_mod) =>
                {
                    ctx.iface_hasher.update(b"TEST_MOD:");
                    for attr in &item_mod.attrs {
                        ctx.iface_hasher
                            .update(attr.to_token_stream().to_string().as_bytes());
                        span::hash_span_sensitive_attr(attr, &mut ctx.iface_hasher);
                    }
                    ctx.iface_hasher
                        .update(item_mod.ident.to_string().as_bytes());
                    ctx.iface_hasher.update(b"{\n");
                    let next_prefix = qual_name_in(mod_prefix, &item_mod.ident);
                    if let Some((_, sub_items)) = &item_mod.content {
                        hash_items(sub_items, &next_prefix, true, ctx);
                    }
                    ctx.iface_hasher.update(b"}\n");
                }
                other => ctx.record_non_isolated_item(b"TEST_MOD_ITEM:", other),
            }
            continue;
        }

        match item {
            Item::Fn(item_fn) if check_test_isolation_eligibility(item_fn).is_ok() => {
                let qual = qual_name_in(mod_prefix, &item_fn.sig.ident);
                ctx.record_isolated_test(qual, item_fn);
            }
            Item::Fn(item_fn) if check_fn_isolation_eligibility(item_fn).is_ok() => {
                let qual = qual_name_in(mod_prefix, &item_fn.sig.ident);
                ctx.record_isolated_fn(
                    b"ISOLATED_FN:",
                    qual,
                    &item_fn.attrs,
                    &item_fn.vis,
                    &item_fn.sig,
                    &item_fn.block,
                );
            }
            Item::Mod(item_mod) => {
                let is_plain_private_inline = matches!(item_mod.vis, Visibility::Inherited)
                    && item_mod.attrs.is_empty()
                    && item_mod.content.is_some();
                if is_cfg_test_mod(item_mod) {
                    ctx.iface_hasher.update(b"CFG_TEST_MOD:");
                    for attr in &item_mod.attrs {
                        ctx.iface_hasher
                            .update(attr.to_token_stream().to_string().as_bytes());
                        span::hash_span_sensitive_attr(attr, &mut ctx.iface_hasher);
                    }
                    ctx.iface_hasher
                        .update(item_mod.ident.to_string().as_bytes());
                    ctx.iface_hasher.update(b"{\n");
                    let next_prefix = qual_name_in(mod_prefix, &item_mod.ident);
                    if let Some((_, sub_items)) = &item_mod.content {
                        hash_items(sub_items, &next_prefix, true, ctx);
                    }
                    ctx.iface_hasher.update(b"}\n");
                } else if is_plain_private_inline {
                    ctx.iface_hasher.update(b"INLINE_MOD:");
                    ctx.iface_hasher
                        .update(item_mod.ident.to_string().as_bytes());
                    ctx.iface_hasher.update(b"{\n");
                    let next_prefix = qual_name_in(mod_prefix, &item_mod.ident);
                    if let Some((_, sub_items)) = &item_mod.content {
                        hash_items(sub_items, &next_prefix, false, ctx);
                    }
                    ctx.iface_hasher.update(b"}\n");
                } else {
                    ctx.record_non_isolated_item(b"OPAQUE_MOD:", item);
                }
            }
            Item::Impl(item_impl)
                if item_impl.trait_.is_none()
                    && item_impl.attrs.is_empty()
                    && item_impl.generics.params.is_empty()
                    && item_impl.generics.where_clause.is_none() =>
            {
                let self_ty_str = item_impl.self_ty.to_token_stream().to_string();
                ctx.iface_hasher.update(b"INHERENT_IMPL:");
                ctx.iface_hasher.update(self_ty_str.as_bytes());
                span::hash_span_sensitive_type(&item_impl.self_ty, &mut ctx.iface_hasher);
                ctx.iface_hasher.update(b"{\n");
                for ii in &item_impl.items {
                    match ii {
                        syn::ImplItem::Fn(m)
                            if check_sig_and_body_eligibility(
                                &m.vis, &m.attrs, &m.sig, &m.block,
                            )
                            .is_ok() =>
                        {
                            let qual = if mod_prefix.is_empty() {
                                format!("{self_ty_str}::{}", m.sig.ident)
                            } else {
                                format!("{mod_prefix}::{self_ty_str}::{}", m.sig.ident)
                            };
                            ctx.record_isolated_fn(
                                b"ISOLATED_METHOD:",
                                qual,
                                &m.attrs,
                                &m.vis,
                                &m.sig,
                                &m.block,
                            );
                        }
                        other => {
                            ctx.iface_hasher.update(b"IMPL_ITEM:");
                            ctx.iface_hasher
                                .update(other.to_token_stream().to_string().as_bytes());
                            span::hash_span_sensitive_impl_item(other, &mut ctx.iface_hasher);
                            ctx.iface_hasher.update(b"\n");
                            span::hash_non_isolated_span_risk_impl_item(
                                other,
                                &mut ctx.call_hasher,
                                &mut ctx.has_non_iso_calls,
                            );
                        }
                    }
                }
                ctx.iface_hasher.update(b"}\n");
            }
            other => ctx.record_non_isolated_item(b"ITEM:", other),
        }
    }
}

/// Compare previous and current fingerprints to decide whether body-only or test-only fast path is sound.
pub fn evaluate_gate(prev: &FileFingerprint, curr: &FileFingerprint) -> GateDecision {
    evaluate_gate_inner(prev, curr, false)
}

/// Non-test `carnage check` gate: `rustc` without `--test` does not compile `#[test]` items, so
/// when concrete production bodies change alongside `#[test]` bodies (e.g. a multi-line edit
/// shifting a `#[cfg(test)]` block down), `carnage check` can still run `BodyOnly` while
/// `daemon::handle_check` demotes the test session so the next `carnage test` re-verifies tests.
pub fn evaluate_gate_for_check(prev: &FileFingerprint, curr: &FileFingerprint) -> GateDecision {
    evaluate_gate_inner(prev, curr, true)
}

fn evaluate_gate_inner(
    prev: &FileFingerprint,
    curr: &FileFingerprint,
    ignore_test_when_prod_changed: bool,
) -> GateDecision {
    if !prev.source_hash.is_empty() && prev.source_hash == curr.source_hash {
        return GateDecision::NoChange;
    }
    if prev.interface_hash != curr.interface_hash {
        return GateDecision::Fallback {
            reason: "interface hash changed (signature, pub item, RPIT, const, generic, macro, or module edit)".into(),
        };
    }
    if prev.interface_call_span_hash != curr.interface_call_span_hash {
        return GateDecision::Fallback {
            reason: "span shift in non-isolated item containing a call, operator, macro, or attribute"
                .into(),
        };
    }
    if prev.private_bodies.len() != curr.private_bodies.len() {
        return GateDecision::Fallback {
            reason: "set of private functions changed".into(),
        };
    }
    if prev.test_bodies.len() != curr.test_bodies.len() {
        return GateDecision::Fallback {
            reason: "set of test functions changed".into(),
        };
    }
    let mut changed_fns = Vec::new();
    for (name, new_hash) in &curr.private_bodies {
        match prev.private_bodies.get(name) {
            Some(old_hash) if old_hash == new_hash => {}
            Some(_) => changed_fns.push(name.clone()),
            None => {
                return GateDecision::Fallback {
                    reason: format!("new private function added: {name}"),
                };
            }
        }
    }
    let mut changed_tests = Vec::new();
    for (name, new_hash) in &curr.test_bodies {
        match prev.test_bodies.get(name) {
            Some(old_hash) if old_hash == new_hash => {}
            Some(_) => changed_tests.push(name.clone()),
            None => {
                return GateDecision::Fallback {
                    reason: format!("new test function added: {name}"),
                };
            }
        }
    }
    match (changed_fns.is_empty(), changed_tests.is_empty()) {
        (true, true) => GateDecision::NoChange,
        (false, true) => GateDecision::BodyOnly { changed_fns },
        (true, false) => GateDecision::TestOnly { changed_tests },
        (false, false) if ignore_test_when_prod_changed => GateDecision::BodyOnly { changed_fns },
        (false, false) => GateDecision::Fallback {
            reason: "both production and test bodies changed".into(),
        },
    }
}

/// Computes a deterministic 16-char lowercase hex SVH (Strict Version Hash) from the
/// interface hashes of all source files in a crate.
///
/// Sorts entries deterministically by relative path, hashes `(rel_path, fp.interface_hash)`
/// with BLAKE3, takes the first 8 bytes as `u64` (forcing `| 1` if 0 so it is always
/// non-zero), and formats as 16 lowercase hex chars.
pub fn crate_interface_svh_hex(files: &[(&str, &FileFingerprint)]) -> String {
    let mut sorted: Vec<(&str, &str)> = files
        .iter()
        .map(|(rel_path, fp)| (*rel_path, fp.interface_hash.as_str()))
        .collect();
    sorted.sort_unstable();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"carnage-crate-interface-svh-v1\n");
    for (rel_path, iface_hash) in sorted {
        hasher.update(&(rel_path.len() as u64).to_le_bytes());
        hasher.update(rel_path.as_bytes());
        hasher.update(b"\0");
        hasher.update(iface_hash.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let raw = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let svh = if raw == 0 { raw | 1 } else { raw };
    format!("{svh:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_SRC: &str = r#"
pub fn compute(x: i64, y: i64) -> i64 {
    compute_inner(x, y)
}

#[inline(never)]
fn compute_inner(x: i64, y: i64) -> i64 {
    x + y + 1
}

pub fn iter_vals(xs: &[i64]) -> impl Iterator<Item = i64> + '_ {
    xs.iter().copied()
}

pub const fn magic() -> u32 {
    1
}

fn generic_helper<T>(v: T) -> T {
    v
}

#[inline]
fn inlined_helper(x: i64) -> i64 {
    x * 2
}

macro_rules! mk {
    ($x:expr) => { $x + 1 };
}
"#;

    #[test]
    fn private_body_edit_is_body_only() {
        let prev = fingerprint_source(BASE_SRC).unwrap();
        let edited = BASE_SRC.replace("x + y + 1", "x + y + 2");
        let curr = fingerprint_source(&edited).unwrap();
        assert_eq!(
            evaluate_gate(&prev, &curr),
            GateDecision::BodyOnly {
                changed_fns: vec!["compute_inner".into()]
            }
        );
    }

    #[test]
    fn no_edit_is_no_change() {
        let prev = fingerprint_source(BASE_SRC).unwrap();
        let curr = fingerprint_source(BASE_SRC).unwrap();
        assert_eq!(evaluate_gate(&prev, &curr), GateDecision::NoChange);
    }

    #[test]
    fn signature_edit_triggers_fallback() {
        let prev = fingerprint_source(BASE_SRC).unwrap();
        let edited = BASE_SRC.replace("fn compute_inner(x: i64, y: i64) -> i64", "fn compute_inner(x: i64, y: i32) -> i64");
        let curr = fingerprint_source(&edited).unwrap();
        assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
    }

    #[test]
    fn pub_fn_body_edit_is_body_only() {
        let prev = fingerprint_source(BASE_SRC).unwrap();
        let edited = BASE_SRC.replace("compute_inner(x, y)", "compute_inner(x, y) + 0");
        let curr = fingerprint_source(&edited).unwrap();
        assert_eq!(
            evaluate_gate(&prev, &curr),
            GateDecision::BodyOnly {
                changed_fns: vec!["compute".into()]
            }
        );
    }

    #[test]
    fn pub_fn_signature_edit_triggers_fallback() {
        let prev = fingerprint_source(BASE_SRC).unwrap();
        let edited = BASE_SRC.replace(
            "pub fn compute(x: i64, y: i64) -> i64",
            "pub fn compute(x: i64, y: i32) -> i64",
        );
        let curr = fingerprint_source(&edited).unwrap();
        assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));

        let vis_edited = BASE_SRC.replace(
            "pub fn compute(x: i64, y: i64) -> i64",
            "pub(crate) fn compute(x: i64, y: i64) -> i64",
        );
        let vis_curr = fingerprint_source(&vis_edited).unwrap();
        assert!(matches!(evaluate_gate(&prev, &vis_curr), GateDecision::Fallback { .. }));
    }

    #[test]
    fn pub_inline_fn_edit_triggers_fallback() {
        let src = r#"
#[inline]
pub fn fast_add(x: i64, y: i64) -> i64 {
    x + y
}
"#;
        let prev = fingerprint_source(src).unwrap();
        let edited = src.replace("x + y", "x + y + 1");
        let curr = fingerprint_source(&edited).unwrap();
        assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
    }

    #[test]
    fn rpit_edit_triggers_fallback() {
        let prev = fingerprint_source(BASE_SRC).unwrap();
        let edited = BASE_SRC.replace("xs.iter().copied()", "xs.iter().map(|v| *v)");
        let curr = fingerprint_source(&edited).unwrap();
        assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
    }

    #[test]
    fn const_fn_edit_triggers_fallback() {
        let prev = fingerprint_source(BASE_SRC).unwrap();
        let edited = BASE_SRC.replace("pub const fn magic() -> u32 {\n    1\n}", "pub const fn magic() -> u32 {\n    2\n}");
        let curr = fingerprint_source(&edited).unwrap();
        assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
    }

    #[test]
    fn generic_fn_edit_triggers_fallback() {
        let prev = fingerprint_source(BASE_SRC).unwrap();
        let edited = BASE_SRC.replace("fn generic_helper<T>(v: T) -> T {\n    v\n}", "fn generic_helper<T>(v: T) -> T {\n    let x = v; x\n}");
        let curr = fingerprint_source(&edited).unwrap();
        assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
    }

    #[test]
    fn inline_fn_edit_triggers_fallback() {
        let prev = fingerprint_source(BASE_SRC).unwrap();
        let edited = BASE_SRC.replace("x * 2", "x * 3");
        let curr = fingerprint_source(&edited).unwrap();
        assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
    }

    #[test]
    fn macro_edit_triggers_fallback() {
        let prev = fingerprint_source(BASE_SRC).unwrap();
        let edited = BASE_SRC.replace("$x + 1", "$x + 2");
        let curr = fingerprint_source(&edited).unwrap();
        assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
    }

    #[test]
    fn nested_impl_in_private_body_triggers_fallback() {
        let prev = fingerprint_source(BASE_SRC).unwrap();
        let edited = BASE_SRC.replace("x + y + 1", "struct Local; impl Default for Local { fn default() -> Self { Local } } x + y + 1");
        let curr = fingerprint_source(&edited).unwrap();
        assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
    }

    #[test]
    fn syntax_error_fails_closed() {
        let bad = BASE_SRC.replace("x + y + 1", "x + y + ");
        assert!(fingerprint_source(&bad).is_err());
    }

    const TEST_MOD_SRC: &str = r#"
pub fn add(a: i64, b: i64) -> i64 {
    a + b
}

#[test]
fn top_level_test() {
    assert_eq!(add(1, 2), 3);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn helper(v: i64) -> i64 {
        v + 1
    }

    #[test]
    fn test_a() {
        assert_eq!(add(2, 3), 5);
    }

    #[test]
    fn test_b() {
        assert_eq!(helper(4), 5);
    }

    #[test]
    #[should_panic]
    fn test_panics() {
        panic!("boom");
    }

    #[test]
    #[ignore]
    fn test_ignored() {
        assert_eq!(1, 1);
    }
}
"#;

    #[test]
    fn cfg_test_body_edit_is_test_only() {
        let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
        let edited = TEST_MOD_SRC.replace("assert_eq!(add(2, 3), 5);", "assert_eq!(add(2, 4), 6);");
        let curr = fingerprint_source(&edited).unwrap();
        assert_eq!(
            evaluate_gate(&prev, &curr),
            GateDecision::TestOnly {
                changed_tests: vec!["tests::test_a".into()]
            }
        );
    }

    #[test]
    fn top_level_test_body_edit_is_test_only() {
        let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
        let edited = TEST_MOD_SRC.replace("assert_eq!(add(1, 2), 3);", "assert_eq!(add(1, 3), 4);");
        let curr = fingerprint_source(&edited).unwrap();
        assert_eq!(
            evaluate_gate(&prev, &curr),
            GateDecision::TestOnly {
                changed_tests: vec!["top_level_test".into()]
            }
        );
    }

    #[test]
    fn test_helper_edit_triggers_fallback() {
        let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
        let edited = TEST_MOD_SRC.replace("v + 1", "v + 2");
        let curr = fingerprint_source(&edited).unwrap();
        assert!(matches!(
            evaluate_gate(&prev, &curr),
            GateDecision::Fallback { .. }
        ));
    }

    #[test]
    fn test_use_import_edit_triggers_fallback() {
        let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
        let edited = TEST_MOD_SRC.replace("use super::*;", "use super::add;");
        let curr = fingerprint_source(&edited).unwrap();
        assert!(matches!(
            evaluate_gate(&prev, &curr),
            GateDecision::Fallback { .. }
        ));
    }

    #[test]
    fn should_panic_and_ignore_edits_trigger_fallback() {
        let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
        let edited_panic = TEST_MOD_SRC.replace("panic!(\"boom\");", "panic!(\"bang\");");
        assert!(matches!(
            evaluate_gate(&prev, &fingerprint_source(&edited_panic).unwrap()),
            GateDecision::Fallback { .. }
        ));
        let added_should_panic = TEST_MOD_SRC.replace(
            "#[test]\n    fn test_a()",
            "#[test]\n    #[should_panic]\n    fn test_a()",
        );
        assert!(matches!(
            evaluate_gate(&prev, &fingerprint_source(&added_should_panic).unwrap()),
            GateDecision::Fallback { .. }
        ));
        let edited_ignore = TEST_MOD_SRC.replace("assert_eq!(1, 1);", "assert_eq!(2, 2);");
        assert!(matches!(
            evaluate_gate(&prev, &fingerprint_source(&edited_ignore).unwrap()),
            GateDecision::Fallback { .. }
        ));
    }

    #[test]
    fn adding_new_test_triggers_fallback() {
        let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
        let edited = TEST_MOD_SRC.replace(
            "fn test_b() {\n        assert_eq!(helper(4), 5);\n    }",
            "fn test_b() {\n        assert_eq!(helper(4), 5);\n    }\n    #[test]\n    fn test_c() { assert_eq!(1, 1); }",
        );
        let curr = fingerprint_source(&edited).unwrap();
        assert!(matches!(
            evaluate_gate(&prev, &curr),
            GateDecision::Fallback { .. }
        ));
    }

    #[test]
    fn nested_item_in_test_body_triggers_fallback() {
        let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
        let edited = TEST_MOD_SRC.replace(
            "assert_eq!(add(2, 3), 5);",
            "static X: i64 = 5; assert_eq!(add(2, 3), X);",
        );
        let curr = fingerprint_source(&edited).unwrap();
        assert!(matches!(
            evaluate_gate(&prev, &curr),
            GateDecision::Fallback { .. }
        ));
    }

    #[test]
    fn prod_and_test_body_edit_together_triggers_fallback() {
        let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
        let edited = TEST_MOD_SRC
            .replace("a + b", "a.wrapping_add(b)")
            .replace("assert_eq!(add(2, 3), 5);", "assert_eq!(add(2, 4), 6);");
        let curr = fingerprint_source(&edited).unwrap();
        assert!(matches!(
            evaluate_gate(&prev, &curr),
            GateDecision::Fallback { .. }
        ));
    }

    #[test]
    fn crate_interface_svh_hex_format_and_order_independence() {
        let fp_lib = fingerprint_source(BASE_SRC).unwrap();
        let fp_sub = fingerprint_source("pub fn sub(a: i64, b: i64) -> i64 { a - b }").unwrap();

        let h_ab = crate_interface_svh_hex(&[("lib.rs", &fp_lib), ("sub.rs", &fp_sub)]);
        let h_ba = crate_interface_svh_hex(&[("sub.rs", &fp_sub), ("lib.rs", &fp_lib)]);

        assert_eq!(h_ab, h_ba, "SVH must be independent of input slice order");
        assert_eq!(h_ab.len(), 16, "SVH hex must be 16 chars");
        assert!(
            h_ab.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')),
            "SVH hex must be lowercase hex: {h_ab}"
        );
        assert_ne!(
            u64::from_str_radix(&h_ab, 16).unwrap(),
            0,
            "SVH must be non-zero"
        );
    }

    #[test]
    fn crate_interface_svh_hex_identical_on_concrete_body_edit() {
        let src_v1 = r#"
pub struct Acc(i64);
impl Acc {
    pub fn bump(&self, d: i64) -> i64 {
        self.0 + d
    }
}
pub fn compute(x: i64, y: i64) -> i64 {
    compute_inner(x, y)
}
fn compute_inner(x: i64, y: i64) -> i64 {
    x + y + 1
}
"#;
        let src_v2 = src_v1
            .replace("self.0 + d", "self.0.wrapping_add(d).wrapping_add(7)")
            .replace("x + y + 1", "x.saturating_add(y).saturating_add(99)");

        let fp1 = fingerprint_source(src_v1).unwrap();
        let fp2 = fingerprint_source(&src_v2).unwrap();
        let svh1 = crate_interface_svh_hex(&[("lib.rs", &fp1)]);
        let svh2 = crate_interface_svh_hex(&[("lib.rs", &fp2)]);
        assert_eq!(svh1, svh2, "concrete body edits must keep SVH identical");
    }

    #[test]
    fn crate_interface_svh_hex_changes_on_all_interface_edits() {
        let base = r#"
pub struct Item {
    pub x: i64,
}

pub fn concrete(a: i64, b: i64) -> i64 {
    a + b
}

fn generic_fn<T>(v: T) -> T {
    v
}

#[inline]
fn inlined_fn(x: i64) -> i64 {
    x * 2
}

pub const fn const_val() -> u32 {
    1
}

pub async fn async_val(x: i64) -> i64 {
    x + 1
}

pub fn rpit_vals(xs: &[i64]) -> impl Iterator<Item = i64> + '_ {
    xs.iter().copied()
}

macro_rules! bump {
    ($x:expr) => { $x + 1 };
}
"#;
        let fp_base = fingerprint_source(base).unwrap();
        let svh_base = crate_interface_svh_hex(&[("lib.rs", &fp_base)]);

        let cases: &[(&str, String)] = &[
            (
                "signature",
                base.replace(
                    "pub fn concrete(a: i64, b: i64) -> i64",
                    "pub fn concrete(a: i64, b: i32) -> i64",
                ),
            ),
            ("struct", base.replace("pub x: i64,", "pub x: u64,")),
            (
                "generic",
                base.replace("fn generic_fn<T>(v: T) -> T {\n    v\n}", "fn generic_fn<T>(v: T) -> T {\n    let out = v; out\n}"),
            ),
            ("inline", base.replace("x * 2", "x * 3")),
            (
                "const",
                base.replace(
                    "pub const fn const_val() -> u32 {\n    1\n}",
                    "pub const fn const_val() -> u32 {\n    2\n}",
                ),
            ),
            (
                "async",
                base.replace(
                    "pub async fn async_val(x: i64) -> i64 {\n    x + 1\n}",
                    "pub async fn async_val(x: i64) -> i64 {\n    x + 2\n}",
                ),
            ),
            (
                "rpit",
                base.replace("xs.iter().copied()", "xs.iter().map(|v| *v)"),
            ),
            ("macro", base.replace("$x + 1", "$x + 2")),
        ];

        for (label, edited) in cases {
            let fp = fingerprint_source(edited).unwrap();
            let svh = crate_interface_svh_hex(&[("lib.rs", &fp)]);
            assert_ne!(
                svh_base, svh,
                "{label} edit must produce a DIFFERENT SVH hex"
            );
        }

        // Type::Macro in signature and TAIT in module must fail closed.
        let macro_ty_base = "pub fn f() -> my_ty!() { 1 }\n";
        let macro_ty_edit = "pub fn f() -> my_ty!() { 2 }\n";
        assert!(matches!(
            evaluate_gate(
                &fingerprint_source(macro_ty_base).unwrap(),
                &fingerprint_source(macro_ty_edit).unwrap(),
            ),
            GateDecision::Fallback { .. }
        ));

        let tait_base = "type Hidden = impl Copy;\nfn define() -> Hidden { 1u8 }\n";
        let tait_edit = "type Hidden = impl Copy;\nfn define() -> Hidden { 2u8 }\n";
        assert!(matches!(
            evaluate_gate(
                &fingerprint_source(tait_base).unwrap(),
                &fingerprint_source(tait_edit).unwrap(),
            ),
            GateDecision::Fallback { .. }
        ));
    }

    #[test]
    fn unsafe_cfg_allow_and_lifetime_only_generics_are_eligible_for_body_isolation() {
        let parse_fn = |code: &str| -> ItemFn { syn::parse_str(code).unwrap() };

        // Allowed: unsafe fn
        let f_unsafe = parse_fn("pub unsafe fn raw_add(a: i64, b: i64) -> i64 { a + b }");
        assert_eq!(check_fn_isolation_eligibility(&f_unsafe), Ok(()));

        // Allowed: #[cfg(...)], #[allow(...)], #[expect(...)], #[warn(...)], #[must_use], #[cold], #[deprecated]
        let f_cfg = parse_fn("#[cfg(target_os = \"macos\")] pub fn mac_only(x: i64) -> i64 { x + 1 }");
        assert_eq!(check_fn_isolation_eligibility(&f_cfg), Ok(()));

        let f_allow = parse_fn("#[allow(dead_code)] #[must_use] #[cold] fn helper(x: i64) -> i64 { x }");
        assert_eq!(check_fn_isolation_eligibility(&f_allow), Ok(()));

        // Allowed: lifetime-only generics (including lifetime where-bounds)
        let f_lt = parse_fn("pub fn first<'a>(x: &'a str) -> &'a str { x }");
        assert_eq!(check_fn_isolation_eligibility(&f_lt), Ok(()));

        let f_lt_where = parse_fn("pub fn pick<'a, 'b>(x: &'a str, _y: &'b str) -> &'a str where 'b: 'a { x }");
        assert_eq!(check_fn_isolation_eligibility(&f_lt_where), Ok(()));

        // Still disallowed: #[inline], #[cfg_attr(...)], type/const generics, type where-bounds, const fn
        let f_inline = parse_fn("#[inline] fn fast(x: i64) -> i64 { x }");
        assert!(check_fn_isolation_eligibility(&f_inline).is_err());

        let f_cfg_attr = parse_fn("#[cfg_attr(release, inline)] fn maybe_inline(x: i64) -> i64 { x }");
        assert!(check_fn_isolation_eligibility(&f_cfg_attr).is_err());

        let f_type_gen = parse_fn("fn generic<T>(x: T) -> T { x }");
        assert!(check_fn_isolation_eligibility(&f_type_gen).is_err());

        let f_const_gen = parse_fn("fn const_gen<const N: usize>() -> usize { N }");
        assert!(check_fn_isolation_eligibility(&f_const_gen).is_err());

        let f_where_type = parse_fn("fn where_ty<'a>(x: &'a str) -> &'a str where &'a str: Copy { x }");
        assert!(check_fn_isolation_eligibility(&f_where_type).is_err());

        let f_const = parse_fn("const fn c() -> u32 { 1 }");
        assert!(check_fn_isolation_eligibility(&f_const).is_err());

        // Body edits on unsafe / #[cfg] / lifetime-only fns are BodyOnly (iface_hash unchanged)
        let src = r#"
#[cfg(target_os = "macos")]
pub unsafe fn raw_len<'a>(s: &'a str) -> usize {
    s.len()
}
"#;
        let fp_base = fingerprint_source(src).unwrap();
        let fp_body = fingerprint_source(&src.replace("s.len()", "s.len() + 1")).unwrap();
        assert_eq!(fp_base.interface_hash, fp_body.interface_hash);
        assert_eq!(
            evaluate_gate(&fp_base, &fp_body),
            GateDecision::BodyOnly {
                changed_fns: vec!["raw_len".into()]
            }
        );

        // Changing #[cfg(...)] or `unsafe` MUST change interface_hash and trigger Fallback
        let fp_cfg_changed = fingerprint_source(
            &src.replace("target_os = \"macos\"", "target_os = \"linux\""),
        )
        .unwrap();
        assert_ne!(fp_base.interface_hash, fp_cfg_changed.interface_hash);
        assert!(matches!(
            evaluate_gate(&fp_base, &fp_cfg_changed),
            GateDecision::Fallback { .. }
        ));

        let fp_unsafe_removed = fingerprint_source(&src.replace("pub unsafe fn", "pub fn")).unwrap();
        assert_ne!(fp_base.interface_hash, fp_unsafe_removed.interface_hash);
        assert!(matches!(
            evaluate_gate(&fp_base, &fp_unsafe_removed),
            GateDecision::Fallback { .. }
        ));
    }

    #[test]
    fn extern_c_fn_is_eligible_for_body_isolation_and_abi_change_invalidates_interface_hash() {
        let f_extern_c: ItemFn =
            syn::parse_str("extern \"C\" fn cb(x: i32) -> i32 { x + 1 }").unwrap();
        assert_eq!(check_fn_isolation_eligibility(&f_extern_c), Ok(()));

        let base = "pub extern \"C\" fn cb(x: i32) -> i32 {\n    x + 1\n}\n";
        let body_edit = "pub extern \"C\" fn cb(x: i32) -> i32 {\n    x + 2\n}\n";
        let abi_edit = "pub extern \"system\" fn cb(x: i32) -> i32 {\n    x + 1\n}\n";

        let fp_base = fingerprint_source(base).unwrap();
        let fp_body = fingerprint_source(body_edit).unwrap();
        let fp_abi = fingerprint_source(abi_edit).unwrap();

        assert_eq!(fp_base.interface_hash, fp_body.interface_hash);
        assert_eq!(
            evaluate_gate(&fp_base, &fp_body),
            GateDecision::BodyOnly {
                changed_fns: vec!["cb".into()]
            }
        );

        assert_ne!(fp_base.interface_hash, fp_abi.interface_hash);
        assert!(matches!(
            evaluate_gate(&fp_base, &fp_abi),
            GateDecision::Fallback { .. }
        ));
    }

    #[test]
    fn prod_body_edit_above_cfg_test_catches_shifted_assert_eq_and_preserves_non_shifting_body_only() {
        let v1 = concat!(
            "pub fn calc(x: i64) -> i64 {\n",
            "    x * 2 + 1\n",
            "}\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    use super::*;\n",
            "    #[test]\n",
            "    fn works() { assert_eq!(calc(2), 5); }\n",
            "}\n",
        );
        // Single-line edit does not shift `tests::works` -> BodyOnly(["calc"]).
        let single_line = v1.replace("x * 2 + 1", "x * 2 + 2");
        assert_eq!(
            evaluate_gate(
                &fingerprint_source(v1).unwrap(),
                &fingerprint_source(&single_line).unwrap(),
            ),
            GateDecision::BodyOnly {
                changed_fns: vec!["calc".into()]
            }
        );

        // Multi-line edit shifts `assert_eq!(...)` down -> fail closed so shifted
        // `assert_eq!(caller_line(), 8)` or parent-shadowed `assert_eq!` is never skipped.
        let multi_line = v1.replace("x * 2 + 1", "let _ = 1;\n    x * 2 + 1");
        assert!(matches!(
            evaluate_gate(
                &fingerprint_source(v1).unwrap(),
                &fingerprint_source(&multi_line).unwrap(),
            ),
            GateDecision::Fallback { .. }
        ));

        // Multi-line edit above a plain macro-free/call-free test still stays BodyOnly.
        let plain_test_v1 = concat!(
            "pub fn calc(x: i64) -> i64 {\n",
            "    x * 2 + 1\n",
            "}\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    #[test]\n",
            "    fn plain() { let v = 1; let _ = v; }\n",
            "}\n",
        );
        let plain_test_v2 = plain_test_v1.replace("x * 2 + 1", "let _ = 1;\n    x * 2 + 1");
        assert_eq!(
            evaluate_gate(
                &fingerprint_source(plain_test_v1).unwrap(),
                &fingerprint_source(&plain_test_v2).unwrap(),
            ),
            GateDecision::BodyOnly {
                changed_fns: vec!["calc".into()]
            }
        );
    }
}
