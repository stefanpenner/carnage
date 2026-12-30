// Categorical span-sensitivity helpers for `gate` and `callgraph`.
//
// Rule B (`all_calls = false`, for `interface_hash` & `SymbolIndex`): hashes spans for every
// macro (`!`), every non-inert attribute (including ALL `#[derive(...)]` and any `Meta::NameValue`
// with `!`), and every call inside any const-eval context (`const`, `static`, `const fn`,
// array/repeat len, `const {}` expr or `Pat::Const`, `GenericArgument::Const`,
// `ConstParam::default`, `AssocConst`, enum discriminant).
//
// Rule A (`all_calls = true`, for `private_bodies`, `test_bodies`, and `interface_call_span_hash`):
// also hashes every runtime call (`ExprCall` / `ExprMethodCall`) and all 6 `#[track_caller]`
// operator/control-flow desugars (`Index`, `Unary`, `Binary`, `Try`, `ForLoop`, `Await`) with
// zero macro allowlists and zero single-file shadow heuristics.

use proc_macro2::{Span, TokenStream, TokenTree};
use quote::ToTokens;
use syn::visit::Visit;
use syn::{Attribute, Block, GenericArgument, ImplItem, Item, Signature, TraitItem, Type};

const INERT_ATTRS: &[&str] = &[
    "doc", "allow", "expect", "warn", "deny", "forbid", "cfg", "must_use", "cold", "deprecated",
    "inline", "test", "should_panic", "ignore", "repr", "no_mangle", "export_name", "link_section",
    "target_feature", "track_caller", "non_exhaustive", "automatically_derived", "macro_export",
    "macro_use", "path", "no_std", "no_main", "feature", "used",
];

fn hash_span(span: Span, h: &mut blake3::Hasher) {
    let (s, e) = (span.start(), span.end());
    for n in [s.line, s.column, e.line, e.column] {
        h.update(&(n as u32).to_le_bytes());
    }
}

pub(crate) fn hash_token_stream_spans(ts: TokenStream, h: &mut blake3::Hasher) {
    for tt in ts {
        match tt {
            TokenTree::Group(g) => {
                h.update(b"G");
                hash_span(g.span_open(), h);
                hash_token_stream_spans(g.stream(), h);
                hash_span(g.span_close(), h);
            }
            TokenTree::Ident(i) => { h.update(b"I"); hash_span(i.span(), h); }
            TokenTree::Punct(p) => { h.update(b"P"); hash_span(p.span(), h); }
            TokenTree::Literal(l) => { h.update(b"L"); hash_span(l.span(), h); }
        }
    }
}

pub(crate) fn digest_u64(h: &blake3::Hasher) -> u64 {
    let b = h.finalize();
    let raw = u64::from_le_bytes(b.as_bytes()[..8].try_into().unwrap_or([1; 8]));
    if raw == 0 { 1 } else { raw }
}

fn ts_has_bang(ts: TokenStream) -> bool {
    ts.into_iter().any(|tt| match tt {
        TokenTree::Punct(p) => p.as_char() == '!',
        TokenTree::Group(g) => ts_has_bang(g.stream()),
        _ => false,
    })
}

/// True only for built-in inert compiler attributes with zero `!` tokens in `attr.meta`.
/// `#[derive(...)]` is intentionally excluded (non-inert) so shadowed derives like
/// `use mac::Line as Debug; #[derive(Debug)]` always hash full item spans.
pub(crate) fn is_inert_attr(attr: &Attribute) -> bool {
    if ts_has_bang(attr.meta.to_token_stream()) {
        return false;
    }
    let path = attr.path();
    INERT_ATTRS.iter().any(|n| path.is_ident(n))
}

pub(crate) fn has_non_inert_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| !is_inert_attr(a))
}

fn item_attrs(item: &Item) -> Option<&[Attribute]> {
    Some(match item {
        Item::Const(i) => &i.attrs,       Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs, Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,  Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,       Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,      Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,       Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,         _ => return None,
    })
}

struct SpanHasher<'h> {
    hasher: &'h mut blake3::Hasher,
    in_const: bool,
    all_calls: bool,
    any: bool,
}

macro_rules! with_const {
    ($self:expr, $c:expr, $body:expr) => {{
        let prev = $self.in_const;
        $self.in_const = $c;
        $body;
        $self.in_const = prev;
    }};
}

impl SpanHasher<'_> {
    fn visit_fn_parts(&mut self, attrs: &[Attribute], sig: &Signature, block: Option<&Block>) {
        with_const!(self, true, {
            for attr in attrs { self.visit_attribute(attr); }
            self.visit_signature(sig);
        });
        if let Some(b) = block {
            with_const!(self, sig.constness.is_some(), self.visit_block(b));
        }
    }

    fn hash_tokens(&mut self, tag: &[u8], tokens: TokenStream) {
        self.any = true;
        self.hasher.update(tag);
        hash_token_stream_spans(tokens, self.hasher);
        self.hasher.update(b"\n");
    }

    fn hash_spans(&mut self, tag: &[u8], spans: &[Span]) {
        self.any = true;
        self.hasher.update(tag);
        for &sp in spans { hash_span(sp, self.hasher); }
        self.hasher.update(b"\n");
    }
}

impl<'ast> Visit<'ast> for SpanHasher<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if item_attrs(item).is_none_or(has_non_inert_attr) {
            return self.hash_tokens(b"ITEM_SPAN:", item.to_token_stream());
        }
        with_const!(self, true, syn::visit::visit_item(self, item));
    }
    fn visit_item_fn(&mut self, n: &'ast syn::ItemFn) {
        self.visit_fn_parts(&n.attrs, &n.sig, Some(&n.block));
    }
    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        let attrs = match item {
            ImplItem::Const(i) => Some(&i.attrs), ImplItem::Fn(i) => Some(&i.attrs),
            ImplItem::Type(i) => Some(&i.attrs),  ImplItem::Macro(i) => Some(&i.attrs),
            _ => None,
        };
        if attrs.is_none_or(|a| has_non_inert_attr(a)) {
            return self.hash_tokens(b"IMPL_SPAN:", item.to_token_stream());
        }
        syn::visit::visit_impl_item(self, item);
    }
    fn visit_impl_item_fn(&mut self, n: &'ast syn::ImplItemFn) {
        self.visit_fn_parts(&n.attrs, &n.sig, Some(&n.block));
    }
    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        let attrs = match item {
            TraitItem::Const(i) => Some(&i.attrs), TraitItem::Fn(i) => Some(&i.attrs),
            TraitItem::Type(i) => Some(&i.attrs),  TraitItem::Macro(i) => Some(&i.attrs),
            _ => None,
        };
        if attrs.is_none_or(|a| has_non_inert_attr(a)) {
            return self.hash_tokens(b"TRAIT_SPAN:", item.to_token_stream());
        }
        syn::visit::visit_trait_item(self, item);
    }
    fn visit_trait_item_fn(&mut self, n: &'ast syn::TraitItemFn) {
        self.visit_fn_parts(&n.attrs, &n.sig, n.default.as_ref());
    }
    fn visit_type(&mut self, n: &'ast Type) {
        with_const!(self, true, syn::visit::visit_type(self, n));
    }
    fn visit_generic_argument(&mut self, n: &'ast GenericArgument) {
        let enter = matches!(n, GenericArgument::Const(_) | GenericArgument::AssocConst(_));
        with_const!(self, self.in_const || enter, syn::visit::visit_generic_argument(self, n));
    }
    fn visit_expr_const(&mut self, n: &'ast syn::ExprConst) {
        with_const!(self, true, syn::visit::visit_expr_const(self, n));
    }
    fn visit_expr_repeat(&mut self, n: &'ast syn::ExprRepeat) {
        for attr in &n.attrs { self.visit_attribute(attr); }
        self.visit_expr(&n.expr);
        with_const!(self, true, self.visit_expr(&n.len));
    }
    fn visit_expr_call(&mut self, n: &'ast syn::ExprCall) {
        if self.in_const || self.all_calls {
            self.hash_tokens(b"CALL:", n.func.to_token_stream());
            self.hash_spans(b"CP:", &[n.paren_token.span.open(), n.paren_token.span.close()]);
        }
        syn::visit::visit_expr_call(self, n);
    }
    fn visit_expr_method_call(&mut self, n: &'ast syn::ExprMethodCall) {
        if self.in_const || self.all_calls {
            self.hash_spans(
                b"MCALL:",
                &[n.method.span(), n.paren_token.span.open(), n.paren_token.span.close()],
            );
        }
        syn::visit::visit_expr_method_call(self, n);
    }
    fn visit_expr_index(&mut self, n: &'ast syn::ExprIndex) {
        if self.all_calls {
            self.hash_spans(b"IDX:", &[n.bracket_token.span.open(), n.bracket_token.span.close()]);
        }
        syn::visit::visit_expr_index(self, n);
    }
    fn visit_expr_unary(&mut self, n: &'ast syn::ExprUnary) {
        if self.all_calls { self.hash_tokens(b"UNOP:", n.op.to_token_stream()); }
        syn::visit::visit_expr_unary(self, n);
    }
    fn visit_expr_binary(&mut self, n: &'ast syn::ExprBinary) {
        if self.all_calls { self.hash_tokens(b"BINOP:", n.op.to_token_stream()); }
        syn::visit::visit_expr_binary(self, n);
    }
    fn visit_expr_try(&mut self, n: &'ast syn::ExprTry) {
        if self.all_calls { self.hash_spans(b"TRY:", &[n.question_token.span]); }
        syn::visit::visit_expr_try(self, n);
    }
    fn visit_expr_for_loop(&mut self, n: &'ast syn::ExprForLoop) {
        if self.all_calls { self.hash_spans(b"FOR:", &[n.for_token.span, n.in_token.span]); }
        syn::visit::visit_expr_for_loop(self, n);
    }
    fn visit_expr_await(&mut self, n: &'ast syn::ExprAwait) {
        if self.all_calls { self.hash_spans(b"AWAIT:", &[n.dot_token.span, n.await_token.span]); }
        syn::visit::visit_expr_await(self, n);
    }
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if !is_inert_attr(attr) { self.hash_tokens(b"ATTR_SPAN:", attr.to_token_stream()); }
        syn::visit::visit_attribute(self, attr);
    }
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.hash_tokens(b"MAC_SPAN:", mac.to_token_stream());
        syn::visit::visit_macro(self, mac);
    }
}

pub(crate) fn hash_span_sensitive_item(item: &Item, h: &mut blake3::Hasher) {
    SpanHasher { hasher: h, in_const: true, all_calls: false, any: false }.visit_item(item);
}
pub(crate) fn hash_span_sensitive_impl_item(item: &ImplItem, h: &mut blake3::Hasher) {
    SpanHasher { hasher: h, in_const: true, all_calls: false, any: false }.visit_impl_item(item);
}
pub(crate) fn hash_span_sensitive_attr(attr: &Attribute, h: &mut blake3::Hasher) {
    SpanHasher { hasher: h, in_const: true, all_calls: false, any: false }.visit_attribute(attr);
}
pub(crate) fn hash_span_sensitive_sig(sig: &Signature, h: &mut blake3::Hasher) {
    SpanHasher { hasher: h, in_const: true, all_calls: false, any: false }.visit_signature(sig);
}
pub(crate) fn hash_span_sensitive_type(ty: &Type, h: &mut blake3::Hasher) {
    SpanHasher { hasher: h, in_const: true, all_calls: false, any: false }.visit_type(ty);
}
pub(crate) fn hash_block_spans(block: &Block, h: &mut blake3::Hasher) {
    SpanHasher { hasher: h, in_const: false, all_calls: true, any: false }.visit_block(block);
}
pub(crate) fn hash_non_isolated_span_risk_item(item: &Item, h: &mut blake3::Hasher, any: &mut bool) {
    let mut v = SpanHasher { hasher: h, in_const: true, all_calls: true, any: *any };
    v.visit_item(item);
    *any = v.any;
}
pub(crate) fn hash_non_isolated_span_risk_impl_item(
    item: &ImplItem, h: &mut blake3::Hasher, any: &mut bool,
) {
    let mut v = SpanHasher { hasher: h, in_const: true, all_calls: true, any: *any };
    v.visit_impl_item(item);
    *any = v.any;
}
