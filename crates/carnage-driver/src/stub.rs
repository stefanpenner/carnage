use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{Block, Item, ItemFn, ReturnType, Signature, Type, Visibility};

struct LineIndex {
    line_starts: Vec<usize>,
}

impl LineIndex {
    fn new(src: &str) -> Self {
        let mut line_starts = vec![0usize];
        for (i, b) in src.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(i + 1);
            }
        }
        Self { line_starts }
    }

    /// Convert 1-indexed line and 0-indexed UTF-8 column (from `proc_macro2::LineColumn`) to byte offset.
    fn offset(&self, lc: proc_macro2::LineColumn, src: &str) -> Option<usize> {
        let line_idx = lc.line.checked_sub(1)?;
        let line_start = *self.line_starts.get(line_idx)?;
        let rest = src.get(line_start..)?;
        let mut col = 0usize;
        let mut x = x;
        x+x;
        for (byte_rel, _) in rest.char_indices() {
            if col == lc.column {
                return Some(line_start + byte_rel);
            }
            col += 1;
        }
        if col == lc.column {
            Some(line_start + rest.len())
        } else {
            None
        }
    }
}

struct ImplTraitFinder {
    found: bool,
}

impl<'ast> Visit<'ast> for ImplTraitFinder {
    fn visit_type_impl_trait(&mut self, _: &'ast syn::TypeImplTrait) {
        self.found = true;
    }
}

struct BodyHazardFinder {
    hazard: bool,
}

impl<'ast> Visit<'ast> for BodyHazardFinder {
    fn visit_item(&mut self, item: &'ast Item) {
        if self.hazard {
            return;
        }
        match item {
            Item::Macro(_)
            | Item::Static(_)
            | Item::ForeignMod(_)
            | Item::Type(_)
            | Item::Impl(_) => {
                self.hazard = true;
                return;
            }
            Item::Const(c) if !matches!(c.vis, Visibility::Inherited) => {
                self.hazard = true;
                return;
            }
            Item::Fn(f) => {
                if !matches!(f.vis, Visibility::Inherited) || has_unsafe_stub_attr(&f.attrs) {
                    self.hazard = true;
                    return;
                }
            }
            Item::Struct(s) if !matches!(s.vis, Visibility::Inherited) => {
                self.hazard = true;
                return;
            }
            Item::Enum(e) if !matches!(e.vis, Visibility::Inherited) => {
                self.hazard = true;
                return;
            }
            Item::Trait(t) if !matches!(t.vis, Visibility::Inherited) => {
                self.hazard = true;
                return;
            }
            Item::Union(u) if !matches!(u.vis, Visibility::Inherited) => {
                self.hazard = true;
                return;
            }
            Item::Use(u) if !matches!(u.vis, Visibility::Inherited) => {
                self.hazard = true;
                return;
            }
            Item::Mod(m) if m.content.is_none() || !matches!(m.vis, Visibility::Inherited) => {
                self.hazard = true;
                return;
            }
            _ => {}
        }
        syn::visit::visit_item(self, item);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if self.hazard {
            return;
        }
        let ident = mac.path.segments.last().map(|s| s.ident.to_string());
        if matches!(
            ident.as_deref(),
            Some("include" | "include_str" | "include_bytes" | "macro_rules")
        ) {
            self.hazard = true;
            return;
        }
        syn::visit::visit_macro(self, mac);
    }
}

fn is_inline_never(attr: &syn::Attribute) -> bool {
    if let syn::Meta::List(list) = &attr.meta {
        let mut tokens = list.tokens.clone().into_iter();
        if let Some(proc_macro2::TokenTree::Ident(ident)) = tokens.next() {
            return ident == "never" && tokens.next().is_none();
        }
    }
    false
}

fn has_unsafe_stub_attr(attrs: &[syn::Attribute]) -> bool {
    for attr in attrs {
        let path = attr.path();
        if path.is_ident("doc") || path.is_ident("allow") {
            continue;
        }
        if path.is_ident("inline") {
            if is_inline_never(attr) {
                continue;
            }
            return true;
        }
        return true;
    }
    false
}

fn is_builtin_attr(attr: &syn::Attribute) -> bool {
    // Deliberately excludes `derive` and `cfg_attr` so proc-macro derives (`clap`, `schemars`,
    // custom derives) and conditional attributes always keep their doc comments intact.
    const BUILTINS: &[&str] = &[
        "doc",
        "allow",
        "warn",
        "deny",
        "forbid",
        "expect",
        "cfg",
        "repr",
        "must_use",
        "deprecated",
        "non_exhaustive",
        "automatically_derived",
        "inline",
        "cold",
        "track_caller",
        "target_feature",
        "no_mangle",
        "export_name",
        "link_name",
        "link_section",
        "used",
        "path",
        "test",
        "ignore",
        "should_panic",
    ];
    let path = attr.path();
    BUILTINS.iter().any(|name| path.is_ident(name))
}

fn is_ordinary_non_macro_attrs(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().all(is_builtin_attr)
}

fn is_strippable_doc_attr(attr: &syn::Attribute) -> bool {
    matches!(
        &attr.meta,
        syn::Meta::NameValue(nv)
            if nv.path.is_ident("doc")
                && matches!(
                    &nv.value,
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(_),
                        ..
                    })
                )
    )
}

struct MacroTypeFinder {
    found: bool,
}

impl<'ast> Visit<'ast> for MacroTypeFinder {
    fn visit_type_macro(&mut self, _: &'ast syn::TypeMacro) {
        self.found = true;
    }
}

fn can_stub_fn(attrs: &[syn::Attribute], sig: &Signature, block: &Block) -> bool {
    // Strictly mirror `crates/carnage/src/gate.rs::check_sig_and_body_eligibility`.
    if has_unsafe_stub_attr(attrs)
        || sig.constness.is_some()
        || sig.asyncness.is_some()
        || sig.unsafety.is_some()
        || sig.abi.is_some()
        || !sig.generics.params.is_empty()
        || sig.generics.where_clause.is_some()
    {
        return false;
    }
    if let ReturnType::Type(_, ty) = &sig.output
        && matches!(ty.as_ref(), Type::Infer(_))
    {
        return false;
    }
    // Rejects `impl Trait` in BOTH argument position (APIT) and return position (RPIT).
    let mut impl_trait = ImplTraitFinder { found: false };
    impl_trait.visit_signature(sig);
    if impl_trait.found {
        return false;
    }
    let mut mty = MacroTypeFinder { found: false };
    mty.visit_signature(sig);
    if mty.found {
        return false;
    }
    let mut haz = BodyHazardFinder { hazard: false };
    haz.visit_block(block);
    !haz.hazard
}

struct Edit {
    start: usize,
    end: usize,
    replacement: &'static str,
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_cfg_macro(mac: &syn::Macro) -> bool {
    if !matches!(mac.delimiter, syn::MacroDelimiter::Brace(_)) {
        return false;
    }
    mac.path
        .segments
        .last()
        .is_some_and(|seg| seg.ident.to_string().starts_with("cfg_"))
}

fn is_cfg_test_attr(attr: &syn::Attribute) -> bool {
    if !attr.path().is_ident("cfg") {
        return false;
    }
    let syn::Meta::List(list) = &attr.meta else {
        return false;
    };
    let Ok(inner) = syn::parse2::<syn::Meta>(list.tokens.clone()) else {
        return false;
    };
    match inner {
        syn::Meta::Path(p) => p.is_ident("test"),
        syn::Meta::List(all_list) if all_list.path.is_ident("all") => {
            use syn::punctuated::Punctuated;
            let parser = Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated;
            let Ok(preds) = syn::parse::Parser::parse2(parser, all_list.tokens) else {
                return false;
            };
            preds
                .iter()
                .any(|m| matches!(m, syn::Meta::Path(p) if p.is_ident("test")))
        }
        _ => false,
    }
}

fn has_cfg_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(is_cfg_test_attr)
}

fn item_attrs(item: &Item) -> &[syn::Attribute] {
    match item {
        Item::Const(x) => &x.attrs,
        Item::Enum(x) => &x.attrs,
        Item::ExternCrate(x) => &x.attrs,
        Item::Fn(x) => &x.attrs,
        Item::ForeignMod(x) => &x.attrs,
        Item::Impl(x) => &x.attrs,
        Item::Macro(x) => &x.attrs,
        Item::Mod(x) => &x.attrs,
        Item::Static(x) => &x.attrs,
        Item::Struct(x) => &x.attrs,
        Item::Trait(x) => &x.attrs,
        Item::TraitAlias(x) => &x.attrs,
        Item::Type(x) => &x.attrs,
        Item::Union(x) => &x.attrs,
        Item::Use(x) => &x.attrs,
        _ => &[],
    }
}

fn impl_item_attrs(item: &syn::ImplItem) -> &[syn::Attribute] {
    match item {
        syn::ImplItem::Const(x) => &x.attrs,
        syn::ImplItem::Fn(x) => &x.attrs,
        syn::ImplItem::Type(x) => &x.attrs,
        syn::ImplItem::Macro(x) => &x.attrs,
        _ => &[],
    }
}

struct ImplItemList(Vec<syn::ImplItem>);

impl syn::parse::Parse for ImplItemList {
    fn parse(input: syn::parse::ParseStream<'_>) -> syn::Result<Self> {
        let mut items = Vec::new();
        while !input.is_empty() {
            items.push(input.parse()?);
        }
        Ok(Self(items))
    }
}

fn has_tait(items: &[Item]) -> bool {
    for item in items {
        match item {
            Item::Type(ty) => {
                let mut rpit = ImplTraitFinder { found: false };
                rpit.visit_type(&ty.ty);
                if rpit.found {
                    return true;
                }
            }
            Item::Mod(im) => {
                if let Some((_, sub)) = &im.content
                    && has_tait(sub)
                {
                    return true;
                }
            }
            Item::Macro(im) if im.ident.is_none() && is_cfg_macro(&im.mac) => {
                if let Ok(inner) = syn::parse2::<syn::File>(im.mac.tokens.clone())
                    && has_tait(&inner.items)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Strip non-doc comments (`// ...` and nested `/* ... */`) while strictly preserving
/// doc comments (`///`, `//!`, `/**`, `/*!`) and all string, raw-string, byte-string,
/// C-string, char, and byte literals.
fn strip_non_doc_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];

        // 1. Raw string literals: r"...", r#"..."#, br"...", br#"..."#, cr"...", cr#"..."#
        let prev_is_ident = i > 0 && (is_ident_byte(bytes[i - 1]) || bytes[i - 1] >= 0x80);
        if matches!(b, b'r' | b'b' | b'c') && !prev_is_ident {
            let mut j = i;
            if b == b'b' || b == b'c' {
                j += 1;
            }
            if j < len && bytes[j] == b'r' {
                let mut k = j + 1;
                let mut hashes = 0usize;
                while k < len && bytes[k] == b'#' {
                    hashes += 1;
                    k += 1;
                }
                if k < len && bytes[k] == b'"' {
                    k += 1;
                    while k < len {
                        if bytes[k] == b'"' {
                            let mut h = 0usize;
                            while h < hashes && k + 1 + h < len && bytes[k + 1 + h] == b'#' {
                                h += 1;
                            }
                            if h == hashes {
                                k += 1 + hashes;
                                break;
                            }
                        }
                        k += 1;
                    }
                    out.extend_from_slice(&bytes[i..k]);
                    i = k;
                    continue;
                }
            }
        }

        // 2. Normal / byte / C string literals: "...", b"...", c"..."
        if b == b'"' || (matches!(b, b'b' | b'c') && i + 1 < len && bytes[i + 1] == b'"' && !prev_is_ident)
        {
            let start = i;
            if b != b'"' {
                i += 1;
            }
            i += 1; // opening '"'
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.extend_from_slice(&bytes[start..i]);
            continue;
        }

        // 3. Char / byte literals ('a', '\'', '\\', '\x7f', '\u{1F600}', '"', b'x') vs lifetimes ('a, 'static)
        if b == b'\'' || (b == b'b' && i + 1 < len && bytes[i + 1] == b'\'' && !prev_is_ident) {
            let start = i;
            let quote_pos = if b == b'b' { i + 1 } else { i };
            if quote_pos + 1 < len && bytes[quote_pos + 1] == b'\\' {
                // Skip opening `'`, `\`, and the escaped byte (`'`, `\`, `n`, `x`, `u`, etc.),
                // then scan to the closing `'`.
                let mut k = (quote_pos + 3).min(len);
                while k < len {
                    if bytes[k] == b'\'' {
                        k += 1;
                        break;
                    }
                    k += 1;
                }
                out.extend_from_slice(&bytes[start..k]);
                i = k;
                continue;
            } else if quote_pos + 1 < len {
                if let Some(ch) = src[quote_pos + 1..].chars().next() {
                    let after_ch = quote_pos + 1 + ch.len_utf8();
                    if after_ch < len && bytes[after_ch] == b'\'' && ch != '\'' && ch != '\n' {
                        let end = after_ch + 1;
                        out.extend_from_slice(&bytes[start..end]);
                        i = end;
                        continue;
                    }
                }
            }
            out.push(b);
            i += 1;
            continue;
        }

        // 4. Line comments: `// ...`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let is_doc = i + 2 < len
                && (bytes[i + 2] == b'!'
                    || (bytes[i + 2] == b'/' && bytes.get(i + 3) != Some(&b'/')));
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            if is_doc {
                out.extend_from_slice(&bytes[start..i]);
            } else {
                let mut ws_trim = out.len();
                while ws_trim > 0 && matches!(out[ws_trim - 1], b' ' | b'\t') {
                    ws_trim -= 1;
                }
                if ws_trim == 0 || out[ws_trim - 1] == b'\n' {
                    out.truncate(ws_trim);
                    if i < len && bytes[i] == b'\n' {
                        i += 1;
                    }
                }
            }
            continue;
        }

        // 5. Block comments: `/* ... */` (nested!)
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let is_doc = i + 2 < len
                && (bytes[i + 2] == b'!'
                    || (bytes[i + 2] == b'*'
                        && !matches!(bytes.get(i + 3), Some(b'*' | b'/'))));
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if is_doc {
                out.extend_from_slice(&bytes[start..i]);
            } else {
                let prev_non_ws = out
                    .last()
                    .is_some_and(|&c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r'));
                let next_non_ws = bytes
                    .get(i)
                    .is_some_and(|&c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r'));
                if prev_non_ws && next_non_ws {
                    out.push(b' ');
                }
            }
            continue;
        }

        out.push(b);
        i += 1;
    }

    String::from_utf8(out).expect("strip_non_doc_comments preserves UTF-8")
}

struct StubCollector<'a> {
    src: &'a str,
    lines: &'a LineIndex,
    strip_cfg_test: bool,
    edits: Vec<Edit>,
}

impl<'a> StubCollector<'a> {
    fn record_block(&mut self, block: &Block) {
        let sp = block.brace_token.span.join();
        let Some(start) = self.lines.offset(sp.start(), self.src) else {
            return;
        };
        let Some(end) = self.lines.offset(sp.end(), self.src) else {
            return;
        };
        // Only stub bodies larger than `{ loop {} }` (11 bytes) that actually start with `{` and end with `}`.
        if end > start + 14
            && self.src.as_bytes().get(start) == Some(&b'{')
            && self.src.as_bytes().get(end - 1) == Some(&b'}')
        {
            self.edits.push(Edit {
                start,
                end,
                replacement: "{ loop {} }",
            });
        }
    }

    fn record_doc_attrs(&mut self, attrs: &[syn::Attribute]) {
        let bytes = self.src.as_bytes();
        for attr in attrs {
            if !is_strippable_doc_attr(attr) {
                continue;
            }
            let Some(mut start) = self.lines.offset(attr.pound_token.span.start(), self.src) else {
                continue;
            };
            let Some(mut end) = self
                .lines
                .offset(attr.bracket_token.span.join().end(), self.src)
            else {
                continue;
            };
            if start >= end || end > bytes.len() {
                continue;
            }

            // If this doc comment/attribute occupies an entire line, remove leading spaces and the trailing newline.
            let mut line_start = start;
            while line_start > 0 && matches!(bytes[line_start - 1], b' ' | b'\t') {
                line_start -= 1;
            }
            let at_line_start = line_start == 0 || bytes[line_start - 1] == b'\n';

            let mut line_end = end;
            while line_end < bytes.len() && matches!(bytes[line_end], b' ' | b'\t') {
                line_end += 1;
            }
            let at_line_end = if line_end < bytes.len() && bytes[line_end] == b'\n' {
                line_end += 1;
                true
            } else if line_end + 1 < bytes.len()
                && bytes[line_end] == b'\r'
                && bytes[line_end + 1] == b'\n'
            {
                line_end += 2;
                true
            } else {
                false
            };

            let replacement = if at_line_start && at_line_end {
                start = line_start;
                end = line_end;
                ""
            } else if start > 0
                && end < bytes.len()
                && is_ident_byte(bytes[start - 1])
                && is_ident_byte(bytes[end])
            {
                " "
            } else {
                ""
            };

            self.edits.push(Edit {
                start,
                end,
                replacement,
            });
        }
    }

    fn record_span_removal(&mut self, sp: proc_macro2::Span) {
        let Some(start) = self.lines.offset(sp.start(), self.src) else {
            return;
        };
        let Some(end) = self.lines.offset(sp.end(), self.src) else {
            return;
        };
        if start < end && end <= self.src.len() {
            self.edits.push(Edit {
                start,
                end,
                replacement: "",
            });
        }
    }

    fn visit_impl_items(&mut self, items: &[syn::ImplItem]) {
        for sub in items {
            if self.strip_cfg_test && has_cfg_test_attr(impl_item_attrs(sub)) {
                self.record_span_removal(sub.span());
                continue;
            }
            match sub {
                syn::ImplItem::Fn(m) => {
                    if can_stub_fn(&m.attrs, &m.sig, &m.block) {
                        self.record_block(&m.block);
                        if matches!(m.vis, syn::Visibility::Inherited) {
                            self.record_doc_attrs(&m.attrs);
                        }
                    }
                }
                syn::ImplItem::Const(c)
                    if matches!(c.vis, syn::Visibility::Inherited)
                        && is_ordinary_non_macro_attrs(&c.attrs) =>
                {
                    self.record_doc_attrs(&c.attrs);
                }
                syn::ImplItem::Type(t)
                    if matches!(t.vis, syn::Visibility::Inherited)
                        && is_ordinary_non_macro_attrs(&t.attrs) =>
                {
                    self.record_doc_attrs(&t.attrs);
                }
                syn::ImplItem::Macro(im) if is_cfg_macro(&im.mac) => {
                    if let Ok(inner) = syn::parse2::<ImplItemList>(im.mac.tokens.clone()) {
                        self.visit_impl_items(&inner.0);
                    }
                }
                _ => {}
            }
        }
    }

    fn visit_items(&mut self, items: &[Item]) {
        // Fail closed on modules that declare TAIT (`type Foo = impl Trait`) since sibling bodies may define it.
        if has_tait(items) {
            return;
        }
        for item in items {
            if self.strip_cfg_test && has_cfg_test_attr(item_attrs(item)) {
                self.record_span_removal(item.span());
                continue;
            }
            match item {
                Item::Fn(ItemFn {
                    vis,
                    attrs,
                    sig,
                    block,
                }) => {
                    if can_stub_fn(attrs, sig, block) {
                        self.record_block(block);
                        // Preserve `pub` docs so `#![deny(missing_docs)]` / `-D missing-docs` crates compile cleanly.
                        if matches!(vis, syn::Visibility::Inherited) {
                            self.record_doc_attrs(attrs);
                        }
                    }
                }
                Item::Impl(ii) => {
                    if ii.trait_.is_none()
                        && ii.attrs.is_empty()
                        && ii.generics.params.is_empty()
                        && ii.generics.where_clause.is_none()
                    {
                        self.visit_impl_items(&ii.items);
                    }
                }
                Item::Struct(s)
                    if matches!(s.vis, syn::Visibility::Inherited)
                        && is_ordinary_non_macro_attrs(&s.attrs) =>
                {
                    self.record_doc_attrs(&s.attrs);
                    for field in &s.fields {
                        if matches!(field.vis, syn::Visibility::Inherited)
                            && is_ordinary_non_macro_attrs(&field.attrs)
                        {
                            self.record_doc_attrs(&field.attrs);
                        }
                    }
                }
                Item::Enum(e)
                    if matches!(e.vis, syn::Visibility::Inherited)
                        && is_ordinary_non_macro_attrs(&e.attrs) =>
                {
                    self.record_doc_attrs(&e.attrs);
                    for variant in &e.variants {
                        if is_ordinary_non_macro_attrs(&variant.attrs) {
                            self.record_doc_attrs(&variant.attrs);
                            for field in &variant.fields {
                                if is_ordinary_non_macro_attrs(&field.attrs) {
                                    self.record_doc_attrs(&field.attrs);
                                }
                            }
                        }
                    }
                }
                Item::Union(u)
                    if matches!(u.vis, syn::Visibility::Inherited)
                        && is_ordinary_non_macro_attrs(&u.attrs) =>
                {
                    self.record_doc_attrs(&u.attrs);
                    for field in &u.fields.named {
                        if matches!(field.vis, syn::Visibility::Inherited)
                            && is_ordinary_non_macro_attrs(&field.attrs)
                        {
                            self.record_doc_attrs(&field.attrs);
                        }
                    }
                }
                Item::Trait(it)
                    if matches!(it.vis, syn::Visibility::Inherited)
                        && is_ordinary_non_macro_attrs(&it.attrs) =>
                {
                    self.record_doc_attrs(&it.attrs);
                }
                Item::Type(t)
                    if matches!(t.vis, syn::Visibility::Inherited)
                        && is_ordinary_non_macro_attrs(&t.attrs) =>
                {
                    self.record_doc_attrs(&t.attrs);
                }
                Item::Const(c)
                    if matches!(c.vis, syn::Visibility::Inherited)
                        && is_ordinary_non_macro_attrs(&c.attrs) =>
                {
                    self.record_doc_attrs(&c.attrs);
                }
                Item::Static(s)
                    if matches!(s.vis, syn::Visibility::Inherited)
                        && is_ordinary_non_macro_attrs(&s.attrs) =>
                {
                    self.record_doc_attrs(&s.attrs);
                }
                Item::Use(u)
                    if matches!(u.vis, syn::Visibility::Inherited)
                        && is_ordinary_non_macro_attrs(&u.attrs) =>
                {
                    self.record_doc_attrs(&u.attrs);
                }
                Item::Mod(im) => {
                    if matches!(im.vis, syn::Visibility::Inherited)
                        && is_ordinary_non_macro_attrs(&im.attrs)
                    {
                        self.record_doc_attrs(&im.attrs);
                    }
                    if !has_unsafe_stub_attr(&im.attrs)
                        && let Some((_, sub)) = &im.content
                    {
                        self.visit_items(sub);
                    }
                }
                Item::Macro(im) if im.ident.is_none() && is_cfg_macro(&im.mac) => {
                    if let Ok(inner) = syn::parse2::<syn::File>(im.mac.tokens.clone()) {
                        self.visit_items(&inner.items);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Replace eligible concrete function bodies in an unchanged sibling `.rs` file with `{ loop {} }`,
/// strip `#[cfg(test)]` items when `strip_cfg_test` is true, recurse into `cfg_*! { ... }` macros,
/// and strip non-doc comments (`//`, `/* */`) while strictly preserving doc comments (`///`, `//!`,
/// `/**`, `/*!`), literals, signatures, types, traits, const, async/RPIT/APIT bodies, and macros.
#[allow(dead_code)]
pub fn stub_sibling_source(src: &str) -> String {
    stub_sibling_source_opts(src, true)
}

pub fn stub_sibling_source_opts(src: &str, strip_cfg_test: bool) -> String {
    let Ok(file) = syn::parse_file(src) else {
        return src.to_string();
    };
    if has_tait(&file.items) {
        return src.to_string();
    }
    let lines = LineIndex::new(src);
    let mut col = StubCollector {
        src,
        lines: &lines,
        strip_cfg_test,
        edits: Vec::new(),
    };
    // Preserve crate-level inner docs (`//!`, `#![doc = ...]`) so `#![deny(missing_docs)]`
    // and `-D missing-docs` crates compile cleanly when sibling files are stubbed.
    col.visit_items(&file.items);

    let after_ast = if col.edits.is_empty() {
        src.to_string()
    } else {
        col.edits.sort_by_key(|e| e.start);
        // Filter out any overlapping edits defensively
        let mut merged: Vec<Edit> = Vec::with_capacity(col.edits.len());
        for edit in col.edits {
            if let Some(last) = merged.last()
                && edit.start < last.end
            {
                continue;
            }
            merged.push(edit);
        }

        let mut out = String::with_capacity(src.len() / 2);
        let mut cursor = 0usize;
        for edit in merged {
            out.push_str(&src[cursor..edit.start]);
            out.push_str(edit.replacement);
            cursor = edit.end;
        }
        out.push_str(&src[cursor..]);
        out
    };

    strip_non_doc_comments(&after_ast)
}

pub(crate) fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct FileStamp {
    mtime: SystemTime,
    len: u64,
}

#[derive(Clone)]
struct CachedStub {
    stamp: Option<FileStamp>,
    content_hash: u64,
    len: usize,
    stubbed: String,
}

#[derive(Default)]
struct StubCacheCounters {
    stat_hits: AtomicUsize,
    hash_hits: AtomicUsize,
    parses: AtomicUsize,
    canon_hits: AtomicUsize,
    canon_misses: AtomicUsize,
}

#[cfg(test)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StubCacheStats {
    pub stat_hits: usize,
    pub hash_hits: usize,
    pub parses: usize,
    pub canon_hits: usize,
    pub canon_misses: usize,
}

/// Thread-safe resident RAM cache of stubbed sibling `.rs` files and canonical paths.
///
/// Fast path checks `(mtime, len)` via a single `stat` syscall and skips `fs::read_to_string`,
/// hashing, and `syn::parse_file` when unchanged. On stamp change, falls back to `(content_hash, len)`
/// before re-parsing.
#[derive(Default, Clone)]
pub struct StubCache {
    inner: Arc<Mutex<HashMap<(PathBuf, bool), CachedStub>>>,
    canon_paths: Arc<Mutex<HashMap<PathBuf, PathBuf>>>,
    counters: Arc<StubCacheCounters>,
}

impl StubCache {
    pub fn canonicalize_cached(&self, path: &Path, cwd: &Path) -> PathBuf {
        let key = if path.is_absolute() {
            path.to_path_buf()
        } else {
            cwd.join(path)
        };
        {
            let guard = self.canon_paths.lock().unwrap();
            if let Some(canon) = guard.get(&key) {
                self.counters.canon_hits.fetch_add(1, Ordering::Relaxed);
                return canon.clone();
            }
        }
        let canon = fs::canonicalize(&key).unwrap_or_else(|_| key.clone());
        self.counters.canon_misses.fetch_add(1, Ordering::Relaxed);
        let mut guard = self.canon_paths.lock().unwrap();
        guard.insert(key, canon.clone());
        canon
    }

    pub fn get_or_stub(&self, path: &Path, strip_cfg_test: bool) -> std::io::Result<String> {
        let meta = fs::metadata(path)?;
        let now = SystemTime::now();
        // Racy-mtime guard: only trust `(mtime, len)` when mtime is strictly older than 2s
        // to avoid stale stubs on same-tick, same-length overwrites.
        let stamp = meta.modified().ok().and_then(|mtime| {
            let age = now.duration_since(mtime).ok()?;
            if age >= std::time::Duration::from_secs(2) {
                Some(FileStamp {
                    mtime,
                    len: meta.len(),
                })
            } else {
                None
            }
        });

        let cache_key = (path.to_path_buf(), strip_cfg_test);
        if stamp.is_some() {
            let guard = self.inner.lock().unwrap();
            if let Some(entry) = guard.get(&cache_key) {
                if entry.stamp == stamp {
                    self.counters.stat_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(entry.stubbed.clone());
                }
            }
        }

        let raw = fs::read_to_string(path)?;
        let content_hash = fnv1a_64(raw.as_bytes());
        let len = raw.len();

        {
            let mut guard = self.inner.lock().unwrap();
            if let Some(entry) = guard.get_mut(&cache_key) {
                if entry.content_hash == content_hash && entry.len == len {
                    entry.stamp = stamp;
                    self.counters.hash_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(entry.stubbed.clone());
                }
            }
        }

        let stubbed = stub_sibling_source_opts(&raw, strip_cfg_test);
        self.counters.parses.fetch_add(1, Ordering::Relaxed);
        let mut guard = self.inner.lock().unwrap();
        guard.insert(
            cache_key,
            CachedStub {
                stamp,
                content_hash,
                len,
                stubbed: stubbed.clone(),
            },
        );
        Ok(stubbed)
    }

    #[cfg(test)]
    pub fn stats(&self) -> StubCacheStats {
        StubCacheStats {
            stat_hits: self.counters.stat_hits.load(Ordering::Relaxed),
            hash_hits: self.counters.hash_hits.load(Ordering::Relaxed),
            parses: self.counters.parses.load(Ordering::Relaxed),
            canon_hits: self.counters.canon_hits.load(Ordering::Relaxed),
            canon_misses: self.counters.canon_misses.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stubs_concrete_fn_preserves_signatures() {
        let src = r#"
#[allow(dead_code)]
/// Doc comment is safe to keep.
pub fn normal_fn(x: i64, y: i64) -> i64 {
    let a = x + y;
    let b = a * 2;
    b + 3
}

pub struct Calc;

impl Calc {
    pub fn add(&self, x: i64, y: i64) -> i64 {
        let sum = x + y;
        sum * 2
    }
}
"#;
        let out = stub_sibling_source(src);
        assert!(
            out.contains("pub fn normal_fn(x: i64, y: i64) -> i64 { loop {} }"),
            "{out}"
        );
        assert!(
            out.contains("pub fn add(&self, x: i64, y: i64) -> i64 { loop {} }"),
            "{out}"
        );
    }

    #[test]
    fn preserves_attributed_const_async_rpit_macro_return_and_body_macros() {
        let src = r#"
#[inline]
pub fn inline_fn(x: i64) -> i64 {
    let a = x + 1;
    let b = a * 2;
    b + 3
}

#[async_trait]
pub fn async_trait_fn(x: i64) -> i64 {
    let a = x + 1;
    let b = a * 2;
    b + 3
}

pub const fn const_fn(x: i64) -> i64 {
    let a = x + 1;
    a + 2
}

pub async fn async_fn(x: i64) -> i64 {
    let a = x + 1;
    a + 2
}

pub fn rpit_fn(xs: &[i64]) -> impl Iterator<Item = i64> + '_ {
    xs.iter().copied()
}

pub fn macro_ret_fn(x: i64) -> my_ret_ty!(i64) {
    let a = x + 1;
    let b = a * 2;
    b + 3
}

pub fn macro_holder() -> i64 {
    macro_rules! m { () => { 1 }; }
    m!()
}
"#;
        let out = stub_sibling_source(src);
        assert!(
            !out.contains("{ loop {} }"),
            "none of these functions should be stubbed:\n{out}"
        );
        assert_eq!(out, src);
    }

    #[test]
    fn skips_entire_file_when_tait_is_present() {
        let src = r#"
type Hidden = impl core::fmt::Debug;

pub fn normal_sibling(x: i64) -> i64 {
    let a = x + 1;
    let b = a * 2;
    b + 3
}
"#;
        let out = stub_sibling_source(src);
        assert!(!out.contains("{ loop {} }"), "{out}");
        assert_eq!(out, src);
    }

    #[test]
    fn stub_cache_invalidates_on_same_length_content_edit() {
        let dir = std::env::temp_dir().join(format!("brs_stub_cache_test_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sibling.rs");

        let v1 = "pub fn alpha_fn(x: i64) -> i64 {\n    let a = x + 1;\n    let b = a * 2;\n    b + 3\n}\n";
        let v2 = "pub fn bravo_fn(x: i64) -> i64 {\n    let a = x + 1;\n    let b = a * 2;\n    b + 3\n}\n";
        assert_eq!(v1.len(), v2.len());
        assert_ne!(fnv1a_64(v1.as_bytes()), fnv1a_64(v2.as_bytes()));

        let cache = StubCache::default();

        fs::write(&path, v1).unwrap();
        let out1 = cache.get_or_stub(&path, true).unwrap();
        assert_eq!(out1, "pub fn alpha_fn(x: i64) -> i64 { loop {} }\n");

        // Cache hit on unchanged content.
        let out1_cached = cache.get_or_stub(&path, true).unwrap();
        assert_eq!(out1_cached, out1);

        // Same-length overwrite must invalidate the cache even within the same mtime tick.
        fs::write(&path, v2).unwrap();
        let out2 = cache.get_or_stub(&path, true).unwrap();
        assert_eq!(out2, "pub fn bravo_fn(x: i64) -> i64 { loop {} }\n");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stub_cache_hit_without_reparsing_and_cached_canonicalize() {
        let dir = std::env::temp_dir().join(format!(
            "brs_stub_cache_hit_test_{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rel = Path::new("sibling_hit.rs");
        let abs = dir.join(rel);
        let src = "pub fn stable_fn(x: i64) -> i64 {\n    let a = x + 1;\n    let b = a * 2;\n    b + 3\n}\n";
        fs::write(&abs, src).unwrap();

        let cache = StubCache::default();
        let canon1 = cache.canonicalize_cached(rel, &dir);
        let canon2 = cache.canonicalize_cached(rel, &dir);
        assert_eq!(canon1, canon2);

        let out1 = cache.get_or_stub(&canon1, true).unwrap();
        let out2 = cache.get_or_stub(&canon1, true).unwrap();
        assert_eq!(out1, "pub fn stable_fn(x: i64) -> i64 { loop {} }\n");
        assert_eq!(out2, out1);

        // Freshly written (<2s racy window) hits content-hash cache without re-parsing.
        let stats_racy = cache.stats();
        assert_eq!(stats_racy.canon_misses, 1, "expected 1 canonicalize syscall");
        assert_eq!(stats_racy.canon_hits, 1, "expected 1 canonicalize cache hit");
        assert_eq!(stats_racy.parses, 1, "expected only 1 syn parse");
        assert_eq!(stats_racy.hash_hits, 1, "racy mtime must verify content hash");

        // Once mtime is settled (>=2s old), stat fast path skips file reads completely.
        let old_time = SystemTime::now() - std::time::Duration::from_secs(5);
        fs::File::options()
            .write(true)
            .open(&canon1)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        let _ = cache.get_or_stub(&canon1, true).unwrap(); // populates settled stamp (hash hit)
        let out3 = cache.get_or_stub(&canon1, true).unwrap(); // hits stat fast path!
        assert_eq!(out3, out1);

        let stats = cache.stats();
        assert_eq!(stats.parses, 1, "expected only 1 syn parse across settled hits");
        assert_eq!(stats.stat_hits, 1, "expected stat fast-path hit on settled file");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stub_cache_invalidates_on_file_edit() {
        let dir = std::env::temp_dir().join(format!(
            "brs_stub_cache_edit_test_{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("edited.rs");

        let v1 = "pub fn v1_fn(x: i64) -> i64 {\n    let a = x + 1;\n    let b = a * 2;\n    b + 3\n}\n";
        let v2 = "pub fn v2_fn_longer(x: i64, y: i64) -> i64 {\n    let a = x + y;\n    let b = a * 2;\n    b + 3\n}\n";
        let cache = StubCache::default();

        fs::write(&path, v1).unwrap();
        let out1 = cache.get_or_stub(&path, true).unwrap();
        assert_eq!(out1, "pub fn v1_fn(x: i64) -> i64 { loop {} }\n");
        assert_eq!(cache.stats().parses, 1);

        fs::write(&path, v2).unwrap();
        let out2 = cache.get_or_stub(&path, true).unwrap();
        assert_eq!(out2, "pub fn v2_fn_longer(x: i64, y: i64) -> i64 { loop {} }\n");
        assert_eq!(cache.stats().parses, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unified_gate_eligibility_rejects_hazards_and_allows_inline_never() {
        let src = r#"
#[inline(never)]
#[allow(dead_code)]
/// Allowed inline(never) concrete fn should be stubbed.
pub fn allowed_inline_never(x: i64, y: i64) -> i64 {
    let a = x + y;
    let b = a * 2;
    b + 3
}

#[inline(always)]
pub fn rejected_inline_always(x: i64) -> i64 {
    let a = x + 1;
    let b = a * 2;
    b + 3
}

pub fn rejected_apit(x: impl Copy) -> usize {
    let _ = x;
    let a = 1usize;
    a + 2
}

pub unsafe fn rejected_unsafe(x: i64) -> i64 {
    let a = x + 1;
    let b = a * 2;
    b + 3
}

pub extern "C" fn rejected_abi(x: i64) -> i64 {
    let a = x + 1;
    let b = a * 2;
    b + 3
}

pub fn rejected_generic<T>(x: T) -> T {
    let y = x;
    let z = y;
    z
}

pub fn rejected_where(x: i64) -> i64
where
    i64: Copy,
{
    let a = x + 1;
    let b = a * 2;
    b + 3
}

pub fn rejected_nested_impl(x: i64) -> i64 {
    struct Local;
    impl Default for Local {
        fn default() -> Self {
            Local
        }
    }
    x + 1
}

pub fn rejected_nested_static(x: i64) -> i64 {
    static S: i64 = 1;
    x + S
}

pub fn rejected_nested_type(x: i64) -> i64 {
    type LocalI64 = i64;
    let a: LocalI64 = x + 1;
    a + 2
}

pub fn rejected_nested_extern(x: i64) -> i64 {
    unsafe extern "C" {
        fn ext_sym() -> i64;
    }
    x + 1
}

pub fn rejected_out_of_line_mod(x: i64) -> i64 {
    mod external_sub;
    let a = x + 1;
    a + 2
}

pub fn rejected_nested_pub_const(x: i64) -> i64 {
    pub const C: i64 = 7;
    x + C
}

pub fn rejected_asset_macro() -> &'static str {
    let s = include_str!("Cargo.toml");
    s
}

pub struct Boxed<T>(T);

impl<T> Boxed<T> {
    pub fn generic_impl_method(&self) -> usize {
        let a = 1usize;
        let b = a + 2;
        b + 3
    }
}

pub trait Marker {
    fn mark(&self) -> i64;
}

impl Marker for Boxed<i64> {
    fn mark(&self) -> i64 {
        let a = self.0 + 1;
        let b = a * 2;
        b + 3
    }
}

#[allow(dead_code)]
impl Boxed<i64> {
    pub fn attributed_impl_method(&self) -> i64 {
        let a = self.0 + 1;
        let b = a * 2;
        b + 3
    }
}
"#;
        let out = stub_sibling_source(src);
        assert!(
            out.contains("pub fn allowed_inline_never(x: i64, y: i64) -> i64 { loop {} }"),
            "expected #[inline(never)] fn to be stubbed:\n{out}"
        );
        assert!(
            out.contains("Allowed inline(never)"),
            "expected pub fn doc comment to be preserved for missing_docs crates:\n{out}"
        );
        // Only `allowed_inline_never` should have been stubbed!
        assert_eq!(
            out.matches("{ loop {} }").count(),
            1,
            "unexpected extra stubbed bodies:\n{out}"
        );
        // Verify stubbed output is still valid Rust.
        syn::parse_file(&out).expect("stubbed output must parse as valid Rust");
    }

    #[test]
    fn strips_private_doc_comments_preserves_pub_and_derive_docs_and_reduces_bytes() {
        let src = r#"//! Crate-level inner documentation must stay for missing_docs crates.
#![deny(missing_docs)]
#![allow(dead_code)]

/// Public derive struct docs MUST stay for clap/schemars/missing_docs.
#[derive(Debug, Clone)]
pub struct PublicCli {
    /// Public flag description read by derive proc macros.
    pub flag: bool,
}

/// Private helper struct documentation explaining internal queue layout.
/// Second paragraph of private documentation that rustc never needs for missing_docs.
#[repr(C)]
#[cfg(unix)]
struct PrivateHandle {
    /// Private field documentation explaining the worker identifier.
    /// More private field prose that rustc_driver does not need to re-lex.
    id: u64,
    #[doc = "Explicit private field doc attr."]
    flags: u32,
}

/// Private enum documentation explaining internal state transitions in detail.
enum PrivateState {
    /// Idle variant documentation with multi-line explanation.
    Idle,
    /// Running variant documentation with multi-line explanation.
    Running {
        /// Epoch counter documentation.
        epoch: u64,
    },
}

/// Private concrete function documentation line 1.
/// Private concrete function documentation line 2.
/// Private concrete function documentation line 3.
#[doc = "Private concrete fn explicit doc attr."]
#[allow(unused_variables)]
fn schedule_work(h: &PrivateHandle, count: u64) -> u64 {
    let mut acc = h.id;
    for i in 0..count {
        acc = acc.wrapping_add(i * 31 + u64::from(h.flags));
    }
    acc
}

/// Macro-attributed fn doc comment must be preserved verbatim.
#[custom_proc_macro]
fn macro_fn(x: i64) -> i64 {
    let a = x + 1;
    let b = a * 2;
    b + 3
}

/// Asset-backed doc attribute must be preserved verbatim.
#[doc = include_str!("README.md")]
const VERSION: &str = "1.0.0";
"#;
        let out = stub_sibling_source(src);
        syn::parse_file(&out).expect("stripped+stubbed output must parse as valid Rust");

        // Private doc comments stripped.
        assert!(!out.contains("Private helper struct documentation"), "{out}");
        assert!(!out.contains("Private field documentation"), "{out}");
        assert!(!out.contains("Explicit private field doc attr"), "{out}");
        assert!(!out.contains("Private enum documentation"), "{out}");
        assert!(!out.contains("Idle variant documentation"), "{out}");
        assert!(!out.contains("Private concrete function documentation"), "{out}");
        assert!(!out.contains("Private concrete fn explicit doc attr"), "{out}");

        // Crate-level, pub, and derive doc comments preserved!
        assert!(out.contains("Crate-level inner documentation must stay"), "{out}");
        assert!(out.contains("Public derive struct docs MUST stay"), "{out}");
        assert!(out.contains("Public flag description read by derive proc macros"), "{out}");

        // Semantic attrs preserved.
        assert!(out.contains("#![deny(missing_docs)]"), "{out}");
        assert!(out.contains("#![allow(dead_code)]"), "{out}");
        assert!(out.contains("#[derive(Debug, Clone)]"), "{out}");
        assert!(out.contains("#[repr(C)]"), "{out}");
        assert!(out.contains("#[cfg(unix)]"), "{out}");
        assert!(out.contains("#[allow(unused_variables)]"), "{out}");
        assert!(out.contains("#[doc = include_str!(\"README.md\")]"), "{out}");

        // Macro-attributed fn and its doc comment preserved verbatim.
        assert!(out.contains("Macro-attributed fn doc comment must be preserved"), "{out}");
        assert!(out.contains("#[custom_proc_macro]"), "{out}");

        // Concrete body stubbed.
        assert!(
            out.contains("fn schedule_work(h: &PrivateHandle, count: u64) -> u64 { loop {} }"),
            "{out}"
        );

        let before = src.len();
        let after = out.len();
        let pct = ((before - after) as f64 / before as f64) * 100.0;
        assert!(
            pct >= 35.0,
            "expected >=35% byte reduction on private-doc fixture, got {pct:.1}% ({before}B -> {after}B)"
        );
    }

    #[test]
    fn strips_non_doc_comments_and_preserves_doc_comments_and_literals() {
        let src = r##"//! Inner line doc comment must stay.
/*! Inner block doc comment must stay. */

// Regular line comment should be stripped.
/* Regular block /* with nested comment */ should be stripped. */
/// Outer line doc comment must stay.
/** Outer block doc comment must stay. */
pub const URL: &str = "https://example.com /* not a comment */";
pub const RAW: &str = r#"// not a comment /* also not */"#;
pub const QUOTE_CH: char = '"';
pub const SLASH_CH: char = '/';
pub fn/*inline comment*/with_lifetime<'a>(s: &'a str) -> &'a str {
    // trailing comment inside generic body
    s
}
"##;
        let out = stub_sibling_source_opts(src, true);
        syn::parse_file(&out).expect("comment-stripped output must parse");

        assert!(out.contains("//! Inner line doc comment must stay."), "{out}");
        assert!(out.contains("/*! Inner block doc comment must stay. */"), "{out}");
        assert!(out.contains("/// Outer line doc comment must stay."), "{out}");
        assert!(out.contains("/** Outer block doc comment must stay. */"), "{out}");
        assert!(out.contains("\"https://example.com /* not a comment */\""), "{out}");
        assert!(out.contains("r#\"// not a comment /* also not */\"#"), "{out}");
        assert!(out.contains("pub const QUOTE_CH: char = '\"';"), "{out}");
        assert!(out.contains("pub fn with_lifetime<'a>"), "{out}");
        assert!(!out.contains("Regular line comment"), "{out}");
        assert!(!out.contains("Regular block"), "{out}");
        assert!(!out.contains("with nested comment"), "{out}");
        assert!(!out.contains("trailing comment inside generic body"), "{out}");
    }

    #[test]
    fn escaped_char_byte_and_string_literals_never_desync_comment_stripper() {
        let src = r#"
pub const BACKSLASH_CH: char = '\\';
pub const APOSTROPHE_CH: char = '\'';
pub const HEX_CH: char = '\x7f';
pub const UNICODE_CH: char = '\u{1F600}';
pub const BACKSLASH_BYTE: u8 = b'\\';
pub const APOSTROPHE_BYTE: u8 = b'\'';
pub const KEEP_STR_1: &str = "it's // keep"; // strip me 1
pub const KEEP_STR_2: &str = "escaped quote \" // keep 2"; // strip me 2
pub const KEEP_STR_3: &str = "trailing backslash \\"; // strip me 3
pub const KEEP_BYTES: &[u8] = b"bytes \" // keep 4"; // strip me 4
pub fn lifetime_ok<'a>(x: &'a str, _y: &'static str) -> &'a str {
    let _ = ('\\', '\'', b'\\', b'\'');
    let _s = "it's // keep inside fn"; // strip me 5
    x
}
"#;
        let out = stub_sibling_source_opts(src, true);
        syn::parse_file(&out).expect("escaped-literal stripped output must parse");

        assert!(out.contains("pub const BACKSLASH_CH: char = '\\\\';"), "{out}");
        assert!(out.contains("pub const APOSTROPHE_CH: char = '\\'';"), "{out}");
        assert!(out.contains("pub const HEX_CH: char = '\\x7f';"), "{out}");
        assert!(out.contains("pub const UNICODE_CH: char = '\\u{1F600}';"), "{out}");
        assert!(out.contains("pub const BACKSLASH_BYTE: u8 = b'\\\\';"), "{out}");
        assert!(out.contains("pub const APOSTROPHE_BYTE: u8 = b'\\'';"), "{out}");
        assert!(out.contains("pub const KEEP_STR_1: &str = \"it's // keep\";"), "{out}");
        assert!(out.contains("pub const KEEP_STR_2: &str = \"escaped quote \\\" // keep 2\";"), "{out}");
        assert!(out.contains("pub const KEEP_STR_3: &str = \"trailing backslash \\\\\";"), "{out}");
        assert!(out.contains("pub const KEEP_BYTES: &[u8] = b\"bytes \\\" // keep 4\";"), "{out}");
        assert!(out.contains("\"it's // keep inside fn\""), "{out}");

        assert!(!out.contains("strip me 1"), "{out}");
        assert!(!out.contains("strip me 2"), "{out}");
        assert!(!out.contains("strip me 3"), "{out}");
        assert!(!out.contains("strip me 4"), "{out}");
        assert!(!out.contains("strip me 5"), "{out}");
    }

    #[test]
    fn strips_cfg_test_only_when_flag_enabled_and_recurses_into_cfg_macros() {
        let src = r#"
cfg_foo! {
    pub fn heavy(x: i64) -> i64 {
        let a = x + 1;
        let b = a * 2;
        b + 3
    }

    pub async fn not_send() {
        let rc = std::rc::Rc::new(());
        std::future::ready(()).await;
        drop(rc);
    }
}

#[cfg(test)]
mod tests {
    pub fn helper_only_in_tests() -> i64 { 42 }
}

#[cfg(any(test, feature = "test-util"))]
pub fn kept_for_any_cfg() -> i64 {
    let a = 1;
    let b = a + 2;
    b + 3
}
"#;
        let stripped = stub_sibling_source_opts(src, true);
        syn::parse_file(&stripped).expect("stripped output must parse");
        assert!(
            stripped.contains("pub fn heavy(x: i64) -> i64 { loop {} }"),
            "concrete fn inside cfg_foo! should be stubbed:\n{stripped}"
        );
        assert!(
            stripped.contains("std::rc::Rc::new(())"),
            "async fn inside cfg_foo! must NOT be stubbed:\n{stripped}"
        );
        assert!(
            !stripped.contains("helper_only_in_tests"),
            "#[cfg(test)] mod should be stripped when strip_cfg_test=true:\n{stripped}"
        );
        assert!(
            stripped.contains("kept_for_any_cfg"),
            "#[cfg(any(test, ...))] must NOT be stripped:\n{stripped}"
        );

        let kept_tests = stub_sibling_source_opts(src, false);
        syn::parse_file(&kept_tests).expect("kept_tests output must parse");
        assert!(
            kept_tests.contains("helper_only_in_tests"),
            "#[cfg(test)] mod MUST be preserved when strip_cfg_test=false:\n{kept_tests}"
        );
    }
}
