//! Pure, sans-IO span-preserving source splicer and recursive `pub(super)` submodule
//! bridge generator for `HotRunner`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use quote::ToTokens;
use syn::spanned::Spanned;
use syn::{Item, ItemFn, Visibility};

use super::{arbitrary_fn_sig, scalar_fn_sig};
use crate::gate::check_fn_isolation_eligibility;
use crate::test_purity::{CratePurityGraph, TestKind, test_fn_kind};

pub(super) struct LineIndex {
    line_starts: Vec<usize>,
}

impl LineIndex {
    pub(super) fn new(src: &str) -> Self {
        let mut line_starts = vec![0usize];
        for (idx, b) in src.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(idx + 1);
            }
        }
        Self { line_starts }
    }

    pub(super) fn byte_offset(&self, src: &str, lc: proc_macro2::LineColumn) -> Option<usize> {
        if lc.line == 0 || lc.line > self.line_starts.len() {
            return None;
        }
        let line_start = self.line_starts[lc.line - 1];
        let line_end = self
            .line_starts
            .get(lc.line)
            .copied()
            .unwrap_or(src.len());
        let slice = src.get(line_start..line_end)?;
        if lc.column == 0 {
            return Some(line_start);
        }
        let mut count = 0usize;
        for (rel_byte, ch) in slice.char_indices() {
            if count == lc.column {
                return Some(line_start + rel_byte);
            }
            count += 1;
            if count == lc.column {
                return Some(line_start + rel_byte + ch.len_utf8());
            }
        }
        if count == lc.column {
            Some(line_end)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct ByteEdit {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) replacement: String,
}

pub(super) fn apply_byte_edits(src: &str, mut edits: Vec<ByteEdit>) -> Result<String, String> {
    if edits.is_empty() {
        return Ok(src.to_string());
    }
    edits.sort_by_key(|e| (e.start, e.end));
    let mut out = String::with_capacity(src.len() + 256);
    let mut cursor = 0usize;
    for edit in edits {
        if edit.start < cursor || edit.end < edit.start || edit.end > src.len() {
            return Err(format!(
                "overlapping or out-of-bounds byte edit {}..{} (cursor {})",
                edit.start, edit.end, cursor
            ));
        }
        if !src.is_char_boundary(edit.start) || !src.is_char_boundary(edit.end) {
            return Err(format!(
                "non-utf8 byte edit boundary {}..{}",
                edit.start, edit.end
            ));
        }
        out.push_str(&src[cursor..edit.start]);
        out.push_str(&edit.replacement);
        cursor = edit.end;
    }
    out.push_str(&src[cursor..]);
    Ok(out)
}

fn blank_preserving_newlines(slice: &str) -> String {
    slice
        .chars()
        .map(|c| if c == '\n' || c == '\r' { c } else { ' ' })
        .collect()
}

fn attr_byte_range(
    src: &str,
    attr: &syn::Attribute,
    line_idx: &LineIndex,
) -> Option<std::ops::Range<usize>> {
    let start = line_idx.byte_offset(src, attr.pound_token.span.start())?;
    let end = line_idx.byte_offset(src, attr.bracket_token.span.close().end())?;
    (start <= end && src.is_char_boundary(start) && src.is_char_boundary(end))
        .then_some(start..end)
}

fn sig_start_span(sig: &syn::Signature) -> proc_macro2::Span {
    if let Some(tok) = &sig.constness {
        return tok.span;
    }
    if let Some(tok) = &sig.asyncness {
        return tok.span;
    }
    if let Some(tok) = &sig.unsafety {
        return tok.span;
    }
    if let Some(abi) = &sig.abi {
        return abi.extern_token.span;
    }
    sig.fn_token.span
}

fn item_fn_insert_pos(src: &str, item_fn: &ItemFn, line_idx: &LineIndex) -> Option<usize> {
    let span = if matches!(item_fn.vis, Visibility::Inherited) {
        sig_start_span(&item_fn.sig)
    } else {
        item_fn.vis.span()
    };
    line_idx.byte_offset(src, span.start())
}

fn collapse_single_line(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
}

fn mod_has_disqualifying_cfg_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| a.path().is_ident("cfg_attr"))
}

/// Extract a single safe relative literal `#[path = "..."]` attribute on a module.
/// Returns `Ok(None)` if no `#[path]` is present, `Ok(Some(rel))` if valid, or `Err(())`
/// if `#[path]` is non-literal, duplicated, absolute, or escapes via `..`.
fn extract_literal_mod_path(attrs: &[syn::Attribute]) -> Result<Option<String>, ()> {
    let mut found: Option<String> = None;
    for attr in attrs {
        if !attr.path().is_ident("path") {
            continue;
        }
        if found.is_some() {
            return Err(());
        }
        if let syn::Meta::NameValue(nv) = &attr.meta
            && let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
        {
            let raw = s.value();
            let p = Path::new(&raw);
            if p.is_absolute()
                || p.components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(());
            }
            found = Some(raw);
        } else {
            return Err(());
        }
    }
    Ok(found)
}

/// Collect any non-`#[cfg(test)]` `#[cfg(...)]` attributes on a module as a single-line
/// prefix string (e.g. `"#[cfg(not(target_arch = \"wasm32\"))] "`) to guard bridge calls.
fn extract_non_test_cfg_prefix(attrs: &[syn::Attribute]) -> String {
    let mut out = String::new();
    for attr in attrs {
        if attr.path().is_ident("cfg") && !crate::test_purity::is_cfg_test_attr(attr) {
            out.push_str(&collapse_single_line(&attr.to_token_stream().to_string()));
            out.push(' ');
        }
    }
    out
}

/// Exact calling convention and scalar signature generated for a `HotRunner` trampoline slot.
/// Stored at `build_and_load` time so neither Tier-1 Cranelift nor Tier-2 `compile_rustc_patch`
/// ever transmutes across a mismatched ABI or signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SlotAbi {
    CUnwindScalar { params: Vec<String>, ret: String },
    NativeRust,
}

fn resolve_out_of_line_in_map(
    file_map: &BTreeMap<PathBuf, (&str, &syn::File)>,
    cur_file: &Path,
    use_parent_dir: bool,
    inline_mod_segs: &[String],
    child_mod_name: &str,
    explicit_path: Option<&str>,
) -> Option<PathBuf> {
    let parent = cur_file.parent()?;
    let is_mod_rs = cur_file
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n == "mod.rs");
    let mut base_dir = if use_parent_dir || is_mod_rs {
        parent.to_path_buf()
    } else {
        let stem = cur_file.file_stem()?.to_str()?;
        parent.join(stem)
    };
    for seg in inline_mod_segs {
        base_dir = base_dir.join(seg);
    }
    if let Some(rel) = explicit_path {
        let cand = base_dir.join(rel);
        if file_map.contains_key(&cand) {
            return Some(cand);
        }
        return None;
    }
    let clean_name = child_mod_name.strip_prefix("r#").unwrap_or(child_mod_name);
    let mut fname = String::with_capacity(clean_name.len() + 3);
    fname.push_str(clean_name);
    fname.push_str(".rs");
    let cand_a = base_dir.join(&fname);
    if file_map.contains_key(&cand_a) {
        return Some(cand_a);
    }
    let cand_b = base_dir.join(clean_name).join("mod.rs");
    if file_map.contains_key(&cand_b) {
        return Some(cand_b);
    }
    None
}

pub(super) struct InstrumentedCrate {
    pub(super) files: BTreeMap<PathBuf, String>,
    pub(super) has_patches: bool,
    pub(super) has_tests: bool,
}

struct ModBridgeSummary {
    bridge_ident: String,
    has_patches: bool,
    has_tests: bool,
}

#[derive(Default)]
struct ScopeBridgeAcc {
    slots: Vec<String>,
    patch_arms: Vec<String>,
    has_patch_arms: Vec<String>,
    test_arms: Vec<String>,
    has_test_arms: Vec<String>,
    expect_panic_arms: Vec<String>,
    child_patches: Vec<String>,
    child_has_patches: Vec<String>,
    child_tests: Vec<String>,
    child_has_tests: Vec<String>,
    child_expect_panics: Vec<String>,
}

impl ScopeBridgeAcc {
    fn has_patches(&self) -> bool {
        !self.patch_arms.is_empty() || !self.child_patches.is_empty()
    }

    fn has_tests(&self) -> bool {
        !self.test_arms.is_empty() || !self.child_tests.is_empty()
    }
}

struct InstrumentCtx<'a> {
    crate_name: &'a str,
    src_root: PathBuf,
    file_map: BTreeMap<PathBuf, (&'a str, &'a syn::File)>,
    purity: &'a CratePurityGraph,
    visited_files: BTreeSet<PathBuf>,
    next_bridge_id: usize,
    patchable_fns: &'a mut BTreeSet<String>,
    patchable_abis: &'a mut BTreeMap<String, SlotAbi>,
    registered_tests: &'a mut BTreeSet<String>,
    out_files: BTreeMap<PathBuf, String>,
}

fn qualify_item_name(crate_name: &str, mod_prefix: &[String], item_name: &str) -> String {
    let mut qual = String::with_capacity(crate_name.len() + item_name.len() + 16);
    qual.push_str(crate_name);
    for seg in mod_prefix {
        qual.push_str("::");
        qual.push_str(seg);
    }
    qual.push_str("::");
    qual.push_str(item_name);
    qual
}

fn push_blank_attr_edits(
    raw_src: &str,
    attrs: &[syn::Attribute],
    line_idx: &LineIndex,
    predicate: fn(&syn::Attribute) -> bool,
    edits: &mut Vec<ByteEdit>,
) {
    for attr in attrs {
        if predicate(attr)
            && let Some(range) = attr_byte_range(raw_src, attr, line_idx)
        {
            edits.push(ByteEdit {
                start: range.start,
                end: range.end,
                replacement: blank_preserving_newlines(&raw_src[range.clone()]),
            });
        }
    }
}

fn is_test_or_should_panic_attr(attr: &syn::Attribute) -> bool {
    attr.path().is_ident("test") || attr.path().is_ident("should_panic")
}

impl<'a> InstrumentCtx<'a> {
    fn alloc_bridge_ident(&mut self) -> String {
        let id = self.next_bridge_id;
        self.next_bridge_id += 1;
        let mut s = String::with_capacity(24);
        let _ = write!(s, "__carnage_bridge_{id}");
        s
    }

    fn instrument_file(
        &mut self,
        canon_file: &Path,
        ancestor_files: &[PathBuf],
        loaded_via_path_attr: bool,
        mod_prefix: &[String],
        in_cfg_test: bool,
    ) -> Result<Option<ModBridgeSummary>, String> {
        if !self.visited_files.insert(canon_file.to_path_buf()) {
            return Ok(None);
        }
        let Some(&(raw_src, parsed)) = self.file_map.get(canon_file) else {
            return Ok(None);
        };
        let is_root = canon_file == self.src_root.as_path();
        let use_parent_dir = is_root || loaded_via_path_attr;
        let shadows_scalar = crate::test_purity::file_shadows_scalar_primitives(parsed);
        let line_idx = LineIndex::new(raw_src);
        let mut edits = Vec::new();

        let mut scope_files = ancestor_files.to_vec();
        if !scope_files.iter().any(|p| p == canon_file) {
            scope_files.push(canon_file.to_path_buf());
        }

        let mod_is_pure_test_scope = in_cfg_test
            && self.purity.test_mod_is_pure(&scope_files, None, &parsed.items);

        let bridge_ident = self.alloc_bridge_ident();
        let mut acc = ScopeBridgeAcc::default();

        self.instrument_items(
            canon_file,
            &scope_files,
            use_parent_dir,
            raw_src,
            &line_idx,
            &parsed.items,
            mod_prefix,
            &[],
            in_cfg_test,
            mod_is_pure_test_scope,
            shadows_scalar,
            &bridge_ident,
            &mut edits,
            &mut acc,
        )?;

        let has_patches = acc.has_patches();
        let has_tests = acc.has_tests();

        let mut transformed = apply_byte_edits(raw_src, edits)
            .map_err(|e| format!("splice {}: {e}", canon_file.display()))?;

        if has_patches || has_tests {
            let vis = if is_root { "" } else { "pub(super) " };
            let bridge_src = build_bridge_module_code(vis, &bridge_ident, &acc, false);
            transformed.push('\n');
            transformed.push_str(&bridge_src);
            transformed.push('\n');
        }

        if is_root {
            if has_patches {
                let _ = write!(
                    transformed,
                    "\n#[doc(hidden)]\n#[allow(dead_code, missing_docs, unused, non_snake_case, non_upper_case_globals)]\npub fn __carnage_patch_crate(name: &str, ptr: usize) -> i32 {{\n    {bridge_ident}::patch(name, ptr)\n}}\n#[doc(hidden)]\n#[allow(dead_code, missing_docs, unused, non_snake_case, non_upper_case_globals)]\npub fn __carnage_has_patch_crate(name: &str) -> bool {{\n    {bridge_ident}::has_patch(name)\n}}\n"
                );
            }
            if has_tests {
                let _ = write!(
                    transformed,
                    "\n#[doc(hidden)]\n#[allow(dead_code, missing_docs, unused, non_snake_case, non_upper_case_globals)]\npub fn __carnage_run_crate_test(name: &str) -> i32 {{\n    {bridge_ident}::run_test(name)\n}}\n#[doc(hidden)]\n#[allow(dead_code, missing_docs, unused, non_snake_case, non_upper_case_globals)]\npub fn __carnage_has_test_crate(name: &str) -> bool {{\n    {bridge_ident}::has_test(name)\n}}\n#[doc(hidden)]\n#[allow(dead_code, missing_docs, unused, non_snake_case, non_upper_case_globals)]\npub fn __carnage_test_expect_panic_crate(name: &str) -> ::core::option::Option<::core::option::Option<&'static str>> {{\n    {bridge_ident}::expect_panic(name)\n}}\n"
                );
            }
        }

        self.out_files.insert(canon_file.to_path_buf(), transformed);

        if has_patches || has_tests {
            Ok(Some(ModBridgeSummary {
                bridge_ident,
                has_patches,
                has_tests,
            }))
        } else {
            Ok(None)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_instrument_prod_fn(
        &mut self,
        raw_src: &str,
        line_idx: &LineIndex,
        item_fn: &ItemFn,
        mod_prefix: &[String],
        shadows_scalar: bool,
        is_unique: bool,
        bridge_ident: &str,
        edits: &mut Vec<ByteEdit>,
        acc: &mut ScopeBridgeAcc,
    ) {
        let is_test_or_cfg_test = item_fn.attrs.iter().any(|a| {
            a.path().is_ident("test") || crate::test_purity::is_cfg_test_attr(a)
        });
        if is_test_or_cfg_test {
            return;
        }
        let has_inner_attr = item_fn
            .attrs
            .iter()
            .any(|a| matches!(a.style, syn::AttrStyle::Inner(_)));
        if item_fn.sig.unsafety.is_some()
            || item_fn.sig.abi.is_some()
            || has_inner_attr
            || !is_unique
            || check_fn_isolation_eligibility(item_fn).is_err()
        {
            return;
        }
        let fn_slot_spec = if !shadows_scalar
            && let Some((params, param_types, ret_ty)) = scalar_fn_sig(item_fn)
        {
            let param_types_owned: Vec<String> =
                param_types.into_iter().map(str::to_string).collect();
            let ret_ty_owned = ret_ty.to_string();
            Some((
                params,
                param_types_owned.clone(),
                ret_ty_owned.clone(),
                "extern \"C-unwind\" fn",
                SlotAbi::CUnwindScalar {
                    params: param_types_owned,
                    ret: ret_ty_owned,
                },
            ))
        } else if let Some((params, param_types, ret_ty)) = arbitrary_fn_sig(item_fn) {
            Some((params, param_types, ret_ty, "fn", SlotAbi::NativeRust))
        } else {
            None
        };
        let Some((params, param_types, ret_ty, fn_abi, slot_abi)) = fn_slot_spec else {
            return;
        };
        let brace_open_end =
            line_idx.byte_offset(raw_src, item_fn.block.brace_token.span.open().end());
        let fn_insert_pos = item_fn_insert_pos(raw_src, item_fn, line_idx);
        let (Some(open_end), Some(ins_pos)) = (brace_open_end, fn_insert_pos) else {
            return;
        };
        if open_end == 0 || raw_src.as_bytes().get(open_end - 1) != Some(&b'{') {
            return;
        }

        let slot_idx = acc.slots.len();
        let fn_name = item_fn.sig.ident.to_string();
        let qual_key = qualify_item_name(self.crate_name, mod_prefix, &fn_name);
        self.patchable_fns.insert(qual_key.clone());
        self.patchable_abis.insert(qual_key.clone(), slot_abi);

        let arg_types = collapse_single_line(&param_types.join(", "));
        let ret_ty_clean = collapse_single_line(&ret_ty);
        let arg_names = params.join(", ");

        if !item_fn.attrs.iter().any(|a| a.path().is_ident("inline")) {
            edits.push(ByteEdit {
                start: ins_pos,
                end: ins_pos,
                replacement: "#[inline(never)] ".to_string(),
            });
        }
        let mut trampoline = String::with_capacity(220);
        let _ = write!(
            trampoline,
            " {{ let __carnage_p = {bridge_ident}::SLOT_{slot_idx}.load(::core::sync::atomic::Ordering::Relaxed); if __carnage_p != 0 {{ #[allow(unsafe_code)] let __carnage_f: {fn_abi}({arg_types}) -> {ret_ty_clean} = unsafe {{ ::core::mem::transmute(__carnage_p) }}; return __carnage_f({arg_names}); }} }} "
        );
        edits.push(ByteEdit {
            start: open_end,
            end: open_end,
            replacement: trampoline,
        });

        let mut slot_decl = String::with_capacity(96);
        let _ = write!(
            slot_decl,
            "pub(super) static SLOT_{slot_idx}: ::core::sync::atomic::AtomicUsize = ::core::sync::atomic::AtomicUsize::new(0);"
        );
        acc.slots.push(slot_decl);

        let mut patch_arm = String::with_capacity(qual_key.len() + 96);
        let _ = write!(
            patch_arm,
            "\"{qual_key}\" => {{ SLOT_{slot_idx}.store(ptr, ::core::sync::atomic::Ordering::Release); return 0; }}"
        );
        acc.patch_arms.push(patch_arm);

        let mut has_arm = String::with_capacity(qual_key.len() + 24);
        let _ = write!(has_arm, "\"{qual_key}\" => return true,");
        acc.has_patch_arms.push(has_arm);
    }

    #[allow(clippy::too_many_arguments)]
    fn try_instrument_test_fn(
        &mut self,
        scope_files: &[PathBuf],
        raw_src: &str,
        line_idx: &LineIndex,
        mod_items: &[Item],
        tf: &ItemFn,
        mod_prefix: &[String],
        in_pure_test_mod: bool,
        edits: &mut Vec<ByteEdit>,
        acc: &mut ScopeBridgeAcc,
    ) {
        if !in_pure_test_mod || !self.purity.test_fn_is_pure(scope_files, mod_items, tf) {
            return;
        }
        let Ok(kind) = test_fn_kind(tf) else {
            return;
        };
        if matches!(kind, TestKind::ReturnsResult) && self.purity.has_non_unit_result_alias() {
            return;
        }
        let tname = tf.sig.ident.to_string();
        let qual_test = qualify_item_name(self.crate_name, mod_prefix, &tname);
        push_blank_attr_edits(
            raw_src,
            &tf.attrs,
            line_idx,
            is_test_or_should_panic_attr,
            edits,
        );
        self.registered_tests.insert(qual_test.clone());

        let mut arm = String::with_capacity(qual_test.len() + tname.len() + 140);
        match kind {
            TestKind::Plain | TestKind::ShouldPanic { .. } => {
                let _ = write!(arm, "\"{qual_test}\" => {{ super::{tname}(); return 0; }}");
            }
            TestKind::ReturnsResult => {
                let _ = write!(
                    arm,
                    "\"{qual_test}\" => {{ let __carnage_res: ::core::result::Result<(), _> = super::{tname}(); return if ::core::result::Result::is_ok(&__carnage_res) {{ 0 }} else {{ 1 }}; }}"
                );
            }
        }
        acc.test_arms.push(arm);

        let mut has_arm = String::with_capacity(qual_test.len() + 24);
        let _ = write!(has_arm, "\"{qual_test}\" => return true,");
        acc.has_test_arms.push(has_arm);

        if let TestKind::ShouldPanic { expected } = kind {
            let mut ep_arm = String::with_capacity(qual_test.len() + 96);
            match expected {
                None => {
                    let _ = write!(
                        ep_arm,
                        "\"{qual_test}\" => return ::core::option::Option::Some(::core::option::Option::None),"
                    );
                }
                Some(ref substr) => {
                    let _ = write!(
                        ep_arm,
                        "\"{qual_test}\" => return ::core::option::Option::Some(::core::option::Option::Some({substr:?})),"
                    );
                }
            }
            acc.expect_panic_arms.push(ep_arm);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn instrument_child_mod(
        &mut self,
        canon_file: &Path,
        scope_files: &[PathBuf],
        use_parent_dir: bool,
        raw_src: &str,
        line_idx: &LineIndex,
        item_mod: &syn::ItemMod,
        mod_prefix: &[String],
        inline_mod_segs: &[String],
        in_cfg_test: bool,
        in_pure_test_mod: bool,
        shadows_scalar: bool,
        is_unique: bool,
        edits: &mut Vec<ByteEdit>,
        acc: &mut ScopeBridgeAcc,
    ) -> Result<(), String> {
        let mod_name = item_mod.ident.to_string();
        let is_cfg_test = item_mod
            .attrs
            .iter()
            .any(crate::test_purity::is_cfg_test_attr);
        if !is_unique || mod_has_disqualifying_cfg_attr(&item_mod.attrs) {
            return Ok(());
        }
        let Ok(explicit_path) = extract_literal_mod_path(&item_mod.attrs) else {
            return Ok(());
        };
        let cfg_prefix = extract_non_test_cfg_prefix(&item_mod.attrs);

        let mut child_prefix = mod_prefix.to_vec();
        child_prefix.push(mod_name.clone());

        if let Some((brace, sub_items)) = &item_mod.content {
            // Fail closed on inline `#[path = "..."] mod foo { ... }` (changes child lookup base).
            if explicit_path.is_some() {
                return Ok(());
            }
            let child_in_cfg_test = in_cfg_test || is_cfg_test;
            let child_is_pure_test_mod = if child_in_cfg_test {
                let mod_attrs = is_cfg_test.then_some(item_mod.attrs.as_slice());
                (!in_cfg_test || in_pure_test_mod)
                    && self
                        .purity
                        .test_mod_is_pure(scope_files, mod_attrs, sub_items)
            } else {
                false
            };
            if child_in_cfg_test && !child_is_pure_test_mod {
                return Ok(());
            }

            let mut next_inline_segs = inline_mod_segs.to_vec();
            next_inline_segs.push(mod_name.clone());
            let child_bridge = self.alloc_bridge_ident();
            let mut child_acc = ScopeBridgeAcc::default();

            self.instrument_items(
                canon_file,
                scope_files,
                use_parent_dir,
                raw_src,
                line_idx,
                sub_items,
                &child_prefix,
                &next_inline_segs,
                child_in_cfg_test,
                child_is_pure_test_mod,
                shadows_scalar,
                &child_bridge,
                edits,
                &mut child_acc,
            )?;

            let c_has_patches = child_acc.has_patches();
            let c_has_tests = child_acc.has_tests();
            if (c_has_patches || c_has_tests)
                && let Some(close_pos) = line_idx.byte_offset(raw_src, brace.span.close().start())
                && raw_src.as_bytes().get(close_pos) == Some(&b'}')
            {
                if is_cfg_test {
                    push_blank_attr_edits(
                        raw_src,
                        &item_mod.attrs,
                        line_idx,
                        crate::test_purity::is_cfg_test_attr,
                        edits,
                    );
                }
                let inline_bridge =
                    build_bridge_module_code("pub(super) ", &child_bridge, &child_acc, true);
                edits.push(ByteEdit {
                    start: close_pos,
                    end: close_pos,
                    replacement: inline_bridge,
                });
                push_child_forwards(
                    acc,
                    &cfg_prefix,
                    &mod_name,
                    &child_bridge,
                    c_has_patches,
                    c_has_tests,
                );
            }
            return Ok(());
        }

        // Out-of-line `mod foo;` or `#[cfg(test)] mod tests;`.
        if in_cfg_test {
            return Ok(());
        }
        if is_cfg_test && !crate::test_purity::is_plain_cfg_test_mod(item_mod) {
            return Ok(());
        }
        let Some(sub_file) = resolve_out_of_line_in_map(
            &self.file_map,
            canon_file,
            use_parent_dir,
            inline_mod_segs,
            &mod_name,
            explicit_path.as_deref(),
        ) else {
            return Ok(());
        };
        if let Some(summary) = self.instrument_file(
            &sub_file,
            scope_files,
            explicit_path.is_some(),
            &child_prefix,
            is_cfg_test,
        )? {
            if is_cfg_test && summary.has_tests {
                push_blank_attr_edits(
                    raw_src,
                    &item_mod.attrs,
                    line_idx,
                    crate::test_purity::is_cfg_test_attr,
                    edits,
                );
            }
            push_child_forwards(
                acc,
                &cfg_prefix,
                &mod_name,
                &summary.bridge_ident,
                summary.has_patches,
                summary.has_tests,
            );
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn instrument_items(
        &mut self,
        canon_file: &Path,
        scope_files: &[PathBuf],
        use_parent_dir: bool,
        raw_src: &str,
        line_idx: &LineIndex,
        items: &[Item],
        mod_prefix: &[String],
        inline_mod_segs: &[String],
        in_cfg_test: bool,
        in_pure_test_mod: bool,
        shadows_scalar: bool,
        bridge_ident: &str,
        edits: &mut Vec<ByteEdit>,
        acc: &mut ScopeBridgeAcc,
    ) -> Result<(), String> {
        let mut fn_name_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut mod_name_counts: BTreeMap<String, usize> = BTreeMap::new();
        for item in items {
            match item {
                Item::Fn(f) => {
                    *fn_name_counts.entry(f.sig.ident.to_string()).or_insert(0) += 1;
                }
                Item::Mod(m) => {
                    *mod_name_counts.entry(m.ident.to_string()).or_insert(0) += 1;
                }
                _ => {}
            }
        }

        for item in items {
            match item {
                Item::Fn(item_fn) if !in_cfg_test => {
                    let is_unique =
                        fn_name_counts.get(&item_fn.sig.ident.to_string()).copied() == Some(1);
                    self.try_instrument_prod_fn(
                        raw_src,
                        line_idx,
                        item_fn,
                        mod_prefix,
                        shadows_scalar,
                        is_unique,
                        bridge_ident,
                        edits,
                        acc,
                    );
                }
                Item::Fn(tf) if in_cfg_test => {
                    self.try_instrument_test_fn(
                        scope_files,
                        raw_src,
                        line_idx,
                        items,
                        tf,
                        mod_prefix,
                        in_pure_test_mod,
                        edits,
                        acc,
                    );
                }
                Item::Mod(item_mod) => {
                    let is_unique =
                        mod_name_counts.get(&item_mod.ident.to_string()).copied() == Some(1);
                    self.instrument_child_mod(
                        canon_file,
                        scope_files,
                        use_parent_dir,
                        raw_src,
                        line_idx,
                        item_mod,
                        mod_prefix,
                        inline_mod_segs,
                        in_cfg_test,
                        in_pure_test_mod,
                        shadows_scalar,
                        is_unique,
                        edits,
                        acc,
                    )?;
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn push_child_forwards(
    acc: &mut ScopeBridgeAcc,
    cfg_prefix: &str,
    mod_name: &str,
    child_bridge: &str,
    has_patches: bool,
    has_tests: bool,
) {
    if has_patches {
        let mut fwd = String::with_capacity(cfg_prefix.len() + 96);
        let _ = write!(
            fwd,
            "{cfg_prefix}{{ if super::{mod_name}::{child_bridge}::patch(name, ptr) == 0 {{ return 0; }} }}"
        );
        acc.child_patches.push(fwd);

        let mut hfwd = String::with_capacity(cfg_prefix.len() + 96);
        let _ = write!(
            hfwd,
            "{cfg_prefix}{{ if super::{mod_name}::{child_bridge}::has_patch(name) {{ return true; }} }}"
        );
        acc.child_has_patches.push(hfwd);
    }
    if has_tests {
        let mut fwd = String::with_capacity(cfg_prefix.len() + 112);
        let _ = write!(
            fwd,
            "{cfg_prefix}{{ let __c = super::{mod_name}::{child_bridge}::run_test(name); if __c >= 0 {{ return __c; }} }}"
        );
        acc.child_tests.push(fwd);

        let mut hfwd = String::with_capacity(cfg_prefix.len() + 96);
        let _ = write!(
            hfwd,
            "{cfg_prefix}{{ if super::{mod_name}::{child_bridge}::has_test(name) {{ return true; }} }}"
        );
        acc.child_has_tests.push(hfwd);

        let mut efwd = String::with_capacity(cfg_prefix.len() + 144);
        let _ = write!(
            efwd,
            "{cfg_prefix}{{ if let ::core::option::Option::Some(ep) = super::{mod_name}::{child_bridge}::expect_panic(name) {{ return ::core::option::Option::Some(ep); }} }}"
        );
        acc.child_expect_panics.push(efwd);
    }
}

fn build_bridge_module_code(
    vis: &str,
    bridge_ident: &str,
    acc: &ScopeBridgeAcc,
    single_line: bool,
) -> String {
    let sep = if single_line { " " } else { "\n    " };
    let mut body = Vec::with_capacity(acc.slots.len() + 5);
    body.extend(acc.slots.iter().cloned());
    if acc.has_patches() {
        let mut patch_stmts = Vec::with_capacity(acc.child_patches.len() + 2);
        if !acc.patch_arms.is_empty() {
            patch_stmts.push(format!(
                "match name {{ {} _ => {{}} }}",
                acc.patch_arms.join(" ")
            ));
        }
        patch_stmts.extend(acc.child_patches.iter().cloned());
        patch_stmts.push("-1".to_string());
        body.push(format!(
            "pub(crate) fn patch(name: &str, ptr: usize) -> i32 {{ let _ = (name, ptr); {} }}",
            patch_stmts.join(" ")
        ));

        let mut has_stmts = Vec::with_capacity(acc.child_has_patches.len() + 2);
        if !acc.has_patch_arms.is_empty() {
            has_stmts.push(format!(
                "match name {{ {} _ => {{}} }}",
                acc.has_patch_arms.join(" ")
            ));
        }
        has_stmts.extend(acc.child_has_patches.iter().cloned());
        has_stmts.push("false".to_string());
        body.push(format!(
            "pub(crate) fn has_patch(name: &str) -> bool {{ let _ = name; {} }}",
            has_stmts.join(" ")
        ));
    }
    if acc.has_tests() {
        let mut test_stmts = Vec::with_capacity(acc.child_tests.len() + 2);
        if !acc.test_arms.is_empty() {
            test_stmts.push(format!(
                "match name {{ {} _ => {{}} }}",
                acc.test_arms.join(" ")
            ));
        }
        test_stmts.extend(acc.child_tests.iter().cloned());
        test_stmts.push("-1".to_string());
        body.push(format!(
            "pub(crate) fn run_test(name: &str) -> i32 {{ let _ = name; {} }}",
            test_stmts.join(" ")
        ));

        let mut has_stmts = Vec::with_capacity(acc.child_has_tests.len() + 2);
        if !acc.has_test_arms.is_empty() {
            has_stmts.push(format!(
                "match name {{ {} _ => {{}} }}",
                acc.has_test_arms.join(" ")
            ));
        }
        has_stmts.extend(acc.child_has_tests.iter().cloned());
        has_stmts.push("false".to_string());
        body.push(format!(
            "pub(crate) fn has_test(name: &str) -> bool {{ let _ = name; {} }}",
            has_stmts.join(" ")
        ));

        let mut ep_stmts = Vec::with_capacity(acc.child_expect_panics.len() + 2);
        if !acc.expect_panic_arms.is_empty() {
            ep_stmts.push(format!(
                "match name {{ {} _ => {{}} }}",
                acc.expect_panic_arms.join(" ")
            ));
        }
        ep_stmts.extend(acc.child_expect_panics.iter().cloned());
        ep_stmts.push("::core::option::Option::None".to_string());
        body.push(format!(
            "pub(crate) fn expect_panic(name: &str) -> ::core::option::Option<::core::option::Option<&'static str>> {{ let _ = name; {} }}",
            ep_stmts.join(" ")
        ));
    }
    let header = format!(
        "#[doc(hidden)] #[allow(dead_code, missing_docs, unused, non_snake_case, non_upper_case_globals)] {vis}mod {bridge_ident}"
    );
    if single_line {
        format!(" {header} {{ {} }} ", body.join(" "))
    } else {
        format!("{header} {{\n    {}\n}}", body.join(sep))
    }
}

pub(super) fn instrument_crate_tree(
    crate_name: &str,
    canon_root: &Path,
    parsed_files: &[(PathBuf, String, syn::File)],
    purity: &CratePurityGraph,
    patchable_fns: &mut BTreeSet<String>,
    patchable_abis: &mut BTreeMap<String, SlotAbi>,
    registered_tests: &mut BTreeSet<String>,
) -> Result<InstrumentedCrate, String> {
    let mut file_map = BTreeMap::new();
    for (p, src, parsed) in parsed_files {
        file_map.insert(p.clone(), (src.as_str(), parsed));
    }
    let mut ctx = InstrumentCtx {
        crate_name,
        src_root: canon_root.to_path_buf(),
        file_map,
        purity,
        visited_files: BTreeSet::new(),
        next_bridge_id: 0,
        patchable_fns,
        patchable_abis,
        registered_tests,
        out_files: BTreeMap::new(),
    };
    let summary = ctx.instrument_file(canon_root, &[], false, &[], false)?;
    Ok(InstrumentedCrate {
        files: ctx.out_files,
        has_patches: summary.as_ref().is_some_and(|s| s.has_patches),
        has_tests: summary.as_ref().is_some_and(|s| s.has_tests),
    })
}

pub(super) enum PatchStepLoc {
    OutOfLineFile(PathBuf),
    InlineMod {
        file_path: PathBuf,
        brace_close_byte: usize,
    },
}

pub(super) struct PatchStep {
    pub(super) mod_ident: String,
    pub(super) location: PatchStepLoc,
}

pub(super) struct ResolvedPatchChain {
    pub(super) target_file: PathBuf,
    pub(super) scope_files: Vec<PathBuf>,
    pub(super) item_fn: ItemFn,
    pub(super) steps: Vec<PatchStep>,
}

pub(super) fn resolve_patch_fn_chain(
    crate_name: &str,
    canon_root: &Path,
    parsed_files: &[(PathBuf, String, syn::File)],
    qual_fn: &str,
) -> Result<ResolvedPatchChain, String> {
    let rel_path = qual_fn
        .strip_prefix(&format!("{crate_name}::"))
        .ok_or_else(|| format!("function {qual_fn} does not belong to crate {crate_name}"))?;
    let segs: Vec<&str> = rel_path.split("::").collect();
    if segs.is_empty()
        || segs
            .iter()
            .any(|s| s.is_empty() || syn::parse_str::<syn::Ident>(s).is_err())
    {
        return Err(format!(
            "unaddressable function path for rustc patch: {qual_fn}"
        ));
    }
    let mut file_map: BTreeMap<PathBuf, (&str, &syn::File)> = BTreeMap::new();
    for (p, s, f) in parsed_files {
        file_map.insert(p.clone(), (s.as_str(), f));
    }
    let &(root_src, root_file) = file_map
        .get(canon_root)
        .ok_or_else(|| format!("missing parsed lib.rs for {crate_name}"))?;

    let mut steps = Vec::new();
    let mut scope_files = vec![canon_root.to_path_buf()];
    let (target_file, item_fn) = walk_patch_chain(
        canon_root,
        true,
        root_src,
        &root_file.items,
        &[],
        &segs,
        &file_map,
        qual_fn,
        &mut steps,
        &mut scope_files,
    )?;
    Ok(ResolvedPatchChain {
        target_file,
        scope_files,
        item_fn,
        steps,
    })
}

#[allow(clippy::too_many_arguments)]
fn walk_patch_chain(
    cur_file: &Path,
    use_parent_dir: bool,
    cur_src: &str,
    items: &[Item],
    inline_mod_segs: &[String],
    segs: &[&str],
    file_map: &BTreeMap<PathBuf, (&str, &syn::File)>,
    qual_fn: &str,
    steps: &mut Vec<PatchStep>,
    scope_files: &mut Vec<PathBuf>,
) -> Result<(PathBuf, ItemFn), String> {
    if segs.len() == 1 {
        let target = segs[0];
        let mut found: Option<ItemFn> = None;
        for item in items {
            if let Item::Fn(f) = item
                && f.sig.ident == target
            {
                if found.is_some() {
                    return Err(format!("duplicate function {qual_fn} is not patch-eligible"));
                }
                if f.sig.unsafety.is_some() {
                    return Err(format!("function {qual_fn} is unsafe and not patch-eligible"));
                }
                if f.sig.abi.is_some() {
                    return Err(format!(
                        "function {qual_fn} has non-Rust ABI and is not patch-eligible"
                    ));
                }
                if !f.sig.generics.params.is_empty() || f.sig.generics.where_clause.is_some() {
                    return Err(format!(
                        "function {qual_fn} has generic or lifetime parameters and is not patch-eligible"
                    ));
                }
                if f.attrs
                    .iter()
                    .any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
                {
                    return Err(format!(
                        "function {qual_fn} has #[cfg] attribute and is not patch-eligible"
                    ));
                }
                check_fn_isolation_eligibility(f)
                    .map_err(|r| format!("function {qual_fn} is not patch-eligible: {r}"))?;
                found = Some(f.clone());
            }
        }
        let item_fn = found.ok_or_else(|| format!("function {qual_fn} not found for rustc patch"))?;
        return Ok((cur_file.to_path_buf(), item_fn));
    }

    let mod_name = segs[0];
    let mut matched: Option<&syn::ItemMod> = None;
    for item in items {
        if let Item::Mod(m) = item
            && m.ident == mod_name
        {
            if matched.is_some() {
                return Err(format!("duplicate module {mod_name} in {qual_fn}"));
            }
            if mod_has_disqualifying_cfg_attr(&m.attrs)
                || m.attrs.iter().any(crate::test_purity::is_cfg_test_attr)
            {
                return Err(format!(
                    "module {mod_name} in {qual_fn} has #[cfg_attr]/#[cfg(test)] and is not patch-eligible"
                ));
            }
            matched = Some(m);
        }
    }
    let m = matched.ok_or_else(|| format!("module {mod_name} in {qual_fn} not found"))?;
    let explicit_path = extract_literal_mod_path(&m.attrs)
        .map_err(|()| format!("module {mod_name} in {qual_fn} has unsupported #[path]"))?;
    if let Some((brace, sub_items)) = &m.content {
        if explicit_path.is_some() {
            return Err(format!(
                "inline module {mod_name} in {qual_fn} has #[path] and is not patch-eligible"
            ));
        }
        let line_idx = LineIndex::new(cur_src);
        let close_pos = line_idx
            .byte_offset(cur_src, brace.span.close().start())
            .ok_or_else(|| format!("invalid inline mod span for {mod_name}"))?;
        steps.push(PatchStep {
            mod_ident: m.ident.to_string(),
            location: PatchStepLoc::InlineMod {
                file_path: cur_file.to_path_buf(),
                brace_close_byte: close_pos,
            },
        });
        let mut next_inline = inline_mod_segs.to_vec();
        next_inline.push(m.ident.to_string());
        return walk_patch_chain(
            cur_file,
            use_parent_dir,
            cur_src,
            sub_items,
            &next_inline,
            &segs[1..],
            file_map,
            qual_fn,
            steps,
            scope_files,
        );
    }
    let sub_path = resolve_out_of_line_in_map(
        file_map,
        cur_file,
        use_parent_dir,
        inline_mod_segs,
        &m.ident.to_string(),
        explicit_path.as_deref(),
    )
    .ok_or_else(|| format!("out-of-line module file for {mod_name} in {qual_fn} not found"))?;
    let &(sub_src, sub_file) = file_map
        .get(&sub_path)
        .ok_or_else(|| format!("unparsed module file {} for {qual_fn}", sub_path.display()))?;
    steps.push(PatchStep {
        mod_ident: m.ident.to_string(),
        location: PatchStepLoc::OutOfLineFile(sub_path.clone()),
    });
    scope_files.push(sub_path.clone());
    walk_patch_chain(
        &sub_path,
        explicit_path.is_some(),
        sub_src,
        &sub_file.items,
        &[],
        &segs[1..],
        file_map,
        qual_fn,
        steps,
        scope_files,
    )
}

pub(super) fn build_patch_bridge_edits(
    canon_root: &Path,
    steps: &[PatchStep],
    bridge_mod: &str,
    sym_name: &str,
    no_mangle_attr: &str,
    leaf_getter_body: &str,
) -> (BTreeMap<PathBuf, Vec<ByteEdit>>, BTreeMap<PathBuf, String>) {
    let mut per_file_edits: BTreeMap<PathBuf, Vec<ByteEdit>> = BTreeMap::new();
    let mut per_file_append: BTreeMap<PathBuf, String> = BTreeMap::new();

    if steps.is_empty() {
        let mut root_getter = String::with_capacity(leaf_getter_body.len() + 200);
        let _ = write!(
            root_getter,
            "\n#[doc(hidden)]\n#[allow(missing_docs, non_snake_case, dead_code, unused)]\nmod {bridge_mod} {{ {leaf_getter_body} }}\n#[doc(hidden)]\n#[allow(missing_docs, non_snake_case, dead_code, unused)]\n{no_mangle_attr}\npub extern \"C\" fn {sym_name}() -> usize {{ {bridge_mod}::get() }}\n"
        );
        per_file_append
            .entry(canon_root.to_path_buf())
            .or_default()
            .push_str(&root_getter);
        return (per_file_edits, per_file_append);
    }

    let mut bridge_code = String::with_capacity(256);
    for idx in (0..steps.len()).rev() {
        let step = &steps[idx];
        bridge_code.clear();
        bridge_code.push_str(" #[doc(hidden)] #[allow(missing_docs, non_snake_case, dead_code, unused)] pub(super) mod ");
        bridge_code.push_str(bridge_mod);
        bridge_code.push_str(" { ");
        if idx + 1 == steps.len() {
            bridge_code.push_str(leaf_getter_body);
        } else {
            let child_ident = &steps[idx + 1].mod_ident;
            let _ = write!(
                bridge_code,
                "#[doc(hidden)] #[allow(missing_docs, non_snake_case, dead_code, unused)] pub(crate) fn get() -> usize {{ super::{child_ident}::{bridge_mod}::get() }}"
            );
        }
        bridge_code.push_str(" } ");

        match &step.location {
            PatchStepLoc::OutOfLineFile(file_path) => {
                let entry = per_file_append.entry(file_path.clone()).or_default();
                entry.push('\n');
                entry.push_str(&bridge_code);
                entry.push('\n');
            }
            PatchStepLoc::InlineMod {
                file_path,
                brace_close_byte,
            } => {
                per_file_edits
                    .entry(file_path.clone())
                    .or_default()
                    .push(ByteEdit {
                        start: *brace_close_byte,
                        end: *brace_close_byte,
                        replacement: bridge_code.clone(),
                    });
            }
        }
    }

    let first_child = &steps[0].mod_ident;
    let entry = per_file_append
        .entry(canon_root.to_path_buf())
        .or_default();
    let _ = write!(
        entry,
        "\n#[doc(hidden)]\n#[allow(missing_docs, non_snake_case, dead_code, unused)]\n{no_mangle_attr}\npub extern \"C\" fn {sym_name}() -> usize {{ {first_child}::{bridge_mod}::get() }}\n"
    );
    (per_file_edits, per_file_append)
}
