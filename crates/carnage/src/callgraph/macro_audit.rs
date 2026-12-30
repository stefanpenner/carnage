use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use syn::visit::Visit;
use syn::{Item, ItemMod, UseTree};

use crate::workspace::WorkspaceState;

use super::{is_include_macro_path, resolve_include_target};

/// Pure `std` / `core` / `alloc` macros that never hide calls to user functions
/// outside their explicit argument token stream.
fn is_safe_builtin_test_macro(name: &str) -> bool {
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

/// Built-in inert Rust attributes that cannot invoke user code or proc-macro expansion.
fn is_safe_builtin_inert_attr(name: &str) -> bool {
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

/// Built-in std/core derives that only delegate to std traits (whose user impls already emit
/// `#trait::<method>` opaque dispatch sinks).
fn is_safe_builtin_derive(name: &str) -> bool {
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

fn is_std_crate_ident(name: &str) -> bool {
    matches!(name, "std" | "core" | "alloc")
}

fn token_stream_has_bang(stream: proc_macro2::TokenStream) -> bool {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Punct(p) if p.as_char() == '!' => return true,
            proc_macro2::TokenTree::Group(g) if token_stream_has_bang(g.stream()) => return true,
            _ => {}
        }
    }
    false
}

/// Reject `#` (hidden attributes inside macro token streams) and item-introducing keywords
/// (`impl`, `trait`, `extern`, `static`, `const`, `mod`, `use`, `macro_rules`) that can
/// synthesize opaque dispatch or shadowing bindings unseen by the static AST visitors.
fn token_stream_has_disallowed_item_or_attr_tokens(stream: proc_macro2::TokenStream) -> bool {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Punct(p) if p.as_char() == '#' => return true,
            proc_macro2::TokenTree::Ident(id)
                if matches!(
                    id.to_string().as_str(),
                    "impl"
                        | "trait"
                        | "extern"
                        | "static"
                        | "const"
                        | "mod"
                        | "use"
                        | "macro_rules"
                ) =>
            {
                return true;
            }
            proc_macro2::TokenTree::Group(g)
                if token_stream_has_disallowed_item_or_attr_tokens(g.stream()) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn is_safe_attribute(attr: &syn::Attribute, shadowed_derives: &BTreeSet<String>) -> bool {
    let Some(id) = attr.path().get_ident() else {
        return false;
    };
    let name = id.to_string();
    if name == "derive" {
        let syn::Meta::List(list) = &attr.meta else {
            return false;
        };
        if token_stream_has_bang(list.tokens.clone()) {
            return false;
        }
        let Ok(paths) = list.parse_args_with(
            syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated,
        ) else {
            return false;
        };
        return paths.iter().all(|path| {
            if !path.segments.iter().all(|s| s.arguments.is_empty()) {
                return false;
            }
            if path.leading_colon.is_none() && path.segments.len() == 1 {
                let d = path.segments[0].ident.to_string();
                is_safe_builtin_derive(&d) && !shadowed_derives.contains(&d)
            } else if path.segments.len() >= 2
                && matches!(
                    path.segments[0].ident.to_string().as_str(),
                    "std" | "core"
                )
            {
                path.segments
                    .last()
                    .is_some_and(|s| is_safe_builtin_derive(&s.ident.to_string()))
            } else {
                false
            }
        });
    }
    is_safe_builtin_inert_attr(&name)
}

fn token_stream_has_macro_matching<F: FnMut(&str) -> bool>(
    stream: proc_macro2::TokenStream,
    require_group: bool,
    pred: &mut F,
) -> bool {
    let tts: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    for (i, tt) in tts.iter().enumerate() {
        match tt {
            proc_macro2::TokenTree::Ident(id) => {
                let has_bang = matches!(
                    tts.get(i + 1),
                    Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '!'
                );
                let has_group =
                    !require_group || matches!(tts.get(i + 2), Some(proc_macro2::TokenTree::Group(_)));
                if has_bang && has_group && pred(&id.to_string()) {
                    return true;
                }
            }
            proc_macro2::TokenTree::Group(g)
                if token_stream_has_macro_matching(g.stream(), require_group, pred) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn token_stream_has_include_bang(stream: proc_macro2::TokenStream) -> bool {
    token_stream_has_macro_matching(stream, false, &mut |name| name == "include")
}

fn token_stream_has_custom_macro_call(
    stream: proc_macro2::TokenStream,
    shadowed_builtins: &BTreeSet<String>,
) -> bool {
    token_stream_has_macro_matching(stream, true, &mut |name| {
        !is_safe_builtin_test_macro(name) || shadowed_builtins.contains(name)
    })
}

/// Returns `true` if `Cargo.toml` declares any dependency or renamed dependency named
/// `std`, `core`, or `alloc` (which can shadow `std::*`/`core::*`/`alloc::*` macros or derives).
fn manifest_shadows_std_crate(manifest_dir: &Path) -> bool {
    let Ok(toml) = fs::read_to_string(manifest_dir.join("Cargo.toml")) else {
        return false;
    };
    let mut in_deps = false;
    for raw_line in toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line[1..line.len() - 1].trim();
            let segs: Vec<&str> = header.split('.').map(str::trim).collect();
            let has_dep_table = segs.iter().any(|s| {
                matches!(*s, "dependencies" | "dev-dependencies" | "build-dependencies")
            });
            if segs.len() >= 2
                && has_dep_table
                && segs.last().is_some_and(|s| {
                    is_std_crate_ident(s.trim_matches(|c| c == '"' || c == '\''))
                })
            {
                return true;
            }
            in_deps = segs.last().is_some_and(|s| {
                matches!(*s, "dependencies" | "dev-dependencies" | "build-dependencies")
            });
            continue;
        }
        if in_deps && let Some((lhs, _)) = line.split_once('=') {
            let key = lhs.trim().trim_matches(|c| c == '"' || c == '\'');
            if is_std_crate_ident(key) {
                return true;
            }
        }
    }
    false
}

fn collect_shadowed_builtins_in_use(
    tree: &UseTree,
    leading_colon: bool,
    prefix: &mut Vec<String>,
    out_macros: &mut BTreeSet<String>,
    out_derives: &mut BTreeSet<String>,
    found_unresolved_shadowing: &mut bool,
) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_shadowed_builtins_in_use(
                &p.tree,
                leading_colon,
                prefix,
                out_macros,
                out_derives,
                found_unresolved_shadowing,
            );
            prefix.pop();
        }
        UseTree::Rename(r) => {
            let alias = r.rename.to_string();
            if is_std_crate_ident(&alias) {
                *found_unresolved_shadowing = true;
            }
            if is_safe_builtin_test_macro(&alias) || alias == "include" {
                out_macros.insert(alias.clone());
            }
            if is_safe_builtin_derive(&alias) {
                out_derives.insert(alias);
            }
        }
        UseTree::Name(n) => {
            let name = n.ident.to_string();
            let from_std = prefix.first().is_some_and(|s| is_std_crate_ident(s));
            if !from_std {
                if is_std_crate_ident(&name) {
                    *found_unresolved_shadowing = true;
                }
                if is_safe_builtin_test_macro(&name) || name == "include" {
                    out_macros.insert(name.clone());
                }
                if is_safe_builtin_derive(&name) {
                    out_derives.insert(name);
                }
            }
        }
        UseTree::Glob(_) => {
            // Only exact crate-local single-segment globs (`use super::*`, `use self::*`,
            // `use crate::*`) and unshadowed `std`/`core`/`alloc` globs are safe; any external
            // or multi-segment glob (e.g. `use evil::*` or `use super::alias::*`) can import
            // shadowing macros/derives and must fail closed.
            let is_safe_local_glob = !leading_colon
                && prefix.len() == 1
                && matches!(prefix[0].as_str(), "super" | "self" | "crate");
            let is_safe_std_glob = prefix.first().is_some_and(|s| is_std_crate_ident(s));
            if !is_safe_local_glob && !is_safe_std_glob {
                *found_unresolved_shadowing = true;
            }
        }
        UseTree::Group(g) => g.items.iter().for_each(|i| {
            collect_shadowed_builtins_in_use(
                i,
                leading_colon,
                prefix,
                out_macros,
                out_derives,
                found_unresolved_shadowing,
            )
        }),
    }
}

struct ShadowedBuiltinCollector<'a> {
    out_macros: &'a mut BTreeSet<String>,
    out_derives: &'a mut BTreeSet<String>,
    found_unresolved_shadowing: &'a mut bool,
}

impl<'ast> Visit<'ast> for ShadowedBuiltinCollector<'_> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        collect_shadowed_builtins_in_use(
            &node.tree,
            node.leading_colon.is_some(),
            &mut Vec::new(),
            self.out_macros,
            self.out_derives,
            self.found_unresolved_shadowing,
        );
        syn::visit::visit_item_use(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        *self.found_unresolved_shadowing = true;
        syn::visit::visit_item_extern_crate(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if is_std_crate_ident(&node.ident.to_string()) {
            *self.found_unresolved_shadowing = true;
        }
        syn::visit::visit_item_mod(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if let Some(id) = &node.ident {
            let name = id.to_string();
            if is_safe_builtin_test_macro(&name) || name == "include" {
                self.out_macros.insert(name);
            }
        }
        syn::visit::visit_item_macro(self, node);
    }
}

fn collect_shadowed_builtin_macros(
    file: &syn::File,
    out_macros: &mut BTreeSet<String>,
    out_derives: &mut BTreeSet<String>,
    found_unresolved_shadowing: &mut bool,
) {
    ShadowedBuiltinCollector {
        out_macros,
        out_derives,
        found_unresolved_shadowing,
    }
    .visit_file(file);
}

fn collect_local_simple_macro_rules(
    items: &[Item],
    shadowed: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    for item in items {
        match item {
            Item::Macro(m) => {
                if let Some(id) = &m.ident
                    && !token_stream_has_custom_macro_call(m.mac.tokens.clone(), shadowed)
                    && !token_stream_has_disallowed_item_or_attr_tokens(m.mac.tokens.clone())
                {
                    out.insert(id.to_string());
                }
            }
            Item::Mod(ItemMod {
                content: Some((_, sub)),
                ..
            }) => collect_local_simple_macro_rules(sub, shadowed, out),
            _ => {}
        }
    }
}

struct TestBodyMacroAuditor<'a> {
    simple_local_macros: &'a BTreeSet<String>,
    shadowed_builtins: &'a BTreeSet<String>,
    found_unresolved: bool,
}

impl<'ast> Visit<'ast> for TestBodyMacroAuditor<'_> {
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if let Some(seg) = node.path.segments.last() {
            let name = seg.ident.to_string();
            let first = node.path.segments.first().map(|s| s.ident.to_string());
            let is_std_qualified = node.path.segments.len() > 1
                && first.as_deref().is_some_and(is_std_crate_ident);
            let is_external_path = !is_std_qualified
                && ((node.path.segments.len() > 1
                    && !matches!(first.as_deref(), Some("crate" | "self" | "super")))
                    || (node.path.segments.len() == 1 && node.path.leading_colon.is_some()));
            let allowed_builtin = is_safe_builtin_test_macro(&name)
                && (is_std_qualified
                    || (!is_external_path && !self.shadowed_builtins.contains(&name)));
            let allowed_local = !is_external_path
                && !is_std_qualified
                && !self.shadowed_builtins.contains(&name)
                && self.simple_local_macros.contains(&name);
            if name == "include"
                || token_stream_has_include_bang(node.tokens.clone())
                || (!allowed_builtin && !allowed_local)
                || token_stream_has_custom_macro_call(node.tokens.clone(), self.shadowed_builtins)
                || token_stream_has_disallowed_item_or_attr_tokens(node.tokens.clone())
            {
                self.found_unresolved = true;
            }
        }
        syn::visit::visit_macro(self, node);
    }
}

struct MacroAuditCtx<'a> {
    simple_local_macros: &'a BTreeSet<String>,
    shadowed_builtins: &'a BTreeSet<String>,
    shadowed_derives: &'a BTreeSet<String>,
    out_dir: Option<&'a Path>,
    active_includes: BTreeSet<PathBuf>,
    found_unresolved_syntax: bool,
}

impl<'ast> Visit<'ast> for MacroAuditCtx<'_> {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if !self.found_unresolved_syntax && !is_safe_attribute(attr, self.shadowed_derives) {
            self.found_unresolved_syntax = true;
        }
        syn::visit::visit_attribute(self, attr);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        self.found_unresolved_syntax = true;
        syn::visit::visit_item_extern_crate(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if is_std_crate_ident(&node.ident.to_string()) {
            self.found_unresolved_syntax = true;
        }
        syn::visit::visit_item_mod(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if !self.found_unresolved_syntax {
            let mut dummy_macros = BTreeSet::new();
            let mut dummy_derives = BTreeSet::new();
            let mut shadowing = false;
            collect_shadowed_builtins_in_use(
                &node.tree,
                node.leading_colon.is_some(),
                &mut Vec::new(),
                &mut dummy_macros,
                &mut dummy_derives,
                &mut shadowing,
            );
            if shadowing {
                self.found_unresolved_syntax = true;
            }
        }
        syn::visit::visit_item_use(self, node);
    }
}

impl MacroAuditCtx<'_> {
    fn block_has_unresolved_macro(&self, block: &syn::Block) -> bool {
        let mut auditor = TestBodyMacroAuditor {
            simple_local_macros: self.simple_local_macros,
            shadowed_builtins: self.shadowed_builtins,
            found_unresolved: false,
        };
        auditor.visit_block(block);
        auditor.found_unresolved
    }

    fn expr_has_unresolved_macro(&self, expr: &syn::Expr) -> bool {
        let mut auditor = TestBodyMacroAuditor {
            simple_local_macros: self.simple_local_macros,
            shadowed_builtins: self.shadowed_builtins,
            found_unresolved: false,
        };
        auditor.visit_expr(expr);
        auditor.found_unresolved
    }

    fn audit_file(&mut self, file: &syn::File, file_dir: Option<&Path>) -> bool {
        self.found_unresolved_syntax = false;
        self.visit_file(file);
        if self.found_unresolved_syntax {
            return true;
        }
        self.has_unresolved(&file.items, file_dir)
    }

    fn has_unresolved(&mut self, items: &[Item], file_dir: Option<&Path>) -> bool {
        for item in items {
            match item {
                Item::Fn(f) => {
                    if self.block_has_unresolved_macro(&f.block) {
                        return true;
                    }
                }
                Item::Static(s) => {
                    if self.expr_has_unresolved_macro(&s.expr) {
                        return true;
                    }
                }
                Item::Const(c) => {
                    if self.expr_has_unresolved_macro(&c.expr) {
                        return true;
                    }
                }
                Item::Impl(item_impl) => {
                    for ii in &item_impl.items {
                        match ii {
                            syn::ImplItem::Fn(m) if self.block_has_unresolved_macro(&m.block) => {
                                return true;
                            }
                            syn::ImplItem::Const(c) if self.expr_has_unresolved_macro(&c.expr) => {
                                return true;
                            }
                            _ => {}
                        }
                    }
                }
                Item::Trait(item_trait) => {
                    for ti in &item_trait.items {
                        match ti {
                            syn::TraitItem::Fn(m)
                                if m.default
                                    .as_ref()
                                    .is_some_and(|b| self.block_has_unresolved_macro(b)) =>
                            {
                                return true;
                            }
                            syn::TraitItem::Const(c)
                                if c.default
                                    .as_ref()
                                    .is_some_and(|(_, e)| self.expr_has_unresolved_macro(e)) =>
                            {
                                return true;
                            }
                            _ => {}
                        }
                    }
                }
                Item::Mod(ItemMod {
                    content: Some((_, sub)),
                    ..
                }) => {
                    if self.has_unresolved(sub, file_dir) {
                        return true;
                    }
                }
                // Audit EVERY item-level macro invocation across all crate source files
                // (even test-less `lib.rs`), failing closed on everything except verified `include!`.
                Item::Macro(m) if m.ident.is_none() => {
                    let include_unshadowed =
                        !m.mac.path.is_ident("include") || !self.shadowed_builtins.contains("include");
                    if include_unshadowed && is_include_macro_path(&m.mac.path) {
                        let out_dir = if self.shadowed_builtins.contains("concat")
                            || self.shadowed_builtins.contains("env")
                        {
                            None
                        } else {
                            self.out_dir
                        };
                        let Some(target) = resolve_include_target(&m.mac, file_dir, out_dir) else {
                            return true;
                        };
                        if !target.is_file() {
                            return true;
                        }
                        let canon = fs::canonicalize(&target).unwrap_or(target);
                        if self.active_includes.insert(canon.clone()) {
                            let hit = fs::read_to_string(&canon)
                                .ok()
                                .and_then(|s| syn::parse_file(&s).ok())
                                .is_none_or(|p| self.audit_file(&p, canon.parent()));
                            self.active_includes.remove(&canon);
                            if hit {
                                return true;
                            }
                        }
                    } else {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }
}

/// Detect crates containing unresolved custom macro invocations, proc-macro / custom `#[derive]`
/// attributes, external glob/`#[macro_use]`/`extern crate`/std-shadowing imports, or non-item
/// `include!(...)`. Streams one parsed AST at a time to bound peak RSS.
pub(crate) fn collect_unresolved_test_macro_crates(state: &WorkspaceState) -> BTreeSet<String> {
    let mut unresolved = BTreeSet::new();
    for (crate_name, cinfo) in &state.crates {
        if cinfo
            .renamed_deps
            .iter()
            .any(|(alias, dep)| is_std_crate_ident(alias) || is_std_crate_ident(dep))
            || cinfo.deps.iter().any(|dep| is_std_crate_ident(dep))
            || manifest_shadows_std_crate(&cinfo.manifest_dir)
        {
            unresolved.insert(crate_name.clone());
            continue;
        }
        let mut simple_local_macros = BTreeSet::new();
        let mut shadowed_builtins = BTreeSet::new();
        let mut shadowed_derives = BTreeSet::new();
        let mut found_unresolved_shadowing = false;
        // Pass 1a: collect shadowed builtins, derives, globs, and extern crates (1 AST at a time).
        for path in cinfo.rs_files.iter().chain(cinfo.integration_test_files.iter()) {
            if let Ok(src) = fs::read_to_string(path)
                && let Ok(parsed) = syn::parse_file(&src)
            {
                collect_shadowed_builtin_macros(
                    &parsed,
                    &mut shadowed_builtins,
                    &mut shadowed_derives,
                    &mut found_unresolved_shadowing,
                );
                if found_unresolved_shadowing {
                    break;
                }
            }
        }
        if found_unresolved_shadowing {
            unresolved.insert(crate_name.clone());
            continue;
        }
        // Pass 1b: collect simple local macro_rules! definitions (one AST live at a time).
        for path in cinfo.rs_files.iter().chain(cinfo.integration_test_files.iter()) {
            if let Ok(src) = fs::read_to_string(path)
                && let Ok(parsed) = syn::parse_file(&src)
            {
                collect_local_simple_macro_rules(
                    &parsed.items,
                    &shadowed_builtins,
                    &mut simple_local_macros,
                );
            }
        }
        let out_dir = state.resolved_out_dir_for_crate(cinfo);
        let mut ctx = MacroAuditCtx {
            simple_local_macros: &simple_local_macros,
            shadowed_builtins: &shadowed_builtins,
            shadowed_derives: &shadowed_derives,
            out_dir: out_dir.as_deref(),
            active_includes: BTreeSet::new(),
            found_unresolved_syntax: false,
        };
        // Pass 2: audit each file (one AST live at a time).
        for path in cinfo.rs_files.iter().chain(cinfo.integration_test_files.iter()) {
            if let Ok(src) = fs::read_to_string(path)
                && let Ok(parsed) = syn::parse_file(&src)
                && ctx.audit_file(&parsed, path.parent())
            {
                unresolved.insert(crate_name.clone());
                break;
            }
        }
    }
    unresolved
}
