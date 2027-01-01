//! Sound 4-boundary reverse-BFS token graph (`carnage impact`).
//!
//! Pure sans-IO AST analyzer: ingests `(crate_name, rel_path, target_kind, source)` strings
//! and computes conservative over-approximate reachability with shortest BFS witness chains.
//! Any encounter with one of the 4 closed-world Rust language boundaries fails closed.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{Attribute, File, ImplItem, Item, ItemFn, ItemImpl, ItemMod, TraitItem, UseTree};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BoundaryKind {
    /// Boundary 1: non-allowlisted external/proc macro, custom derive, unresolved include!/#[path].
    HiddenSyntax,
    /// Boundary 2: `impl Trait for Type` or trait default method (Drop/Deref/Add/Display/dyn).
    ImplicitDispatch,
    /// Boundary 3: `static`/`const` initializer, FFI/ctor export, or `main()` binary entry.
    ImplicitEntry,
    /// Boundary 4: `harness = false` target, doctest, or `line!()`/`column!()` reflection.
    NonTestTarget,
}

impl BoundaryKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::HiddenSyntax => "Boundary 1 (hidden syntax / macro)",
            Self::ImplicitDispatch => "Boundary 2 (impl Trait dispatch)",
            Self::ImplicitEntry => "Boundary 3 (implicit entry / static / FFI / main)",
            Self::NonTestTarget => "Boundary 4 (non-#[test] target / reflection)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryWitness {
    pub boundary: BoundaryKind,
    pub symbol: String,
    pub file: String,
    pub line: usize,
    pub chain: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetKind {
    Lib,
    Integration(String),
    Bin(String),
}

impl TargetKind {
    pub fn test_label(&self, crate_name: &str, test_path: &str) -> String {
        match self {
            Self::Lib => format!("test:{crate_name}:lib::{test_path}"),
            Self::Integration(t) => format!("test:{crate_name}:{t}::{test_path}"),
            Self::Bin(b) => format!("test:{crate_name}:bin:{b}::{test_path}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeInfo {
    pub id: String,
    pub crate_name: String,
    pub file: String,
    pub line: usize,
    pub bare_name: String,
    pub test_label: Option<String>,
    pub boundary: Option<(BoundaryKind, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedTestHit {
    pub crate_name: String,
    pub target_label: String,
    pub witness_chain: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphQueryResult {
    Scoped { hits: Vec<ScopedTestHit> },
    FailClosed(BoundaryWitness),
}

#[derive(Debug, Default)]
pub struct TokenGraph {
    nodes: BTreeMap<String, NodeInfo>,
    reverse_edges: BTreeMap<String, BTreeSet<String>>,
    /// Maps original ident -> set of alias idents (`use foo as bar` => `orig_to_aliases["foo"].insert("bar")`).
    orig_to_aliases: BTreeMap<String, BTreeSet<String>>,
    /// Local `macro_rules!` names declared per crate.
    local_macros: BTreeMap<String, BTreeSet<String>>,
    /// Any `macro_rules!` name whose body contains nonlocal items, asset/env macros, or meta-var
    /// macro calls (`$m!`) — always fails closed even if another harmless macro shares the name.
    unsafe_local_macros: BTreeSet<String>,
    /// Shadowed std builtin macro names per crate.
    shadowed_builtins: BTreeMap<String, BTreeSet<String>>,
    /// Unresolved macro invocations deferred until all crate files are added: `(crate, macro_name, file, line)`.
    pending_macro_calls: Vec<(String, String, String, usize)>,
    /// Immediate crate-level boundary witnesses (parse errors, custom derives, unknown attrs).
    crate_boundaries: BTreeMap<String, Vec<BoundaryWitness>>,
    /// Relative paths containing `line!()` or `column!()` reflection macros.
    line_reflection_files: BTreeSet<String>,
    /// Integration test targets that declared at least one `#[test]` fn.
    integration_targets_with_tests: BTreeSet<(String, String)>,
    /// Ingested files mapped to their owning crate (`rel_path -> crate_name`).
    ingested_file_crates: BTreeMap<String, String>,
    /// Top-level `#[cfg(test)] #[path = "lit.rs"] mod ident;` mounts deferred until all files are ingested:
    /// `(crate_name, resolved_target_rel, source_file, line)`.
    pending_path_mounts: Vec<(String, String, String, usize)>,
    /// Files mounted via `#[cfg(test)] #[path = "..."]` whose nodes fail closed if reached by BFS.
    path_mounted_files: BTreeSet<String>,
    /// Binary names referenced via `CARGO_BIN_EXE_<bin>` mapped to consuming `(crate_name, target_label)`.
    bin_exe_consumers: BTreeMap<String, BTreeSet<(String, String)>>,
    /// Set when any ingested file references a dynamic/bare `"CARGO_BIN_EXE_"` prefix.
    has_dynamic_bin_exe: bool,
}

fn is_safe_builtin_macro(name: &str) -> bool {
    matches!(
        name,
        "assert" | "assert_eq" | "assert_ne" | "debug_assert" | "debug_assert_eq"
            | "debug_assert_ne" | "prop_assert" | "prop_assert_eq" | "prop_assert_ne"
            | "prop_assume" | "prop_oneof" | "vec" | "format" | "format_args"
            | "println" | "eprintln" | "print" | "eprint" | "dbg" | "matches"
            | "panic" | "todo" | "unreachable" | "unimplemented" | "write" | "writeln"
            | "concat" | "stringify" | "cfg" | "env" | "option_env" | "file" | "line"
            | "column" | "module_path" | "include_str" | "include_bytes"
            | "compile_error" | "pin" | "proptest" | "try_into" | "json" | "Token"
            | "anyhow" | "bail" | "ensure"
    )
}

fn is_safe_derive(name: &str) -> bool {
    matches!(
        name,
        "Debug" | "Clone" | "Copy" | "PartialEq" | "Eq" | "PartialOrd" | "Ord"
            | "Hash" | "Default" | "Serialize" | "Deserialize"
    )
}

fn is_safe_item_attr(attr: &Attribute) -> bool {
    let path = attr.path();
    let Some(last) = path.segments.last() else {
        return false;
    };
    let name = last.ident.to_string();
    if path.segments.len() == 1 {
        matches!(
            name.as_str(),
            "test" | "cfg" | "allow" | "expect" | "warn" | "deny" | "forbid" | "doc"
                | "inline" | "must_use" | "cold" | "deprecated" | "should_panic" | "ignore"
                | "track_caller" | "target_feature" | "derive" | "repr" | "serde"
                | "default" | "non_exhaustive" | "macro_export" | "macro_use" | "path"
                | "automatically_derived"
        )
    } else {
        // Allow standard multi-segment test attributes like `tokio::test`, `core::prelude::v1::test`.
        name == "test"
    }
}

fn is_ffi_or_ctor_attr(attr: &Attribute) -> bool {
    let Some(last) = attr.path().segments.last() else {
        return false;
    };
    let name = last.ident.to_string();
    if matches!(
        name.as_str(),
        "no_mangle" | "export_name" | "link_section" | "ctor" | "dtor"
    ) {
        return true;
    }
    // Edition 2024 syntax: `#[unsafe(no_mangle)]`, `#[unsafe(export_name = "...")]`, `#[unsafe(link_section = "...")]`.
    if name == "unsafe"
        && let syn::Meta::List(list) = &attr.meta
    {
        let mut inner = BTreeSet::new();
        collect_all_idents(list.tokens.clone(), &mut inner);
        return inner.iter().any(|id| {
            matches!(
                id.as_str(),
                "no_mangle" | "export_name" | "link_section" | "ctor" | "dtor"
            )
        });
    }
    false
}

fn is_test_fn(f: &ItemFn) -> bool {
    f.attrs.iter().any(|a| {
        a.path().is_ident("test") || a.path().segments.last().is_some_and(|s| s.ident == "test")
    })
}

fn canon_ident(s: &str) -> String {
    s.strip_prefix("r#").unwrap_or(s).to_string()
}

fn collect_all_idents(stream: TokenStream, out: &mut BTreeSet<String>) {
    for tt in stream {
        match tt {
            TokenTree::Ident(id) => {
                out.insert(canon_ident(&id.to_string()));
            }
            TokenTree::Group(g) => collect_all_idents(g.stream(), out),
            _ => {}
        }
    }
}

/// Returns `true` if a `macro_rules!` body can inject nonlocal items (`impl`, `extern`, FFI,
/// `ctor`/`dtor`, nested `macro_rules!`), hide asset/env reads (`include*`, `env`, `option_env`),
/// or invoke a macro via a metavariable (`$m!(...)`).
fn macro_body_is_opaque(stream: TokenStream) -> bool {
    let tts: Vec<TokenTree> = stream.into_iter().collect();
    for (i, tt) in tts.iter().enumerate() {
        match tt {
            TokenTree::Ident(id)
                if matches!(
                    id.to_string().as_str(),
                    "fn"
                        | "impl"
                        | "mod"
                        | "static"
                        | "const"
                        | "trait"
                        | "extern"
                        | "no_mangle"
                        | "export_name"
                        | "link_section"
                        | "ctor"
                        | "dtor"
                        | "macro_rules"
                        | "include"
                        | "include_str"
                        | "include_bytes"
                        | "env"
                        | "option_env"
                ) =>
            {
                return true;
            }
            TokenTree::Punct(p)
                if p.as_char() == '$'
                    && matches!(tts.get(i + 1), Some(TokenTree::Ident(_)))
                    && matches!(tts.get(i + 2), Some(TokenTree::Punct(q)) if q.as_char() == '!') =>
            {
                return true;
            }
            TokenTree::Group(g) if macro_body_is_opaque(g.stream()) => return true,
            _ => {}
        }
    }
    false
}

/// Scans tokens for `CARGO_BIN_EXE_<bin>` string literals AND non-literal `env!`/`option_env!`
/// arguments (e.g. `env!(concat!("CARGO_", "BIN_EXE_mycli"))`) so invisible child-process test
/// dependencies on workspace binaries are preserved even without direct Rust call edges.
fn collect_bin_exe_refs(stream: TokenStream, bins: &mut BTreeSet<String>, dynamic: &mut bool) {
    let tts: Vec<TokenTree> = stream.into_iter().collect();
    for (i, tt) in tts.iter().enumerate() {
        match tt {
            TokenTree::Ident(id)
                if matches!(id.to_string().as_str(), "env" | "option_env")
                    && matches!(tts.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!')
                    && let Some(TokenTree::Group(g)) = tts.get(i + 2) =>
            {
                // First argument of `env!(name [, msg])` must be a literal string; otherwise
                // treat as dynamic (e.g. `env!(concat!(...))`) and fail closed.
                let first_arg: TokenStream = g
                    .stream()
                    .into_iter()
                    .take_while(|t| !matches!(t, TokenTree::Punct(p) if p.as_char() == ','))
                    .collect();
                if syn::parse2::<syn::LitStr>(first_arg).is_err() {
                    *dynamic = true;
                }
            }
            TokenTree::Literal(lit) => {
                if let Ok(s) = syn::parse2::<syn::LitStr>(TokenTree::Literal(lit.clone()).into()) {
                    let val = s.value();
                    if let Some(rest) = val.strip_prefix("CARGO_BIN_EXE_") {
                        if rest.is_empty()
                            || !rest
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                        {
                            *dynamic = true;
                        } else {
                            bins.insert(rest.to_string());
                        }
                    } else if val.contains("CARGO_BIN_EXE_") || val.contains("BIN_EXE_") {
                        *dynamic = true;
                    }
                }
            }
            TokenTree::Group(g) => collect_bin_exe_refs(g.stream(), bins, dynamic),
            _ => {}
        }
    }
}

fn is_rust_keyword(name: &str) -> bool {
    matches!(
        name,
        "as" | "async" | "await" | "break" | "const" | "continue" | "crate" | "dyn" | "else"
            | "enum" | "extern" | "false" | "fn" | "for" | "if" | "impl" | "in" | "let" | "loop"
            | "match" | "mod" | "move" | "mut" | "pub" | "ref" | "return" | "self" | "Self"
            | "static" | "struct" | "super" | "trait" | "true" | "type" | "unsafe" | "use"
            | "where" | "while" | "yield"
    )
}

fn collect_macro_calls_in_tokens(
    stream: TokenStream,
    file: &str,
    crate_name: &str,
    out: &mut Vec<(String, String, String, usize)>,
    has_line_reflection: &mut bool,
) {
    let tts: Vec<TokenTree> = stream.into_iter().collect();
    for (i, tt) in tts.iter().enumerate() {
        match tt {
            TokenTree::Ident(id) => {
                let is_bang = matches!(tts.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!');
                let is_group = matches!(tts.get(i + 2), Some(TokenTree::Group(_)));
                if is_bang && is_group {
                    let raw = id.to_string();
                    if is_rust_keyword(&raw) || raw == "macro_rules" {
                        continue;
                    }
                    let name = canon_ident(&raw);
                    if matches!(name.as_str(), "line" | "column") {
                        *has_line_reflection = true;
                    }
                    out.push((
                        crate_name.to_string(),
                        name,
                        file.to_string(),
                        id.span().start().line,
                    ));
                }
            }
            TokenTree::Group(g) => {
                collect_macro_calls_in_tokens(g.stream(), file, crate_name, out, has_line_reflection);
            }
            _ => {}
        }
    }
}

struct MacroCallVisitor<'a> {
    file: &'a str,
    crate_name: &'a str,
    out: &'a mut Vec<(String, String, String, usize)>,
    has_line_reflection: &'a mut bool,
}

impl<'ast> Visit<'ast> for MacroCallVisitor<'_> {
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if let Some(seg) = node.path.segments.last() {
            let raw = seg.ident.to_string();
            if raw != "macro_rules" && !is_rust_keyword(&raw) {
                let name = canon_ident(&raw);
                if matches!(name.as_str(), "line" | "column") {
                    *self.has_line_reflection = true;
                }
                self.out.push((
                    self.crate_name.to_string(),
                    name,
                    self.file.to_string(),
                    seg.ident.span().start().line,
                ));
            }
        }
        // Also inspect nested macro calls inside macro arguments (e.g. `assert!(custom!())`).
        collect_macro_calls_in_tokens(
            node.tokens.clone(),
            self.file,
            self.crate_name,
            self.out,
            self.has_line_reflection,
        );
        syn::visit::visit_macro(self, node);
    }
}

fn collect_use_aliases(tree: &UseTree, out: &mut BTreeMap<String, BTreeSet<String>>) {
    match tree {
        UseTree::Path(p) => collect_use_aliases(&p.tree, out),
        UseTree::Rename(r) => {
            let orig = canon_ident(&r.ident.to_string());
            let alias = canon_ident(&r.rename.to_string());
            if alias != "_" && orig != "self" && alias != orig {
                out.entry(orig).or_default().insert(alias);
            }
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_aliases(item, out);
            }
        }
        _ => {}
    }
}

struct AliasAndShadowVisitor<'a> {
    orig_to_aliases: &'a mut BTreeMap<String, BTreeSet<String>>,
    shadowed: &'a mut BTreeSet<String>,
}

impl<'ast> Visit<'ast> for AliasAndShadowVisitor<'_> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        collect_use_aliases(&node.tree, self.orig_to_aliases);
        let mut temp = BTreeMap::new();
        collect_use_aliases(&node.tree, &mut temp);
        for aliases in temp.values() {
            for a in aliases {
                if is_safe_builtin_macro(a) {
                    self.shadowed.insert(a.clone());
                }
            }
        }
        syn::visit::visit_item_use(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if let Some(ident) = &node.ident {
            let name = ident.to_string();
            if is_safe_builtin_macro(&name) {
                self.shadowed.insert(name);
            }
        }
        syn::visit::visit_item_macro(self, node);
    }
}

fn push_custom_derive_witness(id: &str, crate_name: &str, file: &str, line: usize, out: &mut Vec<BoundaryWitness>) {
    let sym = format!("#[derive({id})]");
    out.push(BoundaryWitness {
        boundary: BoundaryKind::HiddenSyntax,
        symbol: sym.clone(),
        file: file.to_string(),
        line,
        chain: vec![sym],
        detail: format!("custom proc-macro derive `{id}` in `{crate_name}`"),
    });
}

fn check_derive_attr(attr: &Attribute, crate_name: &str, file: &str, out: &mut Vec<BoundaryWitness>) {
    if !attr.path().is_ident("derive") {
        return;
    }
    let syn::Meta::List(list) = &attr.meta else {
        return;
    };
    let mut idents = BTreeSet::new();
    collect_all_idents(list.tokens.clone(), &mut idents);
    let line = attr.span().start().line;
    for id in idents {
        if !is_safe_derive(&id) && !matches!(id.as_str(), "serde" | "std" | "core" | "fmt" | "cmp" | "hash" | "default" | "marker" | "clone") {
            push_custom_derive_witness(&id, crate_name, file, line, out);
        }
    }
}

fn push_unknown_attr_witness(attr: &Attribute, crate_name: &str, file: &str, out: &mut Vec<BoundaryWitness>) {
    let name = attr.path().to_token_stream().to_string();
    let sym = format!("#[{name}]");
    out.push(BoundaryWitness {
        boundary: BoundaryKind::HiddenSyntax,
        symbol: sym.clone(),
        file: file.to_string(),
        line: attr.span().start().line,
        chain: vec![sym],
        detail: format!("non-allowlisted attribute macro `#[{name}]` in `{crate_name}`"),
    });
}

fn check_item_attrs(
    attrs: &[Attribute],
    crate_name: &str,
    file: &str,
    boundaries: &mut Vec<BoundaryWitness>,
) -> bool {
    let mut has_ffi = false;
    for attr in attrs {
        if is_ffi_or_ctor_attr(attr) {
            has_ffi = true;
            continue;
        }
        if attr.path().is_ident("derive") {
            check_derive_attr(attr, crate_name, file, boundaries);
            continue;
        }
        if !is_safe_item_attr(attr) {
            push_unknown_attr_witness(attr, crate_name, file, boundaries);
        }
    }
    has_ffi
}

fn is_strict_cfg_test(attr: &Attribute) -> bool {
    attr.path().is_ident("cfg")
        && matches!(
            &attr.meta,
            syn::Meta::List(list) if list.tokens.to_string().trim() == "test"
        )
}

fn resolve_cfg_test_path_mount(attrs: &[Attribute], rel_path: &str) -> Option<String> {
    if !attrs.iter().any(is_strict_cfg_test) {
        return None;
    }
    let mut path_lit: Option<String> = None;
    for attr in attrs {
        if !attr.path().is_ident("path") {
            continue;
        }
        if path_lit.is_some() {
            return None;
        }
        let syn::Meta::NameValue(nv) = &attr.meta else {
            return None;
        };
        let syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(s), .. }) = &nv.value else {
            return None;
        };
        path_lit = Some(s.value());
    }
    let raw = path_lit?;
    if raw.is_empty() || std::path::Path::new(&raw).is_absolute() {
        return None;
    }
    let base = std::path::Path::new(rel_path).parent().unwrap_or(std::path::Path::new(""));
    let mut parts: Vec<String> = base
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    for comp in std::path::Path::new(&raw).components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop()?;
            }
            std::path::Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

mod scan;
use scan::{file_has_hidden_nested_impl, token_stream_has_non_ascii_ident};

impl TokenGraph {
    pub fn add_source_file(
        &mut self,
        crate_name: &str,
        rel_path: &str,
        target: &TargetKind,
        mod_prefix: &str,
        src: &str,
    ) {
        let parsed: File = match syn::parse_file(src) {
            Ok(f) => f,
            Err(e) => {
                self.crate_boundaries.entry(crate_name.to_string()).or_default().push(BoundaryWitness {
                    boundary: BoundaryKind::HiddenSyntax,
                    symbol: rel_path.to_string(),
                    file: rel_path.to_string(),
                    line: 1,
                    chain: vec![rel_path.to_string()],
                    detail: format!("unparseable Rust file: {e}"),
                });
                return;
            }
        };

        // Fail closed on any non-ASCII identifier token (prevents NFC/Kelvin-sign U+212A
        // vs ASCII `K` identifier normalization mismatches without adding Unicode deps).
        if !src.is_ascii()
            && let Some((bad_id, line)) = token_stream_has_non_ascii_ident(parsed.to_token_stream())
        {
            self.crate_boundaries.entry(crate_name.to_string()).or_default().push(BoundaryWitness {
                boundary: BoundaryKind::HiddenSyntax,
                symbol: bad_id.clone(),
                file: rel_path.to_string(),
                line,
                chain: vec![bad_id],
                detail: "non-ASCII identifier requires NFC normalization; failing closed".into(),
            });
        }

        // Fail closed on any `impl` block hidden inside a block, expression, const/fn/type
        // signature array length, or macro argument (cannot be traced by module-item graph).
        if let Some(line) = file_has_hidden_nested_impl(&parsed) {
            self.crate_boundaries.entry(crate_name.to_string()).or_default().push(BoundaryWitness {
                boundary: BoundaryKind::ImplicitDispatch,
                symbol: "impl".into(),
                file: rel_path.to_string(),
                line,
                chain: vec![format!("nested `impl` ({rel_path}:{line})")],
                detail: "nested `impl` inside expression, type, block, or macro argument".into(),
            });
        }

        self.ingested_file_crates
            .insert(rel_path.to_string(), crate_name.to_string());

        if (src.contains("BIN_EXE") || src.contains("env"))
            && let Ok(raw_ts) = src.parse::<TokenStream>()
        {
            let mut bin_refs = BTreeSet::new();
            let mut dyn_ref = false;
            collect_bin_exe_refs(raw_ts, &mut bin_refs, &mut dyn_ref);
            if dyn_ref {
                self.has_dynamic_bin_exe = true;
            }
            let consumer_lbl = match target {
                TargetKind::Integration(t) if t != "lib" && t != "all" => {
                    format!("test:{crate_name}:{t}")
                }
                _ => format!("test:{crate_name}:all"),
            };
            for b in bin_refs {
                self.bin_exe_consumers
                    .entry(b)
                    .or_default()
                    .insert((crate_name.to_string(), consumer_lbl.clone()));
            }
        }

        let shadowed = self.shadowed_builtins.entry(crate_name.to_string()).or_default();
        AliasAndShadowVisitor {
            orig_to_aliases: &mut self.orig_to_aliases,
            shadowed,
        }
        .visit_file(&parsed);

        let mut has_line_refl = false;
        MacroCallVisitor {
            file: rel_path,
            crate_name,
            out: &mut self.pending_macro_calls,
            has_line_reflection: &mut has_line_refl,
        }
        .visit_file(&parsed);
        if has_line_refl {
            self.line_reflection_files.insert(rel_path.to_string());
        }

        self.walk_items(crate_name, rel_path, target, mod_prefix, false, &parsed.items);
    }

    pub fn has_line_reflection(&self, rel_path: &str) -> bool {
        self.line_reflection_files.contains(rel_path)
    }

    pub fn bin_exe_consumers_for(
        &self,
        bin_names: &BTreeSet<String>,
    ) -> Result<Vec<(String, String, String)>, &'static str> {
        if self.has_dynamic_bin_exe {
            return Err("dynamic CARGO_BIN_EXE_ prefix reference requires crate-level tests");
        }
        let mut out = Vec::new();
        for b in bin_names {
            if let Some(consumers) = self.bin_exe_consumers.get(b) {
                for (crate_name, target_lbl) in consumers {
                    out.push((b.clone(), crate_name.clone(), target_lbl.clone()));
                }
            }
        }
        Ok(out)
    }

    pub fn integration_target_has_tests(&self, crate_name: &str, target_name: &str) -> bool {
        self.integration_targets_with_tests
            .contains(&(crate_name.to_string(), target_name.to_string()))
    }

    pub fn record_crate_boundary(&mut self, crate_name: &str, witness: BoundaryWitness) {
        self.crate_boundaries.entry(crate_name.to_string()).or_default().push(witness);
    }

    fn insert_node(&mut self, info: NodeInfo, tokens: TokenStream) {
        let mut idents = BTreeSet::new();
        collect_all_idents(tokens, &mut idents);
        for tok in idents {
            self.reverse_edges.entry(tok).or_default().insert(info.id.clone());
        }
        self.nodes.insert(info.id.clone(), info);
    }

    fn walk_one_item(
        &mut self,
        crate_name: &str,
        rel_path: &str,
        target: &TargetKind,
        mod_prefix: &str,
        in_inline_mod: bool,
        item: &Item,
    ) {
        match item {
            Item::Fn(f) => self.visit_fn(crate_name, rel_path, target, mod_prefix, f),
            Item::Impl(imp) => self.visit_impl(crate_name, rel_path, target, mod_prefix, imp),
            Item::Trait(tr) => self.visit_trait(crate_name, rel_path, mod_prefix, tr),
            Item::Static(st) => {
                let name = canon_ident(&st.ident.to_string());
                let id = format!("static:{crate_name}::{mod_prefix}::{name}");
                self.insert_node(
                    NodeInfo {
                        id,
                        crate_name: crate_name.to_string(),
                        file: rel_path.to_string(),
                        line: st.ident.span().start().line,
                        bare_name: name.clone(),
                        test_label: None,
                        boundary: Some((BoundaryKind::ImplicitEntry, format!("static `{name}` initializer"))),
                    },
                    st.expr.to_token_stream(),
                );
            }
            Item::Const(co) => {
                let name = canon_ident(&co.ident.to_string());
                let id = format!("const:{crate_name}::{mod_prefix}::{name}");
                self.insert_node(
                    NodeInfo {
                        id,
                        crate_name: crate_name.to_string(),
                        file: rel_path.to_string(),
                        line: co.ident.span().start().line,
                        bare_name: name.clone(),
                        test_label: None,
                        boundary: Some((BoundaryKind::ImplicitEntry, format!("const `{name}` initializer"))),
                    },
                    co.expr.to_token_stream(),
                );
            }
            Item::Mod(ItemMod { attrs, ident, content, .. }) => {
                let mut b = Vec::new();
                check_item_attrs(attrs, crate_name, rel_path, &mut b);
                // `#[path]` in a `[[bin]]` target cannot alter `lib`/`test` module paths, and edits
                // to the referenced file itself are guarded by `any_file_includes_or_paths_rs`.
                // A top-level out-of-line `#[cfg(test)] #[path = "literal.rs"] mod ident;` is
                // scoped to its target file (failing closed if that target is missing, outside the
                // crate, edited directly, or reached by reverse BFS). All other `#[path]` mounts
                // remain crate-level Boundary 1.
                if !matches!(target, TargetKind::Bin(_))
                    && attrs.iter().any(|a| a.path().is_ident("path"))
                {
                    if let Some(target_rel) = (!in_inline_mod && content.is_none())
                        .then(|| resolve_cfg_test_path_mount(attrs, rel_path))
                        .flatten()
                    {
                        self.path_mounted_files.insert(target_rel.clone());
                        self.pending_path_mounts.push((
                            crate_name.to_string(),
                            target_rel,
                            rel_path.to_string(),
                            ident.span().start().line,
                        ));
                    } else {
                        let sym = format!("#[path] mod {ident}");
                        b.push(BoundaryWitness {
                            boundary: BoundaryKind::HiddenSyntax,
                            symbol: sym.clone(),
                            file: rel_path.to_string(),
                            line: ident.span().start().line,
                            chain: vec![sym],
                            detail: format!("out-of-line `#[path]` module `{ident}` in `{crate_name}`"),
                        });
                    }
                }
                self.crate_boundaries.entry(crate_name.to_string()).or_default().extend(b);
                if let Some((_, sub)) = content {
                    let next_mod = if mod_prefix.is_empty() {
                        ident.to_string()
                    } else {
                        format!("{mod_prefix}::{ident}")
                    };
                    self.walk_items(crate_name, rel_path, target, &next_mod, true, sub);
                }
            }
            Item::Macro(m) => self.visit_item_macro(crate_name, rel_path, target, mod_prefix, m),
            Item::Struct(s) => {
                let mut b = Vec::new();
                check_item_attrs(&s.attrs, crate_name, rel_path, &mut b);
                self.crate_boundaries.entry(crate_name.to_string()).or_default().extend(b);
            }
            Item::Enum(e) => {
                let mut b = Vec::new();
                check_item_attrs(&e.attrs, crate_name, rel_path, &mut b);
                self.crate_boundaries.entry(crate_name.to_string()).or_default().extend(b);
            }
            Item::Union(u) => {
                let mut b = Vec::new();
                check_item_attrs(&u.attrs, crate_name, rel_path, &mut b);
                self.crate_boundaries.entry(crate_name.to_string()).or_default().extend(b);
            }
            _ => {}
        }
    }

    fn walk_items(
        &mut self,
        crate_name: &str,
        rel_path: &str,
        target: &TargetKind,
        mod_prefix: &str,
        in_inline_mod: bool,
        items: &[Item],
    ) {
        for item in items {
            self.walk_one_item(crate_name, rel_path, target, mod_prefix, in_inline_mod, item);
        }
    }

    fn visit_fn(
        &mut self,
        crate_name: &str,
        rel_path: &str,
        target: &TargetKind,
        mod_prefix: &str,
        f: &ItemFn,
    ) {
        let mut b = Vec::new();
        let has_ffi = check_item_attrs(&f.attrs, crate_name, rel_path, &mut b) || f.sig.abi.is_some();
        self.crate_boundaries.entry(crate_name.to_string()).or_default().extend(b);
        let raw_name = f.sig.ident.to_string();
        let name = canon_ident(&raw_name);
        let start = f.sig.ident.span().start();
        let line = start.line;
        let col = start.column;
        let is_test = is_test_fn(f);
        // Preserve raw `r#` on test names so libtest filters match Rust's `StaticTestName`!
        let test_path = if mod_prefix.is_empty() {
            raw_name.clone()
        } else {
            format!("{mod_prefix}::{raw_name}")
        };
        let test_label = if is_test {
            if let TargetKind::Integration(t) = target {
                self.integration_targets_with_tests
                    .insert((crate_name.to_string(), t.clone()));
            }
            Some(target.test_label(crate_name, &test_path))
        } else {
            None
        };
        let boundary = if has_ffi {
            Some((BoundaryKind::ImplicitEntry, format!("FFI/ctor export `{name}`")))
        } else if !is_test && name == "main" {
            Some((BoundaryKind::ImplicitEntry, "binary `main()` entrypoint".into()))
        } else {
            None
        };
        let id = test_label
            .clone()
            .unwrap_or_else(|| format!("fn:{crate_name}::{test_path}@{rel_path}:{line}:{col}"));
        self.insert_node(
            NodeInfo {
                id,
                crate_name: crate_name.to_string(),
                file: rel_path.to_string(),
                line,
                bare_name: name,
                test_label,
                boundary,
            },
            f.block.to_token_stream(),
        );
    }

    fn visit_impl_item(
        &mut self,
        crate_name: &str,
        rel_path: &str,
        mod_prefix: &str,
        self_ty: &str,
        trait_name: Option<&str>,
        ii: &ImplItem,
    ) {
        match ii {
            ImplItem::Fn(m) => {
                let mut mb = Vec::new();
                let has_ffi = check_item_attrs(&m.attrs, crate_name, rel_path, &mut mb) || m.sig.abi.is_some();
                self.crate_boundaries.entry(crate_name.to_string()).or_default().extend(mb);
                let mname = canon_ident(&m.sig.ident.to_string());
                let start = m.sig.ident.span().start();
                let line = start.line;
                let col = start.column;
                let boundary = if let Some(tr) = trait_name {
                    Some((BoundaryKind::ImplicitDispatch, format!("impl {tr} for {self_ty}::{mname}")))
                } else if has_ffi {
                    Some((BoundaryKind::ImplicitEntry, format!("FFI method `{self_ty}::{mname}`")))
                } else {
                    None
                };
                let tr_tag = trait_name.unwrap_or("_");
                let id = format!("impl:{crate_name}::{mod_prefix}::{tr_tag}::{self_ty}::{mname}@{rel_path}:{line}:{col}");
                self.insert_node(
                    NodeInfo {
                        id,
                        crate_name: crate_name.to_string(),
                        file: rel_path.to_string(),
                        line,
                        bare_name: mname,
                        test_label: None,
                        boundary,
                    },
                    m.block.to_token_stream(),
                );
            }
            ImplItem::Const(c) => {
                let cname = canon_ident(&c.ident.to_string());
                let start = c.ident.span().start();
                let line = start.line;
                let col = start.column;
                let kind = if trait_name.is_some() {
                    BoundaryKind::ImplicitDispatch
                } else {
                    BoundaryKind::ImplicitEntry
                };
                let tr_tag = trait_name.unwrap_or("_");
                let id = format!("implconst:{crate_name}::{tr_tag}::{self_ty}::{cname}@{rel_path}:{line}:{col}");
                self.insert_node(
                    NodeInfo {
                        id,
                        crate_name: crate_name.to_string(),
                        file: rel_path.to_string(),
                        line,
                        bare_name: cname.clone(),
                        test_label: None,
                        boundary: Some((kind, format!("impl const `{self_ty}::{cname}`"))),
                    },
                    c.expr.to_token_stream(),
                );
            }
            ImplItem::Macro(mac) => {
                let mname = mac
                    .mac
                    .path
                    .segments
                    .last()
                    .map(|s| canon_ident(&s.ident.to_string()))
                    .unwrap_or_default();
                let label = format!("{mname}!");
                self.crate_boundaries.entry(crate_name.to_string()).or_default().push(BoundaryWitness {
                    boundary: BoundaryKind::HiddenSyntax,
                    symbol: label.clone(),
                    file: rel_path.to_string(),
                    line: mac.span().start().line,
                    chain: vec![label],
                    detail: format!("impl-level macro `{mname}!` may generate methods or consts"),
                });
            }
            _ => {}
        }
    }

    fn visit_impl(
        &mut self,
        crate_name: &str,
        rel_path: &str,
        _target: &TargetKind,
        mod_prefix: &str,
        imp: &ItemImpl,
    ) {
        let mut b = Vec::new();
        check_item_attrs(&imp.attrs, crate_name, rel_path, &mut b);
        self.crate_boundaries.entry(crate_name.to_string()).or_default().extend(b);
        let self_ty = imp.self_ty.to_token_stream().to_string();
        let trait_name = imp.trait_.as_ref().map(|(_, p, _)| p.to_token_stream().to_string());
        for ii in &imp.items {
            self.visit_impl_item(crate_name, rel_path, mod_prefix, &self_ty, trait_name.as_deref(), ii);
        }
    }

    fn record_trait_default(
        &mut self,
        crate_name: &str,
        rel_path: &str,
        mod_prefix: &str,
        tr_name: &str,
        m: &syn::TraitItemFn,
    ) {
        let Some(body) = &m.default else { return };
        let mname = canon_ident(&m.sig.ident.to_string());
        let line = m.sig.ident.span().start().line;
        let id = format!("trait:{crate_name}::{mod_prefix}::{tr_name}::{mname}@{rel_path}:{line}");
        self.insert_node(
            NodeInfo {
                id,
                crate_name: crate_name.to_string(),
                file: rel_path.to_string(),
                line,
                bare_name: mname.clone(),
                test_label: None,
                boundary: Some((BoundaryKind::ImplicitDispatch, format!("trait default `{tr_name}::{mname}`"))),
            },
            body.to_token_stream(),
        );
    }

    fn record_trait_const_default(
        &mut self,
        crate_name: &str,
        rel_path: &str,
        mod_prefix: &str,
        tr_name: &str,
        c: &syn::TraitItemConst,
    ) {
        let Some((_, expr)) = &c.default else { return };
        let cname = canon_ident(&c.ident.to_string());
        let line = c.ident.span().start().line;
        let id = format!(
            "traitconst:{crate_name}::{mod_prefix}::{tr_name}::{cname}@{rel_path}:{line}"
        );
        self.insert_node(
            NodeInfo {
                id,
                crate_name: crate_name.to_string(),
                file: rel_path.to_string(),
                line,
                bare_name: cname.clone(),
                test_label: None,
                boundary: Some((
                    BoundaryKind::ImplicitDispatch,
                    format!("trait default const `{tr_name}::{cname}`"),
                )),
            },
            expr.to_token_stream(),
        );
    }

    fn record_trait_macro(
        &mut self,
        crate_name: &str,
        rel_path: &str,
        mac: &syn::TraitItemMacro,
    ) {
        let mname = mac
            .mac
            .path
            .segments
            .last()
            .map(|s| canon_ident(&s.ident.to_string()))
            .unwrap_or_default();
        let label = format!("{mname}!");
        self.crate_boundaries
            .entry(crate_name.to_string())
            .or_default()
            .push(BoundaryWitness {
                boundary: BoundaryKind::HiddenSyntax,
                symbol: label.clone(),
                file: rel_path.to_string(),
                line: mac.span().start().line,
                chain: vec![label],
                detail: format!("trait-level macro `{mname}!` may generate default methods or consts"),
            });
    }

    fn visit_trait(&mut self, crate_name: &str, rel_path: &str, mod_prefix: &str, tr: &syn::ItemTrait) {
        let tr_name = canon_ident(&tr.ident.to_string());
        for ti in &tr.items {
            match ti {
                TraitItem::Fn(m) => {
                    self.record_trait_default(crate_name, rel_path, mod_prefix, &tr_name, m);
                }
                TraitItem::Const(c) => {
                    self.record_trait_const_default(crate_name, rel_path, mod_prefix, &tr_name, c);
                }
                TraitItem::Macro(mac) => {
                    self.record_trait_macro(crate_name, rel_path, mac);
                }
                _ => {}
            }
        }
    }

    fn visit_item_macro(
        &mut self,
        crate_name: &str,
        rel_path: &str,
        target: &TargetKind,
        mod_prefix: &str,
        m: &syn::ItemMacro,
    ) {
        if let Some(ident) = &m.ident {
            let name = canon_ident(&ident.to_string());
            let line = ident.span().start().line;
            if macro_body_is_opaque(m.mac.tokens.clone()) {
                self.unsafe_local_macros.insert(name.clone());
            } else {
                self.local_macros.entry(crate_name.to_string()).or_default().insert(name.clone());
            }
            let id = format!("macro:{crate_name}::{name}@{rel_path}:{line}");
            self.insert_node(
                NodeInfo {
                    id,
                    crate_name: crate_name.to_string(),
                    file: rel_path.to_string(),
                    line,
                    bare_name: name,
                    test_label: None,
                    boundary: None,
                },
                m.mac.tokens.clone(),
            );
            return;
        }
        let mac_name = m.mac.path.segments.last().map(|s| canon_ident(&s.ident.to_string())).unwrap_or_default();
        if mac_name == "proptest" {
            self.visit_proptest_macro(crate_name, rel_path, target, mod_prefix, m.mac.tokens.clone());
        } else {
            // Any other item-level macro invocation (including `include!` or local `pass! { #[test] ... }`)
            // can generate arbitrary items, tests, or impls -> fail closed on Boundary 1!
            let label = format!("{mac_name}!");
            self.crate_boundaries.entry(crate_name.to_string()).or_default().push(BoundaryWitness {
                boundary: BoundaryKind::HiddenSyntax,
                symbol: label.clone(),
                file: rel_path.to_string(),
                line: m.span().start().line,
                chain: vec![label],
                detail: format!("item-level macro `{mac_name}!` may generate items or tests"),
            });
        }
    }

    fn record_proptest_fn(
        &mut self,
        crate_name: &str,
        rel_path: &str,
        target: &TargetKind,
        mod_prefix: &str,
        fn_id: &proc_macro2::Ident,
        slice: &[TokenTree],
    ) {
        let name = canon_ident(&fn_id.to_string());
        let line = fn_id.span().start().line;
        let test_path = if mod_prefix.is_empty() {
            name.clone()
        } else {
            format!("{mod_prefix}::{name}")
        };
        let label = target.test_label(crate_name, &test_path);
        let mut combined = TokenStream::new();
        combined.extend(slice.iter().cloned());
        self.insert_node(
            NodeInfo {
                id: label.clone(),
                crate_name: crate_name.to_string(),
                file: rel_path.to_string(),
                line,
                bare_name: name,
                test_label: Some(label),
                boundary: None,
            },
            combined,
        );
    }

    fn visit_proptest_macro(
        &mut self,
        crate_name: &str,
        rel_path: &str,
        target: &TargetKind,
        mod_prefix: &str,
        tokens: TokenStream,
    ) {
        let tts: Vec<TokenTree> = tokens.into_iter().collect();
        let mut i = 0;
        while i + 2 < tts.len() {
            if let TokenTree::Ident(id) = &tts[i]
                && id == "fn"
                && let TokenTree::Ident(fn_id) = &tts[i + 1]
            {
                let mut j = i + 2;
                while j < tts.len() {
                    if let TokenTree::Group(g) = &tts[j] && g.delimiter() == Delimiter::Brace {
                        self.record_proptest_fn(crate_name, rel_path, target, mod_prefix, fn_id, &tts[i..=j]);
                        i = j + 1;
                        break;
                    }
                    j += 1;
                }
                if j >= tts.len() {
                    break;
                }
                continue;
            }
            i += 1;
        }
    }

    fn check_unresolved_macros(&self, closure_crates: &BTreeSet<String>) -> Option<BoundaryWitness> {
        for crate_name in closure_crates {
            if let Some(first) = self.crate_boundaries.get(crate_name).and_then(|v| v.first()) {
                return Some(first.clone());
            }
        }
        let all_local: BTreeSet<&str> = self
            .local_macros
            .values()
            .flat_map(|s| s.iter().map(String::as_str))
            .collect();
        for (crate_name, mac, file, line) in &self.pending_macro_calls {
            if !closure_crates.contains(crate_name) {
                continue;
            }
            let shadowed = self
                .shadowed_builtins
                .get(crate_name)
                .is_some_and(|s| s.contains(mac));
            if shadowed
                || self.unsafe_local_macros.contains(mac)
                || (!is_safe_builtin_macro(mac) && !all_local.contains(mac.as_str()))
            {
                return Some(BoundaryWitness {
                    boundary: BoundaryKind::HiddenSyntax,
                    symbol: format!("{mac}!"),
                    file: file.clone(),
                    line: *line,
                    chain: vec![format!("{mac}!")],
                    detail: format!("non-allowlisted or shadowed macro `{mac}!` in `{crate_name}`"),
                });
            }
        }
        for (crate_name, target_rel, source_file, line) in &self.pending_path_mounts {
            if !closure_crates.contains(crate_name) {
                continue;
            }
            if self.ingested_file_crates.get(target_rel) != Some(crate_name) {
                return Some(BoundaryWitness {
                    boundary: BoundaryKind::HiddenSyntax,
                    symbol: format!("#[path = \"{target_rel}\"]"),
                    file: source_file.clone(),
                    line: *line,
                    chain: vec![format!("#[path = \"{target_rel}\"]")],
                    detail: format!(
                        "`#[path]` target `{target_rel}` was not ingested in crate `{crate_name}`"
                    ),
                });
            }
        }
        None
    }

    fn expand_sym_with_aliases(&self, sym: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        let mut q = VecDeque::new();
        if seen.insert(sym.to_string()) {
            q.push_back(sym.to_string());
        }
        while let Some(cur) = q.pop_front() {
            out.push(cur.clone());
            if let Some(aliases) = self.orig_to_aliases.get(&cur) {
                for a in aliases {
                    if seen.insert(a.clone()) {
                        q.push_back(a.clone());
                    }
                }
            }
        }
        out
    }

    /// Sound reverse BFS from `seed_fns` restricted to `closure_crates`.
    /// Returns `FailClosed(witness)` on any Boundary 1–4 hit, else the exact set of reachable tests.
    pub fn query_impact(
        &self,
        closure_crates: &BTreeSet<String>,
        seed_fns: &[String],
    ) -> GraphQueryResult {
        if let Some(witness) = self.check_unresolved_macros(closure_crates) {
            return GraphQueryResult::FailClosed(witness);
        }

        let mut visited_syms: BTreeSet<String> = BTreeSet::new();
        let mut visited_nodes: BTreeSet<String> = BTreeSet::new();
        // Maps node_id or sym -> predecessor display label for witness chain reconstruction.
        let mut parent: BTreeMap<String, Option<String>> = BTreeMap::new();
        let mut queue: VecDeque<(String, String)> = VecDeque::new();

        for f in seed_fns {
            let bare = canon_ident(f.rsplit("::").next().unwrap_or(f));
            for sym in self.expand_sym_with_aliases(&bare) {
                if visited_syms.insert(sym.clone()) {
                    parent.entry(sym.clone()).or_insert(None);
                    queue.push_back((sym.clone(), sym));
                }
            }
        }

        let mut hits: Vec<ScopedTestHit> = Vec::new();

        // Check boundary / #[path] / self-test properties on the seeded edited nodes themselves
        // (e.g. editing an `extern "C" fn` or `fn main()` with zero Rust callers MUST fail closed!).
        for (node_id, node) in &self.nodes {
            if !closure_crates.contains(&node.crate_name)
                || !visited_syms.contains(&node.bare_name)
            {
                continue;
            }
            if let Some((bkind, detail)) = &node.boundary {
                return GraphQueryResult::FailClosed(BoundaryWitness {
                    boundary: *bkind,
                    symbol: node.bare_name.clone(),
                    file: node.file.clone(),
                    line: node.line,
                    chain: vec![format_node_label(node_id, &self.nodes)],
                    detail: detail.clone(),
                });
            }
            if self.path_mounted_files.contains(&node.file) {
                return GraphQueryResult::FailClosed(BoundaryWitness {
                    boundary: BoundaryKind::HiddenSyntax,
                    symbol: node.bare_name.clone(),
                    file: node.file.clone(),
                    line: node.line,
                    chain: vec![format_node_label(node_id, &self.nodes)],
                    detail: format!(
                        "edited node lives in `#[path]`-mounted file `{}`",
                        node.file
                    ),
                });
            }
        }

        while let Some((sym, chain_key)) = queue.pop_front() {
            let Some(callers) = self.reverse_edges.get(&sym) else {
                continue;
            };
            for caller_id in callers {
                let Some(node) = self.nodes.get(caller_id) else {
                    continue;
                };
                if !closure_crates.contains(&node.crate_name) {
                    continue;
                }
                if !visited_nodes.insert(caller_id.clone()) {
                    continue;
                }
                parent.insert(caller_id.clone(), Some(chain_key.clone()));

                if let Some((bkind, detail)) = &node.boundary {
                    let chain = reconstruct_chain(caller_id, &parent, &self.nodes);
                    return GraphQueryResult::FailClosed(BoundaryWitness {
                        boundary: *bkind,
                        symbol: node.bare_name.clone(),
                        file: node.file.clone(),
                        line: node.line,
                        chain,
                        detail: detail.clone(),
                    });
                }

                if self.path_mounted_files.contains(&node.file) {
                    let chain = reconstruct_chain(caller_id, &parent, &self.nodes);
                    return GraphQueryResult::FailClosed(BoundaryWitness {
                        boundary: BoundaryKind::HiddenSyntax,
                        symbol: node.bare_name.clone(),
                        file: node.file.clone(),
                        line: node.line,
                        chain,
                        detail: format!(
                            "reachable node lives in `#[path]`-mounted file `{}`",
                            node.file
                        ),
                    });
                }

                if let Some(label) = &node.test_label {
                    let chain = reconstruct_chain(caller_id, &parent, &self.nodes);
                    hits.push(ScopedTestHit {
                        crate_name: node.crate_name.clone(),
                        target_label: label.clone(),
                        witness_chain: chain,
                    });
                }

                for next_sym in self.expand_sym_with_aliases(&node.bare_name) {
                    if visited_syms.insert(next_sym.clone()) {
                        parent.entry(next_sym.clone()).or_insert(Some(caller_id.clone()));
                        queue.push_back((next_sym, caller_id.clone()));
                    }
                }
            }
        }

        hits.sort_by(|a, b| a.target_label.cmp(&b.target_label));
        hits.dedup_by(|a, b| a.target_label == b.target_label);
        GraphQueryResult::Scoped { hits }
    }
}

fn format_node_label(id: &str, nodes: &BTreeMap<String, NodeInfo>) -> String {
    nodes.get(id).map_or_else(
        || id.to_string(),
        |n| format!("{} ({}:{})", n.bare_name, n.file, n.line),
    )
}

fn reconstruct_chain(
    end_id: &str,
    parent: &BTreeMap<String, Option<String>>,
    nodes: &BTreeMap<String, NodeInfo>,
) -> Vec<String> {
    let mut rev = Vec::new();
    let mut cur = Some(end_id.to_string());
    let mut guard = 0usize;
    while let Some(id) = cur {
        guard += 1;
        if guard > 64 {
            break;
        }
        rev.push(format_node_label(&id, nodes));
        cur = parent.get(&id).and_then(Clone::clone);
    }
    rev.reverse();
    rev
}

#[cfg(test)]
mod tests;
