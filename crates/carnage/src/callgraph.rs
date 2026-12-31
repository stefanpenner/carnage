use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::visit::Visit;
use syn::{ExprCall, ExprMethodCall, Item, ItemFn, ItemImpl, ItemMod, UseTree, Visibility};

use crate::workspace::{CrateInfo, WorkspaceState};

/// Compute the Rust module prefix (e.g. `"sub"` or `"foo::bar"`) for `path` inside `cinfo`.
/// Returns `""` for crate roots (`src/lib.rs`, `src/main.rs`) or unknown paths.
pub fn file_mod_prefix(cinfo: Option<&CrateInfo>, path: &Path) -> String {
    let Some(cinfo) = cinfo else {
        return String::new();
    };
    let Some(src_dir) = cinfo.src_root.parent() else {
        return String::new();
    };
    let canon_src_dir = fs::canonicalize(src_dir).unwrap_or_else(|_| src_dir.to_path_buf());
    let Ok(rel) = path
        .strip_prefix(&canon_src_dir)
        .or_else(|_| path.strip_prefix(src_dir))
    else {
        return String::new();
    };
    if rel == Path::new("lib.rs") || rel == Path::new("main.rs") {
        return String::new();
    }
    let mut parts: Vec<String> = Vec::new();
    let comps: Vec<_> = rel.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        let s = comp.as_os_str().to_string_lossy();
        if idx + 1 == comps.len() {
            let stem = s.strip_suffix(".rs").unwrap_or(&s);
            if stem != "mod" {
                parts.push(stem.to_string());
            }
        } else {
            parts.push(s.to_string());
        }
    }
    parts.join("::")
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TestTarget {
    Lib,
    Bin(String),
    Integration(String),
}

impl TestTarget {
    pub fn from_raw(raw: Option<&str>) -> Self {
        match raw {
            None => Self::Lib,
            Some(s) => match s.strip_prefix("bin:") {
                Some(bin) => Self::Bin(bin.to_string()),
                None => Self::Integration(s.to_string()),
            },
        }
    }

    pub fn to_raw(&self) -> Option<String> {
        match self {
            Self::Lib => None,
            Self::Bin(bin) => Some(format!("bin:{bin}")),
            Self::Integration(target) => Some(target.clone()),
        }
    }

    pub fn qualified(&self, crate_name: &str, mod_prefix: &str, name: &str) -> String {
        match (self, mod_prefix.is_empty()) {
            (Self::Lib, true) => format!("{crate_name}::{name}"),
            (Self::Lib, false) => format!("{crate_name}::{mod_prefix}::{name}"),
            (Self::Bin(bin), true) => format!("{crate_name}::bin::{bin}::{name}"),
            (Self::Bin(bin), false) => format!("{crate_name}::bin::{bin}::{mod_prefix}::{name}"),
            (Self::Integration(target), true) => format!("{crate_name}::test::{target}::{name}"),
            (Self::Integration(target), false) => {
                format!("{crate_name}::test::{target}::{mod_prefix}::{name}")
            }
        }
    }

    /// Collision-free reverse-edge caller key distinguishing library, binary, and integration
    /// test targets from each other and from unit-test modules named `mod test { mod <t> { ... } }`.
    pub fn edge_key(&self, crate_name: &str, mod_prefix: &str, name: &str) -> String {
        match (self, mod_prefix.is_empty()) {
            (Self::Lib, true) => format!("{crate_name}::{name}"),
            (Self::Lib, false) => format!("{crate_name}::{mod_prefix}::{name}"),
            (Self::Bin(bin), true) => format!("{crate_name}#bin:{bin}::{name}"),
            (Self::Bin(bin), false) => format!("{crate_name}#bin:{bin}::{mod_prefix}::{name}"),
            (Self::Integration(target), true) => format!("{crate_name}#test:{target}::{name}"),
            (Self::Integration(target), false) => {
                format!("{crate_name}#test:{target}::{mod_prefix}::{name}")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TestId {
    pub crate_name: String,
    pub target: TestTarget,
    pub test_name: String,
}

impl TestId {
    pub fn edge_key(&self) -> String {
        self.target.edge_key(&self.crate_name, "", &self.test_name)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestEntry {
    pub crate_name: String,
    pub test_name: String,
    pub qualified: String,
    #[serde(default)]
    pub test_target: Option<String>,
}

impl TestEntry {
    pub fn target(&self) -> TestTarget {
        TestTarget::from_raw(self.test_target.as_deref())
    }

    pub fn id(&self) -> TestId {
        TestId {
            crate_name: self.crate_name.clone(),
            target: self.target(),
            test_name: self.test_name.clone(),
        }
    }

    pub fn edge_key(&self) -> String {
        self.target()
            .edge_key(&self.crate_name, "", &self.test_name)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CallGraph {
    /// callee bare name -> set of caller qualified names
    pub reverse_edges: BTreeMap<String, BTreeSet<String>>,
    /// All discovered `#[test]` functions across the workspace
    pub tests: Vec<TestEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactPlan {
    pub impacted_tests: Vec<TestEntry>,
    pub skipped_tests: Vec<TestEntry>,
}

struct CalleeCollector {
    callees: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for CalleeCollector {
    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let syn::Expr::Path(ep) = node.func.as_ref()
            && let Some(seg) = ep.path.segments.last() {
                self.callees.insert(seg.ident.to_string());
            }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        self.callees.insert(node.method.to_string());
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if let Some(seg) = node.path.segments.last() {
            self.callees.insert(seg.ident.to_string());
        }
        syn::visit::visit_expr_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if let Some(seg) = node.path.segments.last() {
            self.callees.insert(seg.ident.to_string());
        }
        collect_idents_from_tokens(node.tokens.clone(), &mut self.callees);
        syn::visit::visit_macro(self, node);
    }
}

fn collect_idents_from_tokens(stream: proc_macro2::TokenStream, out: &mut BTreeSet<String>) {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Ident(id) => {
                out.insert(id.to_string());
            }
            proc_macro2::TokenTree::Group(g) => {
                collect_idents_from_tokens(g.stream(), out);
            }
            _ => {}
        }
    }
}

fn is_test_fn(f: &ItemFn) -> bool {
    f.attrs.iter().any(|a| {
        a.path().is_ident("test") || a.path().segments.last().is_some_and(|s| s.ident == "test")
    })
}

fn is_include_macro_path(path: &syn::Path) -> bool {
    if path.is_ident("include") {
        return true;
    }
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    segs.len() >= 2
        && segs.last().map(String::as_str) == Some("include")
        && matches!(segs[0].as_str(), "std" | "core")
}

fn parse_include_literal(mac: &syn::Macro) -> Option<String> {
    is_include_macro_path(&mac.path)
        .then(|| syn::parse2::<syn::LitStr>(mac.tokens.clone()).ok().map(|s| s.value()))
        .flatten()
}

fn collect_use_renames(tree: &UseTree, out: &mut BTreeMap<String, BTreeSet<String>>) {
    match tree {
        UseTree::Path(p) => collect_use_renames(&p.tree, out),
        UseTree::Rename(r) => {
            let orig = r.ident.to_string();
            let alias = r.rename.to_string();
            if alias != "_" && orig != "self" && alias != orig {
                out.entry(alias).or_default().insert(orig);
            }
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_renames(item, out);
            }
        }
        _ => {}
    }
}

struct UseAliasCollector<'a> {
    aliases: &'a mut BTreeMap<String, BTreeSet<String>>,
    pub_only: bool,
}

impl<'ast> Visit<'ast> for UseAliasCollector<'_> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if !self.pub_only || !matches!(node.vis, Visibility::Inherited) {
            collect_use_renames(&node.tree, self.aliases);
        }
        syn::visit::visit_item_use(self, node);
    }
}

fn expand_aliases_in_set(
    callees: &mut BTreeSet<String>,
    aliases: &BTreeMap<String, BTreeSet<String>>,
) {
    if aliases.is_empty() {
        return;
    }
    let mut queue: VecDeque<String> = callees
        .iter()
        .filter(|c| aliases.contains_key(*c))
        .cloned()
        .collect();
    while let Some(sym) = queue.pop_front() {
        if let Some(targets) = aliases.get(&sym) {
            for orig in targets {
                if callees.insert(orig.clone()) && aliases.contains_key(orig) {
                    queue.push_back(orig.clone());
                }
            }
        }
    }
}

fn is_real_proptest_macro_path(path: &syn::Path) -> bool {
    if path.is_ident("proptest") {
        return true;
    }
    let mut segs = path.segments.iter();
    matches!(
        (segs.next(), segs.next(), segs.next()),
        (Some(a), Some(b), None) if a.ident == "proptest" && b.ident == "proptest"
    )
}

struct GraphCollector<'a> {
    crate_name: &'a str,
    target: &'a TestTarget,
    record_tests: bool,
    out_dir: Option<&'a Path>,
    aliases: &'a BTreeMap<String, BTreeSet<String>>,
    active_includes: BTreeSet<PathBuf>,
    reverse_edges: &'a mut BTreeMap<String, BTreeSet<String>>,
    tests: &'a mut Vec<TestEntry>,
}

impl GraphCollector<'_> {
    fn record_macro_test_fn(
        &mut self,
        mod_prefix: &str,
        fn_name: &proc_macro2::Ident,
        shared_idents: &BTreeSet<String>,
        header_tokens: proc_macro2::TokenStream,
        body: proc_macro2::TokenStream,
        callees: &mut BTreeSet<String>,
    ) {
        let name = fn_name.to_string();
        let qual = self.target.qualified(self.crate_name, mod_prefix, &name);
        let edge_key = self.target.edge_key(self.crate_name, mod_prefix, &name);
        callees.clear();
        callees.extend(shared_idents.iter().cloned());
        collect_idents_from_tokens(header_tokens, callees);
        collect_idents_from_tokens(body, callees);
        expand_aliases_in_set(callees, self.aliases);
        for callee in callees.iter() {
            self.reverse_edges.entry(callee.clone()).or_default().insert(edge_key.clone());
        }
        if self.record_tests {
            let test_name = if mod_prefix.is_empty() { name } else { format!("{mod_prefix}::{name}") };
            self.tests.push(TestEntry {
                crate_name: self.crate_name.to_string(),
                test_name,
                qualified: qual,
                test_target: self.target.to_raw(),
            });
        }
    }

    fn collect_macro_test_items(
        &mut self,
        tokens: proc_macro2::TokenStream,
        mod_prefix: &str,
        file_dir: Option<&Path>,
    ) {
        if let Ok(parsed) = syn::parse2::<syn::File>(tokens.clone()) {
            self.collect_items(&parsed.items, mod_prefix, file_dir);
            return;
        }
        let tts: Vec<proc_macro2::TokenTree> = tokens.into_iter().collect();
        let mut shared_idents = BTreeSet::new();
        let mut k = 0usize;
        while k + 2 < tts.len() {
            if let (
                proc_macro2::TokenTree::Punct(p1),
                proc_macro2::TokenTree::Punct(p2),
                proc_macro2::TokenTree::Group(g),
            ) = (&tts[k], &tts[k + 1], &tts[k + 2])
                && p1.as_char() == '#'
                && p2.as_char() == '!'
                && g.delimiter() == proc_macro2::Delimiter::Bracket
            {
                collect_idents_from_tokens(g.stream(), &mut shared_idents);
                k += 3;
                continue;
            }
            k += 1;
        }
        let mut callees = BTreeSet::new();
        let (mut prev_end, mut i) = (0usize, 0usize);
        while i < tts.len() {
            if let proc_macro2::TokenTree::Ident(id) = &tts[i]
                && id == "fn"
                && let Some(proc_macro2::TokenTree::Ident(fn_name)) = tts.get(i + 1)
            {
                let mut j = i + 2;
                let mut body_stream = None;
                while j < tts.len() {
                    if let proc_macro2::TokenTree::Group(g) = &tts[j]
                        && g.delimiter() == proc_macro2::Delimiter::Brace
                    {
                        body_stream = Some(g.stream());
                        break;
                    }
                    j += 1;
                }
                if let Some(body) = body_stream {
                    let mut header_tokens = proc_macro2::TokenStream::new();
                    header_tokens.extend(tts[prev_end..i].iter().cloned());
                    header_tokens.extend(tts[i + 2..j].iter().cloned());
                    self.record_macro_test_fn(
                        mod_prefix,
                        fn_name,
                        &shared_idents,
                        header_tokens,
                        body,
                        &mut callees,
                    );
                    prev_end = j + 1;
                    i = j + 1;
                    continue;
                }
            }
            i += 1;
        }
    }

    fn collect_items(&mut self, items: &[Item], mod_prefix: &str, file_dir: Option<&Path>) {
        for item in items {
            match item {
                Item::Fn(f) => {
                    let name = f.sig.ident.to_string();
                    let qual = self.target.qualified(self.crate_name, mod_prefix, &name);
                    let edge_key = self.target.edge_key(self.crate_name, mod_prefix, &name);
                    let mut col = CalleeCollector { callees: BTreeSet::new() };
                    col.visit_block(&f.block);
                    expand_aliases_in_set(&mut col.callees, self.aliases);
                    for callee in col.callees {
                        self.reverse_edges.entry(callee).or_default().insert(edge_key.clone());
                    }
                    if self.record_tests && is_test_fn(f) {
                        let test_name = if mod_prefix.is_empty() { name } else { format!("{mod_prefix}::{name}") };
                        self.tests.push(TestEntry {
                            crate_name: self.crate_name.to_string(),
                            test_name,
                            qualified: qual,
                            test_target: self.target.to_raw(),
                        });
                    }
                }
                Item::Impl(ItemImpl { items: impl_items, .. }) => {
                    for ii in impl_items {
                        if let syn::ImplItem::Fn(m) = ii {
                            let edge_key = self.target.edge_key(self.crate_name, "", &m.sig.ident.to_string());
                            let mut col = CalleeCollector { callees: BTreeSet::new() };
                            col.visit_block(&m.block);
                            expand_aliases_in_set(&mut col.callees, self.aliases);
                            for callee in col.callees {
                                self.reverse_edges.entry(callee).or_default().insert(edge_key.clone());
                            }
                        }
                    }
                }
                Item::Mod(ItemMod { ident, content: Some((_, sub)), .. }) => {
                    let next = if mod_prefix.is_empty() {
                        ident.to_string()
                    } else {
                        format!("{mod_prefix}::{ident}")
                    };
                    self.collect_items(sub, &next, file_dir);
                }
                Item::Macro(m) => {
                    if let Some(macro_ident) = &m.ident {
                        let edge_key = self.target.edge_key(self.crate_name, "", &macro_ident.to_string());
                        let mut idents = BTreeSet::new();
                        collect_idents_from_tokens(m.mac.tokens.clone(), &mut idents);
                        expand_aliases_in_set(&mut idents, self.aliases);
                        for callee in idents {
                            self.reverse_edges.entry(callee).or_default().insert(edge_key.clone());
                        }
                    } else if let Some(inc_target) =
                        resolve_include_target(&m.mac, file_dir, self.out_dir)
                    {
                        let canon = fs::canonicalize(&inc_target).unwrap_or(inc_target);
                        if self.active_includes.insert(canon.clone()) {
                            if let Ok(src) = fs::read_to_string(&canon)
                                && let Ok(parsed) = syn::parse_file(&src)
                            {
                                let mut inc_aliases = self.aliases.clone();
                                UseAliasCollector { aliases: &mut inc_aliases, pub_only: false }.visit_file(&parsed);
                                let mut sub_col = GraphCollector {
                                    crate_name: self.crate_name,
                                    target: self.target,
                                    record_tests: self.record_tests,
                                    out_dir: self.out_dir,
                                    aliases: &inc_aliases,
                                    active_includes: self.active_includes.clone(),
                                    reverse_edges: self.reverse_edges,
                                    tests: self.tests,
                                };
                                sub_col.collect_items(&parsed.items, mod_prefix, canon.parent());
                            }
                            self.active_includes.remove(&canon);
                        }
                    } else if is_real_proptest_macro_path(&m.mac.path)
                        && m.mac.tokens.to_string().contains("test")
                    {
                        self.collect_macro_test_items(m.mac.tokens.clone(), mod_prefix, file_dir);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Unified `include!(...)` target resolver for `GraphCollector`, `collect_included_paths`,
/// and `MacroAuditCtx`, handling both literal paths and `concat!(env!("OUT_DIR"), "/...")`.
fn resolve_include_target(
    mac: &syn::Macro,
    file_dir: Option<&Path>,
    out_dir: Option<&Path>,
) -> Option<PathBuf> {
    if !is_include_macro_path(&mac.path) {
        return None;
    }
    if let Some(rel) = parse_include_literal(mac) {
        return file_dir.map(|dir| dir.join(rel));
    }
    let suffix = crate::workspace::parse_out_dir_include_suffix(mac.tokens.clone())?;
    out_dir.map(|dir| dir.join(suffix))
}

fn collect_included_paths(
    items: &[Item],
    file_dir: Option<&Path>,
    out_dir: Option<&Path>,
    out: &mut BTreeSet<PathBuf>,
) {
    for item in items {
        match item {
            Item::Mod(ItemMod {
                content: Some((_, sub)),
                ..
            }) => collect_included_paths(sub, file_dir, out_dir, out),
            Item::Macro(m) if m.ident.is_none() => {
                if let Some(target) = resolve_include_target(&m.mac, file_dir, out_dir) {
                    let canon = fs::canonicalize(&target).unwrap_or(target);
                    if out.insert(canon.clone())
                        && let Ok(src) = fs::read_to_string(&canon)
                        && let Ok(parsed) = syn::parse_file(&src)
                    {
                        collect_included_paths(&parsed.items, canon.parent(), out_dir, out);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Well-known std / core / proptest macros that never hide calls to user functions
/// outside their explicit argument token stream.
fn is_safe_builtin_test_macro(name: &str) -> bool {
    matches!(
        name,
        "assert" | "assert_eq" | "assert_ne" | "debug_assert" | "debug_assert_eq"
            | "debug_assert_ne" | "prop_assert" | "prop_assert_eq" | "prop_assert_ne"
            | "prop_assume" | "prop_oneof" | "vec" | "format" | "format_args"
            | "println" | "eprintln" | "print" | "eprint" | "dbg" | "matches"
            | "panic" | "todo" | "unreachable" | "unimplemented" | "write" | "writeln"
            | "concat" | "stringify" | "cfg" | "env" | "option_env" | "file" | "line"
            | "column" | "module_path" | "include_str" | "include_bytes"
            | "compile_error" | "pin" | "proptest"
    )
}

fn token_stream_has_macro_matching<F: FnMut(&str, bool) -> bool>(
    stream: proc_macro2::TokenStream,
    require_group: bool,
    pred: &mut F,
) -> bool {
    let tts: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    for (i, tt) in tts.iter().enumerate() {
        match tt {
            proc_macro2::TokenTree::Ident(id) => {
                let has_bang = matches!(tts.get(i + 1), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '!');
                let has_group = !require_group || matches!(tts.get(i + 2), Some(proc_macro2::TokenTree::Group(_)));
                let qualified = i >= 2
                    && matches!(tts.get(i - 1), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == ':')
                    && matches!(tts.get(i - 2), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == ':');
                if has_bang && has_group && pred(&id.to_string(), qualified) {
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
    token_stream_has_macro_matching(stream, false, &mut |name, _| name == "include")
}

fn token_stream_has_any_macro_call(stream: proc_macro2::TokenStream) -> bool {
    token_stream_has_macro_matching(stream, true, &mut |_, _| true)
}

fn token_stream_has_custom_macro_call(
    stream: proc_macro2::TokenStream,
    shadowed_builtins: &BTreeSet<String>,
) -> bool {
    token_stream_has_macro_matching(stream, true, &mut |name, _| {
        !is_safe_builtin_test_macro(name) || shadowed_builtins.contains(name)
    })
}

fn token_stream_has_unresolved_macro_call(
    stream: proc_macro2::TokenStream,
    shadowed_builtins: &BTreeSet<String>,
    simple_local_macros: &BTreeSet<String>,
) -> bool {
    token_stream_has_macro_matching(stream, true, &mut |name, qualified| {
        if shadowed_builtins.contains(name) {
            return true;
        }
        if is_safe_builtin_test_macro(name) {
            return false;
        }
        qualified || !simple_local_macros.contains(name)
    })
}

/// Inspect `proptest! { ... }`:
/// - Any `!` macro invocation in strategy/header/config positions (outside `fn ... { ... }`
///   bodies) fails closed unconditionally (zero allowlist, blocking `use foo::bar as vec;`
///   shadowing).
/// - Inside each `fn ... { ... }` body, any custom or shadowed macro invocation fails closed.
fn proptest_tokens_have_unresolved_macros(
    stream: proc_macro2::TokenStream,
    shadowed_builtins: &BTreeSet<String>,
) -> bool {
    if token_stream_has_include_bang(stream.clone()) {
        return true;
    }
    let tts: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    let mut prev_end = 0usize;
    let mut i = 0usize;
    let mut fn_count = 0usize;
    while i < tts.len() {
        if let proc_macro2::TokenTree::Ident(id) = &tts[i]
            && id == "fn"
            && matches!(tts.get(i + 1), Some(proc_macro2::TokenTree::Ident(_)))
        {
            let mut j = i + 2;
            let mut body_stream = None;
            while j < tts.len() {
                if let proc_macro2::TokenTree::Group(g) = &tts[j]
                    && g.delimiter() == proc_macro2::Delimiter::Brace
                {
                    body_stream = Some(g.stream());
                    break;
                }
                j += 1;
            }
            if let Some(body) = body_stream {
                fn_count += 1;
                let mut header_tokens = proc_macro2::TokenStream::new();
                header_tokens.extend(tts[prev_end..j].iter().cloned());
                if token_stream_has_any_macro_call(header_tokens) {
                    return true;
                }
                if token_stream_has_custom_macro_call(body, shadowed_builtins) {
                    return true;
                }
                prev_end = j + 1;
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    if prev_end < tts.len() {
        let mut trailing = proc_macro2::TokenStream::new();
        trailing.extend(tts[prev_end..].iter().cloned());
        if token_stream_has_any_macro_call(trailing) {
            return true;
        }
    }
    fn_count == 0 && !tts.is_empty()
}

fn tokens_contain_test_or_fn(stream: proc_macro2::TokenStream) -> bool {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Ident(id) if id == "fn" || id == "test" => return true,
            proc_macro2::TokenTree::Group(g) if tokens_contain_test_or_fn(g.stream()) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn collect_shadowed_builtins_in_use(tree: &UseTree, prefix: &mut Vec<String>, out: &mut BTreeSet<String>) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_shadowed_builtins_in_use(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Rename(r) => {
            let from_std = prefix
                .first()
                .is_some_and(|s| matches!(s.as_str(), "std" | "core" | "alloc" | "proptest"));
            let name = r.rename.to_string();
            if is_safe_builtin_test_macro(&name) || !from_std {
                out.insert(name);
            }
        }
        UseTree::Name(n) => {
            let name = n.ident.to_string();
            let from_std = prefix
                .first()
                .is_some_and(|s| matches!(s.as_str(), "std" | "core" | "alloc" | "proptest"));
            let from_local = prefix
                .first()
                .is_some_and(|s| matches!(s.as_str(), "crate" | "super" | "self"));
            if !from_std && (is_safe_builtin_test_macro(&name) || !from_local) {
                out.insert(name);
            }
        }
        UseTree::Group(g) => g.items.iter().for_each(|i| collect_shadowed_builtins_in_use(i, prefix, out)),
        _ => {}
    }
}

struct ShadowedBuiltinCollector<'a> {
    out: &'a mut BTreeSet<String>,
}

impl<'ast> Visit<'ast> for ShadowedBuiltinCollector<'_> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        collect_shadowed_builtins_in_use(&node.tree, &mut Vec::new(), self.out);
        syn::visit::visit_item_use(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if let Some(id) = &node.ident {
            let name = id.to_string();
            if is_safe_builtin_test_macro(&name) {
                self.out.insert(name);
            }
        }
        syn::visit::visit_item_macro(self, node);
    }
}

fn collect_shadowed_builtin_macros(file: &syn::File, out: &mut BTreeSet<String>) {
    ShadowedBuiltinCollector { out }.visit_file(file);
}

fn items_contain_tests(items: &[Item]) -> bool {
    items.iter().any(|item| match item {
        Item::Fn(f) => is_test_fn(f),
        Item::Mod(ItemMod { attrs, content: Some((_, sub)), .. }) => is_cfg_test_attr(attrs) || items_contain_tests(sub),
        Item::Macro(m) if m.ident.is_none() => {
            is_cfg_test_attr(&m.attrs)
                || m.mac.path.segments.last().is_some_and(|s| s.ident == "proptest")
                || tokens_contain_test_or_fn(m.mac.tokens.clone())
        }
        _ => false,
    })
}

fn is_cfg_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && a.meta.to_token_stream().to_string().chars().filter(|c| !c.is_whitespace()).collect::<String>().contains("(test)")
    })
}

fn collect_local_simple_macro_rules(items: &[Item], shadowed: &BTreeSet<String>, out: &mut BTreeSet<String>) {
    for item in items {
        match item {
            Item::Macro(m) => {
                if let Some(id) = &m.ident && !token_stream_has_custom_macro_call(m.mac.tokens.clone(), shadowed) {
                    out.insert(id.to_string());
                }
            }
            Item::Mod(ItemMod { content: Some((_, sub)), .. }) => collect_local_simple_macro_rules(sub, shadowed, out),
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
            let is_local_simple = node.path.segments.len() == 1
                && self.simple_local_macros.contains(&name);
            if name == "include"
                || token_stream_has_include_bang(node.tokens.clone())
                || self.shadowed_builtins.contains(&name)
                || (!is_safe_builtin_test_macro(&name) && !is_local_simple)
                || token_stream_has_unresolved_macro_call(
                    node.tokens.clone(),
                    self.shadowed_builtins,
                    self.simple_local_macros,
                )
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
    out_dir: Option<&'a Path>,
    active_includes: BTreeSet<PathBuf>,
}

impl MacroAuditCtx<'_> {
    fn has_unresolved(&mut self, items: &[Item], in_test_scope: bool, file_has_tests: bool, file_dir: Option<&Path>) -> bool {
        for item in items {
            match item {
                Item::Fn(f) if in_test_scope || is_test_fn(f) => {
                    let mut auditor = TestBodyMacroAuditor {
                        simple_local_macros: self.simple_local_macros,
                        shadowed_builtins: self.shadowed_builtins,
                        found_unresolved: false,
                    };
                    auditor.visit_block(&f.block);
                    if auditor.found_unresolved {
                        return true;
                    }
                }
                Item::Mod(ItemMod { attrs, content: Some((_, sub)), .. }) => {
                    if self.has_unresolved(sub, in_test_scope || is_cfg_test_attr(attrs), file_has_tests, file_dir) {
                        return true;
                    }
                }
                Item::Macro(m) if m.ident.is_none() => {
                    if is_include_macro_path(&m.mac.path) {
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
                        if !target.is_file() { return true; }
                        let canon = fs::canonicalize(&target).unwrap_or(target);
                        if self.active_includes.insert(canon.clone()) {
                            let hit = fs::read_to_string(&canon).ok().and_then(|s| syn::parse_file(&s).ok()).is_none_or(|p| {
                                self.has_unresolved(&p.items, in_test_scope, file_has_tests || items_contain_tests(&p.items), canon.parent())
                            });
                            self.active_includes.remove(&canon);
                            if hit { return true; }
                        }
                    } else if is_real_proptest_macro_path(&m.mac.path)
                        && !self.shadowed_builtins.contains("proptest")
                    {
                        if proptest_tokens_have_unresolved_macros(m.mac.tokens.clone(), self.shadowed_builtins) {
                            return true;
                        }
                    } else if in_test_scope || is_cfg_test_attr(&m.attrs) || tokens_contain_test_or_fn(m.mac.tokens.clone()) || file_has_tests {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }
}

/// Detect crates containing unresolved custom macro invocations inside `#[cfg(test)]` /
/// `#[test]` / `proptest!` strategy positions, root wrapper macros, or non-item `include!(...)`.
/// Streams one parsed AST at a time to bound peak RSS.
pub(crate) fn collect_unresolved_test_macro_crates(state: &WorkspaceState) -> BTreeSet<String> {
    let mut unresolved = BTreeSet::new();
    for (crate_name, cinfo) in &state.crates {
        let mut simple_local_macros = BTreeSet::new();
        let mut shadowed_builtins = BTreeSet::new();
        // Pass 1a: collect shadowed builtins across crate files (one AST live at a time).
        for path in cinfo.rs_files.iter().chain(cinfo.integration_test_files.iter()) {
            if let Ok(src) = fs::read_to_string(path)
                && let Ok(parsed) = syn::parse_file(&src)
            {
                collect_shadowed_builtin_macros(&parsed, &mut shadowed_builtins);
            }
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
            out_dir: out_dir.as_deref(),
            active_includes: BTreeSet::new(),
        };
        // Pass 2: audit each file (one AST live at a time).
        for path in cinfo.rs_files.iter().chain(cinfo.integration_test_files.iter()) {
            if let Ok(src) = fs::read_to_string(path)
                && let Ok(parsed) = syn::parse_file(&src)
            {
                let in_test_scope = cinfo.is_integration_test_file(path);
                let file_has_tests = in_test_scope || items_contain_tests(&parsed.items);
                if ctx.has_unresolved(&parsed.items, in_test_scope, file_has_tests, path.parent()) {
                    unresolved.insert(crate_name.clone());
                    break;
                }
            }
        }
    }
    unresolved
}

fn normalize_driver_caller(crate_name: &str, caller: &str) -> String {
    let trimmed = caller.trim().trim_start_matches("::");
    let stripped = if let Some(rest) = trimmed.strip_prefix("crate::") {
        rest
    } else if !crate_name.is_empty()
        && let Some(rest) = trimmed.strip_prefix(&format!("{crate_name}::"))
    {
        rest
    } else if !crate_name.is_empty() {
        let norm_crate = crate_name.replace('-', "_");
        if let Some(rest) = trimmed.strip_prefix(&format!("{norm_crate}::")) {
            rest
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    if crate_name.is_empty() {
        stripped.to_string()
    } else {
        format!("{crate_name}::{stripped}")
    }
}

impl CallGraph {
    pub fn build(state: &WorkspaceState) -> Self {
        let mut reverse_edges = BTreeMap::new();
        let mut tests = Vec::new();
        let crate_out_dirs: BTreeMap<&str, PathBuf> = state
            .crates
            .iter()
            .filter_map(|(name, cinfo)| {
                state
                    .resolved_out_dir_for_crate(cinfo)
                    .map(|dir| (name.as_str(), dir))
            })
            .collect();
        // Pass 1 (streaming, 1 AST live at a time): pre-scan `include!(...)` targets
        // (literal and `OUT_DIR`) and workspace `pub use` aliases.
        let mut included_fragments = BTreeSet::new();
        let mut pub_aliases = BTreeMap::new();
        for (path, crate_name) in &state.file_to_crate {
            if path.extension().and_then(|s| s.to_str()) != Some("rs") {
                continue;
            }
            if let Ok(src) = fs::read_to_string(path)
                && let Ok(file) = syn::parse_file(&src)
            {
                let out_dir = crate_out_dirs.get(crate_name.as_str()).map(PathBuf::as_path);
                collect_included_paths(&file.items, path.parent(), out_dir, &mut included_fragments);
                UseAliasCollector {
                    aliases: &mut pub_aliases,
                    pub_only: true,
                }
                .visit_file(&file);
            }
        }
        // Pass 2 (streaming, 1 AST live at a time): collect reverse call edges and tests.
        for (path, crate_name) in &state.file_to_crate {
            if path.extension().and_then(|s| s.to_str()) != Some("rs") {
                continue;
            }
            let canon = fs::canonicalize(path).unwrap_or_else(|_| path.clone());
            let cinfo = state.crates.get(crate_name);
            let is_independent_target = cinfo.is_some_and(|c| {
                let canon_root =
                    fs::canonicalize(&c.src_root).unwrap_or_else(|_| c.src_root.clone());
                canon == canon_root
                    || c.integration_test_target_and_prefix(path)
                        .is_some_and(|(_, prefix)| prefix.is_empty())
                    || c.bin_targets_for_file(path)
                        .iter()
                        .any(|(_, prefix)| prefix.is_empty())
            });
            if included_fragments.contains(&canon) && !is_independent_target {
                continue;
            }
            let Ok(src) = fs::read_to_string(path) else {
                continue;
            };
            let Ok(file) = syn::parse_file(&src) else {
                continue;
            };
            let out_dir = crate_out_dirs.get(crate_name.as_str()).map(PathBuf::as_path);
            let mut file_aliases = pub_aliases.clone();
            UseAliasCollector {
                aliases: &mut file_aliases,
                pub_only: false,
            }
            .visit_file(&file);
            let mut collect = |mod_prefix: &str, target: &TestTarget, record_tests: bool| {
                GraphCollector {
                    crate_name,
                    target,
                    record_tests,
                    out_dir,
                    aliases: &file_aliases,
                    active_includes: BTreeSet::new(),
                    reverse_edges: &mut reverse_edges,
                    tests: &mut tests,
                }
                .collect_items(&file.items, mod_prefix, path.parent());
            };
            if let Some(c) = cinfo
                && c.is_integration_test_file(path)
            {
                if let Some((target, mod_prefix)) = c.integration_test_target_and_prefix(path) {
                    collect(&mod_prefix, &TestTarget::Integration(target), true);
                } else {
                    collect("test_helper", &TestTarget::Lib, false);
                }
            } else if let Some(c) = cinfo
                && !c.bin_targets_for_file(path).is_empty()
            {
                for (bin_name, mod_prefix) in c.bin_targets_for_file(path) {
                    collect(&mod_prefix, &TestTarget::Bin(bin_name), true);
                }
            } else {
                let mod_prefix = file_mod_prefix(cinfo, path);
                collect(&mod_prefix, &TestTarget::Lib, true);
            }
        }
        tests.sort_by(|a, b| {
            (&a.crate_name, &a.test_target, &a.test_name)
                .cmp(&(&b.crate_name, &b.test_target, &b.test_name))
        });
        tests.dedup_by(|a, b| {
            a.crate_name == b.crate_name
                && a.test_target == b.test_target
                && a.test_name == b.test_name
        });
        Self {
            reverse_edges,
            tests,
        }
    }

    /// Merge compiler-resolved `(caller, callee)` edges from `carnage-driver` into
    /// `reverse_edges`, normalizing `crate_name::` prefixes so `impacted_tests` picks up
    /// trait/method/re-export calls missed by `syn` token-tree heuristics.
    pub fn merge_driver_edges(&mut self, crate_name: &str, edges: &[(String, String)]) {
        for (caller, callee) in edges {
            let caller_trimmed = caller.trim();
            let callee_bare = callee.trim().rsplit("::").next().unwrap_or("").trim();
            if caller_trimmed.is_empty() || callee_bare.is_empty() {
                continue;
            }
            let norm_caller = normalize_driver_caller(crate_name, caller_trimmed);
            self.reverse_edges
                .entry(callee_bare.to_string())
                .or_default()
                .insert(norm_caller);
        }
    }

    /// Compute the exact set of tests reachable from `changed_fns` (bare or qualified names).
    pub fn impacted_tests(&self, changed_fns: &[String]) -> ImpactPlan {
        let mut reachable = BTreeSet::new();
        let mut queue = VecDeque::new();

        for f in changed_fns {
            let bare = f.rsplit("::").next().unwrap_or(f).to_string();
            if reachable.insert(bare.clone()) {
                queue.push_back(bare);
            }
            if reachable.insert(f.clone()) {
                queue.push_back(f.clone());
            }
        }

        while let Some(sym) = queue.pop_front() {
            let bare = sym.rsplit("::").next().unwrap_or(&sym);
            if let Some(callers) = self.reverse_edges.get(bare) {
                for caller in callers {
                    if reachable.insert(caller.clone()) {
                        queue.push_back(caller.clone());
                    }
                }
            }
        }

        let mut impacted_tests = Vec::new();
        let mut skipped_tests = Vec::new();
        for t in &self.tests {
            if reachable.contains(&t.edge_key()) {
                impacted_tests.push(t.clone());
            } else {
                skipped_tests.push(t.clone());
            }
        }
        ImpactPlan {
            impacted_tests,
            skipped_tests,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolIndex {
    /// Exported symbol key (`"<crate>::<symbol>"`) -> blake3 hex hash of its signature.
    pub exported_hashes: BTreeMap<String, String>,
    /// Exported symbol key (`"<crate>::<symbol>"`) -> downstream crate names referencing it.
    pub reverse_refs: BTreeMap<String, BTreeSet<String>>,
    /// Upstream crate -> downstream crates that re-export (`pub use <dep>`) or wildcard-import
    /// (`use <dep>::*` / `use <dep>;`) it, so any changed/removed symbol fails closed to them.
    pub conservative_rdeps: BTreeMap<String, BTreeSet<String>>,
    /// Per-crate BLAKE3 hash of opaque interface surfaces (`impl`, `pub use`, `pub const`,
    /// `pub type`, `pub static`, `macro_rules!`, crate attrs, etc.) not individually tracked.
    #[serde(default)]
    pub opaque_hashes: BTreeMap<String, String>,
}

fn hash_signature(tokens: proc_macro2::TokenStream) -> String {
    blake3::hash(tokens.to_string().as_bytes()).to_hex().to_string()
}

fn is_pub(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Public(_))
}

fn qualify_symbol(crate_name: &str, mod_prefix: &str, name: &str) -> String {
    if mod_prefix.is_empty() {
        format!("{crate_name}::{name}")
    } else {
        format!("{crate_name}::{mod_prefix}::{name}")
    }
}

fn collect_exported_symbols(
    crate_name: &str,
    items: &[Item],
    mod_prefix: &str,
    out: &mut BTreeMap<String, String>,
    opaque: &mut blake3::Hasher,
) {
    for item in items {
        match item {
            Item::Fn(f) if is_pub(&f.vis) => {
                let mut tokens = proc_macro2::TokenStream::new();
                for attr in &f.attrs {
                    attr.to_tokens(&mut tokens);
                }
                f.vis.to_tokens(&mut tokens);
                f.sig.to_tokens(&mut tokens);
                if crate::gate::check_fn_isolation_eligibility(f).is_err() {
                    f.block.to_tokens(&mut tokens);
                }
                let key = qualify_symbol(crate_name, mod_prefix, &f.sig.ident.to_string());
                out.insert(key, hash_signature(tokens));
            }
            Item::Fn(f) if crate::gate::check_fn_isolation_eligibility(f).is_ok() => {
                // Concrete private function bodies never affect downstream crates.
            }
            Item::Struct(s) if is_pub(&s.vis) => {
                let key = qualify_symbol(crate_name, mod_prefix, &s.ident.to_string());
                out.insert(key, hash_signature(s.to_token_stream()));
            }
            Item::Enum(e) if is_pub(&e.vis) => {
                let key = qualify_symbol(crate_name, mod_prefix, &e.ident.to_string());
                out.insert(key, hash_signature(e.to_token_stream()));
            }
            Item::Trait(t) if is_pub(&t.vis) => {
                let key = qualify_symbol(crate_name, mod_prefix, &t.ident.to_string());
                out.insert(key, hash_signature(t.to_token_stream()));
            }
            Item::Type(t) if is_pub(&t.vis) => {
                let key = qualify_symbol(crate_name, mod_prefix, &t.ident.to_string());
                out.insert(key, hash_signature(t.to_token_stream()));
            }
            Item::Const(c) if is_pub(&c.vis) => {
                let key = qualify_symbol(crate_name, mod_prefix, &c.ident.to_string());
                out.insert(key, hash_signature(c.to_token_stream()));
            }
            Item::Static(s) if is_pub(&s.vis) => {
                let key = qualify_symbol(crate_name, mod_prefix, &s.ident.to_string());
                out.insert(key, hash_signature(s.to_token_stream()));
            }
            Item::Mod(ItemMod {
                vis,
                ident,
                attrs,
                content: Some((_, sub)),
                ..
            }) if is_pub(vis) => {
                for attr in attrs {
                    opaque.update(b"PUB_MOD_ATTR:");
                    opaque.update(attr.to_token_stream().to_string().as_bytes());
                }
                let next = if mod_prefix.is_empty() {
                    ident.to_string()
                } else {
                    format!("{mod_prefix}::{ident}")
                };
                collect_exported_symbols(crate_name, sub, &next, out, opaque);
            }
            other => {
                opaque.update(b"OPAQUE:");
                opaque.update(mod_prefix.as_bytes());
                opaque.update(b":");
                opaque.update(other.to_token_stream().to_string().as_bytes());
                opaque.update(b"\n");
            }
        }
    }
}

fn collect_use_refs(
    tree: &UseTree,
    prefix: &mut Vec<String>,
    norm_to_crate: &BTreeMap<String, String>,
    current_crate: &str,
    reverse_refs: &mut BTreeMap<String, BTreeSet<String>>,
    conservative_rdeps: &mut BTreeMap<String, BTreeSet<String>>,
) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_use_refs(
                &p.tree,
                prefix,
                norm_to_crate,
                current_crate,
                reverse_refs,
                conservative_rdeps,
            );
            prefix.pop();
        }
        UseTree::Name(n) => record_use_leaf_ref(
            prefix, &n.ident.to_string(), norm_to_crate, current_crate, reverse_refs, conservative_rdeps,
        ),
        UseTree::Rename(r) => record_use_leaf_ref(
            prefix, &r.ident.to_string(), norm_to_crate, current_crate, reverse_refs, conservative_rdeps,
        ),
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_refs(
                    item,
                    prefix,
                    norm_to_crate,
                    current_crate,
                    reverse_refs,
                    conservative_rdeps,
                );
            }
        }
        UseTree::Glob(_) => {
            // `use label::*;` — wildcard import: fail closed to this downstream crate!
            if let Some(first) = prefix.first()
                && let Some(owner) = norm_to_crate.get(first)
                && owner != current_crate
            {
                conservative_rdeps
                    .entry(owner.clone())
                    .or_default()
                    .insert(current_crate.to_string());
            }
        }
    }
}

fn record_use_leaf_ref(
    prefix: &[String],
    ident: &str,
    norm_to_crate: &BTreeMap<String, String>,
    current_crate: &str,
    reverse_refs: &mut BTreeMap<String, BTreeSet<String>>,
    conservative_rdeps: &mut BTreeMap<String, BTreeSet<String>>,
) {
    if prefix.is_empty() {
        if let Some(owner) = norm_to_crate.get(ident)
            && owner != current_crate
        {
            conservative_rdeps.entry(owner.clone()).or_default().insert(current_crate.to_string());
        }
    } else {
        record_external_ref(prefix, ident, norm_to_crate, current_crate, reverse_refs);
    }
}

fn record_external_ref(
    prefix: &[String], sym: &str, norm_to_crate: &BTreeMap<String, String>,
    current_crate: &str, reverse_refs: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let Some(first) = prefix.first() else { return };
    let Some(owner) = norm_to_crate.get(first) else { return };
    if owner == current_crate { return; }
    let key = if prefix.len() > 1 {
        format!("{owner}::{}::{sym}", prefix[1..].join("::"))
    } else {
        format!("{owner}::{sym}")
    };
    reverse_refs.entry(key).or_default().insert(current_crate.to_string());
}

struct ExternalPathCollector<'a> {
    norm_to_crate: &'a BTreeMap<String, String>,
    current_crate: &'a str,
    reverse_refs: &'a mut BTreeMap<String, BTreeSet<String>>,
    conservative_rdeps: &'a mut BTreeMap<String, BTreeSet<String>>,
}

impl<'ast> Visit<'ast> for ExternalPathCollector<'_> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let mut prefix = Vec::new();
        collect_use_refs(&node.tree, &mut prefix, self.norm_to_crate, self.current_crate, self.reverse_refs, self.conservative_rdeps);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        if node.segments.len() >= 2 {
            let segs: Vec<String> = node.segments.iter().map(|s| s.ident.to_string()).collect();
            record_external_ref(&segs[..segs.len() - 1], &segs[segs.len() - 1], self.norm_to_crate, self.current_crate, self.reverse_refs);
        }
        syn::visit::visit_path(self, node);
    }
}

impl SymbolIndex {
    /// Stream one `.rs` file AST at a time so peak RAM stays O(largest file) instead of O(workspace).
    pub fn build(state: &WorkspaceState) -> Self {
        let mut norm_to_crate = BTreeMap::new();
        let mut conservative_rdeps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (crate_name, cinfo) in &state.crates {
            norm_to_crate.insert(crate_name.replace('-', "_"), crate_name.clone());
            if !cinfo.lib_name.is_empty() {
                norm_to_crate.insert(cinfo.lib_name.clone(), crate_name.clone());
            }
            // Renamed dependencies (`alias = { package = "dep", ... }`) fail closed to `crate_name`.
            for (alias, dep_pkg) in &cinfo.renamed_deps {
                norm_to_crate
                    .entry(alias.clone())
                    .or_insert_with(|| dep_pkg.clone());
                conservative_rdeps
                    .entry(dep_pkg.clone())
                    .or_default()
                    .insert(crate_name.clone());
            }
        }
        for crate_name in state.file_to_crate.values() {
            norm_to_crate
                .entry(crate_name.replace('-', "_"))
                .or_insert_with(|| crate_name.clone());
        }

        let mut exported_hashes = BTreeMap::new();
        let mut reverse_refs = BTreeMap::new();
        let mut opaque_hashers: BTreeMap<String, blake3::Hasher> = BTreeMap::new();

        for (path, crate_name) in &state.file_to_crate {
            if path.extension().and_then(|s| s.to_str()) != Some("rs")
                || state
                    .crates
                    .get(crate_name)
                    .is_some_and(|c| c.is_integration_test_file(path))
            {
                continue;
            }
            if let Ok(src) = fs::read_to_string(path)
                && let Ok(file) = syn::parse_file(&src)
            {
                let opaque = opaque_hashers.entry(crate_name.clone()).or_default();
                opaque.update(b"FILE:");
                opaque.update(path.to_string_lossy().as_bytes());
                opaque.update(b"\n");
                for attr in &file.attrs {
                    opaque.update(b"CRATE_ATTR:");
                    opaque.update(attr.to_token_stream().to_string().as_bytes());
                    opaque.update(b"\n");
                }
                let mod_prefix = file_mod_prefix(state.crates.get(crate_name), path);
                collect_exported_symbols(
                    crate_name,
                    &file.items,
                    &mod_prefix,
                    &mut exported_hashes,
                    opaque,
                );
                ExternalPathCollector {
                    norm_to_crate: &norm_to_crate,
                    current_crate: crate_name,
                    reverse_refs: &mut reverse_refs,
                    conservative_rdeps: &mut conservative_rdeps,
                }
                .visit_file(&file);
            }
        }
        let opaque_hashes = opaque_hashers
            .into_iter()
            .map(|(k, h)| (k, h.finalize().to_hex().to_string()))
            .collect();
        Self {
            exported_hashes,
            reverse_refs,
            conservative_rdeps,
            opaque_hashes,
        }
    }
}

/// Returns `true` if any crate's opaque interface surface (`impl`, `pub use`, `pub const`,
/// `pub type`, `macro_rules!`, crate attrs, etc.) changed between `old` and `new`.
pub fn has_opaque_symbol_change(old: &SymbolIndex, new: &SymbolIndex) -> bool {
    old.opaque_hashes != new.opaque_hashes
}

/// Returns all crates that MUST be re-checked when exported symbols change between `old` and `new`.
pub fn impacted_crates_for_symbol_diff(old: &SymbolIndex, new: &SymbolIndex) -> BTreeSet<String> {
    let mut impacted = BTreeSet::new();
    for sym in new.exported_hashes.keys() {
        if !old.exported_hashes.contains_key(sym)
            && let Some((defining_crate, _)) = sym.split_once("::")
        {
            impacted.insert(defining_crate.to_string());
            for rdeps in [
                old.conservative_rdeps.get(defining_crate),
                new.conservative_rdeps.get(defining_crate),
            ]
            .into_iter()
            .flatten()
            {
                impacted.extend(rdeps.iter().cloned());
            }
        }
    }
    for (sym, old_hash) in &old.exported_hashes {
        if new.exported_hashes.get(sym) != Some(old_hash) {
            if let Some((defining_crate, _)) = sym.split_once("::") {
                impacted.insert(defining_crate.to_string());
                for rdeps in [
                    old.conservative_rdeps.get(defining_crate),
                    new.conservative_rdeps.get(defining_crate),
                ]
                .into_iter()
                .flatten()
                {
                    impacted.extend(rdeps.iter().cloned());
                }
            }
            for refs in [old.reverse_refs.get(sym), new.reverse_refs.get(sym)]
                .into_iter()
                .flatten()
            {
                impacted.extend(refs.iter().cloned());
            }
        }
    }
    impacted
}

#[cfg(test)]
mod tests;
