use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use syn::visit::Visit;
use syn::{ExprCall, ExprMethodCall, Item, ItemFn, ItemImpl, ItemMod, UseTree, Visibility};

use crate::workspace::{CrateInfo, WorkspaceState};

mod macro_audit;
mod symbol_index;
#[cfg(test)]
mod tests;

pub(crate) use macro_audit::collect_unresolved_test_macro_crates;
pub use symbol_index::{
    SymbolIndex, has_opaque_symbol_change, impacted_crates_for_symbol_diff,
};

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
    /// Edge keys of opaque dispatch sinks: trait-impl (`impl Trait for T`), trait-default
    /// (`trait T { fn f() { .. } }`), anonymous `const _`, and `#[used]`/`#[link_section]`
    /// items that may be invoked implicitly without a syntactic call-site identifier.
    #[serde(default)]
    pub trait_impl_methods: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactPlan {
    pub impacted_tests: Vec<TestEntry>,
    pub skipped_tests: Vec<TestEntry>,
    /// True when `changed_fns` contains or transitively reaches an opaque dispatch sink
    /// (trait-impl/default method, `const _`, `#[used]`/`#[link_section]`, etc.); callers MUST
    /// fail closed and widen scope to `edited_crates ∪ transitive_rdeps`.
    #[serde(default)]
    pub has_unresolved_trait_dispatch: bool,
}

fn prefixed_ident(prefix: &str, ident: &syn::Ident) -> String {
    let name = ident.to_string();
    let mut s = String::with_capacity(prefix.len() + name.len());
    s.push_str(prefix);
    s.push_str(&name);
    s
}

fn has_opaque_link_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        if let Some(id) = a.path().get_ident() {
            let s = id.to_string();
            if matches!(
                s.as_str(),
                "used" | "link_section" | "export_name" | "no_mangle"
            ) {
                return true;
            }
            if s == "unsafe" {
                let mut found = false;
                let _ = a.parse_nested_meta(|meta| {
                    if meta.path.is_ident("link_section")
                        || meta.path.is_ident("export_name")
                        || meta.path.is_ident("no_mangle")
                    {
                        found = true;
                    }
                    Ok(())
                });
                return found;
            }
        }
        false
    })
}

struct NestedEdge {
    name: String,
    callees: BTreeSet<String>,
    is_opaque_sink: bool,
}

#[derive(Default)]
struct CalleeCollector {
    callees: BTreeSet<String>,
    nested_edges: Vec<NestedEdge>,
}

impl<'ast> Visit<'ast> for CalleeCollector {
    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let syn::Expr::Path(ep) = node.func.as_ref()
            && let Some(seg) = ep.path.segments.last()
        {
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

    /// Capture function-local / expression-local `impl Trait for GlobalType` (and inherent impls),
    /// which are globally callable even if the enclosing function is never invoked.
    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        let is_trait_impl = node.trait_.is_some();
        for ii in &node.items {
            match ii {
                syn::ImplItem::Fn(m) => {
                    let mut sub = CalleeCollector::default();
                    sub.visit_block(&m.block);
                    self.nested_edges.extend(sub.nested_edges);
                    let is_opaque = is_trait_impl || has_opaque_link_attr(&m.attrs);
                    let name = if is_trait_impl {
                        prefixed_ident("#trait::", &m.sig.ident)
                    } else if is_opaque {
                        prefixed_ident("#opaque::fn::", &m.sig.ident)
                    } else {
                        m.sig.ident.to_string()
                    };
                    self.nested_edges.push(NestedEdge {
                        name,
                        callees: sub.callees,
                        is_opaque_sink: is_opaque,
                    });
                }
                syn::ImplItem::Const(c) => {
                    let mut sub = CalleeCollector::default();
                    sub.visit_expr(&c.expr);
                    self.nested_edges.extend(sub.nested_edges);
                    let opaque = is_trait_impl || has_opaque_link_attr(&c.attrs);
                    let name = if opaque {
                        prefixed_ident("#trait::", &c.ident)
                    } else {
                        c.ident.to_string()
                    };
                    self.nested_edges.push(NestedEdge {
                        name,
                        callees: sub.callees,
                        is_opaque_sink: opaque,
                    });
                }
                _ => {}
            }
        }
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if has_opaque_link_attr(&node.attrs) {
            let mut sub = CalleeCollector::default();
            sub.visit_block(&node.block);
            self.nested_edges.extend(sub.nested_edges);
            self.callees.extend(sub.callees.iter().cloned());
            self.nested_edges.push(NestedEdge {
                name: prefixed_ident("#opaque::fn::", &node.sig.ident),
                callees: sub.callees,
                is_opaque_sink: true,
            });
        } else {
            syn::visit::visit_item_fn(self, node);
        }
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        for ti in &node.items {
            match ti {
                syn::TraitItem::Fn(m) => {
                    if let Some(block) = &m.default {
                        let mut sub = CalleeCollector::default();
                        sub.visit_block(block);
                        self.nested_edges.extend(sub.nested_edges);
                        self.nested_edges.push(NestedEdge {
                            name: prefixed_ident("#trait::", &m.sig.ident),
                            callees: sub.callees,
                            is_opaque_sink: true,
                        });
                    }
                }
                syn::TraitItem::Const(c) => {
                    if let Some((_, expr)) = &c.default {
                        let mut sub = CalleeCollector::default();
                        sub.visit_expr(expr);
                        self.nested_edges.extend(sub.nested_edges);
                        self.nested_edges.push(NestedEdge {
                            name: prefixed_ident("#trait::", &c.ident),
                            callees: sub.callees,
                            is_opaque_sink: true,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if has_opaque_link_attr(&node.attrs) {
            let mut sub = CalleeCollector::default();
            sub.visit_expr(&node.expr);
            self.nested_edges.extend(sub.nested_edges);
            self.callees.extend(sub.callees.iter().cloned());
            self.nested_edges.push(NestedEdge {
                name: prefixed_ident("#opaque::static::", &node.ident),
                callees: sub.callees,
                is_opaque_sink: true,
            });
        } else {
            syn::visit::visit_item_static(self, node);
        }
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

pub(crate) fn is_include_macro_path(path: &syn::Path) -> bool {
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
        .then(|| {
            syn::parse2::<syn::LitStr>(mac.tokens.clone())
                .ok()
                .map(|s| s.value())
        })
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
    trait_impl_methods: &'a mut BTreeSet<String>,
}

impl GraphCollector<'_> {
    fn wire_callees(&mut self, mut callees: BTreeSet<String>, edge_key: &str) {
        expand_aliases_in_set(&mut callees, self.aliases);
        for callee in callees {
            self.reverse_edges
                .entry(callee)
                .or_default()
                .insert(edge_key.to_string());
        }
    }

    fn record_nested_edges(&mut self, nested: Vec<NestedEdge>, mod_prefix: &str) {
        for edge in nested {
            let edge_key = if edge.is_opaque_sink {
                let key = self
                    .target
                    .edge_key(self.crate_name, mod_prefix, &edge.name);
                self.trait_impl_methods.insert(key.clone());
                key
            } else {
                self.target.edge_key(self.crate_name, "", &edge.name)
            };
            self.wire_callees(edge.callees, &edge_key);
        }
    }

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
            self.reverse_edges
                .entry(callee.clone())
                .or_default()
                .insert(edge_key.clone());
        }
        if self.record_tests {
            let test_name = if mod_prefix.is_empty() {
                name
            } else {
                format!("{mod_prefix}::{name}")
            };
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
                    let mut col = CalleeCollector::default();
                    col.visit_block(&f.block);
                    self.record_nested_edges(col.nested_edges, mod_prefix);
                    if has_opaque_link_attr(&f.attrs) {
                        let opaque_key = self.target.edge_key(
                            self.crate_name,
                            mod_prefix,
                            &prefixed_ident("#opaque::fn::", &f.sig.ident),
                        );
                        self.trait_impl_methods.insert(opaque_key.clone());
                        self.wire_callees(col.callees.clone(), &opaque_key);
                    }
                    self.wire_callees(col.callees, &edge_key);
                    if self.record_tests && is_test_fn(f) {
                        let test_name = if mod_prefix.is_empty() {
                            name
                        } else {
                            format!("{mod_prefix}::{name}")
                        };
                        self.tests.push(TestEntry {
                            crate_name: self.crate_name.to_string(),
                            test_name,
                            qualified: qual,
                            test_target: self.target.to_raw(),
                        });
                    }
                }
                Item::Static(s) => {
                    let mut col = CalleeCollector::default();
                    col.visit_expr(&s.expr);
                    self.record_nested_edges(col.nested_edges, mod_prefix);
                    let edge_key = if has_opaque_link_attr(&s.attrs) {
                        let key = self.target.edge_key(
                            self.crate_name,
                            mod_prefix,
                            &prefixed_ident("#opaque::static::", &s.ident),
                        );
                        self.trait_impl_methods.insert(key.clone());
                        key
                    } else {
                        self.target
                            .edge_key(self.crate_name, mod_prefix, &s.ident.to_string())
                    };
                    self.wire_callees(col.callees, &edge_key);
                }
                Item::Const(c) => {
                    let mut col = CalleeCollector::default();
                    col.visit_expr(&c.expr);
                    self.record_nested_edges(col.nested_edges, mod_prefix);
                    let edge_key = if c.ident == "_" || has_opaque_link_attr(&c.attrs) {
                        let key = self.target.edge_key(
                            self.crate_name,
                            mod_prefix,
                            &prefixed_ident("#opaque::const::", &c.ident),
                        );
                        self.trait_impl_methods.insert(key.clone());
                        key
                    } else {
                        self.target
                            .edge_key(self.crate_name, mod_prefix, &c.ident.to_string())
                    };
                    self.wire_callees(col.callees, &edge_key);
                }
                Item::Impl(ItemImpl {
                    trait_,
                    items: impl_items,
                    ..
                }) => {
                    for ii in impl_items {
                        match ii {
                            syn::ImplItem::Fn(m) => {
                                let edge_key = if trait_.is_some() {
                                    let key = self.target.edge_key(
                                        self.crate_name,
                                        mod_prefix,
                                        &prefixed_ident("#trait::", &m.sig.ident),
                                    );
                                    self.trait_impl_methods.insert(key.clone());
                                    key
                                } else if has_opaque_link_attr(&m.attrs) {
                                    let key = self.target.edge_key(
                                        self.crate_name,
                                        mod_prefix,
                                        &prefixed_ident("#opaque::fn::", &m.sig.ident),
                                    );
                                    self.trait_impl_methods.insert(key.clone());
                                    key
                                } else {
                                    self.target.edge_key(
                                        self.crate_name,
                                        "",
                                        &m.sig.ident.to_string(),
                                    )
                                };
                                let mut col = CalleeCollector::default();
                                col.visit_block(&m.block);
                                self.record_nested_edges(col.nested_edges, mod_prefix);
                                self.wire_callees(col.callees, &edge_key);
                            }
                            syn::ImplItem::Const(c) => {
                                let edge_key =
                                    if trait_.is_some() || has_opaque_link_attr(&c.attrs) {
                                        let key = self.target.edge_key(
                                            self.crate_name,
                                            mod_prefix,
                                            &prefixed_ident("#trait::", &c.ident),
                                        );
                                        self.trait_impl_methods.insert(key.clone());
                                        key
                                    } else {
                                        self.target.edge_key(
                                            self.crate_name,
                                            "",
                                            &c.ident.to_string(),
                                        )
                                    };
                                let mut col = CalleeCollector::default();
                                col.visit_expr(&c.expr);
                                self.record_nested_edges(col.nested_edges, mod_prefix);
                                self.wire_callees(col.callees, &edge_key);
                            }
                            _ => {}
                        }
                    }
                }
                Item::Trait(item_trait) => {
                    for ti in &item_trait.items {
                        match ti {
                            syn::TraitItem::Fn(m) => {
                                if let Some(block) = &m.default {
                                    let edge_key = self.target.edge_key(
                                        self.crate_name,
                                        mod_prefix,
                                        &prefixed_ident("#trait::", &m.sig.ident),
                                    );
                                    self.trait_impl_methods.insert(edge_key.clone());
                                    let mut col = CalleeCollector::default();
                                    col.visit_block(block);
                                    self.record_nested_edges(col.nested_edges, mod_prefix);
                                    self.wire_callees(col.callees, &edge_key);
                                }
                            }
                            syn::TraitItem::Const(c) => {
                                if let Some((_, expr)) = &c.default {
                                    let edge_key = self.target.edge_key(
                                        self.crate_name,
                                        mod_prefix,
                                        &prefixed_ident("#trait::", &c.ident),
                                    );
                                    self.trait_impl_methods.insert(edge_key.clone());
                                    let mut col = CalleeCollector::default();
                                    col.visit_expr(expr);
                                    self.record_nested_edges(col.nested_edges, mod_prefix);
                                    self.wire_callees(col.callees, &edge_key);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Item::Mod(ItemMod {
                    ident,
                    content: Some((_, sub)),
                    ..
                }) => {
                    let next = if mod_prefix.is_empty() {
                        ident.to_string()
                    } else {
                        format!("{mod_prefix}::{ident}")
                    };
                    self.collect_items(sub, &next, file_dir);
                }
                Item::Macro(m) => {
                    if let Some(macro_ident) = &m.ident {
                        let edge_key =
                            self.target
                                .edge_key(self.crate_name, "", &macro_ident.to_string());
                        let mut idents = BTreeSet::new();
                        collect_idents_from_tokens(m.mac.tokens.clone(), &mut idents);
                        self.wire_callees(idents, &edge_key);
                    } else if let Some(inc_target) =
                        resolve_include_target(&m.mac, file_dir, self.out_dir)
                    {
                        let canon = fs::canonicalize(&inc_target).unwrap_or(inc_target);
                        if self.active_includes.insert(canon.clone()) {
                            if let Ok(src) = fs::read_to_string(&canon)
                                && let Ok(parsed) = syn::parse_file(&src)
                            {
                                let mut inc_aliases = self.aliases.clone();
                                UseAliasCollector {
                                    aliases: &mut inc_aliases,
                                    pub_only: false,
                                }
                                .visit_file(&parsed);
                                let mut sub_col = GraphCollector {
                                    crate_name: self.crate_name,
                                    target: self.target,
                                    record_tests: self.record_tests,
                                    out_dir: self.out_dir,
                                    aliases: &inc_aliases,
                                    active_includes: self.active_includes.clone(),
                                    reverse_edges: self.reverse_edges,
                                    tests: self.tests,
                                    trait_impl_methods: self.trait_impl_methods,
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
pub(crate) fn resolve_include_target(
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
        let mut trait_impl_methods = BTreeSet::new();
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
                    trait_impl_methods: &mut trait_impl_methods,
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
            trait_impl_methods,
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
        let mut has_unresolved_trait_dispatch = false;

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
            if self.trait_impl_methods.contains(&sym) {
                has_unresolved_trait_dispatch = true;
            }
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
            has_unresolved_trait_dispatch,
        }
    }
}
