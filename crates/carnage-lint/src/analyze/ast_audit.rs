use std::collections::BTreeSet;

use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{Attribute, Expr, ImplItem, Item, ItemFn, ItemImpl, UseTree};

use super::*;

pub(super) fn classify_io_path(segments: &[String]) -> Option<(&'static str, &'static str)> {
    let joined = segments.join("::");
    if segments.first().map(String::as_str) == Some("std") {
        match segments.get(1).map(String::as_str) {
            Some("fs") => {
                return Some((
                    "std::fs",
                    "Pass a narrow `Fs` trait and enforce with `clippy.toml` (`disallowed-types`)",
                ));
            }
            Some("net") => {
                return Some((
                    "std::net",
                    "Pass a narrow `Net` trait for deterministic sans-IO testing",
                ));
            }
            Some("process") => {
                return Some((
                    "std::process",
                    "Pass a narrow `Process` capability trait instead of spawning directly",
                ));
            }
            Some("env") => {
                return Some((
                    "std::env",
                    "Pass explicit config/env values instead of reading global environment state",
                ));
            }
            Some("time") if joined.contains("SystemTime") => {
                return Some((
                    "std::time::SystemTime",
                    "Pass a `Clock` trait instead of reading wall-clock time",
                ));
            }
            Some("thread") if joined.contains("sleep") => {
                return Some((
                    "std::thread::sleep",
                    "Replace wall-clock sleeps with readiness handshakes or virtual clocks",
                ));
            }
            _ => {}
        }
    }
    if joined == "SystemTime::now" || joined.ends_with("::SystemTime::now") {
        return Some((
            "std::time::SystemTime",
            "Pass a `Clock` trait instead of reading wall-clock time",
        ));
    }
    if joined == "thread::sleep" || joined.ends_with("::thread::sleep") {
        return Some((
            "std::thread::sleep",
            "Replace wall-clock sleeps with readiness handshakes or virtual clocks",
        ));
    }
    None
}

#[doc(hidden)]
pub fn is_test_source_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    norm.starts_with("tests/")
        || norm.contains("/tests/")
        || norm.contains("_tests/")
        || norm.starts_with("benches/")
        || norm.contains("/benches/")
        || file_name == "tests.rs"
        || file_name.ends_with("_tests.rs")
        || file_name.ends_with("_test.rs")
        || (norm.starts_with("examples/") && !norm.starts_with("examples/src/"))
        || norm.contains("/examples/")
}

#[doc(hidden)]
pub fn has_workspace_dep_glob(
    tree: &UseTree,
    leading: Option<&str>,
    workspace_dep_lib_names: &BTreeSet<String>,
) -> bool {
    match tree {
        UseTree::Glob(_) => leading.is_some_and(|seg| workspace_dep_lib_names.contains(seg)),
        UseTree::Path(p) => {
            let ident = p.ident.to_string();
            let next_leading = leading.unwrap_or(&ident);
            has_workspace_dep_glob(&p.tree, Some(next_leading), workspace_dep_lib_names)
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|sub| has_workspace_dep_glob(sub, leading, workspace_dep_lib_names)),
        _ => false,
    }
}

pub(super) fn has_parent_relative_path_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        if !a.path().is_ident("path") {
            return false;
        }
        let s = quote::ToTokens::to_token_stream(a).to_string();
        s.contains("\"../") || s.contains("\"\\\\..")
    })
}

pub(super) fn collect_use_paths(tree: &UseTree, prefix: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_use_paths(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Name(n) => {
            prefix.push(n.ident.to_string());
            out.push(prefix.clone());
            prefix.pop();
        }
        UseTree::Rename(r) => {
            prefix.push(r.ident.to_string());
            out.push(prefix.clone());
            prefix.pop();
        }
        UseTree::Glob(_) => {
            out.push(prefix.clone());
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_paths(item, prefix, out);
            }
        }
    }
}

pub(super) const MONOLITH_LINE_LIMIT: usize = 1500;
const LARGE_INLINE_ALWAYS_STMTS: usize = 25;

pub(super) fn has_inline_always_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("inline") {
            return false;
        }
        let tokens = attr.meta.to_token_stream().to_string();
        let compact: String = tokens.chars().filter(|c| !c.is_whitespace()).collect();
        compact == "inline(always)"
    })
}

#[doc(hidden)]
pub struct AstAuditVisitor<'a> {
    pub host: &'a dyn LintHost,
    pub crate_name: &'a str,
    pub rel_file: &'a str,
    pub rdeps: usize,
    pub skip_sans_io: bool,
    pub workspace_dep_lib_names: &'a BTreeSet<String>,
    pub current_fn: Option<String>,
    pub isolated_fns: usize,
    pub unsafe_blocks: usize,
    pub panic_sites: usize,
    pub unsafe_sites: BTreeSet<String>,
    pub in_loop: bool,
    pub cold: bool,
    pub todo_locations: BTreeSet<String>,
    pub panic_locations: BTreeSet<String>,
    pub correctness_sites: BTreeSet<String>,
    pub perf_sites: BTreeSet<String>,
    pub velocity_hotspots: Vec<VelocityHotspot>,
    /// pattern -> (count, first_start_line, first_end_line, suggestion)
    pub io_hits: BTreeMap<&'static str, (usize, usize, usize, &'static str)>,
}

impl<'a> AstAuditVisitor<'a> {
    fn location_key(&self) -> String {
        match &self.current_fn {
            Some(name) => format!("{}::{name}", self.rel_file),
            None => self.rel_file.to_string(),
        }
    }

    fn record_unsafe(&mut self) {
        self.unsafe_blocks += 1;
        self.unsafe_sites.insert(self.location_key());
    }

    fn visit_function_body(&mut self, block: &Block) {
        let outer = std::mem::take(&mut self.in_loop);
        let cold = std::mem::take(&mut self.cold);
        self.visit_block(block);
        self.cold = cold;
        self.in_loop = outer;
    }

    fn record_panic(&mut self) {
        self.panic_sites += 1;
        self.panic_locations.insert(self.location_key());
    }

    fn record_dbg(&mut self) {
        if let Some(fn_name) = &self.current_fn {
            self.correctness_sites
                .insert(format!("{}::{fn_name}::dbg", self.rel_file));
        }
    }

    fn check_large_inline_always(&mut self, attrs: &[Attribute], sig: &Signature, block: &Block) {
        if has_inline_always_attr(attrs) && block.stmts.len() > LARGE_INLINE_ALWAYS_STMTS {
            self.perf_sites.insert(format!(
                "{}::{}::large_inline_always",
                self.rel_file, sig.ident
            ));
        }
    }

    fn record_io(&mut self, pat: &'static str, suggestion: &'static str, span: proc_macro2::Span) {
        if self.skip_sans_io {
            return;
        }
        let start = span.start().line;
        let end = span.end().line;
        self.io_hits
            .entry(pat)
            .and_modify(|entry| entry.0 += 1)
            .or_insert((1, start, end, suggestion));
    }

    fn inspect_fn(
        &mut self,
        vis: &Visibility,
        attrs: &[Attribute],
        sig: &Signature,
        block: &Block,
        span: proc_macro2::Span,
    ) {
        if is_test_attr(attrs) {
            return;
        }
        if sig.unsafety.is_some() {
            self.record_unsafe();
        }
        self.check_large_inline_always(attrs, sig, block);
        match self
            .host
            .check_sig_and_body_eligibility(vis, attrs, sig, block)
        {
            Ok(()) => self.isolated_fns += 1,
            Err(reason) => {
                let body_lines = block.stmts.len();
                if body_lines >= 4 {
                    let score = body_lines * (self.rdeps + 1);
                    let blast_radius = if matches!(vis, Visibility::Inherited) {
                        "private-body"
                    } else {
                        "pub-interface"
                    };
                    self.velocity_hotspots.push(VelocityHotspot {
                        crate_name: self.crate_name.to_string(),
                        file: self.rel_file.to_string(),
                        start_line: span.start().line,
                        end_line: span.end().line,
                        fn_name: sig.ident.to_string(),
                        blast_radius: blast_radius.to_string(),
                        reason: reason.to_string(),
                        rdeps: self.rdeps,
                        body_lines,
                        score,
                        verify_cmd: format!("carnage test -w . -p {}", self.crate_name),
                        suggestion: format!(
                            "Extract body into concrete `fn {}_inner(...)` so edits hit the 12-15 ms fast path",
                            sig.ident
                        ),
                    });
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for AstAuditVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if is_test_attr(&node.attrs) {
            return;
        }
        if has_parent_relative_path_attr(&node.attrs) {
            let line = node.span().start().line;
            self.velocity_hotspots.push(VelocityHotspot {
                crate_name: self.crate_name.to_string(),
                file: self.rel_file.to_string(),
                start_line: line,
                end_line: line,
                fn_name: format!("mod {}", node.ident),
                blast_radius: "parent-relative-include".to_string(),
                reason: "#[path = \"../...\"] forces carnage_header to fail closed".to_string(),
                rdeps: self.rdeps,
                body_lines: 1,
                score: (self.rdeps + 1) * 5,
                verify_cmd: format!("carnage check -w . -p {}", self.crate_name),
                suggestion: "Keep module files inside the crate's `src/` tree instead of `#[path = \"../...\"]`".to_string(),
            });
        }
        syn::visit::visit_item_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if is_test_attr(&node.attrs) {
            return;
        }
        let prev_fn = self.current_fn.replace(node.sig.ident.to_string());
        self.inspect_fn(&node.vis, &node.attrs, &node.sig, &node.block, node.span());
        self.visit_function_body(&node.block);
        self.current_fn = prev_fn;
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if is_test_attr(&node.attrs) {
            return;
        }
        if node.unsafety.is_some() {
            self.record_unsafe();
        }
        let is_inherent = node.trait_.is_none();
        for item in &node.items {
            if let ImplItem::Fn(method) = item {
                if is_test_attr(&method.attrs) {
                    continue;
                }
                let prev_fn = self.current_fn.replace(method.sig.ident.to_string());
                if is_inherent {
                    self.inspect_fn(
                        &method.vis,
                        &method.attrs,
                        &method.sig,
                        &method.block,
                        method.span(),
                    );
                } else {
                    if method.sig.unsafety.is_some() {
                        self.record_unsafe();
                    }
                    self.check_large_inline_always(&method.attrs, &method.sig, &method.block);
                }
                self.visit_function_body(&method.block);
                self.current_fn = prev_fn;
            }
        }
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if is_test_attr(&node.attrs) {
            return;
        }
        if has_workspace_dep_glob(&node.tree, None, self.workspace_dep_lib_names) {
            let line = node.span().start().line;
            self.velocity_hotspots.push(VelocityHotspot {
                crate_name: self.crate_name.to_string(),
                file: self.rel_file.to_string(),
                start_line: line,
                end_line: line,
                fn_name: "<glob-import>".to_string(),
                blast_radius: "glob-import".to_string(),
                reason: "wildcard `use ...::*;` forces pub-pruning to fail closed".to_string(),
                rdeps: self.rdeps,
                body_lines: 1,
                score: (self.rdeps + 1) * 5,
                verify_cmd: format!("carnage check -w . -p {}", self.crate_name),
                suggestion: "Replace `use dep::*;` with explicit imports so per-symbol pub pruning stays active".to_string(),
            });
        }
        let mut prefix = Vec::new();
        let mut paths = Vec::new();
        collect_use_paths(&node.tree, &mut prefix, &mut paths);
        for segs in paths {
            if let Some((pat, suggestion)) = classify_io_path(&segs) {
                self.record_io(pat, suggestion, node.span());
            }
        }
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        let segs: Vec<String> = node
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        if let Some((pat, suggestion)) = classify_io_path(&segs) {
            self.record_io(pat, suggestion, node.span());
        }
        syn::visit::visit_expr_path(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if matches!(node, Expr::Unsafe(_)) {
            self.record_unsafe();
        }
        let error = matches!(node, Expr::Call(call)
            if matches!(&*call.func, Expr::Path(path)
                if path.path.segments.last().is_some_and(|seg| seg.ident == "Err")));
        if error || matches!(node, Expr::Return(_)) {
            let outer = std::mem::replace(&mut self.cold, true);
            syn::visit::visit_expr(self, node);
            self.cold = outer;
            return;
        }
        let body = match node {
            Expr::ForLoop(expr) => {
                self.visit_expr(&expr.expr);
                &expr.body
            }
            Expr::While(expr) => {
                self.visit_expr(&expr.cond);
                &expr.body
            }
            Expr::Loop(expr) => &expr.body,
            _ => return syn::visit::visit_expr(self, node),
        };
        let outer = std::mem::replace(&mut self.in_loop, true);
        self.visit_block(body);
        self.in_loop = outer;
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let m = node.method.to_string();
        if m == "unwrap" || m == "expect" {
            self.record_panic();
        }
        if matches!(m.as_str(), "map_err" | "with_context" | "ok_or_else") {
            self.visit_expr(&node.receiver);
            let outer = std::mem::replace(&mut self.cold, true);
            for arg in &node.args {
                self.visit_expr(arg);
            }
            self.cold = outer;
        } else {
            syn::visit::visit_expr_method_call(self, node);
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if let Some(ident) = node.path.segments.last().map(|s| s.ident.to_string()) {
            if ident.as_str() == "dbg" {
                self.record_dbg();
            } else if matches!(ident.as_str(), "todo" | "unimplemented") {
                self.todo_locations.insert(self.location_key());
            } else if ident == "format" && !self.cold && self.in_loop && self.current_fn.is_some() {
                self.perf_sites
                    .insert(format!("{}::alloc_in_loop", self.location_key()));
            } else if ident == "panic" {
                self.record_panic();
            } else if matches!(ident.as_str(), "include_str" | "include_bytes" | "include")
                && node.tokens.to_string().contains("\"../")
            {
                let line = node.span().start().line;
                self.velocity_hotspots.push(VelocityHotspot {
                    crate_name: self.crate_name.to_string(),
                    file: self.rel_file.to_string(),
                    start_line: line,
                    end_line: line,
                    fn_name: format!("{ident}!"),
                    blast_radius: "parent-relative-include".to_string(),
                    reason: format!("{ident}!(\"../...\") forces carnage_header to fail closed"),
                    rdeps: self.rdeps,
                    body_lines: 1,
                    score: (self.rdeps + 1) * 5,
                    verify_cmd: format!("carnage check -w . -p {}", self.crate_name),
                    suggestion:
                        "Move included assets inside the crate directory or load via workspace data"
                            .to_string(),
                });
            }
        }
        syn::visit::visit_macro(self, node);
    }
}

pub(super) fn count_pub_items(items: &[Item]) -> usize {
    items
        .iter()
        .filter(|item| match item {
            Item::Fn(i) => matches!(i.vis, Visibility::Public(_)),
            Item::Struct(i) => matches!(i.vis, Visibility::Public(_)),
            Item::Enum(i) => matches!(i.vis, Visibility::Public(_)),
            Item::Trait(i) => matches!(i.vis, Visibility::Public(_)),
            Item::Type(i) => matches!(i.vis, Visibility::Public(_)),
            Item::Const(i) => matches!(i.vis, Visibility::Public(_)),
            Item::Static(i) => matches!(i.vis, Visibility::Public(_)),
            Item::Mod(i) => !is_test_attr(&i.attrs) && matches!(i.vis, Visibility::Public(_)),
            _ => false,
        })
        .count()
}

#[doc(hidden)]
pub fn check_pub_fanout_hotspot(
    crate_name: &str,
    root_rel: &str,
    pub_items: usize,
    rdeps: usize,
) -> Option<VelocityHotspot> {
    if rdeps == 0 || pub_items * rdeps < 100 {
        return None;
    }
    Some(VelocityHotspot {
        crate_name: crate_name.to_string(),
        file: root_rel.to_string(),
        start_line: 1,
        end_line: 1,
        fn_name: format!("<pub-fanout:{pub_items}-items>"),
        blast_radius: "pub-fanout".to_string(),
        reason: format!("fat shared crate ({pub_items} pub items, {rdeps} rdeps)"),
        rdeps,
        body_lines: pub_items,
        score: pub_items * rdeps,
        verify_cmd: format!("carnage check -w . -p {crate_name}"),
        suggestion: format!(
            "Split unrelated pub modules out of `{crate_name}` ({pub_items} pub items x {rdeps} rdeps) so pub signature edits do not rebuild all {rdeps} downstream crates"
        ),
    })
}

#[doc(hidden)]
pub type DependencyResult = Result<DependencyAudit, String>;

