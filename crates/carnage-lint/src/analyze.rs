//! Static workspace analyzer (`carnage analyze -w <ws> [--json]`) and structural
//! ratchet (`carnage ratchet -w <ws>`) using AST inspection + `cargo metadata`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{
    Attribute, Block, Expr, ExprMethodCall, ExprPath, ImplItem, Item, ItemFn, ItemImpl, ItemMod,
    ItemUse, Signature, UseTree, Visibility,
};

use crate::host::{LintHost, LintWorkspace};
use crate::rules_tiered::{
    EffectiveToggles, HotFinding, TieredOptions, audit_tiered_file, parse_crate_meta,
    parse_workspace_tiers, rule_matches_key,
};
use crate::tcb::{self, UnsafeInventory};
use crate::{promises, proven};

mod cache;
mod fast_build;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VelocityHotspot {
    pub crate_name: String,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub fn_name: String,
    pub blast_radius: String,
    pub reason: String,
    pub rdeps: usize,
    pub body_lines: usize,
    pub score: usize,
    pub verify_cmd: String,
    pub suggestion: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SansIoHotspot {
    pub crate_name: String,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub pattern: String,
    pub count: usize,
    pub suggestion: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BuildConfigGap {
    pub build_system: String,
    pub check: String,
    pub file: String,
    pub suggestion: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AnalyzeReport {
    pub workspace_crates: usize,
    pub tcb_crates: Vec<String>,
    pub isolated_fns: usize,
    pub dep_count: usize,
    pub proc_macro_deps: usize,
    pub unsafe_blocks: usize,
    pub panic_sites: usize,
    pub velocity_hotspots: Vec<VelocityHotspot>,
    pub sans_io_hotspots: Vec<SansIoHotspot>,
    pub build_config_gaps: Vec<BuildConfigGap>,
    pub hot_findings: Vec<HotFinding>,
    #[serde(skip)]
    pub dep_names: BTreeSet<String>,
    #[serde(skip)]
    pub proc_macro_names: BTreeSet<String>,
    #[serde(skip)]
    pub unsafe_sites: BTreeSet<String>,
    #[serde(skip)]
    pub todo_locations: BTreeSet<String>,
    #[serde(skip)]
    pub panic_locations: BTreeSet<String>,
    #[serde(skip)]
    pub monolith_files: BTreeSet<String>,
    #[serde(skip)]
    pub correctness_sites: BTreeSet<String>,
    #[serde(skip)]
    pub perf_sites: BTreeSet<String>,
    #[serde(skip)]
    pub tiered_safe_keys: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tcb_unsafe_inventory: BTreeMap<String, UnsafeInventory>,
}

impl AnalyzeReport {
    pub fn ratchet_keys(&self) -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        for h in &self.velocity_hotspots {
            if h.blast_radius == "pub-fanout" {
                keys.insert(format!("pub_fanout {}", h.crate_name));
            } else {
                let file = h.file.replace('\\', "/");
                keys.insert(format!("velocity {file}::{}", h.fn_name));
            }
        }
        for h in &self.sans_io_hotspots {
            let file = h.file.replace('\\', "/");
            keys.insert(format!("sans_io {file}::{}", h.pattern));
        }
        for g in &self.build_config_gaps {
            keys.insert(format!("build_config {}::{}", g.build_system, g.check));
        }
        for dep in &self.dep_names {
            keys.insert(format!("dep {dep}"));
        }
        for pm in &self.proc_macro_names {
            keys.insert(format!("proc_macro {pm}"));
        }
        for loc in &self.unsafe_sites {
            let loc = loc.replace('\\', "/");
            keys.insert(format!("unsafe {loc}"));
        }
        for loc in &self.panic_locations {
            let loc = loc.replace('\\', "/");
            keys.insert(format!("panic {loc}"));
        }
        for loc in &self.todo_locations {
            let loc = loc.replace('\\', "/");
            keys.insert(format!("todo {loc}"));
        }
        for path in &self.monolith_files {
            let path = path.replace('\\', "/");
            keys.insert(format!("monolith {path}"));
        }
        for loc in &self.correctness_sites {
            let loc = loc.replace('\\', "/");
            keys.insert(format!("correctness {loc}"));
        }
        for loc in &self.perf_sites {
            let loc = loc.replace('\\', "/");
            keys.insert(format!("perf {loc}"));
        }
        for h in &self.hot_findings {
            keys.insert(h.ratchet_key());
        }
        for k in &self.tiered_safe_keys {
            keys.insert(k.clone());
        }
        keys
    }
}

pub fn audit_build_config(workspace: &Path) -> Vec<BuildConfigGap> {
    let mut gaps = Vec::new();

    if workspace.join("Cargo.toml").exists() {
        let cfg_path = workspace.join(".cargo/config.toml");
        let cfg = fs::read_to_string(&cfg_path).unwrap_or_default();
        let active_lines: String = cfg
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        if !active_lines.contains("lld") && !active_lines.contains("mold") {
            gaps.push(BuildConfigGap {
                build_system: "cargo".to_string(),
                check: "fast_linker".to_string(),
                file: ".cargo/config.toml".to_string(),
                suggestion:
                    "Enable `lld` or `mold` in `.cargo/config.toml` for sub-second dev linking"
                        .to_string(),
            });
        }
        if !active_lines.contains("prefer-dynamic") {
            gaps.push(BuildConfigGap {
                build_system: "cargo".to_string(),
                check: "dynamic_linking".to_string(),
                file: ".cargo/config.toml".to_string(),
                suggestion: "Enable `-C prefer-dynamic` in dev `.cargo/config.toml` to avoid static relinking".to_string(),
            });
        }
        if !active_lines.contains("cranelift") {
            gaps.push(BuildConfigGap {
                build_system: "cargo".to_string(),
                check: "cranelift".to_string(),
                file: ".cargo/config.toml".to_string(),
                suggestion: "Install nightly `rustc-codegen-cranelift-preview` and set `codegen-backend = \"cranelift\"` for 2x-4x faster dev codegen".to_string(),
            });
        }
    }

    let mq = workspace.join(".mq.toml");
    if mq.exists() {
        let mut ratchet = false;
        let mut gate = false;
        let mut has_release_cargo = false;
        let mut has_dev_cargo = false;
        let raw = fs::read_to_string(mq).unwrap_or_default();
        for (key, value) in crate::toml_fields::fields(&raw, "gates") {
            if matches!(key.as_str(), "name" | "needs" | "paths") {
                continue;
            }
            for cmd in crate::toml_fields::strings(&value) {
                if cmd.contains(['#', '|', ';', '\n']) {
                    continue;
                }
                let segments: Vec<&str> = cmd.split("&&").collect();
                if segments
                    .iter()
                    .any(|seg| seg.trim().is_empty() || seg.contains('&'))
                {
                    continue;
                }
                for seg in segments {
                    let words: Vec<_> = seg
                        .split_whitespace()
                        .skip_while(|w| {
                            w.split_once('=').is_some_and(|(k, _)| {
                                !k.is_empty()
                                    && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                            })
                        })
                        .collect();
                    if words.iter().any(|arg| matches!(*arg, "--help" | "-h")) {
                        continue;
                    }
                    if let ["cargo", sub @ ("build" | "check" | "test"), rest @ ..] =
                        words.as_slice()
                    {
                        if rest.contains(&"--release") {
                            has_release_cargo = true;
                        } else if matches!(*sub, "check" | "test") {
                            has_dev_cargo = true;
                        }
                    }
                    let args = match words.as_slice() {
                        [bin, rest @ ..]
                            if *bin == "carnage" || bin.ends_with("/carnage") =>
                        {
                            rest
                        }
                        ["cargo", "run", opts @ ..] => {
                            let Some(i) = opts.windows(2).position(|w| w == ["--bin", "carnage"])
                            else {
                                continue;
                            };
                            &opts[i + 2..]
                        }
                        _ => continue,
                    };
                    match args.strip_prefix(&["--"]).unwrap_or(args) {
                        ["check" | "test", ..] => gate = true,
                        ["ratchet", flags @ ..] if flags.contains(&"--check") => ratchet = true,
                        _ => {}
                    }
                }
            }
        }
        // Release-only final verification gates (with `carnage ratchet --check` and
        // `cargo build/test --release`, no dev `cargo check/test`) should not be forced
        // to add dev-mode `carnage check`.
        if ratchet && has_release_cargo && !has_dev_cargo {
            gate = true;
        }
        for (ok, check, cmd) in [
            (ratchet, "carnage_ratchet", "ratchet -w . --check"),
            (gate, "carnage_gate", "check -w ."),
        ] {
            if !ok {
                gaps.push(BuildConfigGap {
                    build_system: "mq".into(),
                    check: check.into(),
                    file: ".mq.toml".into(),
                    suggestion: format!("Add `carnage {cmd}` to the merge queue"),
                });
            }
        }
    }

    let is_bazel = workspace.join("MODULE.bazel").exists()
        || workspace.join("WORKSPACE").exists()
        || workspace.join("WORKSPACE.bazel").exists();
    if is_bazel {
        let bazelrc = fs::read_to_string(workspace.join(".bazelrc")).unwrap_or_default();
        let active_rc: String = bazelrc
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        if !active_rc.contains("lld") && !active_rc.contains("mold") {
            gaps.push(BuildConfigGap {
                build_system: "bazel".to_string(),
                check: "fast_linker".to_string(),
                file: ".bazelrc".to_string(),
                suggestion:
                    "Enable `lld` or `mold` in `.bazelrc` for faster fastbuild/test linking"
                        .to_string(),
            });
        }
        if !active_rc.contains("pipelined_compilation") {
            gaps.push(BuildConfigGap {
                build_system: "bazel".to_string(),
                check: "pipelined_compilation".to_string(),
                file: ".bazelrc".to_string(),
                suggestion:
                    "Enable `--@rules_rust//rust/settings:pipelined_compilation=true` in `.bazelrc`"
                        .to_string(),
            });
        }
        if !active_rc.contains("carnage_header") {
            gaps.push(BuildConfigGap {
                build_system: "bazel".to_string(),
                check: "carnage_header".to_string(),
                file: ".bazelrc".to_string(),
                suggestion:
                    "Wire `@carnage//crates/carnage:carnage_header` for Bazel Turbine early cutoff"
                        .to_string(),
            });
        }
    }

    gaps
}

pub(crate) fn is_test_attr(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        if attr.path().is_ident("test") {
            return true;
        }
        if attr.path().is_ident("cfg") {
            let mut is_cfg_test = false;
            let _ = attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("test") {
                    is_cfg_test = true;
                }
                Ok(())
            });
            if is_cfg_test {
                return true;
            }
        }
    }
    false
}

fn classify_io_path(segments: &[String]) -> Option<(&'static str, &'static str)> {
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

fn has_parent_relative_path_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        if !a.path().is_ident("path") {
            return false;
        }
        let s = quote::ToTokens::to_token_stream(a).to_string();
        s.contains("\"../") || s.contains("\"\\\\..")
    })
}

fn collect_use_paths(tree: &UseTree, prefix: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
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

const MONOLITH_LINE_LIMIT: usize = 1500;
const LARGE_INLINE_ALWAYS_STMTS: usize = 25;

fn has_inline_always_attr(attrs: &[Attribute]) -> bool {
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

fn count_pub_items(items: &[Item]) -> usize {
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

#[doc(hidden)]
pub struct DependencyAudit {
    pub transitive_deps: BTreeMap<String, BTreeSet<String>>,
    pub duplicates: BTreeSet<String>,
    pub dep_count: usize,
    pub proc_macro_deps: usize,
    pub dep_names: BTreeSet<String>,
    pub proc_macro_names: BTreeSet<String>,
    pub local_manifests: Vec<PathBuf>,
}

fn compile_time_host_triple() -> Option<&'static str> {
    if cfg!(all(target_arch = "aarch64", target_os = "macos")) {
        Some("aarch64-apple-darwin")
    } else if cfg!(all(target_arch = "x86_64", target_os = "macos")) {
        Some("x86_64-apple-darwin")
    } else if cfg!(all(
        target_arch = "x86_64",
        target_os = "linux",
        target_env = "gnu"
    )) {
        Some("x86_64-unknown-linux-gnu")
    } else if cfg!(all(
        target_arch = "aarch64",
        target_os = "linux",
        target_env = "gnu"
    )) {
        Some("aarch64-unknown-linux-gnu")
    } else if cfg!(all(
        target_arch = "x86_64",
        target_os = "windows",
        target_env = "msvc"
    )) {
        Some("x86_64-pc-windows-msvc")
    } else if cfg!(all(
        target_arch = "aarch64",
        target_os = "windows",
        target_env = "msvc"
    )) {
        Some("aarch64-pc-windows-msvc")
    } else {
        None
    }
}

#[doc(hidden)]
pub fn host_target_triple() -> Option<String> {
    if let Some(triple) = compile_time_host_triple() {
        return Some(triple.to_owned());
    }
    let out = Command::new("rustc").arg("-vV").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("host:"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

// Follow Cargo IDs through cycles and duplicate versions before projecting to package names.
#[doc(hidden)]
pub fn dependency_closures(
    metadata: &serde_json::Value,
    members: &BTreeSet<&str>,
) -> Option<BTreeMap<String, BTreeSet<String>>> {
    let mut names = BTreeMap::new();
    for package in metadata["packages"].as_array()? {
        names.insert(package["id"].as_str()?, package["name"].as_str()?);
    }
    let mut edges = BTreeMap::new();
    for node in metadata["resolve"]["nodes"].as_array()? {
        // Exclude dev-only edges from TCB closures so test frameworks (e.g. proptest -> libc)
        // never poison runtime native_dep / allowed_deps audits.
        let legacy_deps = node
            .get("dependencies")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(serde_json::Value::as_str)
                    .collect::<Option<Vec<_>>>()
            });
        let children = match (
            node.get("deps").and_then(serde_json::Value::as_array),
            legacy_deps,
        ) {
            (Some(deps), legacy) if !deps.is_empty() => {
                let legacy_set: Option<BTreeSet<&str>> = match legacy {
                    Some(Some(ids)) => Some(ids.into_iter().collect()),
                    Some(None) => return None,
                    None => None,
                };
                let mut seen_pkgs = BTreeSet::new();
                let mut out = Vec::with_capacity(deps.len());
                for dep in deps {
                    let pkg = dep.get("pkg")?.as_str()?;
                    seen_pkgs.insert(pkg);
                    let has_runtime_or_build = dep
                        .get("dep_kinds")
                        .and_then(serde_json::Value::as_array)
                        .is_none_or(|kinds| {
                            kinds.is_empty()
                                || kinds.iter().any(|k| {
                                    k.get("kind").and_then(serde_json::Value::as_str)
                                        != Some("dev")
                                })
                        });
                    if has_runtime_or_build {
                        out.push(pkg);
                    }
                }
                if let Some(legacy_ids) = legacy_set {
                    for id in legacy_ids {
                        if !seen_pkgs.contains(id) {
                            out.push(id);
                        }
                    }
                }
                out
            }
            (_, Some(Some(legacy))) => legacy,
            (Some(_), None) => Vec::new(),
            _ => return None,
        };
        edges.insert(node["id"].as_str()?, children);
    }
    let mut closures = BTreeMap::new();
    for &root in members {
        let mut seen = BTreeSet::from([root]);
        let mut pending = vec![root];
        let mut deps = BTreeSet::new();
        while let Some(id) = pending.pop() {
            for &child in edges.get(id)? {
                if seen.insert(child) {
                    deps.insert(names.get(child)?.to_string());
                    pending.push(child);
                }
            }
        }
        closures.insert(names.get(root)?.to_string(), deps);
    }
    Some(closures)
}

#[doc(hidden)]
pub fn parse_cargo_metadata(stdout: &[u8], has_tcb: bool) -> Option<DependencyAudit> {
    let val = serde_json::from_slice::<serde_json::Value>(stdout).ok()?;
    let member_ids: BTreeSet<&str> = val
        .get("workspace_members")?
        .as_array()?
        .iter()
        .map(serde_json::Value::as_str)
        .collect::<Option<_>>()?;

    let mut versions = BTreeMap::new();
    let mut duplicates = BTreeSet::new();
    let mut dep_count = 0usize;
    let mut proc_macro_deps = 0usize;
    let mut dep_names = BTreeSet::new();
    let mut proc_macro_names = BTreeSet::new();
    let mut local_manifests = Vec::new();
    for pkg in val.get("packages")?.as_array()? {
        if pkg.get("source").is_none_or(serde_json::Value::is_null)
            && let Some(mp) = pkg.get("manifest_path").and_then(serde_json::Value::as_str)
        {
            local_manifests.push(PathBuf::from(mp));
        }
        let id = pkg.get("id")?.as_str()?;
        if member_ids.contains(id) {
            continue;
        }
        dep_count += 1;
        let name = pkg.get("name")?.as_str()?;
        if let Some(version) = pkg.get("version").and_then(|v| v.as_str())
            && versions
                .insert(name, version)
                .is_some_and(|prev| prev != version)
        {
            duplicates.insert(name.to_owned());
        }
        dep_names.insert(name.to_owned());
        let mut is_proc_macro = false;
        for target in pkg.get("targets")?.as_array()? {
            is_proc_macro |= target
                .get("kind")?
                .as_array()?
                .iter()
                .any(|k| k == "proc-macro");
        }
        if is_proc_macro {
            proc_macro_deps += 1;
            proc_macro_names.insert(name.to_owned());
        }
    }
    Some(DependencyAudit {
        transitive_deps: if has_tcb {
            dependency_closures(&val, &member_ids)?
        } else {
            BTreeMap::new()
        },
        duplicates,
        dep_count,
        proc_macro_deps,
        dep_names,
        proc_macro_names,
        local_manifests,
    })
}

fn run_cargo_metadata(workspace: &Path, extra_args: &[&str], has_tcb: bool) -> DependencyResult {
    let out = Command::new("cargo")
        .env("RUSTC_WRAPPER", "")
        .args(["metadata", "--format-version", "1"])
        .args(extra_args)
        .current_dir(workspace)
        .output()
        .map_err(|e| e.to_string())?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(format!("{}: {}", out.status, stderr.trim()));
    }
    parse_cargo_metadata(&out.stdout, has_tcb)
        .ok_or_else(|| format!("invalid dependency graph: {}", stderr.trim()))
}

fn is_dep_table_header(header: &str) -> bool {
    matches!(
        header,
        "[dependencies]"
            | "[dev-dependencies]"
            | "[build-dependencies]"
            | "[workspace.dependencies]"
    ) || (header.starts_with("[target.")
        && (header.ends_with(".dependencies]")
            || header.ends_with(".dev-dependencies]")
            || header.ends_with(".build-dependencies]")))
}

fn parse_cargo_toml_dep_names(raw: &str, out: &mut BTreeSet<String>) {
    let mut in_dep_section = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_dep_section = is_dep_table_header(trimmed);
            for prefix in [
                "[dependencies.",
                "[dev-dependencies.",
                "[build-dependencies.",
                "[workspace.dependencies.",
            ] {
                if let Some(rest) = trimmed
                    .strip_prefix(prefix)
                    .and_then(|s| s.strip_suffix(']'))
                {
                    let name = rest.trim().trim_matches('"').trim_matches('\'');
                    if !name.is_empty() {
                        out.insert(name.to_string());
                    }
                }
            }
            continue;
        }
        if in_dep_section && let Some((k, _)) = trimmed.split_once('=') {
            let name = k.trim().trim_matches('"').trim_matches('\'');
            if !name.is_empty() {
                out.insert(name.to_string());
            }
        }
    }
}

#[doc(hidden)]
pub fn parse_cargo_lock_dep_names(
    raw: &str,
    member_names: &BTreeSet<String>,
) -> (usize, BTreeSet<String>, BTreeSet<String>) {
    let mut versions = BTreeMap::new();
    let mut duplicates = BTreeSet::new();
    let mut current = None;
    let mut count = 0usize;
    let mut names = BTreeSet::new();
    let mut in_pkg = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            current = None;
            in_pkg = true;
            continue;
        }
        if trimmed.starts_with('[') {
            in_pkg = false;
            continue;
        }
        if let Some(version) = trimmed.strip_prefix("version = ")
            && let Some(name) = current.take()
            && versions
                .insert(name, version)
                .is_some_and(|prev| prev != version)
        {
            duplicates.insert(String::from(name));
        }
        if in_pkg && let Some(rest) = trimmed.strip_prefix("name = ") {
            let name = rest.trim().trim_matches('"');
            if !name.is_empty() && !member_names.contains(name) {
                count += 1;
                current = Some(name);
                names.insert(name.to_string());
            }
            in_pkg = false;
        }
    }
    (count, names, duplicates)
}

fn parse_dependencies_fallback(workspace: &Path, state: &LintWorkspace) -> DependencyAudit {
    let member_names: BTreeSet<String> = state.crates.keys().cloned().collect();
    let lock_path = workspace.join("Cargo.lock");
    if let Ok(lock_raw) = fs::read_to_string(&lock_path) {
        let (dep_count, dep_names, duplicates) =
            parse_cargo_lock_dep_names(&lock_raw, &member_names);
        if dep_count > 0 {
            return DependencyAudit {
                duplicates,
                dep_count,
                proc_macro_deps: 0,
                dep_names,
                proc_macro_names: BTreeSet::new(),
                transitive_deps: BTreeMap::new(),
                local_manifests: Vec::new(),
            };
        }
    }

    let mut dep_names = BTreeSet::new();
    if let Ok(root_toml) = fs::read_to_string(workspace.join("Cargo.toml")) {
        parse_cargo_toml_dep_names(&root_toml, &mut dep_names);
    }
    for info in state.crates.values() {
        if let Ok(toml_raw) = fs::read_to_string(info.manifest_dir.join("Cargo.toml")) {
            parse_cargo_toml_dep_names(&toml_raw, &mut dep_names);
        }
    }
    dep_names.retain(|n| !member_names.contains(n));
    let dep_count = dep_names.len();
    DependencyAudit {
        duplicates: BTreeSet::new(),
        dep_count,
        proc_macro_deps: 0,
        dep_names,
        proc_macro_names: BTreeSet::new(),
        transitive_deps: BTreeMap::new(),
        local_manifests: Vec::new(),
    }
}

// Explicit dependency lists cover every target. Both attempts preserve the lock and closure requirements.
#[doc(hidden)]
pub fn offline_metadata(
    has_lock: bool,
    has_tcb: bool,
    all_targets_first: bool,
    run: &mut dyn FnMut(&[&str], bool) -> DependencyResult,
) -> DependencyResult {
    let mut flags = vec!["--offline"];
    if has_lock {
        flags.insert(0, "--locked");
    }
    let Some(host) = host_target_triple() else {
        return run(&flags, has_tcb);
    };
    let unfiltered = flags.len();
    flags.extend(["--filter-platform", &host]);
    let all = (&flags[..unfiltered], "all platforms");
    let local = (flags.as_slice(), host.as_str());
    let ((first, a), (second, b)) = if all_targets_first {
        (all, local)
    } else {
        (local, all)
    };
    run(first, has_tcb)
        .or_else(|err| run(second, has_tcb).map_err(|retry| format!("{a}: {err}\n{b}: {retry}")))
}

fn query_dependencies(
    workspace: &Path,
    state: &LintWorkspace,
    has_tcb: bool,
    all_targets_first: bool,
) -> DependencyResult {
    let has_lock = workspace.join("Cargo.lock").exists();
    match offline_metadata(has_lock, has_tcb, all_targets_first, &mut |args, strict| {
        run_cargo_metadata(workspace, args, strict)
    }) {
        Ok(audit) => Ok(audit),
        Err(err) if has_tcb => Err(format!(
            "cargo metadata failed for workspace containing a TCB crate: {err}"
        )),
        Err(_) => Ok(parse_dependencies_fallback(workspace, state)),
    }
}

#[doc(hidden)]
pub fn audit_formal_workspace(workspace: &Path) -> std::io::Result<BTreeSet<String>> {
    use std::io::ErrorKind;

    let formal = workspace.join("formal");
    match fs::metadata(&formal) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
        Ok(meta) if !meta.is_dir() => return Ok(BTreeSet::new()),
        Ok(_) => return audit_formal_dir(workspace, "formal"),
    }
    let mut findings = BTreeSet::new();
    for &root in &proven::FORMAL_TLA_DIRS[1..] {
        let dir = workspace.join(root);
        match fs::metadata(&dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
            Ok(meta) if !meta.is_dir() => continue,
            Ok(_) => {}
        }
        findings.extend(audit_formal_dir(workspace, root)?);
    }
    Ok(findings)
}

fn audit_formal_dir(workspace: &Path, root: &str) -> std::io::Result<BTreeSet<String>> {
    use std::io::{Error, ErrorKind};
    fn optional_text(path: &Path) -> std::io::Result<Option<String>> {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
            Ok(_) => fs::read_to_string(path).map(Some),
        }
    }

    let formal = workspace.join(root);
    let canonical = root == "formal";
    let tla_dir = if canonical {
        formal.join("tla")
    } else {
        formal.to_owned()
    };
    let mut tla = BTreeSet::new();
    let mut cfg = BTreeSet::new();
    let mut lean = Vec::new();
    let mut pending = vec![formal.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            if kind.is_dir() {
                if canonical {
                    pending.push(path);
                }
                continue;
            }
            if !kind.is_file() {
                return Err(Error::other(
                    "expected a regular file or directory under formal",
                ));
            }
            match path.extension().and_then(|ext| ext.to_str()) {
                Some("lean") if canonical => {
                    let rel = path
                        .strip_prefix(workspace)
                        .ok()
                        .and_then(Path::to_str)
                        .ok_or_else(|| Error::other("invalid Lean path"))?;
                    lean.push((rel.to_owned(), fs::read_to_string(&path)?));
                }
                Some(ext @ ("tla" | "cfg")) if dir == tla_dir => {
                    let stem = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .ok_or_else(|| Error::other("invalid TLA file name"))?;
                    let stems = if ext == "tla" { &mut tla } else { &mut cfg };
                    stems.insert(stem.to_owned());
                }
                _ => {}
            }
        }
    }
    let verify = optional_text(&formal.join("verify.sh"))?;
    let mq = optional_text(&workspace.join(".mq.toml"))?;
    Ok(proven::audit_formal_artifacts_in(
        root,
        &tla,
        &cfg,
        verify.as_deref(),
        &lean,
        mq.as_deref(),
    ))
}

struct CrateCtx<'a> {
    manifest_dir: &'a Path,
    is_core: bool,
    excluded: bool,
    checks_proofs: bool,
    audit_deps: bool,
    native_forbid_unsafe: bool,
    inherits_ws_lints: bool,
    name: &'a str,
    rdeps: usize,
    meta: crate::rules_tiered::CrateMeta,
    dep_lib_names: BTreeSet<String>,
    root_rel: String,
    binary: bool,
    root: &'a Path,
    ctx_hash: [u8; 32],
}

fn key_covered_by_native_clippy(key: &str, ws_lints: &crate::os_seam::NativeLintConfig) -> bool {
    if key.ends_with("::long_fn") && ws_lints.denies_clippy("too_many_lines") {
        return true;
    }
    if key.ends_with("::await_under_lock") && ws_lints.denies_clippy("await_holding_lock") {
        return true;
    }
    if key.starts_with("lock_unwrap ")
        && ws_lints.denies_clippy("unwrap_used")
        && ws_lints.denies_clippy("expect_used")
    {
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn analyze_single_file(
    host: &dyn LintHost,
    ctx: &CrateCtx<'_>,
    file_path: &Path,
    rel: &str,
    crate_rel: &str,
    src: &str,
    integration_test: bool,
    ws_tiers: &crate::rules_tiered::WorkspaceTiers,
    ws_lints: &crate::os_seam::NativeLintConfig,
) -> Result<cache::CachedFileResult, String> {
    let mut out = cache::CachedFileResult::default();
    if ws_tiers.is_excluded(rel) {
        return Ok(out);
    }
    let (eff_ws, eff_meta) = ws_tiers.resolve_for_file(rel, &ctx.meta);
    let eff_check_proofs = eff_ws.verify || eff_ws.proven;
    let parsed = syn::parse_file(src).map_err(|e| format!("parse {}: {e}", file_path.display()))?;
    let toggles = EffectiveToggles::for_crate(&eff_ws, &eff_meta);

    if eff_check_proofs {
        let scan = proven::scan_proven_rust_file(rel, &parsed);
        if scan.has_property_or_model_test {
            out.has_proven_test = true;
        }
        out.tiered_safe_keys.extend(
            scan.ignored_proof_keys
                .into_iter()
                .filter(|k| !toggles.is_disabled_key(k)),
        );
    }
    let is_test_src = integration_test || is_test_source_path(crate_rel);
    if eff_check_proofs && is_test_src {
        return Ok(out);
    }
    let is_bin = ctx.binary || crate_rel.contains("/bin/") || crate_rel.ends_with("/main.rs");
    let safe_tier = eff_ws.safe;
    let is_hot = eff_meta.file_is_hot(rel);
    let run_safe = safe_tier || toggles.activates_safe();
    let run_live = eff_ws.live || toggles.activates_live();
    let run_verify = eff_ws.verify || toggles.activates_verify();
    let run_unsorted_read_dir = toggles.is_enabled_key("verify x::y::unsorted_read_dir");
    let run_os_seam = toggles
        .enable
        .iter()
        .any(|t| t == "os_seam" || t.starts_with("os_seam::"));
    let run_test_impure = toggles.is_enabled_key("test_impure");
    let run_hot = is_hot || toggles.activates_hot();
    if run_safe
        || run_live
        || run_verify
        || run_unsorted_read_dir
        || run_os_seam
        || run_test_impure
        || eff_meta.tcb
        || run_hot
    {
        let (hot, safe) = audit_tiered_file(
            ctx.name,
            rel,
            &parsed,
            TieredOptions {
                safe: run_safe,
                live: run_live,
                verify: run_verify,
                unsorted_read_dir: run_unsorted_read_dir,
                os_seam: run_os_seam,
                test_impure: run_test_impure,
                impure_test_collector: host.impure_test_collector(),
                tcb: eff_meta.requires_forbid_unsafe(safe_tier),
                native_forbid_unsafe: ctx.native_forbid_unsafe,
                allow_io: eff_meta.file_allows_io(crate_rel),
                allow_os: eff_meta.file_allows_os(crate_rel),
                test: is_test_src,
                root: file_path == ctx.root,
                hot: run_hot,
                bytes: src.len(),
                binary: is_bin,
            },
        );
        let dedup_large_enum = ctx.inherits_ws_lints && ws_lints.denies_clippy("large_enum_variant");
        let dedup_boxed = ctx.inherits_ws_lints
            && ws_lints.denies_clippy("vec_box")
            && ws_lints.denies_clippy("linkedlist");
        out.hot_findings.extend(hot.into_iter().filter(|f| {
            toggles.keep_hot_rule(&f.rule, is_hot)
                && !(dedup_large_enum && f.rule == "large_enum_variant")
                && !(dedup_boxed && f.rule == "boxed_collection")
        }));
        out.tiered_safe_keys.extend(safe.into_iter().filter(|k| {
            toggles.keep_tiered_key(k, safe_tier, eff_meta.tcb, eff_ws.live, eff_ws.verify)
                && !(ctx.inherits_ws_lints && key_covered_by_native_clippy(k, ws_lints))
        }));
    }
    if is_test_src {
        return Ok(out);
    }
    if eff_ws.live
        || eff_ws.promises
        || toggles.is_enabled_key("promises high_cardinality_label")
    {
        out.tiered_safe_keys.extend(
            promises::audit_metric_labels_file(rel, &parsed)
                .into_iter()
                .filter(|k| !toggles.is_disabled_key(k)),
        );
    }
    if (!is_bin || eff_meta.tcb) && eff_meta.file_requires_tcb(safe_tier, crate_rel) {
        let (inventory, keys) = tcb::audit_tcb_file(rel, &parsed);
        out.inventory = Some(inventory);
        out.tiered_safe_keys
            .extend(keys.into_iter().filter(|k| !toggles.is_disabled_key(k)));
    }
    if src.lines().count() > MONOLITH_LINE_LIMIT
        && !toggles.is_disabled_key(&format!("monolith {rel}"))
    {
        out.monolith_file = Some(rel.to_owned());
    }
    let skip_sans_io = is_bin || (safe_tier && eff_meta.file_allows_io(crate_rel));
    out.pub_count = count_pub_items(&parsed.items);

    let mut visitor = AstAuditVisitor {
        host,
        crate_name: ctx.name,
        rel_file: rel,
        rdeps: ctx.rdeps,
        skip_sans_io,
        workspace_dep_lib_names: &ctx.dep_lib_names,
        in_loop: false,
        cold: false,
        current_fn: None,
        isolated_fns: 0,
        unsafe_blocks: 0,
        panic_sites: 0,
        unsafe_sites: BTreeSet::new(),
        todo_locations: BTreeSet::new(),
        panic_locations: BTreeSet::new(),
        correctness_sites: BTreeSet::new(),
        perf_sites: BTreeSet::new(),
        velocity_hotspots: Vec::new(),
        io_hits: BTreeMap::new(),
    };
    for item in &parsed.items {
        if let Item::Mod(m) = item
            && is_test_attr(&m.attrs)
        {
            continue;
        }
        visitor.visit_item(item);
    }

    out.isolated_fns = visitor.isolated_fns;
    out.unsafe_blocks = visitor.unsafe_blocks;
    out.panic_sites = visitor.panic_sites;
    out.unsafe_sites = visitor.unsafe_sites;
    if !(ctx.inherits_ws_lints
        && ws_lints.denies_clippy("todo")
        && ws_lints.denies_clippy("unimplemented"))
    {
        out.todo_locations = visitor.todo_locations;
    }
    if !(ctx.inherits_ws_lints
        && ws_lints.denies_clippy("unwrap_used")
        && ws_lints.denies_clippy("expect_used")
        && ws_lints.denies_clippy("panic"))
    {
        out.panic_locations = visitor.panic_locations;
    }
    if !(ctx.inherits_ws_lints && ws_lints.denies_clippy("dbg_macro")) {
        out.correctness_sites = visitor.correctness_sites;
    }
    if ctx.inherits_ws_lints && ws_lints.denies_clippy("inline_always") {
        out.perf_sites = visitor
            .perf_sites
            .into_iter()
            .filter(|s| !s.ends_with("::large_inline_always"))
            .collect();
    } else {
        out.perf_sites = visitor.perf_sites;
    }
    out.velocity_hotspots = visitor.velocity_hotspots;
    for (pat, (count, start_line, end_line, suggestion)) in visitor.io_hits {
        out.sans_io_hotspots.push(SansIoHotspot {
            crate_name: ctx.name.to_string(),
            file: rel.to_owned(),
            start_line,
            end_line,
            pattern: pat.to_string(),
            count,
            suggestion: suggestion.to_string(),
        });
    }
    Ok(out)
}

pub fn run_analyze_with_host(
    workspace: &Path,
    host: &(dyn LintHost + Sync),
) -> Result<AnalyzeReport, String> {
    let bin_key = cache::bin_cache_key();
    let host_triple = host_target_triple().unwrap_or_default();
    let cached_meta = cache::try_load_meta_cache(workspace, &bin_key, &host_triple, host);
    let (state, cached_dep_info) = match cached_meta {
        Some((st, dep, c_tcb, c_all)) => (st, Some((dep, c_tcb, c_all))),
        None => (host.discover_workspace(workspace)?, None),
    };
    let ws_canon = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let manifest = fs::read_to_string(workspace.join("Cargo.toml"))
        .map_err(|e| format!("read workspace manifest: {e}"))?;
    let clippy_toml = fs::read_to_string(workspace.join("clippy.toml")).ok();
    let ws_tiers = parse_workspace_tiers(&manifest);
    let ws_lints = crate::os_seam::parse_native_lints(&manifest, clippy_toml.as_deref());
    let mut workspace_keys = BTreeSet::new();
    let mut fast_build_keys = BTreeSet::new();
    let mut member_lint_audits: Vec<(String, String, bool, bool)> = Vec::new();
    if ws_tiers.promises {
        let specs = promises::parse_workspace_promises(&manifest);
        let names = state.crates.keys().cloned().collect::<Vec<_>>();
        workspace_keys = promises::audit_workspace_promises(&specs, &names);
    }
    let check_proofs = ws_tiers.verify || ws_tiers.proven;
    if check_proofs {
        workspace_keys.extend(
            audit_formal_workspace(workspace).map_err(|e| format!("read formal artifacts: {e}"))?,
        );
    }

    let mut crate_ctxs: Vec<CrateCtx<'_>> = Vec::with_capacity(state.crates.len());
    // Flatten all files across crates and sort largest-first (LPT) so huge crates never stall one core.
    let mut work_items: Vec<(usize, u64, &Path, bool)> = Vec::new();
    for (crate_name, info) in &state.crates {
        let cidx = crate_ctxs.len();
        let member_toml = fs::read_to_string(info.manifest_dir.join("Cargo.toml"))
            .map_err(|e| format!("read {crate_name} manifest: {e}"))?;
        let meta = parse_crate_meta(&member_toml);
        let is_ws_root = fs::canonicalize(&info.manifest_dir)
            .map(|p| p == ws_canon)
            .unwrap_or(info.manifest_dir == workspace);
        let inherits_ws_lints =
            is_ws_root || crate::os_seam::crate_inherits_workspace_lints(&member_toml);
        let native_forbid_unsafe =
            crate::os_seam::crate_has_native_forbid_unsafe(&member_toml, &ws_lints, is_ws_root);
        let dep_lib_names: BTreeSet<String> = state
            .crates
            .values()
            .filter(|c| c.name != *crate_name)
            .map(|c| c.lib_name.clone())
            .collect();
        let root = info.src_root.as_path();
        if info.rs_files.binary_search(&info.src_root).is_err() {
            return Err(format!("missing crate root: {}", root.display()));
        }
        let root_rel = root
            .strip_prefix(&ws_canon)
            .or_else(|_| root.strip_prefix(workspace))
            .unwrap_or(root)
            .display()
            .to_string();
        let crate_excluded = ws_tiers.is_excluded(&root_rel);
        let (crate_ws, crate_meta) = ws_tiers.resolve_for_file(&root_rel, &meta);
        let toggles = EffectiveToggles::for_crate(&crate_ws, &crate_meta);
        if !crate_excluded && (crate_ws.safe || crate_meta.tcb) {
            let build_rs_path = info.manifest_dir.join("build.rs");
            let build_rs_rel = build_rs_path
                .strip_prefix(&ws_canon)
                .or_else(|_| build_rs_path.strip_prefix(workspace))
                .unwrap_or(&build_rs_path)
                .display()
                .to_string();
            let build_key = format!("build_script {crate_name}");
            if build_rs_path.is_file()
                && !ws_tiers.is_excluded(&build_rs_rel)
                && !toggles.is_disabled_key(&build_key)
            {
                workspace_keys.insert(build_key);
            }
            let mono_key = format!("monolith_crate {crate_name}");
            if info.rdeps.len() >= 2
                && !toggles.is_disabled_key(&mono_key)
                && info
                    .rs_files
                    .iter()
                    .filter(|file| {
                        let rel_file = file
                            .strip_prefix(&ws_canon)
                            .or_else(|_| file.strip_prefix(workspace))
                            .unwrap_or(file)
                            .display()
                            .to_string();
                        !ws_tiers.is_excluded(&rel_file)
                            && !is_test_source_path(
                                &file
                                    .strip_prefix(&info.manifest_dir)
                                    .unwrap_or(file)
                                    .to_string_lossy(),
                            )
                    })
                    .nth(40)
                    .is_some()
            {
                workspace_keys.insert(mono_key);
            }
        }
        if !crate_excluded {
            fast_build_keys.extend(fast_build::audit_fast_build_crate(
                &state,
                info,
                crate_name,
                crate_ws.fast,
                &toggles,
                host,
            ));
            workspace_keys.extend(meta.config_conflicts(crate_name));
            let os_seam_enabled = toggles
                .enable
                .iter()
                .any(|t| t == "os_seam" || t.starts_with("os_seam::"));
            if os_seam_enabled {
                let crate_has_allow_os = !crate_meta.allow_os.is_none()
                    || info.rs_files.iter().any(|p| {
                        let rf = p
                            .strip_prefix(&ws_canon)
                            .or_else(|_| p.strip_prefix(workspace))
                            .unwrap_or(p)
                            .display()
                            .to_string();
                        let (_, fm) = ws_tiers.resolve_for_file(&rf, &meta);
                        let cr = p
                            .strip_prefix(&info.manifest_dir)
                            .unwrap_or(p)
                            .to_string_lossy();
                        fm.file_allows_os(&cr)
                    });
                workspace_keys.extend(
                    crate::os_seam::audit_os_seam_manifest(
                        crate_name,
                        &member_toml,
                        crate_has_allow_os,
                    )
                    .into_iter()
                    .filter(|k| !toggles.is_disabled_key(k)),
                );
            }
            let has_override_grant = info.is_bin_only
                || !crate_meta.allow_io.is_none()
                || !crate_meta.allow_ffi.is_none()
                || !crate_meta.allow_os.is_none();
            member_lint_audits.push((
                crate_name.clone(),
                member_toml,
                is_ws_root,
                has_override_grant,
            ));
        }
        let crate_checks_proofs = !crate_excluded && (crate_ws.verify || crate_ws.proven);
        let integration = info.integration_test_files.iter().filter(|path| {
            if info.rs_files.binary_search(path).is_ok() {
                return false;
            }
            let test_rel = path
                .strip_prefix(&ws_canon)
                .or_else(|_| path.strip_prefix(workspace))
                .unwrap_or(path)
                .display()
                .to_string();
            if ws_tiers.is_excluded(&test_rel) {
                return false;
            }
            if crate_checks_proofs {
                return true;
            }
            let (t_ws, _) = ws_tiers.resolve_for_file(&test_rel, &meta);
            t_ws.verify || t_ws.proven
        });
        for (file_path, integration_test) in info
            .rs_files
            .iter()
            .map(|path| (path, false))
            .chain(integration.map(|path| (path, true)))
        {
            let bytes = fs::metadata(file_path).map(|m| m.len()).unwrap_or(0);
            work_items.push((cidx, bytes, file_path.as_path(), integration_test));
        }
        let is_core = !crate_excluded
            && (crate_meta.tcb || (!info.is_bin_only && crate_meta.is_tcb_crate(crate_ws.safe)));
        let ctx_hash = cache::crate_context_hash(
            crate_name.as_str(),
            info.rdeps.len(),
            is_core,
            info.is_bin_only,
            check_proofs,
            native_forbid_unsafe,
            inherits_ws_lints,
            &ws_tiers,
            &ws_lints,
            &meta,
            &dep_lib_names,
        );
        crate_ctxs.push(CrateCtx {
            is_core,
            excluded: crate_excluded,
            checks_proofs: crate_checks_proofs,
            manifest_dir: &info.manifest_dir,
            audit_deps: !crate_excluded
                && (crate_meta.allowed_deps.is_some()
                    || is_core
                    || (crate_ws.safe
                        && !info.is_bin_only
                        && !crate_meta.allow_ffi.is_all()
                        && !crate_meta.allow_io.is_all())),
            native_forbid_unsafe,
            inherits_ws_lints,
            name: crate_name.as_str(),
            rdeps: info.rdeps.len(),
            meta,
            dep_lib_names,
            root_rel,
            binary: info.is_bin_only,
            root,
            ctx_hash,
        });
    }
    work_items.sort_by_key(|a| std::cmp::Reverse(a.1));

    let max_workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let has_proven_test = AtomicBool::new(false);
    let next_idx = AtomicUsize::new(0);

    // Overlap `query_dependencies` (`cargo metadata`) with the work-stealing AST workers.
    // Crate contexts preserve the workspace BTreeMap's name order.
    let tcb_crates: Vec<_> = crate_ctxs
        .iter()
        .filter(|ctx| ctx.is_core)
        .map(|ctx| ctx.name.to_owned())
        .collect();
    let has_tcb = crate_ctxs.iter().any(|ctx| ctx.audit_deps);
    let all_targets_first = crate_ctxs.iter().any(|ctx| ctx.meta.allowed_deps.is_some());
    let reusable_dep = match cached_dep_info {
        Some((dep, c_tcb, c_all)) if c_tcb == has_tcb && c_all == all_targets_first => Some(dep),
        _ => None,
    };
    let meta_cache_miss = reusable_dep.is_none();
    let mut ast_cache = cache::load_ast_cache(workspace, &bin_key, host);
    // Avoid spawning 30 OS threads when most files are expected to hit the warm AST cache.
    let worker_cap = if ast_cache.files.len() >= work_items.len() && !work_items.is_empty() {
        4.min(max_workers)
    } else {
        max_workers
    };
    let workers = worker_cap.min(work_items.len().max(1));
    let (dep_audit, per_worker) = std::thread::scope(|s| {
        let dep_handle = match reusable_dep {
            Some(dep) => s.spawn(move || Ok(dep)),
            None => s.spawn(|| query_dependencies(workspace, &state, has_tcb, all_targets_first)),
        };
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let work_ref = &work_items;
            let ctxs_ref = &crate_ctxs;
            let next_ref = &next_idx;
            let ws_canon_ref = &ws_canon;
            let has_proven_test = &has_proven_test;
            let ws_tiers_ref = &ws_tiers;
            let ws_lints_ref = &ws_lints;
            let ast_cache_ref = &ast_cache;
            handles.push(s.spawn(move || {
                let mut isolated_fns = 0usize;
                let mut unsafe_blocks = 0usize;
                let mut panic_sites = 0usize;
                let mut unsafe_sites = BTreeSet::new();
                let mut todo_locations = BTreeSet::new();
                let mut panic_locations = BTreeSet::new();
                let mut monolith_files = BTreeSet::new();
                let mut correctness_sites = BTreeSet::new();
                let mut perf_sites = BTreeSet::new();
                let mut hot_findings = Vec::new();
                let mut tiered_safe_keys = BTreeSet::new();
                let mut inventories = BTreeMap::new();
                let mut velocity_hotspots = Vec::new();
                let mut sans_io_hotspots = Vec::new();
                let mut crate_pub_counts = vec![0usize; ctxs_ref.len()];
                let mut seen_rels = Vec::new();
                let mut cache_updates = Vec::new();

                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(&(cidx, _, file_path, integration_test)) = work_ref.get(idx) else {
                        break;
                    };
                    let ctx = &ctxs_ref[cidx];
                    let src = fs::read_to_string(file_path)
                        .map_err(|e| format!("read {}: {e}", file_path.display()))?;
                    let rel = file_path
                        .strip_prefix(ws_canon_ref)
                        .or_else(|_| file_path.strip_prefix(workspace))
                        .unwrap_or(file_path)
                        .display()
                        .to_string();
                    let crate_rel = file_path
                        .strip_prefix(ctx.manifest_dir)
                        .map_err(|e| format!("crate path {}: {e}", file_path.display()))?
                        .to_string_lossy();
                    let content_hash = cache::hash_bytes(src.as_bytes());
                    let context_hash = cache::file_context_hash(
                        &ctx.ctx_hash,
                        &crate_rel,
                        file_path == ctx.root,
                        integration_test,
                    );
                    let file_res = match ast_cache_ref.files.get(&rel) {
                        Some(entry)
                            if entry.content_hash == content_hash
                                && entry.context_hash == context_hash =>
                        {
                            entry.result.clone()
                        }
                        _ => {
                            let res = analyze_single_file(
                                host,
                                ctx,
                                file_path,
                                &rel,
                                &crate_rel,
                                &src,
                                integration_test,
                                ws_tiers_ref,
                                ws_lints_ref,
                            )?;
                            cache_updates.push((
                                rel.clone(),
                                cache::CachedFileEntry {
                                    content_hash,
                                    context_hash,
                                    result: res.clone(),
                                },
                            ));
                            res
                        }
                    };
                    seen_rels.push(rel.clone());

                    if file_res.has_proven_test {
                        has_proven_test.store(true, Ordering::Relaxed);
                    }
                    isolated_fns += file_res.isolated_fns;
                    unsafe_blocks += file_res.unsafe_blocks;
                    panic_sites += file_res.panic_sites;
                    unsafe_sites.extend(file_res.unsafe_sites);
                    todo_locations.extend(file_res.todo_locations);
                    panic_locations.extend(file_res.panic_locations);
                    if let Some(m) = file_res.monolith_file {
                        monolith_files.insert(m);
                    }
                    correctness_sites.extend(file_res.correctness_sites);
                    perf_sites.extend(file_res.perf_sites);
                    hot_findings.extend(file_res.hot_findings);
                    tiered_safe_keys.extend(file_res.tiered_safe_keys);
                    if let Some(inv) = file_res.inventory {
                        inventories.insert(rel, inv);
                    }
                    velocity_hotspots.extend(file_res.velocity_hotspots);
                    sans_io_hotspots.extend(file_res.sans_io_hotspots);
                    crate_pub_counts[cidx] += file_res.pub_count;
                }
                Ok::<_, String>((
                    isolated_fns,
                    unsafe_blocks,
                    panic_sites,
                    unsafe_sites,
                    todo_locations,
                    panic_locations,
                    monolith_files,
                    correctness_sites,
                    perf_sites,
                    hot_findings,
                    tiered_safe_keys,
                    inventories,
                    velocity_hotspots,
                    sans_io_hotspots,
                    crate_pub_counts,
                    seen_rels,
                    cache_updates,
                ))
            }));
        }
        // Join every worker before propagating errors so scope cannot rethrow a second panic.
        let dep = dep_handle.join().map_err(|_| "dependency worker panicked");
        let mut chunks = Vec::with_capacity(workers);
        for handle in handles {
            chunks.push(
                handle
                    .join()
                    .map_err(|_| "analysis worker panicked".to_owned())
                    .flatten(),
            );
        }
        Ok::<_, String>((dep??, chunks.into_iter().collect::<Result<Vec<_>, _>>()?))
    })?;
    if meta_cache_miss {
        cache::save_meta_cache(
            workspace,
            &bin_key,
            &host_triple,
            has_tcb,
            all_targets_first,
            &state,
            &dep_audit,
            host,
        );
    }

    let mut isolated_fns = 0usize;
    let mut unsafe_blocks = 0usize;
    let mut panic_sites = 0usize;
    let mut unsafe_sites = BTreeSet::new();
    let mut todo_locations = BTreeSet::new();
    let mut panic_locations = BTreeSet::new();
    let mut monolith_files = BTreeSet::new();
    let mut correctness_sites = BTreeSet::new();
    let mut perf_sites = BTreeSet::new();
    let mut hot_findings = Vec::new();
    let mut tiered_safe_keys = workspace_keys;
    let mut tcb_unsafe_inventory = BTreeMap::new();
    let any_proof_check = crate_ctxs.iter().any(|ctx| ctx.checks_proofs);
    if any_proof_check && !has_proven_test.load(Ordering::Relaxed) {
        // Preserve the legacy single-crate safety audit key.
        let scope = match crate_ctxs.as_slice() {
            [ctx] if ctx.audit_deps => ctx.name,
            _ => "workspace",
        };
        if crate_ctxs.iter().any(|ctx| !ctx.excluded) {
            tiered_safe_keys.insert(format!("proven {scope}::missing_property_or_model_test"));
        }
        for ctx in crate_ctxs
            .iter()
            .filter(|ctx| ctx.meta.tcb && ctx.checks_proofs)
        {
            let (c_ws, c_meta) = ws_tiers.resolve_for_file(&ctx.root_rel, &ctx.meta);
            let toggles = EffectiveToggles::for_crate(&c_ws, &c_meta);
            let key = format!("proven {}::missing_property_or_model_test", ctx.name);
            if !toggles.is_disabled_key(&key) {
                tiered_safe_keys.insert(key);
            }
        }
    }
    for ctx in crate_ctxs.iter().filter(|ctx| ctx.audit_deps) {
        let deps = dep_audit
            .transitive_deps
            .get(ctx.name)
            .ok_or_else(|| format!("cargo metadata missing TCB crate {}", ctx.name))?;
        let (c_ws, c_meta) = ws_tiers.resolve_for_file(&ctx.root_rel, &ctx.meta);
        let toggles = EffectiveToggles::for_crate(&c_ws, &c_meta);
        tiered_safe_keys.extend(
            tcb::audit_tcb_deps_with_native(
                ctx.name,
                deps,
                ctx.meta.allowed_deps.as_deref(),
                &ctx.meta.allow_native,
            )
            .into_iter()
            .filter(|k| !toggles.is_disabled_key(k)),
        );
    }
    // Apply workspace-level `disable` only to workspace/dependency keys; per-file keys
    // and `fast_build_keys` already applied resolved path + crate EffectiveToggles.
    if !ws_tiers.disable.is_empty() {
        tiered_safe_keys.retain(|k| !ws_tiers.disable.iter().any(|t| rule_matches_key(t, k)));
    }
    let mut velocity_hotspots = Vec::new();
    let mut sans_io_hotspots = Vec::new();
    let mut total_pub_counts = vec![0usize; crate_ctxs.len()];
    let mut active_rels = BTreeSet::new();
    let mut ast_dirty = false;
    for (
        iso,
        uns,
        pan,
        u_sites,
        todo_locs,
        p_locs,
        m_files,
        c_sites,
        pf_sites,
        h_finds,
        t_safe,
        inventories,
        vel,
        sio,
        pub_counts,
        seen_rels,
        cache_updates,
    ) in per_worker
    {
        isolated_fns += iso;
        unsafe_blocks += uns;
        panic_sites += pan;
        unsafe_sites.extend(u_sites);
        todo_locations.extend(todo_locs);
        panic_locations.extend(p_locs);
        monolith_files.extend(m_files);
        correctness_sites.extend(c_sites);
        perf_sites.extend(pf_sites);
        hot_findings.extend(h_finds);
        tiered_safe_keys.extend(t_safe);
        tcb_unsafe_inventory.extend(inventories);
        velocity_hotspots.extend(vel);
        sans_io_hotspots.extend(sio);
        for (dst, src) in total_pub_counts.iter_mut().zip(pub_counts) {
            *dst += src;
        }
        active_rels.extend(seen_rels);
        if !cache_updates.is_empty() {
            ast_dirty = true;
            for (k, v) in cache_updates {
                ast_cache.files.insert(k, v);
            }
        }
    }
    if ast_cache.files.len() != active_rels.len() {
        ast_cache.files.retain(|k, _| active_rels.contains(k));
        ast_dirty = true;
    }
    if ast_dirty {
        cache::save_ast_cache(workspace, &ast_cache, host);
    }
    for (ctx, pub_items) in crate_ctxs.iter().zip(total_pub_counts) {
        if let Some(fanout) =
            check_pub_fanout_hotspot(ctx.name, &ctx.root_rel, pub_items, ctx.rdeps)
        {
            velocity_hotspots.push(fanout);
        }
    }
    hot_findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule.cmp(&b.rule))
    });

    velocity_hotspots.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.start_line.cmp(&b.start_line))
    });
    sans_io_hotspots.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.pattern.cmp(&b.pattern))
    });

    if ws_tiers.enable.iter().any(|t| t == "dup_dep") {
        let mut all_dups = dep_audit.duplicates.clone();
        if let Ok(lock_raw) = fs::read_to_string(workspace.join("Cargo.lock")) {
            let member_names: BTreeSet<String> = state.crates.keys().cloned().collect();
            let (_, _, lock_dups) = parse_cargo_lock_dep_names(&lock_raw, &member_names);
            all_dups.extend(lock_dups);
        }
        for dup in &all_dups {
            let key = ["dup_dep ", dup.as_str()].concat();
            if !ws_tiers.disable.iter().any(|t| rule_matches_key(t, &key)) {
                tiered_safe_keys.insert(key);
            }
        }
    }
    let mut raw_build_gaps = audit_build_config(workspace);
    if ws_tiers.enable.iter().any(|t| t == "native_lints") {
        raw_build_gaps.extend(crate::os_seam::audit_native_lint_config(
            &ws_tiers,
            &ws_lints,
            &member_lint_audits,
        ));
    }
    let build_config_gaps: Vec<BuildConfigGap> = raw_build_gaps
        .into_iter()
        .filter(|g| {
            let key = format!("build_config {}::{}", g.build_system, g.check);
            !ws_tiers.disable.iter().any(|t| rule_matches_key(t, &key))
        })
        .collect();
    // `fast_build_keys` already evaluated per-crate EffectiveToggles (including path/crate
    // `enable` overriding workspace `disable`).
    tiered_safe_keys.extend(fast_build_keys);

    Ok(AnalyzeReport {
        workspace_crates: state.crates.len(),
        isolated_fns,
        dep_count: dep_audit.dep_count,
        proc_macro_deps: dep_audit.proc_macro_deps,
        unsafe_blocks,
        panic_sites,
        velocity_hotspots,
        sans_io_hotspots,
        build_config_gaps,
        hot_findings,
        dep_names: dep_audit.dep_names,
        proc_macro_names: dep_audit.proc_macro_names,
        unsafe_sites,
        todo_locations,
        panic_locations,
        monolith_files,
        correctness_sites,
        perf_sites,
        tiered_safe_keys,
        tcb_crates,
        tcb_unsafe_inventory,
    })
}

pub use crate::ratchet::*;

pub fn run_ratchet_with_host(
    workspace: &Path,
    update: bool,
    check_only: bool,
    host: &(dyn LintHost + Sync),
) -> Result<RatchetResult, String> {
    run_ratchet_with_unlock_and_host(workspace, update, check_only, false, &BTreeSet::new(), host)
}

pub fn ratchet_read_only(check_only: bool) -> bool {
    check_only
        || std::env::var_os("CI").is_some()
        || std::env::var_os("CARNAGE_RATCHET_READONLY").is_some()
}

pub fn run_ratchet_with_unlock_and_host(
    workspace: &Path,
    update: bool,
    check_only: bool,
    unlock: bool,
    categories: &BTreeSet<String>,
    host: &(dyn LintHost + Sync),
) -> Result<RatchetResult, String> {
    let read_only = ratchet_read_only(check_only);
    if update && read_only {
        return Err("cannot update ratchet in read-only mode".into());
    }
    if !categories.is_empty() && (update || !read_only) {
        return Err("cannot combine --categories with baseline writes; pass --check".into());
    }
    let path = workspace.join(".carnage/ratchet.txt");
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => Some(raw),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("read ratchet: {e}")),
    };
    if read_only && raw.is_none() {
        let legacy_path = workspace.join(".carnage/ratchet.json");
        if legacy_path.exists() {
            return Err(format!(
                "ratchet baseline missing in read-only mode: {} (found legacy {}; run `carnage ratchet --init` to migrate)",
                path.display(),
                legacy_path.display()
            ));
        }
        return Err(format!(
            "ratchet baseline missing in read-only mode: {}",
            path.display()
        ));
    }
    let current = crate::ratchet::filter_ratchet_keys(
        &run_analyze_with_host(workspace, host)?.ratchet_keys(),
        categories,
    );
    let mut locks = raw.as_deref().map(parse_ratchet_locks).unwrap_or_default();
    if !categories.is_empty() {
        locks.retain(|cat| categories.contains(cat));
    }
    let result = if update || raw.is_none() {
        let mut result = evaluate_ratchet_with_locks(&current, &locks, &current);
        if !result.ok {
            if !unlock {
                return Err(format!(
                    "{} (use --unlock to update)",
                    result.regressions.join(", ")
                ));
            }
            locks.retain(|cat| !result.category_counts.contains_key(cat));
            result = evaluate_ratchet_with_locks(&current, &locks, &current);
        }
        result
    } else {
        let allowed = crate::ratchet::filter_ratchet_keys(
            &parse_ratchet_txt(raw.as_deref().unwrap_or_default()),
            categories,
        );
        evaluate_ratchet_with_locks(&allowed, &locks, &current)
    };
    if !read_only && (update || raw.is_none() || result.tightened) {
        fs::create_dir_all(workspace.join(".carnage"))
            .map_err(|e| format!("create .carnage: {e}"))?;
        fs::write(&path, format_ratchet_txt_with_locks(&current, &locks))
            .map_err(|e| format!("write ratchet: {e}"))?;
    }
    Ok(result)
}
