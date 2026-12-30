//! Pure sans-IO tiered ratchet rules (`hot = true`, `core = true`, `escape`, `test_sleep`,
//! `unbounded_channel`) and `< 2 KB` agent dispatch card formatting.

mod checks;
mod config;
pub use config::{
    CapabilityScope, CrateMeta, PathOverride, WorkspaceTiers, glob_match, parse_crate_meta,
    parse_workspace_tiers,
};
use checks::{
    block_contains_spawn, block_exits, bounded_capacity, expr_initializes_btree_collection,
    expr_initializes_hash_collection, expr_is_read_dir, expr_is_untrusted_capacity,
    first_macro_expr, guard_initializer, has_large_enum_variant, is_btree_collection_type,
    is_hash_collection_type, is_order_independent_consumer, is_small_int_type, is_wire_ident,
    is_wire_int_type, pat_single_bound_ident, read_dir_loop_collects_order_independently,
    sorted_locals_in_block, upper_bounded_ident,
};

use std::collections::BTreeSet;
use std::fmt::Write as _;

use floor_rules::{
    UseAliases, collect_use_metadata, expand_arch_path, expr_is_mpsc_channel_call,
    expr_uses_mpsc_rx, is_vendor_simd_arch, is_vendor_simd_symbol,
    struct_has_adjacent_unpadded_sync_fields, type_is_mpsc_receiver,
    type_is_mutex_around_mpsc_receiver,
};

use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{
    Attribute, Block, Expr, ExprCall, ExprForLoop, ExprIndex, ExprLoop, ExprMacro, ExprMethodCall,
    ExprPath, ExprWhile, File, ItemFn, ItemImpl, ItemMod, ItemStruct, Type, TypePath,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotFinding {
    pub crate_name: String,
    pub file: String,
    pub line: usize,
    pub item: String,
    pub rule: String,
    pub layer: u8,
    pub suggestion: String,
    pub verify_cmd: String,
}

impl HotFinding {
    pub fn ratchet_key(&self) -> String {
        let file = self.file.replace('\\', "/");
        format!("hot {file}::{}::{}", self.item, self.rule)
    }
}

fn is_test_attr(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        if attr
            .path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "test")
        {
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

fn type_is_boxed_collection(ty: &Type) -> Option<(&'static str, &'static str)> {
    let compact: String = ty
        .to_token_stream()
        .to_string()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if compact.contains("Vec<Vec<") {
        Some(("jagged_vec", "Vec<Vec<T>>"))
    } else if compact.contains("Vec<Box<") {
        Some(("boxed_collection", "Vec<Box<T>>"))
    } else if compact.contains("Vec<Arc<") {
        Some(("boxed_collection", "Vec<Arc<T>>"))
    } else if compact.contains("LinkedList<") {
        Some(("boxed_collection", "LinkedList<T>"))
    } else {
        None
    }
}

fn path_tail(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

#[derive(Default, Clone, Copy)]
pub struct TieredOptions {
    pub hot: bool,
    pub safe: bool,
    pub live: bool,
    pub verify: bool,
    pub unsorted_read_dir: bool,
    pub os_seam: bool,
    pub test_impure: bool,
    pub impure_test_collector: Option<crate::host::ImpureTestCollector>,
    pub tcb: bool,
    pub native_forbid_unsafe: bool,
    pub test: bool,
    pub root: bool,
    pub binary: bool,
    pub allow_io: bool,
    pub allow_os: bool,
    pub bytes: usize,
}

fn buffer_kind(expr: &Expr) -> Option<&'static str> {
    let Expr::Call(call) = expr else { return None };
    let Expr::Path(func) = call.func.as_ref() else {
        return None;
    };
    let mut parts = func.path.segments.iter().rev();
    let constructor = &parts.next()?.ident;
    if constructor != "new" && constructor != "with_capacity" {
        return None;
    }
    match parts.next()?.ident.to_string().as_str() {
        "BufWriter" => Some("write"),
        "BufReader" => Some("read"),
        _ => None,
    }
}

struct TieredVisitor<'a> {
    options: TieredOptions,
    in_test_scope: bool,
    keys: BTreeSet<String>,
    buffers: Vec<(String, Option<&'static str>)>,
    crate_name: &'a str,
    rel_file: &'a str,
    current_fn: Option<String>,
    in_async: bool,
    loop_depth: usize,
    spawn_loop_depth: usize,
    cold: bool,
    returning: bool,
    guards: Vec<Option<(syn::Ident, bool)>>,
    tainted_caps: Vec<String>,
    bounded_vars: Vec<String>,
    small_int_vars: Vec<String>,
    hash_vars: Vec<String>,
    btree_vars: Vec<String>,
    read_dir_vars: Vec<String>,
    file_hash_fields: BTreeSet<String>,
    sorted_locals: Vec<String>,
    order_independent: bool,
    aliases: UseAliases,
    mpsc_rx_vars: Vec<String>,
    command_vars: Vec<String>,
    findings: Vec<HotFinding>,
    seen: BTreeSet<(String, String)>,
}

impl<'a> TieredVisitor<'a> {
    fn push(&mut self, line: usize, item: &str, rule: &str, layer: u8, suggestion: &str) {
        let key = (item.to_string(), rule.to_string());
        if !self.seen.insert(key) {
            return;
        }
        self.findings.push(HotFinding {
            crate_name: self.crate_name.to_string(),
            file: self.rel_file.to_string(),
            line,
            item: item.to_string(),
            rule: rule.to_string(),
            layer,
            suggestion: suggestion.to_string(),
            verify_cmd: format!("cargo test -p {}", self.crate_name),
        });
    }

    fn fn_label(&self) -> String {
        self.current_fn
            .clone()
            .unwrap_or_else(|| "<module>".to_string())
    }

    fn hot(&self) -> bool {
        self.options.hot && !self.in_test_scope
    }

    fn safe(&self) -> bool {
        self.options.safe && !self.in_test_scope
    }

    fn live(&self) -> bool {
        self.options.live && !self.in_test_scope
    }

    fn verify(&self) -> bool {
        self.options.verify && !self.in_test_scope
    }

    fn check_unsorted_read_dir(&self) -> bool {
        self.options.unsorted_read_dir && !self.in_test_scope
    }

    fn pure_core(&self) -> bool {
        self.safe() && !self.options.allow_io && !self.options.binary
    }

    fn report(&mut self, pack: &str, rule: &str) {
        self.keys.insert(format!(
            "{pack} {}::{}::{rule}",
            self.rel_file,
            self.fn_label()
        ));
    }

    fn check_call(&mut self, path: &str, call: &ExprCall) {
        if self.live() && self.in_async && floor_rules::is_blocking_in_async_call(path) {
            self.report("live", "blocking_in_async");
        }
        match path {
            "std::thread::sleep" | "thread::sleep" | "tokio::time::sleep"
                if self.live() && self.loop_depth > 0 =>
            {
                self.report("live", "prod_sleep_in_loop");
            }
            "serde_json::to_string" | "serde_json::to_vec" | "File::open" | "File::create" => {
                self.work(call.span().start().line)
            }
            _ if path.starts_with("std::fs::")
                || path.starts_with("fs::")
                || path.starts_with("tokio::fs::")
                || path.ends_with("::connect") =>
            {
                self.work(call.span().start().line)
            }
            "drop" | "std::mem::drop" | "core::mem::drop" => {
                if let Some(Expr::Path(arg)) = call.args.first()
                    && let Some(id) = arg.path.get_ident()
                    && let Some(guard) = self
                        .guards
                        .iter_mut()
                        .rev()
                        .find(|guard| guard.as_ref().is_some_and(|(g, _)| g == id))
                {
                    *guard = None;
                }
            }
            _ => {
                if self.live()
                    && (path == "Mutex::new" || path.ends_with("::Mutex::new"))
                    && let Some(arg) = call.args.first()
                    && expr_uses_mpsc_rx(arg, &self.mpsc_rx_vars)
                {
                    self.report("live", "mutex_around_mpsc_receiver");
                }
                if self.live()
                    && let Some(ty) = path.strip_suffix("::with_capacity")
                    && matches!(
                        ty.rsplit("::").next(),
                        Some("Vec" | "String" | "HashMap" | "HashSet")
                    )
                    && let Some(arg) = call.args.first()
                    && expr_is_untrusted_capacity(
                        arg,
                        &self.tainted_caps,
                        &self.bounded_vars,
                        &self.small_int_vars,
                    )
                {
                    self.report("live", "untrusted_capacity");
                }
            }
        }
    }

    fn verify_call(&mut self, path: &str) {
        if matches!(path, "rand::thread_rng" | "rand::random") || path.starts_with("fastrand::") {
            self.report("verify", "nondet_rng");
            return;
        }
        let mut parts = path.rsplit("::");
        if let (Some("now"), Some("SystemTime" | "Instant")) = (parts.next(), parts.next()) {
            self.report("verify", "nondet_clock");
        }
    }

    fn work(&mut self, line: usize) {
        if self.cold || !self.guards.iter().any(Option::is_some) {
            return;
        }
        if self.live() {
            self.report("live", "work_under_lock");
        }
        if self.hot() {
            self.push(line, &self.fn_label(), "work_under_lock", 5,
                "Compute or format outside the lock guard; hold lock only for the final state update");
        }
    }

    fn function(&mut self, attrs: &[Attribute], sig: &syn::Signature, block: &Block) {
        let prev_test = self.in_test_scope;
        let prev_fn = self.current_fn.replace(sig.ident.to_string());
        let outer_async = std::mem::replace(&mut self.in_async, sig.asyncness.is_some());
        self.in_test_scope |= is_test_attr(attrs);
        self.check_allow_attrs(attrs);
        if self.pure_core() {
            let lines = block
                .span()
                .end()
                .line
                .saturating_sub(block.span().start().line)
                + 1;
            if lines > 120 {
                self.report("core", "long_fn");
            }
        }
        let outer_guards = std::mem::take(&mut self.guards);
        let outer_tainted = std::mem::take(&mut self.tainted_caps);
        let outer_bounded = std::mem::take(&mut self.bounded_vars);
        let outer_small = std::mem::take(&mut self.small_int_vars);
        let outer_hash = std::mem::take(&mut self.hash_vars);
        let outer_btree = std::mem::take(&mut self.btree_vars);
        let outer_read_dir = std::mem::take(&mut self.read_dir_vars);
        let outer_sorted = std::mem::take(&mut self.sorted_locals);
        let outer_mpsc_rx = std::mem::take(&mut self.mpsc_rx_vars);
        let outer_commands = std::mem::take(&mut self.command_vars);
        let outer_oi = std::mem::take(&mut self.order_independent);
        let cold = std::mem::take(&mut self.cold);
        let returning = std::mem::take(&mut self.returning);
        let depth = std::mem::take(&mut self.loop_depth);
        let spawn_depth = std::mem::take(&mut self.spawn_loop_depth);
        let outer = std::mem::take(&mut self.buffers);
        syn::visit::visit_signature(self, sig);
        for arg in &sig.inputs {
            if let syn::FnArg::Typed(arg) = arg {
                if self.hot() {
                    self.binding(&arg.pat, Some(&arg.ty), None);
                }
                if self.live()
                    && type_is_mutex_around_mpsc_receiver(&arg.ty, &self.aliases)
                {
                    self.report("live", "mutex_around_mpsc_receiver");
                }
                if let syn::Pat::Ident(name) = arg.pat.as_ref() {
                    let id = name.ident.to_string();
                    if type_is_mpsc_receiver(&arg.ty, &self.aliases) {
                        self.mpsc_rx_vars.push(id.clone());
                    }
                    if floor_rules::type_is_process_command(&arg.ty) {
                        self.command_vars.push(id.clone());
                    }
                    if is_small_int_type(&arg.ty) {
                        self.small_int_vars.push(id.clone());
                    } else if is_wire_int_type(&arg.ty) || is_wire_ident(&id) {
                        self.tainted_caps.push(id.clone());
                    }
                    if is_hash_collection_type(&arg.ty) {
                        self.hash_vars.push(id.clone());
                    }
                    if is_btree_collection_type(&arg.ty) {
                        self.btree_vars.push(id);
                    }
                }
            }
        }
        self.visit_block(block);
        self.buffers = outer;
        self.loop_depth = depth;
        self.spawn_loop_depth = spawn_depth;
        self.guards = outer_guards;
        self.tainted_caps = outer_tainted;
        self.bounded_vars = outer_bounded;
        self.small_int_vars = outer_small;
        self.hash_vars = outer_hash;
        self.btree_vars = outer_btree;
        self.read_dir_vars = outer_read_dir;
        self.sorted_locals = outer_sorted;
        self.mpsc_rx_vars = outer_mpsc_rx;
        self.command_vars = outer_commands;
        self.order_independent = outer_oi;
        self.cold = cold;
        self.returning = returning;
        self.current_fn = prev_fn;
        self.in_async = outer_async;
        self.in_test_scope = prev_test;
    }

    fn binding(&mut self, pat: &syn::Pat, ty: Option<&Type>, init: Option<&Expr>) {
        let (pat, ty) = match pat {
            syn::Pat::Type(p) => (p.pat.as_ref(), Some(p.ty.as_ref())),
            _ => (pat, ty),
        };
        let syn::Pat::Ident(name) = pat else { return };
        let kind = init.and_then(buffer_kind).or_else(|| {
            let mut ty = ty?;
            while let Type::Reference(r) = ty {
                ty = &r.elem;
            }
            let Type::Path(t) = ty else { return None };
            match t.path.segments.last()?.ident.to_string().as_str() {
                "BufWriter" => Some("write"),
                "BufReader" => Some("read"),
                _ => None,
            }
        });
        self.buffers.push((name.ident.to_string(), kind));
    }

    fn buffered(&self, receiver: &Expr, kind: &str) -> bool {
        if let Expr::Path(p) = receiver
            && let Some(id) = p.path.get_ident()
        {
            return self
                .buffers
                .iter()
                .rev()
                .find(|(name, _)| id == name)
                .is_some_and(|(_, k)| *k == Some(kind));
        }
        buffer_kind(receiver) == Some(kind)
    }

    fn strict(&mut self, pattern: &str) {
        if self.options.allow_io {
            return;
        }
        self.keys.insert(format!(
            "sans_io_strict {}::{}::{pattern}",
            self.rel_file,
            self.fn_label()
        ));
    }

    fn loc(&self) -> String {
        match &self.current_fn {
            Some(f) => format!("{}::{f}", self.rel_file),
            None => self.rel_file.to_string(),
        }
    }

    fn check_allow_attrs(&mut self, attrs: &[Attribute]) {
        if !self.safe() {
            return;
        }
        for attr in attrs {
            if crate::os_seam::attr_escapes_policy_lint(attr) {
                self.keys.insert(format!("escape {}::allow", self.loc()));
            }
        }
    }
}

impl<'ast> Visit<'ast> for TieredVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        let prev_test = self.in_test_scope;
        if is_test_attr(&node.attrs) {
            self.in_test_scope = true;
        } else {
            self.check_allow_attrs(&node.attrs);
        }
        syn::visit::visit_item_mod(self, node);
        self.in_test_scope = prev_test;
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.function(&node.attrs, &node.sig, &node.block);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        let prev_test = self.in_test_scope;
        self.in_test_scope |= is_test_attr(&node.attrs);
        self.check_allow_attrs(&node.attrs);
        syn::visit::visit_item_impl(self, node);
        self.in_test_scope = prev_test;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.function(&node.attrs, &node.sig, &node.block);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if let Some(block) = &node.default {
            self.function(&node.attrs, &node.sig, block);
        } else {
            syn::visit::visit_trait_item_fn(self, node);
        }
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        if !is_test_attr(&node.attrs) {
            self.check_allow_attrs(&node.attrs);
            if self.hot() && has_large_enum_variant(node) {
                let name = node.ident.to_string();
                self.push(
                    node.span().start().line,
                    &name,
                    "large_enum_variant",
                    2,
                    "Box the large rare enum variant (`Variant(Box<Large>)`) so hot variants stay compact in cache",
                );
            }
            syn::visit::visit_item_enum(self, node);
        }
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if is_test_attr(&node.attrs) {
            return;
        }
        self.check_allow_attrs(&node.attrs);
        if self.live() {
            for f in &node.fields {
                if type_is_mutex_around_mpsc_receiver(&f.ty, &self.aliases) {
                    self.keys.insert(format!(
                        "live {}::{}::mutex_around_mpsc_receiver",
                        self.rel_file, node.ident
                    ));
                }
            }
        }
        if !self.hot() {
            return syn::visit::visit_item_struct(self, node);
        }
        let name = node.ident.to_string();
        if struct_has_adjacent_unpadded_sync_fields(node) {
            self.push(
                node.span().start().line,
                &name,
                "unpadded_shared_atomic",
                5,
                "Pad each shared Atomic/Mutex field (e.g. `CachePadded<T>` or a per-field `#[repr(align(128))]` wrapper) to prevent Apple Silicon false sharing",
            );
        }
        for f in &node.fields {
            if let Some((rule, kind)) = type_is_boxed_collection(&f.ty) {
                self.push(
                    f.span().start().line,
                    &name,
                    rule,
                    2,
                    &format!("Replace `{kind}` with flat contiguous `Vec<T>` (+ offsets) or SoA columns to avoid pointer chasing"),
                );
            }
        }
        syn::visit::visit_item_struct(self, node);
    }

    fn visit_type_path(&mut self, node: &'ast TypePath) {
        if !self.hot() || self.current_fn.is_none() {
            return syn::visit::visit_type_path(self, node);
        }
        let ty = Type::Path(node.clone());
        if let Some((rule, kind)) = type_is_boxed_collection(&ty) {
            let item = self.fn_label();
            self.push(
                node.span().start().line,
                &item,
                rule,
                2,
                &format!("Replace `{kind}` with flat contiguous `Vec<T>` (+ offsets) or SoA columns"),
            );
        }
        syn::visit::visit_type_path(self, node);
    }

    fn visit_block(&mut self, node: &'ast Block) {
        let guard_mark = self.guards.len();
        let mark = self.buffers.len();
        let tainted_mark = self.tainted_caps.len();
        let bounded_mark = self.bounded_vars.len();
        let small_mark = self.small_int_vars.len();
        let hash_mark = self.hash_vars.len();
        let btree_mark = self.btree_vars.len();
        let rd_mark = self.read_dir_vars.len();
        let sorted_mark = self.sorted_locals.len();
        let mpsc_rx_mark = self.mpsc_rx_vars.len();
        if self.verify() || self.check_unsorted_read_dir() {
            self.sorted_locals.extend(sorted_locals_in_block(node));
        }
        syn::visit::visit_block(self, node);
        self.buffers.truncate(mark);
        self.guards.truncate(guard_mark);
        self.tainted_caps.truncate(tainted_mark);
        self.bounded_vars.truncate(bounded_mark);
        self.small_int_vars.truncate(small_mark);
        self.hash_vars.truncate(hash_mark);
        self.btree_vars.truncate(btree_mark);
        self.read_dir_vars.truncate(rd_mark);
        self.sorted_locals.truncate(sorted_mark);
        self.mpsc_rx_vars.truncate(mpsc_rx_mark);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.visit_expr(&node.cond);
        let bounded_mark = self.bounded_vars.len();
        let rd_mark = self.read_dir_vars.len();
        if let Some(var) = upper_bounded_ident(&node.cond, false) {
            self.bounded_vars.push(var);
        }
        if self.check_unsorted_read_dir()
            && let Expr::Let(expr_let) = node.cond.as_ref()
            && expr_is_read_dir(&expr_let.expr, &self.read_dir_vars)
            && let Some(bound) = pat_single_bound_ident(&expr_let.pat)
        {
            self.read_dir_vars.push(bound);
        }
        self.visit_block(&node.then_branch);
        self.bounded_vars.truncate(bounded_mark);
        self.read_dir_vars.truncate(rd_mark);
        if let Some((_, else_branch)) = &node.else_branch {
            self.visit_expr(else_branch);
        }
        if block_exits(&node.then_branch)
            && let Some(var) = upper_bounded_ident(&node.cond, true)
        {
            self.bounded_vars.push(var);
        }
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let outer = std::mem::replace(&mut self.order_independent, false);
        syn::visit::visit_expr_closure(self, node);
        self.order_independent = outer;
    }

    fn visit_expr_async(&mut self, node: &'ast syn::ExprAsync) {
        let outer_async = std::mem::replace(&mut self.in_async, true);
        syn::visit::visit_expr_async(self, node);
        self.in_async = outer_async;
    }

    fn visit_expr_await(&mut self, node: &'ast syn::ExprAwait) {
        syn::visit::visit_expr_await(self, node);
        if !self.cold
            && self
                .guards
                .iter()
                .any(|g| g.as_ref().is_some_and(|(_, is_async)| !is_async))
        {
            if self.live() {
                self.report("live", "await_under_lock");
            }
            if self.hot() {
                self.push(
                    node.span().start().line,
                    &self.fn_label(),
                    "work_under_lock",
                    5,
                    "Drop synchronous Mutex/RwLock guards before `.await` to prevent executor starvation and deadlocks",
                );
            }
        }
    }

    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        self.work(node.span().start().line);
        if self.verify()
            && !self.order_independent
            && expr_initializes_hash_collection(
                &node.expr,
                &self.hash_vars,
                &self.file_hash_fields,
            )
        {
            self.report("verify", "nondet_hash_iter");
        }
        if self.check_unsorted_read_dir()
            && !self.order_independent
            && expr_is_read_dir(&node.expr, &self.read_dir_vars)
            && !read_dir_loop_collects_order_independently(
                &node.body,
                &self.sorted_locals,
                &self.btree_vars,
            )
        {
            self.report("verify", "unsorted_read_dir");
        }
        let spawns = self.hot() && block_contains_spawn(&node.body);
        self.loop_depth += 1;
        if spawns {
            self.spawn_loop_depth += 1;
        }
        syn::visit::visit_expr_for_loop(self, node);
        if spawns {
            self.spawn_loop_depth -= 1;
        }
        self.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        self.work(node.span().start().line);
        let spawns = self.hot() && block_contains_spawn(&node.body);
        self.loop_depth += 1;
        if spawns {
            self.spawn_loop_depth += 1;
        }
        syn::visit::visit_expr_while(self, node);
        if spawns {
            self.spawn_loop_depth -= 1;
        }
        self.loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast ExprLoop) {
        self.work(node.span().start().line);
        let spawns = self.hot() && block_contains_spawn(&node.body);
        self.loop_depth += 1;
        if spawns {
            self.spawn_loop_depth += 1;
        }
        syn::visit::visit_expr_loop(self, node);
        if spawns {
            self.spawn_loop_depth -= 1;
        }
        self.loop_depth -= 1;
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if self.hot() && self.loop_depth > 0 {
            let m = node.method.to_string();
            if !node.args.is_empty()
                && matches!(m.as_str(), "write" | "write_all" | "read")
                && !self.buffered(&node.receiver, if m == "read" { "read" } else { "write" })
            {
                self.push(
                    node.span().start().line,
                    &self.fn_label(),
                    "hw::unbuffered_io_in_loop",
                    5,
                    "Wrap the stream in BufReader or BufWriter before the loop",
                );
            }
            if !self.cold && !self.returning && (m == "to_string" || m == "to_owned") {
                let item = self.fn_label();
                self.push(
                    node.span().start().line,
                    &item,
                    "alloc_in_loop",
                    1,
                    "Hoist a reusable buffer (`String::clear()`) outside the loop instead of allocating per iteration",
                );
            }
            if floor_rules::is_push_from_le_bytes(node) {
                let item = self.fn_label();
                self.push(
                    node.span().start().line,
                    &item,
                    "push_from_le_bytes",
                    4,
                    "Pre-size the output slice and decode 32-element `as_chunks::<64>()` blocks or cast via `bytemuck` (Claim 29)",
                );
            }
            if floor_rules::is_chars_unwrap(node) {
                let item = self.fn_label();
                self.push(
                    node.span().start().line,
                    &item,
                    "chars_unwrap_in_loop",
                    1,
                    "Scan byte spans with `as_bytes()`/`as_chunks::<64>()` instead of `.chars().next().unwrap()` (Claims 07, 25)",
                );
            }
        }
        if self.live()
            && self.loop_depth > 0
            && node.args.is_empty()
            && matches!(
                node.method.to_string().as_str(),
                "spawn" | "output" | "status"
            )
            && floor_rules::expr_is_process_command(&node.receiver, &self.command_vars)
        {
            self.report("live", "spawn_in_loop");
        }
        if self.safe()
            && (node.method == "unwrap" || node.method == "expect")
            && let Expr::MethodCall(lock) = node.receiver.as_ref()
            && lock.args.is_empty()
            && matches!(lock.method.to_string().as_str(), "lock" | "read" | "write")
        {
            self.keys.insert(format!("lock_unwrap {}", self.loc()));
        }
        if !self.guards.is_empty()
            && (node.method == "block_on"
                || node.method == "connect"
                || node.method == "read_exact"
                || node.method == "write_all"
                || node.method == "read_to_end"
                || node.method == "read_to_string"
                || (!node.args.is_empty() && (node.method == "write" || node.method == "read")))
        {
            self.work(node.span().start().line);
        }
        if self.verify()
            && !self.order_independent
            && matches!(
                node.method.to_string().as_str(),
                "iter" | "iter_mut" | "keys" | "values" | "values_mut" | "into_iter" | "drain"
            )
            && expr_initializes_hash_collection(
                &node.receiver,
                &self.hash_vars,
                &self.file_hash_fields,
            )
        {
            self.report("verify", "nondet_hash_iter");
        }
        if is_order_independent_consumer(node) {
            let outer = std::mem::replace(&mut self.order_independent, true);
            self.visit_expr(&node.receiver);
            self.order_independent = outer;
            for arg in &node.args {
                self.visit_expr(arg);
            }
            return;
        }
        if node.method == "map_err" || node.method == "with_context" || node.method == "ok_or_else"
        {
            // The receiver executes even on success.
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

    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        let outer = std::mem::replace(&mut self.returning, true);
        syn::visit::visit_expr_return(self, node);
        self.returning = outer;
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        let Expr::Path(ExprPath { path, .. }) = node.func.as_ref() else {
            return syn::visit::visit_expr_call(self, node);
        };
        let in_hot_loop = self.hot() && self.loop_depth > 0;
        if !self.options.safe
            && !in_hot_loop
            && self.guards.is_empty()
            && !self.live()
            && !self.verify()
        {
            return syn::visit::visit_expr_call(self, node);
        }
        let tail = path_tail(path);
        if in_hot_loop {
            let item = self.fn_label();
            if tail.ends_with("Instant::now") || tail.ends_with("SystemTime::now") {
                self.push(
                    node.span().start().line,
                    &item,
                    "clock_in_loop",
                    1,
                    "Stride clock reads (`(i & 63) == 0`) instead of calling `Instant::now()` on every iteration",
                );
            } else if !self.cold
                && !self.returning
                && self.spawn_loop_depth == 0
                && (tail == "Arc::clone"
                    || tail.ends_with("::Arc::clone")
                    || tail == "Rc::clone"
                    || tail.ends_with("::Rc::clone"))
            {
                self.push(
                    node.span().start().line,
                    &item,
                    "arc_clone_in_loop",
                    5,
                    "Hoist `Arc::clone` outside the hot loop or borrow `&T` across coarse work chunks",
                );
            } else if !self.cold
                && !self.returning
                && matches!(
                    tail.as_str(),
                    "Vec::new" | "String::new" | "Box::new" | "Arc::new"
                )
            {
                self.push(
                    node.span().start().line,
                    &item,
                    "alloc_in_loop",
                    1,
                    "Hoist buffer allocation outside the loop and reuse with `.clear()`",
                );
            }
        }
        if self.options.safe
            && self.in_test_scope
            && (tail.ends_with("thread::sleep") || tail.ends_with("time::sleep"))
        {
            self.keys.insert(format!("test_sleep {}", self.loc()));
        }
        if (self.safe() || self.live())
            && node.args.is_empty()
            && (tail == "mpsc::channel"
                || tail.ends_with("::mpsc::channel")
                || tail == "unbounded_channel"
                || tail.ends_with("::unbounded_channel")
                || tail == "crossbeam::channel::unbounded"
                || tail
                    .rsplit_once("::")
                    .is_some_and(|(parent, fn_name)| {
                        matches!(fn_name, "channel" | "unbounded_channel")
                            && self
                                .aliases
                                .mpsc_modules
                                .contains(parent.rsplit("::").next().unwrap_or(parent))
                    }))
        {
            self.keys
                .insert(format!("unbounded_channel {}", self.loc()));
        }
        if self.live() || !self.guards.is_empty() {
            self.check_call(&tail, node);
        }
        if self.verify() {
            self.verify_call(&tail);
        }
        let outer = self.cold;
        self.cold |= tail == "Err" || tail.ends_with("::Err");
        let outer_async = self.in_async;
        if floor_rules::is_blocking_offload_call(&tail) {
            self.in_async = false;
        }
        syn::visit::visit_expr_call(self, node);
        self.in_async = outer_async;
        self.cold = outer;
    }

    fn visit_stmt(&mut self, stmt: &'ast syn::Stmt) {
        if self.safe() {
            let discarded = match stmt {
                syn::Stmt::Expr(expr, Some(_)) => Some(expr),
                syn::Stmt::Local(local) if matches!(local.pat, syn::Pat::Wild(_)) => {
                    local.init.as_ref().map(|init| init.expr.as_ref())
                }
                _ => None,
            };
            if let Some(Expr::Call(call)) = discarded
                && let Expr::Path(p) = call.func.as_ref()
                && matches!(
                    path_tail(&p.path).as_str(),
                    "tokio::spawn" | "thread::spawn" | "std::thread::spawn"
                )
            {
                self.keys.insert(format!("detached_spawn {}", self.loc()));
            }
        }
        syn::visit::visit_stmt(self, stmt);
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        if is_test_attr(&local.attrs) {
            return;
        }
        self.check_allow_attrs(&local.attrs);
        let (pat, ann_ty) = match &local.pat {
            syn::Pat::Type(pat) => (pat.pat.as_ref(), Some(pat.ty.as_ref())),
            pat => (pat, None),
        };
        let local_name = match pat {
            syn::Pat::Ident(name) => Some(name.ident.to_string()),
            _ => None,
        };
        let is_sorted_local = local_name
            .as_deref()
            .is_some_and(|n| self.sorted_locals.iter().any(|s| s == n));
        let outer_oi = self.order_independent;
        if is_sorted_local {
            self.order_independent = true;
        }
        syn::visit::visit_local(self, local);
        self.order_independent = outer_oi;
        if self.live() {
            if ann_ty.is_some_and(|ty| type_is_mutex_around_mpsc_receiver(ty, &self.aliases)) {
                self.report("live", "mutex_around_mpsc_receiver");
            }
            if let Some(init) = &local.init
                && let syn::Pat::Tuple(tup) = pat
                && tup.elems.len() == 2
                && expr_is_mpsc_channel_call(&init.expr, &self.aliases)
            {
                let rx_pat = match &tup.elems[1] {
                    syn::Pat::Type(pt) => pt.pat.as_ref(),
                    other => other,
                };
                if let syn::Pat::Ident(rx_ident) = rx_pat {
                    self.mpsc_rx_vars.push(rx_ident.ident.to_string());
                }
            }
            if let Some(id) = &local_name {
                if ann_ty.is_some_and(|ty| type_is_mpsc_receiver(ty, &self.aliases)) {
                    self.mpsc_rx_vars.push(id.clone());
                } else if self.mpsc_rx_vars.iter().any(|v| v == id) {
                    // Shadowed by a non-receiver binding (e.g. `let rx = Arc::new(Mutex::new(rx));`).
                    self.mpsc_rx_vars.retain(|v| v != id);
                }
                let is_cmd = ann_ty.is_some_and(floor_rules::type_is_process_command)
                    || local.init.as_ref().is_some_and(|init| {
                        floor_rules::expr_is_process_command(&init.expr, &self.command_vars)
                    });
                if is_cmd {
                    self.command_vars.push(id.clone());
                } else if self.command_vars.iter().any(|v| v == id) {
                    self.command_vars.retain(|v| v != id);
                }
            }
        }
        if let Some(id) = pat_single_bound_ident(pat)
            && let Some(init) = &local.init
            && expr_is_read_dir(&init.expr, &self.read_dir_vars)
        {
            self.read_dir_vars.push(id);
        }
        if let Some(id) = local_name {
            if ann_ty.is_some_and(is_btree_collection_type)
                || local
                    .init
                    .as_ref()
                    .is_some_and(|init| expr_initializes_btree_collection(&init.expr))
            {
                self.btree_vars.push(id.clone());
            }
            if ann_ty.is_some_and(is_small_int_type) {
                self.small_int_vars.push(id.clone());
            } else if ann_ty.is_some_and(is_wire_int_type) {
                self.tainted_caps.push(id.clone());
            }
            if ann_ty.is_some_and(is_hash_collection_type)
                || local.init.as_ref().is_some_and(|init| {
                    expr_initializes_hash_collection(
                        &init.expr,
                        &self.hash_vars,
                        &self.file_hash_fields,
                    )
                })
            {
                self.hash_vars.push(id.clone());
            }
            if let Some(init) = &local.init {
                if bounded_capacity(&init.expr, &self.bounded_vars, &self.small_int_vars) {
                    self.bounded_vars.push(id.clone());
                } else if expr_is_untrusted_capacity(
                    &init.expr,
                    &self.tainted_caps,
                    &self.bounded_vars,
                    &self.small_int_vars,
                ) {
                    self.tainted_caps.push(id.clone());
                }
            }
        }
        if (self.live() || self.hot())
            && let Some(init) = &local.init
            && let Some(is_async) = guard_initializer(&init.expr)
            && let syn::Pat::Ident(name) = pat
        {
            self.guards.push(Some((name.ident.clone(), is_async)));
        }
        if self.hot() {
            self.binding(
                &local.pat,
                None,
                local.init.as_ref().map(|init| init.expr.as_ref()),
            );
        }
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if is_test_attr(&node.attrs) {
            return;
        }
        let mut prefix = Vec::with_capacity(4);
        let mut simd_hit = false;
        let is_hot = self.hot();
        collect_use_metadata(
            &node.tree,
            &mut prefix,
            &mut self.aliases,
            is_hot,
            &mut simd_hit,
        );
        if is_hot && simd_hit {
            let item = self.fn_label();
            self.push(
                node.span().start().line,
                &item,
                "vendor_simd",
                3,
                "Prefer portable `core::simd` or `.as_chunks::<64>()` over ISA-specific `core::arch` intrinsics so code scales across CPUs and GPU warps",
            );
        }
        syn::visit::visit_item_use(self, node);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if self.hot() && path.segments.len() >= 2 {
            let segs: Vec<String> = path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            let expanded = expand_arch_path(&segs, &self.aliases.arch);
            if expanded.len() >= 3
                && expanded[0] == "arch"
                && is_vendor_simd_arch(&expanded[1])
                && is_vendor_simd_symbol(&expanded[2])
            {
                let item = self.fn_label();
                self.push(
                    path.span().start().line,
                    &item,
                    "vendor_simd",
                    3,
                    "Prefer portable `core::simd` or `.as_chunks::<64>()` over ISA-specific `core::arch` intrinsics so code scales across CPUs and GPU warps",
                );
            }
        }
        if self.safe() {
            let first = path.segments.first().map(|s| &s.ident);
            if first.is_some_and(|id| id == "tokio" || id == "rand" || id == "std") {
                for pattern in [
                    "tokio::fs",
                    "tokio::net",
                    "tokio::process",
                    "tokio::time",
                    "std::time::Instant",
                    "rand::thread_rng",
                    "rand::random",
                ] {
                    if path.segments.len() >= pattern.split("::").count()
                        && pattern
                            .split("::")
                            .zip(&path.segments)
                            .all(|(name, seg)| seg.ident == name)
                    {
                        self.strict(pattern);
                    }
                }
            }
        }
        syn::visit::visit_path(self, path);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if is_test_attr(&node.attrs) {
            return;
        }
        if self.safe() && matches!(node.mutability, syn::StaticMutability::Mut(_)) {
            self.strict("static mut");
        }
        if self.safe()
            && let Type::Path(ty) = node.ty.as_ref()
            && let Some(seg) = ty.path.segments.last()
            && (seg.ident == "OnceLock" || seg.ident == "LazyLock")
        {
            self.strict(&seg.ident.to_string());
        }
        syn::visit::visit_item_static(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if !is_test_attr(&node.attrs) {
            syn::visit::visit_item_macro(self, node);
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if self.live()
            && mac
                .path
                .segments
                .last()
                .is_some_and(|s| matches!(s.ident.to_string().as_str(), "assert" | "ensure"))
            && let Some(expr) = first_macro_expr(&mac.tokens)
            && let Some(var) = upper_bounded_ident(&expr, false)
        {
            self.bounded_vars.push(var);
        }
        if (self.hot() || self.live())
            && mac
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "format")
        {
            self.work(mac.span().start().line);
        }
        if self.safe()
            && let Some(seg) = mac.path.segments.last()
        {
            match seg.ident.to_string().as_str() {
                "thread_local" => self.strict("thread_local!"),
                "println" | "eprintln" if !self.options.binary => {
                    self.strict(&format!("{}!", seg.ident))
                }
                _ => {}
            }
        }
        syn::visit::visit_macro(self, mac);
    }

    fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
        if self.hot()
            && self.loop_depth > 0
            && !self.cold
            && !self.returning
            && node
                .mac
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "format")
        {
            let item = self.fn_label();
            self.push(
                node.span().start().line,
                &item,
                "alloc_in_loop",
                1,
                "Replace `format!` in loop with a hoisted `String` + `buf.clear()` + `write!(&mut buf, ...)`",
            );
        }
        syn::visit::visit_expr_macro(self, node);
    }

    fn visit_type_array(&mut self, node: &'ast syn::TypeArray) {
        if self.hot() && floor_rules::is_unaligned_atomic_array(node) {
            let item = self.fn_label();
            self.push(
                node.span().start().line,
                &item,
                "unaligned_atomic_array",
                5,
                "Wrap array elements in `#[repr(align(128))]` (Apple Silicon L2) to eliminate false sharing across threads (Claim 03)",
            );
        }
        syn::visit::visit_type_array(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if self.hot()
            && self.loop_depth >= 2
            && !self.cold
            && !self.returning
            && floor_rules::is_runtime_div_or_rem(node)
        {
            let item = self.fn_label();
            self.push(
                node.span().start().line,
                &item,
                "div_in_nested_loop",
                4,
                "Hoist loop-invariant divisions (`/ w`) or precompute fixed-point reciprocals outside the inner loop (Claim 28)",
            );
        }
        syn::visit::visit_expr_binary(self, node);
    }

    fn visit_expr_index(&mut self, node: &'ast ExprIndex) {
        if self.hot() && self.loop_depth > 0 {
            let item = self.fn_label();
            self.push(
                node.span().start().line,
                &item,
                "index_in_hot_loop",
                3,
                "Use `.as_chunks::<64>()` or iterators inside hot loops to eliminate bounds checks and unlock SIMD",
            );
        }
        syn::visit::visit_expr_index(self, node);
    }
}

/// Checks whether a crate root contains `#![forbid(unsafe_code)]`.
pub fn has_forbid_unsafe_code(parsed: &File) -> bool {
    parsed.attrs.iter().any(|attr| {
        let compact: String = attr
            .meta
            .to_token_stream()
            .to_string()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        compact == "forbid(unsafe_code)" || compact == "cfg_attr(not(test),forbid(unsafe_code))"
    })
}

pub fn audit_tiered_file(
    crate_name: &str,
    rel_file: &str,
    parsed: &File,
    mut options: TieredOptions,
) -> (Vec<HotFinding>, BTreeSet<String>) {
    options.safe |= options.tcb;
    options.test |= is_test_attr(&parsed.attrs);
    options.verify &= !options.allow_io && !options.binary;
    if !options.safe
        && (options.test
            || !(options.hot
                || options.live
                || options.verify
                || options.unsorted_read_dir
                || options.os_seam
                || options.test_impure))
    {
        return Default::default();
    }
    let mut file_hash_fields = BTreeSet::new();
    if options.verify {
        for item in &parsed.items {
            if let syn::Item::Struct(s) = item {
                for f in &s.fields {
                    if let Some(id) = &f.ident
                        && is_hash_collection_type(&f.ty)
                    {
                        file_hash_fields.insert(id.to_string());
                    }
                }
            }
        }
    }
    let mut aliases = UseAliases::default();
    for item in &parsed.items {
        if let syn::Item::Use(u) = item
            && !is_test_attr(&u.attrs)
        {
            let mut prefix = Vec::with_capacity(4);
            let mut ignored_hit = false;
            collect_use_metadata(&u.tree, &mut prefix, &mut aliases, false, &mut ignored_hit);
        }
    }
    let mut visitor = TieredVisitor {
        crate_name,
        rel_file,
        options,
        in_test_scope: options.test,
        current_fn: None,
        in_async: false,
        loop_depth: 0,
        spawn_loop_depth: 0,
        cold: false,
        returning: false,
        guards: Vec::new(),
        tainted_caps: Vec::new(),
        bounded_vars: Vec::new(),
        small_int_vars: Vec::new(),
        hash_vars: Vec::new(),
        btree_vars: Vec::new(),
        read_dir_vars: Vec::new(),
        file_hash_fields,
        sorted_locals: Vec::new(),
        order_independent: false,
        aliases,
        mpsc_rx_vars: Vec::new(),
        command_vars: Vec::new(),
        buffers: Vec::new(),
        findings: Vec::new(),
        seen: BTreeSet::new(),
        keys: BTreeSet::new(),
    };
    if visitor.safe() {
        visitor.check_allow_attrs(&parsed.attrs);
        if options.tcb
            && options.root
            && !options.native_forbid_unsafe
            && !has_forbid_unsafe_code(parsed)
        {
            visitor
                .keys
                .insert(format!("tcb {rel_file}::missing_forbid_unsafe"));
        }
        for limit in [128, 64] {
            if options.bytes > limit * 1024 {
                visitor
                    .keys
                    .insert(format!("file_budget {rel_file}::{limit}KiB"));
                break;
            }
        }
    }
    visitor.visit_file(parsed);
    if options.os_seam && !options.allow_os && !options.test {
        visitor
            .keys
            .extend(crate::os_seam::audit_os_seam_file(rel_file, parsed));
    }
    if options.test_impure
        && !options.test
        && !options.binary
        && let Some(collect) = options.impure_test_collector
    {
        collect(rel_file, parsed, &mut visitor.keys);
    }
    (visitor.findings, visitor.keys)
}

pub fn audit_hot_file(crate_name: &str, rel_file: &str, parsed: &File) -> Vec<HotFinding> {
    audit_tiered_file(
        crate_name,
        rel_file,
        parsed,
        TieredOptions {
            hot: true,
            ..Default::default()
        },
    )
    .0
}

pub fn audit_tiered_safe_file(
    rel_file: &str,
    test: bool,
    tcb: bool,
    root: bool,
    parsed: &File,
) -> BTreeSet<String> {
    audit_tiered_file(
        "",
        rel_file,
        parsed,
        TieredOptions {
            safe: true,
            test,
            tcb,
            root,
            binary: rel_file.ends_with("main.rs") || rel_file.contains("/bin/"),
            ..Default::default()
        },
    )
    .1
}

/// Formats a compact `< 2 KB` pointer-only swarm dispatch card (`carnage analyze --card`).
pub fn format_dispatch_card(
    workspace_crates: usize,
    hot_findings: &[HotFinding],
    top_velocity: &[(String, usize, String, usize, String)],
    tiered_safe: &BTreeSet<String>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "CARNAGE_CARD|crates:{workspace_crates}|hot:{}|vel:{}|safe:{}",
        hot_findings.len(),
        top_velocity.len(),
        tiered_safe.len()
    );
    for h in hot_findings.iter().take(8) {
        let _ = writeln!(
            out,
            "HOT|L{}|{}|{}:{}|{}|cmd:{}",
            h.layer, h.rule, h.file, h.line, h.item, h.verify_cmd
        );
    }
    for (file, line, fn_name, score, cmd) in top_velocity.iter().take(6) {
        let _ = writeln!(
            out,
            "VEL|L3|score:{score}|{file}:{line}|{fn_name}|cmd:{cmd}"
        );
    }
    for k in tiered_safe.iter().take(6) {
        let _ = writeln!(out, "SAFE|L0|{k}");
    }
    if out.len() > 1950 {
        out.truncate(1950);
        out.push_str("\n...[truncated <2KB]\n");
    }
    out
}

pub mod floor_rules;
pub use floor_rules::{EffectiveToggles, rule_matches_hot, rule_matches_key};
#[cfg(test)]
mod tests;
