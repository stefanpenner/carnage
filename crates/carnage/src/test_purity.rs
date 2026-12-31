//! Single pure sans-IO classifier for unit-test purity.
//!
//! Shared by both `HotRunner` (fail-closed runtime gate) and `rules_tiered`
//! (opt-in `test_impure` ratchet guidance) so both agree on the exact boundary
//! between pure in-process tests and host/harness-bound slow-path tests.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt::Write as _;

use quote::ToTokens;
use syn::visit::Visit;
use syn::{Attribute, Block, File, Item, ItemFn, ItemMod, ReturnType, UseTree};

mod graph;
pub use graph::CratePurityGraph;

/// Reason a `#[test]` function or `#[cfg(test)]` module cannot run safely
/// in-process inside `HotRunner` and must execute via `cargo test`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestImpurity {
    /// Out-of-line module (`mod helpers;`) inside a `#[cfg(test)]` module.
    OutOfLineSubmod,
    /// Process-global state (`static`, `OnceLock`, `LazyLock`, `thread_local!`,
    /// `env::*`, `current_dir`, `CARGO_MANIFEST_DIR`, `CARGO_BIN_EXE_*`).
    GlobalState,
    /// OS I/O, subprocesses, sockets, threads, sleep, or process termination.
    ProcessOrIo,
    /// Test attributes, signatures, or `module_path!` requiring `libtest`.
    UnsupportedHarness,
    /// Custom/unresolved macro invocation that may hide effects or callees.
    Unresolved,
}

impl TestImpurity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OutOfLineSubmod => "out_of_line_submod",
            Self::GlobalState => "global_state",
            Self::ProcessOrIo => "process_or_io",
            Self::UnsupportedHarness => "unsupported_harness",
            Self::Unresolved => "unresolved_macro",
        }
    }

    pub fn parse_reason(s: &str) -> Option<Self> {
        match s {
            "out_of_line_submod" => Some(Self::OutOfLineSubmod),
            "global_state" => Some(Self::GlobalState),
            "process_or_io" => Some(Self::ProcessOrIo),
            "unsupported_harness" => Some(Self::UnsupportedHarness),
            "unresolved_macro" => Some(Self::Unresolved),
            _ => None,
        }
    }

    pub const fn fix_hint(self) -> &'static str {
        match self {
            Self::OutOfLineSubmod => {
                "inline the test module or move shared fixtures to an integration test under tests/"
            }
            Self::GlobalState => {
                "pass state explicitly instead of static, OnceLock, or env globals"
            }
            Self::ProcessOrIo => {
                "inject Fs, Clock, or Net traits for pure logic and move OS I/O checks to tests/"
            }
            Self::UnsupportedHarness => {
                "assert values directly in a plain sync #[test] or move #[should_panic]/async/Result tests to tests/"
            }
            Self::Unresolved => {
                "replace custom test macros with plain #[test] and assert! macros"
            }
        }
    }
}

/// Return the remediation hint for a `test_impure <file>::<qual>::<reason>` ratchet key.
pub fn remediation_hint_for_key(key: &str) -> Option<&'static str> {
    let rest = key.strip_prefix("test_impure ")?;
    let (_, reason) = rest.rsplit_once("::")?;
    TestImpurity::parse_reason(reason).map(TestImpurity::fix_hint)
}

pub fn is_cfg_test_attr(attr: &Attribute) -> bool {
    attr.path().is_ident("cfg")
        && matches!(&attr.meta, syn::Meta::List(list) if list.tokens.to_string().trim() == "test")
}

pub fn is_plain_cfg_test_mod(item_mod: &ItemMod) -> bool {
    item_mod.attrs.iter().any(is_cfg_test_attr)
        && item_mod.attrs.iter().all(|a| {
            is_cfg_test_attr(a)
                || a.path().is_ident("allow")
                || a.path().is_ident("warn")
                || a.path().is_ident("doc")
        })
}

fn is_safe_builtin_macro(name: &str) -> bool {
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
            | "dbg"
            | "println"
            | "eprintln"
            | "print"
            | "eprint"
            | "pin"
            | "line"
            | "file"
            | "column"
            | "offset_of"
    )
}

fn unraw(ident: &proc_macro2::Ident) -> String {
    let s = ident.to_string();
    s.strip_prefix("r#").unwrap_or(&s).to_string()
}

fn is_global_state_ident(name: &str) -> bool {
    matches!(
        name,
        "OnceLock"
            | "LazyLock"
            | "Once"
            | "set_var"
            | "remove_var"
            | "current_dir"
            | "set_current_dir"
            | "set_hook"
            | "take_hook"
    )
}

fn is_process_or_io_ident(name: &str) -> bool {
    matches!(
        name,
        "TcpStream" | "TcpListener" | "UdpSocket" | "UnixStream" | "UnixListener"
    )
}

fn is_process_abort_or_exit_path(segs: &[String]) -> bool {
    matches!(
        segs.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
        [.., "process", "exit" | "abort"]
    )
}

fn is_global_state_path(segs: &[String]) -> bool {
    if segs.iter().any(|s| is_global_state_ident(s)) {
        return true;
    }
    matches!(
        segs.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
        [.., "env", "var" | "var_os" | "vars" | "vars_os" | "args" | "args_os" | "temp_dir"]
    )
}

fn is_process_or_io_path(segs: &[String]) -> bool {
    if segs.iter().any(|s| is_process_or_io_ident(s)) {
        return true;
    }
    matches!(
        segs.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
        [.., "fs", _]
            | [.., "File", "open" | "create" | "create_new" | "options"]
            | [.., "Command", _]
            | [.., "process", "exit" | "abort" | "Command"]
            | [.., "thread", "spawn" | "sleep" | "Builder"]
            | [.., "time", "sleep"]
    )
}

fn use_tree_impurity(tree: &UseTree, prefix: &mut Vec<String>, root_only: bool) -> Option<TestImpurity> {
    match tree {
        UseTree::Path(p) => {
            prefix.push(unraw(&p.ident));
            let res = use_tree_impurity(&p.tree, prefix, root_only);
            prefix.pop();
            res
        }
        UseTree::Name(n) => {
            let ident = unraw(&n.ident);
            if ident == "self" {
                return classify_use_path(prefix, root_only);
            }
            prefix.push(ident);
            let res = classify_use_path(prefix, root_only);
            prefix.pop();
            res
        }
        UseTree::Rename(r) => {
            let ident = unraw(&r.ident);
            if ident == "self" {
                return classify_use_path(prefix, root_only);
            }
            prefix.push(ident);
            let res = classify_use_path(prefix, root_only);
            prefix.pop();
            res
        }
        UseTree::Glob(_) => {
            let tail = prefix.last().map(String::as_str);
            match tail {
                Some("process") => Some(TestImpurity::ProcessOrIo),
                Some("env") => Some(TestImpurity::GlobalState),
                Some("fs" | "net") if !root_only => Some(TestImpurity::ProcessOrIo),
                _ => None,
            }
        }
        UseTree::Group(g) => {
            for item in &g.items {
                if let Some(imp) = use_tree_impurity(item, prefix, root_only) {
                    return Some(imp);
                }
            }
            None
        }
    }
}

fn classify_use_path(segs: &[String], root_only: bool) -> Option<TestImpurity> {
    if is_process_abort_or_exit_path(segs) || segs.last().map(String::as_str) == Some("process") {
        return Some(TestImpurity::ProcessOrIo);
    }
    if is_global_state_path(segs) || segs.last().map(String::as_str) == Some("env") {
        return Some(TestImpurity::GlobalState);
    }
    if !root_only
        && (is_process_or_io_path(segs)
            || matches!(segs.last().map(String::as_str), Some("fs" | "net" | "Command")))
    {
        return Some(TestImpurity::ProcessOrIo);
    }
    None
}

fn scan_macro_tokens(
    stream: proc_macro2::TokenStream,
    root_only: bool,
    termination_only: bool,
) -> Option<TestImpurity> {
    scan_macro_tokens_with_local_macros(stream, root_only, termination_only, None)
}

fn scan_macro_tokens_with_local_macros(
    stream: proc_macro2::TokenStream,
    root_only: bool,
    termination_only: bool,
    allowed_local_macros: Option<&BTreeSet<String>>,
) -> Option<TestImpurity> {
    let tts: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    for (i, tt) in tts.iter().enumerate() {
        match tt {
            proc_macro2::TokenTree::Ident(id) => {
                let s = unraw(id);
                if matches!(s.as_str(), "abort" | "exit") {
                    return Some(TestImpurity::ProcessOrIo);
                }
                if termination_only {
                    continue;
                }
                if s == "static" || is_global_state_ident(&s) {
                    return Some(TestImpurity::GlobalState);
                }
                let next_is_colon = matches!(
                    tts.get(i + 1),
                    Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == ':'
                );
                let prev_is_colon = i > 0
                    && matches!(
                        tts.get(i - 1),
                        Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == ':'
                    );
                let next_is_as = matches!(
                    tts.get(i + 1),
                    Some(proc_macro2::TokenTree::Ident(next_id)) if next_id == "as"
                );
                let next_is_group = matches!(tts.get(i + 1), Some(proc_macro2::TokenTree::Group(_)));
                if !root_only
                    && (is_process_or_io_ident(&s)
                        || matches!(s.as_str(), "File" | "spawn" | "sleep")
                        || (s == "fs" && (next_is_colon || prev_is_colon || next_is_as || next_is_group))
                        || (s == "Command" && !next_is_group))
                {
                    return Some(TestImpurity::ProcessOrIo);
                }
                if s == "env"
                    && matches!(tts.get(i + 1), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == ':')
                {
                    return Some(TestImpurity::GlobalState);
                }
                if matches!(tts.get(i + 1), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '!')
                {
                    if !root_only && s == "module_path" {
                        return Some(TestImpurity::UnsupportedHarness);
                    }
                    if s == "thread_local" {
                        return Some(TestImpurity::GlobalState);
                    }
                    let is_allowed_local = !prev_is_colon
                        && allowed_local_macros.is_some_and(|set| set.contains(&s));
                    if (s == "env"
                        || s == "option_env"
                        || (!is_safe_builtin_macro(&s) && !is_allowed_local))
                        && let Some(proc_macro2::TokenTree::Group(g)) = tts.get(i + 2)
                    {
                        let body = g.stream().to_string();
                        if body.contains("CARGO_MANIFEST_DIR") || body.contains("CARGO_BIN_EXE_") {
                            return Some(TestImpurity::GlobalState);
                        }
                    }
                    if !root_only && !is_safe_builtin_macro(&s) && !is_allowed_local {
                        return Some(TestImpurity::Unresolved);
                    }
                }
            }
            proc_macro2::TokenTree::Group(g) => {
                if let Some(imp) = scan_macro_tokens_with_local_macros(
                    g.stream(),
                    root_only,
                    termination_only,
                    allowed_local_macros,
                ) {
                    return Some(imp);
                }
            }
            _ => {}
        }
    }
    None
}

struct ImpurityVisitor<'a> {
    found: Option<TestImpurity>,
    check_custom_macros: bool,
    allowed_local_macros: Option<&'a BTreeSet<String>>,
    /// When true (crate root items outside `#[cfg(test)]`), only flag process-global state
    /// (`static`/`OnceLock`/`env`/`CARGO_MANIFEST_DIR`) and process termination (`exit`/`abort`)
    /// so an unused file-I/O helper in `lib.rs` does not mask global state or taint unrelated pure tests.
    root_scope_only: bool,
    /// When true (scanning sibling `#[cfg(test)]` modules), only flag process termination
    /// (`process::exit`/`process::abort`) so `static` or `env!` in one test never masks abort
    /// or taints unrelated pure tests in the same module.
    termination_only: bool,
}

impl ImpurityVisitor<'_> {
    fn set(&mut self, imp: TestImpurity) {
        if self.termination_only && imp != TestImpurity::ProcessOrIo {
            return;
        }
        if self.found.is_none() {
            self.found = Some(imp);
        }
    }
}

impl<'ast> Visit<'ast> for ImpurityVisitor<'_> {
    fn visit_attribute(&mut self, _attr: &'ast Attribute) {
        // Ignore doc comments and attributes; inspect executable code only.
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        self.set(TestImpurity::GlobalState);
        if self.found.is_none() {
            syn::visit::visit_item_static(self, node);
        }
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if self.found.is_some() {
            return;
        }
        let mut prefix = Vec::with_capacity(4);
        if let Some(imp) = use_tree_impurity(&node.tree, &mut prefix, self.root_scope_only) {
            self.set(imp);
        }
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if node.content.is_none() {
            if !self.root_scope_only {
                self.set(TestImpurity::OutOfLineSubmod);
            }
            return;
        }
        syn::visit::visit_item_mod(self, node);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if self.found.is_some() {
            return;
        }
        let segs: Vec<String> = path.segments.iter().map(|s| unraw(&s.ident)).collect();
        if is_process_abort_or_exit_path(&segs) {
            self.set(TestImpurity::ProcessOrIo);
            return;
        }
        if is_global_state_path(&segs) {
            self.set(TestImpurity::GlobalState);
            return;
        }
        if !self.root_scope_only && is_process_or_io_path(&segs) {
            self.set(TestImpurity::ProcessOrIo);
            return;
        }
        syn::visit::visit_path(self, path);
    }

    fn visit_type_path(&mut self, node: &'ast syn::TypePath) {
        if self.found.is_some() {
            return;
        }
        if !self.root_scope_only
            && node
                .path
                .segments
                .last()
                .is_some_and(|s| unraw(&s.ident) == "Command")
        {
            self.set(TestImpurity::ProcessOrIo);
            return;
        }
        syn::visit::visit_type_path(self, node);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if self.found.is_some() {
            return;
        }
        if let Some(last) = mac.path.segments.last() {
            let name = unraw(&last.ident);
            if name == "module_path" && !self.root_scope_only {
                self.set(TestImpurity::UnsupportedHarness);
                return;
            }
            if !self.termination_only && name == "thread_local" {
                self.set(TestImpurity::GlobalState);
                return;
            }
            let is_allowed_local = mac.path.segments.len() == 1
                && self.allowed_local_macros.is_some_and(|set| set.contains(&name));
            if !self.termination_only
                && (name == "env"
                    || name == "option_env"
                    || (!is_safe_builtin_macro(&name) && !is_allowed_local))
            {
                let toks = mac.tokens.to_token_stream().to_string();
                if toks.contains("CARGO_MANIFEST_DIR") || toks.contains("CARGO_BIN_EXE_") {
                    self.set(TestImpurity::GlobalState);
                    return;
                }
            }
            if self.check_custom_macros && !is_safe_builtin_macro(&name) && !is_allowed_local {
                self.set(TestImpurity::Unresolved);
                return;
            }
        }
        if let Some(imp) = scan_macro_tokens_with_local_macros(
            mac.tokens.clone(),
            self.root_scope_only,
            self.termination_only,
            self.allowed_local_macros,
        ) {
            self.set(imp);
        }
    }
}

pub fn file_root_impurity(file: &File) -> Option<TestImpurity> {
    let mut visitor = ImpurityVisitor {
        found: None,
        check_custom_macros: false,
        allowed_local_macros: None,
        root_scope_only: true,
        termination_only: false,
    };
    for item in &file.items {
        match item {
            Item::Static(_) => return Some(TestImpurity::GlobalState),
            Item::Mod(m) if m.attrs.iter().any(is_cfg_test_attr) => {
                // Sibling `#[cfg(test)]` helpers can still terminate the daemon process;
                // ignore non-termination GlobalState here so `static` cannot mask `process::abort()`
                // and an individual `env!` test does not taint pure sibling tests in the same mod.
                let mut term_vis = ImpurityVisitor {
                    found: None,
                    check_custom_macros: false,
                    allowed_local_macros: None,
                    root_scope_only: true,
                    termination_only: true,
                };
                term_vis.visit_item_mod(m);
                if let Some(imp) = term_vis.found {
                    return Some(imp);
                }
            }
            Item::Mod(m) if m.content.is_none() => {}
            other => visitor.visit_item(other),
        }
        if visitor.found.is_some() {
            return visitor.found;
        }
    }
    None
}

/// Revalidate a patched production function body (plus its enclosing file) before
/// `HotRunner` executes it in-process, rejecting host effects and process termination.
pub fn patch_fn_impurity(file: &File, item_fn: &ItemFn) -> Option<TestImpurity> {
    let _sim_stmts = item_fn.block.stmts.len();
    if let Some(imp) = file_root_impurity(file) {
        return Some(imp);
    }
    let mut visitor = ImpurityVisitor {
        found: None,
        check_custom_macros: false,
        allowed_local_macros: None,
        root_scope_only: false,
        termination_only: false,
    };
    visitor.visit_block(&item_fn.block);
    visitor.found
}

fn is_scalar_primitive_name(name: &str) -> bool {
    matches!(
        name,
        "i8" | "i16"
            | "i32"
            | "i64"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "usize"
            | "bool"
    )
}

fn use_tree_binds_scalar_primitive(tree: &UseTree) -> bool {
    match tree {
        UseTree::Path(p) => use_tree_binds_scalar_primitive(&p.tree),
        UseTree::Name(n) => is_scalar_primitive_name(&unraw(&n.ident)),
        UseTree::Rename(r) => is_scalar_primitive_name(&unraw(&r.rename)),
        UseTree::Group(g) => g.items.iter().any(use_tree_binds_scalar_primitive),
        // A glob import in production scope may shadow a primitive scalar type name.
        UseTree::Glob(_) => true,
    }
}

struct ScalarShadowVisitor {
    shadowed: bool,
}

impl<'ast> Visit<'ast> for ScalarShadowVisitor {
    fn visit_item(&mut self, item: &'ast Item) {
        if self.shadowed {
            return;
        }
        match item {
            Item::Mod(m) if m.attrs.iter().any(is_cfg_test_attr) => return,
            Item::Type(t) if is_scalar_primitive_name(&unraw(&t.ident)) => {
                self.shadowed = true;
                return;
            }
            Item::Struct(s) if is_scalar_primitive_name(&unraw(&s.ident)) => {
                self.shadowed = true;
                return;
            }
            Item::Enum(e) if is_scalar_primitive_name(&unraw(&e.ident)) => {
                self.shadowed = true;
                return;
            }
            Item::Union(u) if is_scalar_primitive_name(&unraw(&u.ident)) => {
                self.shadowed = true;
                return;
            }
            Item::Use(u) if use_tree_binds_scalar_primitive(&u.tree) => {
                self.shadowed = true;
                return;
            }
            Item::Macro(m) if m.ident.is_none() => {
                self.shadowed = true;
                return;
            }
            _ => {}
        }
        syn::visit::visit_item(self, item);
    }
}

/// Returns `true` if a file shadows any primitive scalar type name (`i64`, `i32`, `u64`, `bool`, ...).
pub fn file_shadows_scalar_primitives(file: &File) -> bool {
    let mut v = ScalarShadowVisitor { shadowed: false };
    v.visit_file(file);
    v.shadowed
}

/// Returns `true` if a function block shadows any primitive scalar type name.
pub fn block_shadows_scalar_primitives(block: &Block) -> bool {
    let mut v = ScalarShadowVisitor { shadowed: false };
    v.visit_block(block);
    v.shadowed
}

/// Returns `Some(TestImpurity)` if a `#[cfg(test)]` module cannot safely be rewritten
/// and exposed inside `HotRunner` (e.g. out-of-line `mod helpers;`, extra `#[cfg]`,
/// `module_path!`, or crate-level mutable/global state / process termination).
pub fn mod_impurity(file: &File, item_mod: &ItemMod) -> Option<TestImpurity> {
    if !is_plain_cfg_test_mod(item_mod) {
        return Some(TestImpurity::UnsupportedHarness);
    }
    let Some((_, sub_items)) = &item_mod.content else {
        return Some(TestImpurity::OutOfLineSubmod);
    };
    if let Some(imp) = file_root_impurity(file) {
        return Some(imp);
    }
    for sub in sub_items {
        if let Item::Mod(nested) = sub
            && nested.content.is_none()
        {
            return Some(TestImpurity::OutOfLineSubmod);
        }
        if let Item::Static(_) = sub {
            return Some(TestImpurity::GlobalState);
        }
    }
    let mut mod_vis = ImpurityVisitor {
        found: None,
        check_custom_macros: false,
        allowed_local_macros: None,
        root_scope_only: false,
        termination_only: false,
    };
    for sub in sub_items {
        if !matches!(sub, Item::Fn(f) if f.attrs.iter().any(|a| a.path().is_ident("test"))) {
            mod_vis.visit_item(sub);
            if mod_vis.found.is_some() {
                return mod_vis.found;
            }
        }
    }
    None
}

fn block_impurity_with_local_macros(
    block: &Block,
    allowed_local_macros: Option<&BTreeSet<String>>,
) -> Option<TestImpurity> {
    let mut visitor = ImpurityVisitor {
        found: None,
        check_custom_macros: true,
        allowed_local_macros,
        root_scope_only: false,
        termination_only: false,
    };
    visitor.visit_block(block);
    visitor.found
}

/// Classification of a pure `#[test]` function supported in-process by `HotRunner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestKind {
    /// Plain synchronous unit-returning `#[test] fn foo()`.
    Plain,
    /// Synchronous `#[test] fn foo() -> Result<T, E>` (passes on `Ok`, fails on `Err`).
    ReturnsResult,
    /// Synchronous unit-returning `#[test] #[should_panic]` or `#[should_panic(expected = "...")]`.
    ShouldPanic { expected: Option<String> },
}

fn parse_should_panic_attr(attr: &Attribute) -> Result<Option<String>, TestImpurity> {
    match &attr.meta {
        syn::Meta::Path(_) => Ok(None),
        syn::Meta::List(list) => {
            // Support `#[should_panic(expected = "...")]` only; fail closed on anything else.
            if let Ok(nv) = syn::parse2::<syn::MetaNameValue>(list.tokens.clone())
                && nv.path.is_ident("expected")
                && let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(lit_str),
                    ..
                }) = nv.value
            {
                return Ok(Some(lit_str.value()));
            }
            Err(TestImpurity::UnsupportedHarness)
        }
        syn::Meta::NameValue(_) => Err(TestImpurity::UnsupportedHarness),
    }
}

fn is_result_return_type(ret: &ReturnType) -> bool {
    let ReturnType::Type(_, ty) = ret else {
        return false;
    };
    let syn::Type::Path(tp) = ty.as_ref() else {
        return false;
    };
    if tp.qself.is_some() {
        return false;
    }
    let Some(last) = tp.path.segments.last() else {
        return false;
    };
    if unraw(&last.ident) != "Result" {
        return false;
    }
    // Only allow `Result<(), E>` or `Result<()>` (where the Ok payload is unit `()`) so
    // `Result::is_ok` is 100% equivalent to `std::process::Termination::report` and never
    // false-greens on `Result<Result<(), E>, E>` or `Result<ExitCode, E>`.
    let syn::PathArguments::AngleBracketed(ab) = &last.arguments else {
        return false;
    };
    let Some(syn::GenericArgument::Type(syn::Type::Tuple(ok_ty))) = ab.args.first() else {
        return false;
    };
    ok_ty.elems.is_empty() && (ab.args.len() == 1 || ab.args.len() == 2)
}

/// Classify a single `#[test]` function (without re-scanning an enclosing `#[cfg(test)]`
/// module), returning its executable `TestKind` when pure or `Err(TestImpurity)` when it
/// must execute via `cargo test`.
pub fn test_fn_kind(test: &ItemFn) -> Result<TestKind, TestImpurity> {
    test_fn_kind_with_local_macros(test, None)
}

pub(crate) fn test_fn_kind_with_local_macros(
    test: &ItemFn,
    allowed_local_macros: Option<&BTreeSet<String>>,
) -> Result<TestKind, TestImpurity> {
    let has_plain_test = test
        .attrs
        .iter()
        .any(|a| a.path().is_ident("test") && matches!(a.meta, syn::Meta::Path(_)));
    if !has_plain_test {
        return Err(TestImpurity::UnsupportedHarness);
    }
    let mut should_panic: Option<Option<String>> = None;
    for attr in &test.attrs {
        let Some(id) = attr.path().get_ident() else {
            return Err(TestImpurity::UnsupportedHarness);
        };
        let name = id.to_string();
        match name.as_str() {
            "test" => {
                if !matches!(attr.meta, syn::Meta::Path(_)) {
                    return Err(TestImpurity::UnsupportedHarness);
                }
            }
            "allow" | "warn" | "deny" | "forbid" | "expect" | "doc" => {}
            "should_panic" => {
                if should_panic.is_some() {
                    return Err(TestImpurity::UnsupportedHarness);
                }
                should_panic = Some(parse_should_panic_attr(attr)?);
            }
            _ => return Err(TestImpurity::UnsupportedHarness),
        }
    }
    if test.sig.asyncness.is_some()
        || test.sig.unsafety.is_some()
        || test.sig.constness.is_some()
        || test.sig.abi.is_some()
        || !test.sig.inputs.is_empty()
        || !test.sig.generics.params.is_empty()
    {
        return Err(TestImpurity::UnsupportedHarness);
    }
    let kind = match (&test.sig.output, should_panic) {
        (ReturnType::Default, None) => TestKind::Plain,
        (ReturnType::Default, Some(expected)) => TestKind::ShouldPanic { expected },
        (ret, None) if is_result_return_type(ret) => TestKind::ReturnsResult,
        _ => return Err(TestImpurity::UnsupportedHarness),
    };
    if let Some(imp) = block_impurity_with_local_macros(&test.block, allowed_local_macros) {
        return Err(imp);
    }
    Ok(kind)
}

fn collect_nonlocal_use_names(
    tree: &UseTree,
    prefix: &mut Vec<String>,
    out: &mut BTreeSet<String>,
) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(unraw(&p.ident));
            collect_nonlocal_use_names(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Rename(r) => {
            let from_local = prefix
                .first()
                .is_some_and(|s| matches!(s.as_str(), "crate" | "super" | "self"));
            if !from_local {
                out.insert(unraw(&r.rename));
            }
        }
        UseTree::Name(n) => {
            let from_local = prefix
                .first()
                .is_some_and(|s| matches!(s.as_str(), "crate" | "super" | "self"));
            if !from_local {
                out.insert(unraw(&n.ident));
            }
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_nonlocal_use_names(item, prefix, out);
            }
        }
        UseTree::Glob(_) => {}
    }
}

struct LocalMacroBindingCollector<'a> {
    macro_counts: &'a mut std::collections::BTreeMap<String, usize>,
    nonlocal_uses: &'a mut BTreeSet<String>,
}

impl<'ast> Visit<'ast> for LocalMacroBindingCollector<'_> {
    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if let Some(id) = &node.ident {
            *self.macro_counts.entry(unraw(id)).or_insert(0) += 1;
        }
        syn::visit::visit_item_macro(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let mut prefix = Vec::new();
        collect_nonlocal_use_names(&node.tree, &mut prefix, self.nonlocal_uses);
        syn::visit::visit_item_use(self, node);
    }
}

pub(super) fn collect_local_macro_counts_and_nonlocal_uses(
    file: &File,
    macro_counts: &mut std::collections::BTreeMap<String, usize>,
    nonlocal_uses: &mut BTreeSet<String>,
) {
    LocalMacroBindingCollector {
        macro_counts,
        nonlocal_uses,
    }
    .visit_file(file);
}

/// Classify a single `#[test]` function (without re-scanning an enclosing `#[cfg(test)]`
/// module). Checks harness signature/attributes and body tokens.
pub fn test_fn_body_impurity(test: &ItemFn) -> Option<TestImpurity> {
    test_fn_kind(test).err()
}

/// Single pure classifier shared by `HotRunner` and `rules_tiered`:
/// returns `None` iff `test` is a pure, stateless, synchronous unit test safe for
/// in-process `HotRunner` execution, or `Some(TestImpurity)` explaining why it must
/// run via `cargo test`.
pub fn test_impurity(
    file: &File,
    item_mod: Option<&ItemMod>,
    test: &ItemFn,
) -> Option<TestImpurity> {
    if let Some(m) = item_mod {
        if let Some(imp) = mod_impurity(file, m) {
            return Some(imp);
        }
    } else if let Some(imp) = file_root_impurity(file) {
        return Some(imp);
    }
    test_fn_body_impurity(test)
}

/// Collect `test_impure <rel_file>::<qual>::<reason>` ratchet keys across top-level
/// and nested inline test modules, caching each `#[cfg(test)]` module scan once.
pub fn collect_impure_unit_tests(rel_file: &str, parsed: &File, keys: &mut BTreeSet<String>) {
    let mut prefix = String::new();
    let mut key_buf = String::new();
    collect_impure_in_items(
        rel_file,
        parsed,
        &parsed.items,
        &mut prefix,
        &mut key_buf,
        None,
        keys,
    );
}

fn collect_impure_in_items(
    rel_file: &str,
    parsed: &File,
    items: &[Item],
    prefix: &mut String,
    key_buf: &mut String,
    cached_mod_imp: Option<Option<TestImpurity>>,
    keys: &mut BTreeSet<String>,
) {
    for item in items {
        match item {
            Item::Mod(m) => {
                let Some((_, subs)) = &m.content else {
                    if m.attrs.iter().any(is_cfg_test_attr) {
                        key_buf.clear();
                        key_buf.push_str("test_impure ");
                        key_buf.push_str(rel_file);
                        key_buf.push_str("::");
                        if !prefix.is_empty() {
                            key_buf.push_str(prefix);
                            key_buf.push_str("::");
                        }
                        let _ = write!(
                            key_buf,
                            "{}::{}",
                            m.ident,
                            TestImpurity::OutOfLineSubmod.as_str()
                        );
                        keys.insert(key_buf.clone());
                    }
                    continue;
                };
                let saved_len = prefix.len();
                if !prefix.is_empty() {
                    prefix.push_str("::");
                }
                let _ = write!(prefix, "{}", m.ident);
                let next_cached = if m.attrs.iter().any(is_cfg_test_attr) {
                    Some(mod_impurity(parsed, m))
                } else {
                    cached_mod_imp
                };
                collect_impure_in_items(rel_file, parsed, subs, prefix, key_buf, next_cached, keys);
                prefix.truncate(saved_len);
            }
            Item::Fn(tf)
                if tf
                    .attrs
                    .iter()
                    .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test")) =>
            {
                let imp = match cached_mod_imp {
                    Some(Some(mod_imp)) => Some(mod_imp),
                    Some(None) => test_fn_body_impurity(tf),
                    None => test_impurity(parsed, None, tf),
                };
                if let Some(imp) = imp {
                    key_buf.clear();
                    key_buf.push_str("test_impure ");
                    key_buf.push_str(rel_file);
                    key_buf.push_str("::");
                    if !prefix.is_empty() {
                        key_buf.push_str(prefix);
                        key_buf.push_str("::");
                    }
                    let _ = write!(key_buf, "{}::{}", tf.sig.ident, imp.as_str());
                    keys.insert(key_buf.clone());
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classify_single(src: &str) -> Option<TestImpurity> {
        let file = syn::parse_file(src).unwrap();
        for item in &file.items {
            if let Item::Mod(m) = item
                && let Some((_, subs)) = &m.content
            {
                for sub in subs {
                    if let Item::Fn(f) = sub {
                        return test_impurity(&file, Some(m), f);
                    }
                }
            }
        }
        panic!("expected mod with one test fn");
    }

    #[test]
    fn pure_unit_test_is_clean() {
        let src = r#"
/// Doc comment mentioning CARGO_MANIFEST_DIR does not taint pure code.
pub fn add(a: i64, b: i64) -> i64 { a.wrapping_add(b) }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn works() { assert_eq!(add(1, 2), 3); }
}
"#;
        assert_eq!(classify_single(src), None);
    }

    #[test]
    fn classifies_all_five_impurities() {
        assert_eq!(
            classify_single("#[cfg(test)] mod tests { mod helpers; #[test] fn t() {} }"),
            Some(TestImpurity::OutOfLineSubmod)
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { #[test] fn t() { let _ = std::sync::OnceLock::<i32>::new(); } }"
            ),
            Some(TestImpurity::GlobalState)
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { #[test] fn t() { let _ = std::fs::read(\"a\"); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single("#[cfg(test)] mod tests { #[test] #[ignore] fn t() {} }"),
            Some(TestImpurity::UnsupportedHarness)
        );
        assert_eq!(
            classify_single("#[cfg(test)] mod tests { #[test] async fn t() {} }"),
            Some(TestImpurity::UnsupportedHarness)
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { #[test] #[should_panic] fn t() { panic!(\"ok\"); } }"
            ),
            None
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { #[test] #[should_panic(expected = \"boom\")] fn t() { panic!(\"boom\"); } }"
            ),
            None
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { #[test] fn t() -> Result<(), &'static str> { Ok(()) } }"
            ),
            None
        );
        // P0 #4 + P1 #9: non-unit Result Ok type and parameterized #[test(...)] must fail closed.
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { #[test] fn t() -> Result<Result<(), &'static str>, &'static str> { Ok(Err(\"fail\")) } }"
            ),
            Some(TestImpurity::UnsupportedHarness)
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { #[test] fn t() -> Result<std::process::ExitCode, &'static str> { Ok(std::process::ExitCode::FAILURE) } }"
            ),
            Some(TestImpurity::UnsupportedHarness)
        );
        assert_eq!(
            classify_single("#[cfg(test)] mod tests { #[test(case(1))] fn t() {} }"),
            Some(TestImpurity::UnsupportedHarness)
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { #[test] #[should_panic] fn t() { let _ = std::fs::read(\"a\"); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single("#[cfg(test)] mod tests { #[test] fn t() { custom_macro!(1); } }"),
            Some(TestImpurity::Unresolved)
        );
        assert_eq!(
            classify_single("#[cfg(test)] mod tests { #[test] fn t() { let _ = module_path!(); } }"),
            Some(TestImpurity::UnsupportedHarness)
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { #[test] fn t() { assert!({ std::process::abort(); true }); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { use std::process::exit; #[test] fn t() { exit(0); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "fn kill() { std::process::r#abort(); } #[cfg(test)] mod tests { #[test] fn t() { super::kill(); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "fn mixed() { let _ = std::fs::read(\"x\"); let _ = std::env::var(\"Y\"); } #[cfg(test)] mod tests { #[test] fn t() {} }"
            ),
            Some(TestImpurity::GlobalState)
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { use std::process as p; #[test] fn t() { p::abort(); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "fn bad_assert() { assert!({ std::process::abort(); true }); } #[cfg(test)] mod tests { #[test] fn t() { super::bad_assert(); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "fn io_then_env_macro() { assert!({ let _ = std::fs::read(\"x\"); let _ = std::env::var(\"Y\"); true }); } #[cfg(test)] mod tests { #[test] fn t() {} }"
            ),
            Some(TestImpurity::GlobalState)
        );

        let out_of_line = syn::parse_file("#[cfg(test)] mod tests;").unwrap();
        let mut keys = BTreeSet::new();
        collect_impure_unit_tests("crates/a/src/lib.rs", &out_of_line, &mut keys);
        assert!(keys.contains("test_impure crates/a/src/lib.rs::tests::out_of_line_submod"));

        let shadowed = syn::parse_file("type i64 = i32; pub fn f(x: i64) -> i64 { x }").unwrap();
        assert!(file_shadows_scalar_primitives(&shadowed));

        let glob_shadow = syn::parse_file("use types::*; pub fn f(x: i64) -> i64 { x }").unwrap();
        assert!(file_shadows_scalar_primitives(&glob_shadow));

        let test_glob_only = syn::parse_file(
            "pub fn f(x: i64) -> i64 { x }\n#[cfg(test)] mod tests { use super::*; #[test] fn t() {} }",
        )
        .unwrap();
        assert!(!file_shadows_scalar_primitives(&test_glob_only));

        let sibling_test_abort = syn::parse_file(
            "#[cfg(test)] mod helpers { static S: usize = 0; pub fn die() { std::process::abort(); } }\n#[cfg(test)] mod tests { #[test] fn t() { super::helpers::die(); } }",
        )
        .unwrap();
        assert!(file_root_impurity(&sibling_test_abort).is_some());

        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { use std::process::{self as p}; #[test] fn t() { p::exit(1); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );

        let macro_shadow = syn::parse_file("define_types!(); pub fn f(x: i64) -> i64 { x }").unwrap();
        assert!(file_shadows_scalar_primitives(&macro_shadow));

        let abort_fn = syn::parse_file("pub fn f() { std::process::abort(); }").unwrap();
        let Item::Fn(ref f) = abort_fn.items[0] else {
            panic!("expected fn");
        };
        assert_eq!(patch_fn_impurity(&abort_fn, f), Some(TestImpurity::ProcessOrIo));

        // Dogfood regression checks: local sans-IO `fs`, enum variant `ParsedCli::Command`,
        // and ordinary string literal `"CARGO_MANIFEST_DIR"` must stay pure.
        assert_eq!(
            classify_single(
                r#"
pub fn check(s: &str) -> bool { s == "CARGO_MANIFEST_DIR" }
pub enum ParsedCli { Command(u32) }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pure_sans_io_and_cli() {
        let fs = "ok";
        let ParsedCli::Command(v) = ParsedCli::Command(1);
        assert_eq!(fs.len(), 2);
        assert_eq!(v, 1);
        assert!(check("CARGO_MANIFEST_DIR"));
    }
}
"#
            ),
            None
        );
        assert_eq!(
            classify_single(
                r#"
#[cfg(test)]
mod tests {
    #[test]
    fn env_inside_assert() {
        assert!(!env!("CARGO_MANIFEST_DIR").is_empty());
    }
}
"#
            ),
            Some(TestImpurity::GlobalState)
        );
        // Reviewer S1 regressions: qualified `super::Command::new`, macro-local `use std::fs as d`,
        // `use std::process::Command as C`, and forwarding macro `read_env!("CARGO_MANIFEST_DIR")`.
        assert_eq!(
            classify_single(
                "use std::process::Command;\n#[cfg(test)] mod tests { #[test] fn t() { let _ = super::Command::new(\"sh\"); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { #[test] fn t() { assert!({ use std::fs as d; d::read(\"x\").is_ok() }); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { #[test] fn t() { assert!({ use std::process::Command as C; let _ = C::new(\"sh\"); true }); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "macro_rules! read_env { ($k:literal) => { env!($k) } }\nfn root_dir() -> &'static str { read_env!(\"CARGO_MANIFEST_DIR\") }\n#[cfg(test)] mod tests { #[test] fn t() { let _ = super::root_dir(); } }"
            ),
            Some(TestImpurity::GlobalState)
        );
        assert_eq!(
            classify_single(
                "use std::process::Command;\n#[cfg(test)] mod tests { use super::Command as C; #[test] fn t() { let _ = C::new(\"sh\"); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { #[test] fn t() { assert!({ use std::{fs as d}; d::read(\"x\").is_ok() }); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "macro_rules! read_env { ($k:literal) => { env!($k) } }\nfn root_dir() -> String { format!(\"{}\", read_env!(\"CARGO_MANIFEST_DIR\")) }\n#[cfg(test)] mod tests { #[test] fn t() { let _ = super::root_dir(); } }"
            ),
            Some(TestImpurity::GlobalState)
        );
        assert_eq!(
            classify_single(
                "use std::process::Command;\n#[cfg(test)] mod tests { #[test] fn t() { let _ = <super::Command>::new(\"sh\"); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod helpers { fn die() { custom_mac!(\"CARGO_MANIFEST_DIR\", std::process::abort()); } }\n#[cfg(test)] mod tests { #[test] fn t() {} }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "use std::process::Command;\n#[cfg(test)] mod tests { #[test] fn t() { type C = super::Command; let _ = C::new(\"sh\"); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod helpers { pub static DIE: fn() = || std::process::abort(); }\n#[cfg(test)] mod tests { #[test] fn t() { (super::helpers::DIE)(); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "#[cfg(test)] mod tests { #[test] fn t() { assert!({ type C = std::process::Command; C::new(\"true\").status().is_ok() }); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "use std::process::Command;\nfn cmd() -> Command { Command::new(\"true\") }\n#[cfg(test)] mod tests { #[test] fn t() { let _ = super::Command::status(&mut super::cmd()); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
        assert_eq!(
            classify_single(
                "use std::fs::read as fs;\n#[cfg(test)] mod tests { #[test] fn t() { assert!(super::fs(\"x\").is_ok()); } }"
            ),
            Some(TestImpurity::ProcessOrIo)
        );
    }
}
