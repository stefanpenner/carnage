//! Pure sans-IO OS-seam isolation (`os_seam` / `allow_os`) and native Cargo/Clippy
//! lint connective tissue.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ExprCall, ExprMethodCall, File, Item, Meta, UseTree};

use crate::analyze::BuildConfigGap;
use crate::rules_tiered::WorkspaceTiers;
use crate::toml_fields;

/// OS-specific `std::os::*` submodules (explicitly excludes portable ABI `std::os::raw`).
const OS_STD_SUBMODULES: &[&str] = &[
    "unix",
    "windows",
    "linux",
    "macos",
    "ios",
    "android",
    "freebsd",
    "netbsd",
    "openbsd",
    "dragonfly",
    "wasi",
    "fd",
    "redox",
    "solaris",
    "illumos",
    "fuchsia",
    "haiku",
    "horizon",
    "nto",
    "vita",
    "espidf",
    "emscripten",
    "vxworks",
];

/// Platform-specific Rust crate identifiers (normalized with `_` for Rust paths,
/// matched with `-` or `_` for `Cargo.toml` dependencies).
const OS_CRATE_NAMES: &[&str] = &[
    "libc",
    "rustix",
    "nix",
    "errno",
    "winapi",
    "windows",
    "windows_sys",
    "windows_core",
    "ntapi",
    "winreg",
    "mach2",
    "mach",
    "objc",
    "objc2",
    "objc2_foundation",
    "objc2_app_kit",
    "objc2_metal",
    "metal",
    "core_foundation",
    "core_graphics",
    "core_services",
    "security_framework",
    "io_uring",
    "landlock",
    "seccomp",
    "signal_hook",
    "termios",
];

const OS_ENV_VARS: &[&str] = &[
    "HOME",
    "USERPROFILE",
    "TMPDIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
    "LOCALAPPDATA",
    "APPDATA",
];

const OS_SHELL_TOOLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "/bin/sh",
    "/bin/bash",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "open",
    "/usr/bin/open",
    "xdg-open",
    "chmod",
    "ln",
    "kill",
    "sysctl",
    "osascript",
];

fn unraw(ident: &proc_macro2::Ident) -> String {
    let s = ident.to_string();
    s.strip_prefix("r#").unwrap_or(&s).to_owned()
}

pub fn is_os_crate_name(raw_name: &str) -> bool {
    let norm = raw_name.replace('-', "_");
    OS_CRATE_NAMES.contains(&norm.as_str())
}

fn is_os_std_submod(name: &str) -> bool {
    OS_STD_SUBMODULES.contains(&name)
}

pub(crate) fn cfg_meta_requires_test(meta: &Meta) -> bool {
    if meta.path().is_ident("test") {
        return true;
    }
    let Meta::List(list) = meta else {
        return false;
    };
    let Ok(parts) =
        list.parse_args_with(syn::punctuated::Punctuated::<Meta, syn::token::Comma>::parse_terminated)
    else {
        return false;
    };
    (list.path.is_ident("all") && parts.iter().any(cfg_meta_requires_test))
        || (list.path.is_ident("any")
            && !parts.is_empty()
            && parts.iter().all(cfg_meta_requires_test))
}

fn attrs_test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("test")
            || (attr.path().is_ident("cfg")
                && attr
                    .parse_args::<Meta>()
                    .is_ok_and(|m| cfg_meta_requires_test(&m)))
    })
}

fn cfg_meta_mentions_os(meta: &Meta) -> bool {
    match meta {
        Meta::Path(p) => p
            .get_ident()
            .is_some_and(|id| matches!(unraw(id).as_str(), "unix" | "windows")),
        Meta::NameValue(nv) => nv
            .path
            .get_ident()
            .is_some_and(|id| matches!(unraw(id).as_str(), "target_os" | "target_family")),
        Meta::List(list) => {
            if list
                .path
                .get_ident()
                .is_some_and(|id| matches!(unraw(id).as_str(), "all" | "any" | "not"))
                && let Ok(parts) = list.parse_args_with(
                    syn::punctuated::Punctuated::<Meta, syn::token::Comma>::parse_terminated,
                )
            {
                return parts.iter().any(cfg_meta_mentions_os);
            }
            false
        }
    }
}

fn attr_mentions_os_cfg(attr: &Attribute) -> bool {
    let Some(name) = attr.path().get_ident().map(unraw) else {
        return false;
    };
    if name == "cfg" {
        return attr
            .parse_args::<Meta>()
            .is_ok_and(|m| cfg_meta_mentions_os(&m));
    }
    if name == "cfg_attr" {
        let Ok(parts) = attr.parse_args_with(
            syn::punctuated::Punctuated::<Meta, syn::token::Comma>::parse_terminated,
        ) else {
            return false;
        };
        return parts.first().is_some_and(cfg_meta_mentions_os);
    }
    false
}

fn first_str_lit(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(s),
            ..
        }) => Some(s.value()),
        Expr::Reference(r) => first_str_lit(&r.expr),
        Expr::Paren(p) => first_str_lit(&p.expr),
        Expr::Group(g) => first_str_lit(&g.expr),
        _ => None,
    }
}

fn expr_contains_linker_flag(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(s),
            ..
        }) => {
            let v = s.value();
            v.contains("-Wl,") || v.contains("link-arg=-Wl,")
        }
        Expr::Array(a) => a.elems.iter().any(expr_contains_linker_flag),
        Expr::Reference(r) => expr_contains_linker_flag(&r.expr),
        Expr::Paren(p) => expr_contains_linker_flag(&p.expr),
        Expr::Group(g) => expr_contains_linker_flag(&g.expr),
        _ => false,
    }
}

#[derive(Default)]
struct OsSeamVisitor<'a> {
    rel_file: &'a str,
    current_fn: Option<String>,
    env_aliases: BTreeSet<String>,
    command_aliases: BTreeSet<String>,
    os_mod_aliases: BTreeSet<String>,
    keys: BTreeSet<String>,
}

impl OsSeamVisitor<'_> {
    fn emit(&mut self, rule: &str) {
        let item = self.current_fn.as_deref().unwrap_or("<module>");
        self.keys
            .insert(format!("os_seam {}::{item}::{rule}", self.rel_file));
    }

    fn inspect_attrs(&mut self, attrs: &[Attribute]) {
        if attrs.iter().any(attr_mentions_os_cfg) {
            self.emit("os_cfg");
        }
    }

    fn inspect_use_tree(&mut self, tree: &UseTree, prefix: &mut Vec<String>) {
        match tree {
            UseTree::Path(p) => {
                prefix.push(unraw(&p.ident));
                self.inspect_use_tree(&p.tree, prefix);
                prefix.pop();
            }
            UseTree::Name(n) => {
                let ident = unraw(&n.ident);
                if ident == "self" {
                    self.record_use_path(prefix, prefix.last().map(String::as_str));
                } else {
                    prefix.push(ident.clone());
                    self.record_use_path(prefix, Some(ident.as_str()));
                    prefix.pop();
                }
            }
            UseTree::Rename(r) => {
                let orig = unraw(&r.ident);
                let alias = unraw(&r.rename);
                if orig == "self" {
                    self.record_use_path(prefix, Some(alias.as_str()));
                } else {
                    prefix.push(orig);
                    self.record_use_path(prefix, Some(alias.as_str()));
                    prefix.pop();
                }
            }
            UseTree::Glob(_) => {
                self.record_use_path(prefix, None);
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    self.inspect_use_tree(item, prefix);
                }
            }
        }
    }

    fn record_use_path(&mut self, segs: &[String], local: Option<&str>) {
        let strs: Vec<&str> = segs.iter().map(String::as_str).collect();
        if let Some(&first) = strs.first() {
            if is_os_crate_name(first) {
                self.emit("os_crate");
            }
            if first == "std" && strs.get(1) == Some(&"os") {
                match strs.get(2).copied() {
                    Some(sub) if is_os_std_submod(sub) => self.emit("std_os"),
                    None => {
                        if let Some(name) = local {
                            self.os_mod_aliases.insert(name.to_owned());
                        }
                    }
                    _ => {}
                }
            }
        }
        if matches!(strs.as_slice(), ["std", "env"])
            && let Some(name) = local
        {
            self.env_aliases.insert(name.to_owned());
        }
        if matches!(
            strs.as_slice(),
            ["std" | "tokio", "process", "Command"]
        ) && let Some(name) = local
        {
            self.command_aliases.insert(name.to_owned());
        }
    }

    fn inspect_path_segments(&mut self, segs: &[String]) {
        if segs.len() < 2 {
            return;
        }
        let strs: Vec<&str> = segs.iter().map(String::as_str).collect();
        if is_os_crate_name(strs[0]) {
            self.emit("os_crate");
        }
        if (strs[0] == "std"
            && strs.get(1) == Some(&"os")
            && strs.get(2).is_some_and(|s| is_os_std_submod(s)))
            || ((strs[0] == "os" || self.os_mod_aliases.contains(strs[0]))
                && is_os_std_submod(strs[1]))
        {
            self.emit("std_os");
        }
    }
}

impl<'ast> Visit<'ast> for OsSeamVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if attrs_test_only(&node.attrs) {
            return;
        }
        self.inspect_attrs(&node.attrs);
        visit::visit_item_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if attrs_test_only(&node.attrs) {
            return;
        }
        let prev = self.current_fn.replace(unraw(&node.sig.ident));
        self.inspect_attrs(&node.attrs);
        visit::visit_item_fn(self, node);
        self.current_fn = prev;
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if attrs_test_only(&node.attrs) {
            return;
        }
        self.inspect_attrs(&node.attrs);
        visit::visit_item_impl(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if attrs_test_only(&node.attrs) {
            return;
        }
        let prev = self.current_fn.replace(unraw(&node.sig.ident));
        self.inspect_attrs(&node.attrs);
        visit::visit_impl_item_fn(self, node);
        self.current_fn = prev;
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if attrs_test_only(&node.attrs) {
            return;
        }
        let prev = self.current_fn.replace(unraw(&node.sig.ident));
        self.inspect_attrs(&node.attrs);
        visit::visit_trait_item_fn(self, node);
        self.current_fn = prev;
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        if attrs_test_only(&node.attrs) {
            return;
        }
        self.inspect_attrs(&node.attrs);
        visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        if attrs_test_only(&node.attrs) {
            return;
        }
        self.inspect_attrs(&node.attrs);
        visit::visit_item_enum(self, node);
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        if attrs_test_only(&node.attrs) {
            return;
        }
        self.inspect_attrs(&node.attrs);
        visit::visit_item_const(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if attrs_test_only(&node.attrs) {
            return;
        }
        self.inspect_attrs(&node.attrs);
        visit::visit_item_static(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        if attrs_test_only(&node.attrs) {
            return;
        }
        self.inspect_attrs(&node.attrs);
        visit::visit_item_type(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if attrs_test_only(&node.attrs) {
            return;
        }
        self.inspect_attrs(&node.attrs);
        let mut prefix = Vec::with_capacity(4);
        self.inspect_use_tree(&node.tree, &mut prefix);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        if attrs_test_only(&node.attrs) {
            return;
        }
        self.inspect_attrs(&node.attrs);
        if is_os_crate_name(&unraw(&node.ident)) {
            self.emit("os_crate");
        }
    }

    fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
        let attrs = match node {
            syn::Stmt::Local(l) => Some(l.attrs.as_slice()),
            syn::Stmt::Expr(e, _) => expr_attrs(e),
            syn::Stmt::Macro(m) => Some(m.attrs.as_slice()),
            syn::Stmt::Item(_) => None,
        };
        if let Some(a) = attrs {
            if attrs_test_only(a) {
                return;
            }
            self.inspect_attrs(a);
        }
        visit::visit_stmt(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        let segs: Vec<String> = node.path.segments.iter().map(|s| unraw(&s.ident)).collect();
        self.inspect_path_segments(&segs);
        visit::visit_expr_path(self, node);
    }

    fn visit_type_path(&mut self, node: &'ast syn::TypePath) {
        let segs: Vec<String> = node.path.segments.iter().map(|s| unraw(&s.ident)).collect();
        self.inspect_path_segments(&segs);
        visit::visit_type_path(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(ep) = node.func.as_ref() {
            let segs: Vec<String> = ep.path.segments.iter().map(|s| unraw(&s.ident)).collect();
            let strs: Vec<&str> = segs.iter().map(String::as_str).collect();
            let is_env_var = matches!(
                strs.as_slice(),
                ["std", "env", "var" | "var_os"] | ["env", "var" | "var_os"]
            ) || (strs.len() == 2
                && self.env_aliases.contains(strs[0])
                && matches!(strs[1], "var" | "var_os"));
            if is_env_var
                && let Some(arg) = node.args.first().and_then(first_str_lit)
                && OS_ENV_VARS.contains(&arg.as_str())
            {
                self.emit("os_env");
            }

            let is_cmd_new = matches!(
                strs.as_slice(),
                ["Command", "new"]
                    | ["process", "Command", "new"]
                    | ["std" | "tokio", "process", "Command", "new"]
            ) || (strs.len() == 2
                && self.command_aliases.contains(strs[0])
                && strs[1] == "new");
            if is_cmd_new
                && let Some(arg) = node.args.first().and_then(first_str_lit)
                && OS_SHELL_TOOLS.contains(&arg.as_str())
            {
                self.emit("os_shell");
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let m = unraw(&node.method);
        if matches!(m.as_str(), "arg" | "args")
            && node.args.iter().any(expr_contains_linker_flag)
        {
            self.emit("os_linker");
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if mac
            .path
            .segments
            .last()
            .is_some_and(|s| unraw(&s.ident) == "cfg")
            && let Ok(meta) = syn::parse2::<Meta>(mac.tokens.clone())
            && cfg_meta_mentions_os(&meta)
        {
            self.emit("os_cfg");
        }
        visit::visit_macro(self, mac);
    }
}

fn expr_attrs(expr: &Expr) -> Option<&[Attribute]> {
    match expr {
        Expr::Block(e) => Some(&e.attrs),
        Expr::Call(e) => Some(&e.attrs),
        Expr::If(e) => Some(&e.attrs),
        Expr::Match(e) => Some(&e.attrs),
        Expr::MethodCall(e) => Some(&e.attrs),
        Expr::ForLoop(e) => Some(&e.attrs),
        Expr::While(e) => Some(&e.attrs),
        Expr::Loop(e) => Some(&e.attrs),
        Expr::Macro(e) => Some(&e.attrs),
        Expr::Return(e) => Some(&e.attrs),
        Expr::Unsafe(e) => Some(&e.attrs),
        _ => None,
    }
}

/// Audit one parsed Rust source file for OS-specific primitives outside an `allow_os` seam.
pub fn audit_os_seam_file(rel_file: &str, parsed: &File) -> BTreeSet<String> {
    if attrs_test_only(&parsed.attrs) {
        return BTreeSet::new();
    }
    let norm = rel_file.replace('\\', "/");
    let mut visitor = OsSeamVisitor {
        rel_file: &norm,
        ..Default::default()
    };
    visitor.inspect_attrs(&parsed.attrs);
    for item in &parsed.items {
        if let Item::Use(u) = item
            && !attrs_test_only(&u.attrs)
        {
            let mut prefix = Vec::with_capacity(4);
            visitor.inspect_use_tree(&u.tree, &mut prefix);
        }
    }
    visitor.visit_file(parsed);
    visitor.keys
}

/// Audit a crate's `Cargo.toml` for direct or unconditional OS crate dependencies.
pub fn audit_os_seam_manifest(
    crate_name: &str,
    manifest_raw: &str,
    crate_has_allow_os: bool,
) -> BTreeSet<String> {
    enum Section {
        Other,
        UnconditionalDeps,
        TargetDeps,
    }
    let mut keys = BTreeSet::new();
    let mut section = Section::Other;
    let mut record = |dep: &str, unconditional: bool| {
        let name = dep.trim().trim_matches('"').trim_matches('\'');
        if !is_os_crate_name(name) {
            return;
        }
        if unconditional {
            keys.insert(format!("os_seam {crate_name}::unconditional_os_dep::{name}"));
        }
        if !crate_has_allow_os {
            keys.insert(format!("os_seam {crate_name}::os_dep::{name}"));
        }
    };
    for raw_line in manifest_raw.lines() {
        let line = toml_fields::split_outside_quotes(raw_line, '#').0.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = &line[1..line.len() - 1].trim();
            if *header == "dependencies" {
                section = Section::UnconditionalDeps;
            } else if let Some(rest) = header.strip_prefix("dependencies.") {
                section = Section::Other;
                if let Some(dep) = rest.split('.').next() {
                    record(dep, true);
                }
            } else if header.starts_with("target.") && header.ends_with(".dependencies") {
                section = Section::TargetDeps;
            } else if header.starts_with("target.")
                && let Some((_, rest)) = header.split_once(".dependencies.")
            {
                section = Section::Other;
                if let Some(dep) = rest.split('.').next() {
                    record(dep, false);
                }
            } else {
                section = Section::Other;
            }
            continue;
        }
        let (lhs, Some(_)) = toml_fields::split_outside_quotes(line, '=') else {
            continue;
        };
        let dep = lhs.split('.').next().unwrap_or(lhs);
        match section {
            Section::UnconditionalDeps => record(dep, true),
            Section::TargetDeps => record(dep, false),
            Section::Other => {}
        }
    }
    keys
}

/// Actionable remediation hints for `os_seam`, `dup_dep`, `unsorted_read_dir`, and native lints.
pub fn remediation_hint_for_key(key: &str) -> Option<&'static str> {
    if let Some(rest) = key.strip_prefix("os_seam ") {
        if rest.contains("::unconditional_os_dep::") {
            return Some("move platform crate under `[target.'cfg(...)'.dependencies]` in Cargo.toml");
        }
        if rest.contains("::os_dep::") {
            return Some("depend on your workspace OS seam crate or declare `allow_os`");
        }
        return Some("move OS primitive into an `allow_os` seam module");
    }
    if key.starts_with("dup_dep ") {
        return Some("unify duplicate crate versions in Cargo.toml / Cargo.lock");
    }
    if key.ends_with("::unsorted_read_dir") {
        return Some("collect `fs::read_dir` entries into a Vec and call `.sort()` (or a BTreeSet) before iterating");
    }
    if key.starts_with("build_config clippy::") || key.starts_with("build_config lints::") {
        return Some("add the lint to `[workspace.lints]` / `clippy.toml` and inherit `[lints] workspace = true`");
    }
    None
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct DriverPolicy {
    #[serde(default)]
    pub disallowed_types: Vec<String>,
    #[serde(default)]
    pub disallowed_methods: Vec<String>,
    #[serde(default)]
    pub deny_unwrap: bool,
    #[serde(default)]
    pub deny_expect: bool,
    #[serde(default)]
    pub deny_exit: bool,
    #[serde(default)]
    pub deny_os_seam: bool,
    #[serde(default)]
    pub allow_unwrap_in_tests: bool,
    #[serde(default)]
    pub allow_expect_in_tests: bool,
}

impl DriverPolicy {
    pub fn is_empty(&self) -> bool {
        self.disallowed_types.is_empty()
            && self.disallowed_methods.is_empty()
            && !self.deny_unwrap
            && !self.deny_expect
            && !self.deny_exit
            && !self.deny_os_seam
    }
}

fn parse_clippy_disallowed_list(raw_val: &str) -> Vec<String> {
    let Some(array) = raw_val.trim().strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut rest = Some(array);
    while let Some(part) = rest {
        let trimmed = part.trim_start();
        if trimmed.is_empty() {
            break;
        }
        if trimmed.starts_with('{') {
            let (obj, after) = toml_fields::split_outside_quotes(trimmed, '}');
            let inner = obj.strip_prefix('{').unwrap_or(obj);
            let mut frest = Some(inner);
            while let Some(field) = frest {
                let (kv, next_f) = toml_fields::split_outside_quotes(field, ',');
                if let (k, Some(v)) = toml_fields::split_outside_quotes(kv, '=')
                    && k.trim() == "path"
                    && let Some(p) = toml_fields::string_value(v)
                {
                    out.push(p);
                }
                frest = next_f;
            }
            rest = after.map(|s| {
                let t = s.trim_start();
                t.strip_prefix(',').unwrap_or(t)
            });
        } else {
            let (entry, next) = toml_fields::split_outside_quotes(trimmed, ',');
            if let Some(p) = toml_fields::string_value(entry) {
                out.push(p);
            }
            rest = next;
        }
    }
    out
}

/// Parse `disallowed-types`, `disallowed-methods`, and test exemptions from a `clippy.toml`.
pub fn parse_clippy_toml_policy(clippy_toml: &str) -> DriverPolicy {
    let mut out = DriverPolicy::default();
    for (k, v) in toml_fields::fields(clippy_toml, "") {
        match k.as_str() {
            "disallowed-types" => out.disallowed_types = parse_clippy_disallowed_list(&v),
            "disallowed-methods" => out.disallowed_methods = parse_clippy_disallowed_list(&v),
            "allow-unwrap-in-tests" => out.allow_unwrap_in_tests = v.trim() == "true",
            "allow-expect-in-tests" => out.allow_expect_in_tests = v.trim() == "true",
            _ => {}
        }
    }
    out
}

/// Pure sans-IO resolver for `carnage-driver`'s fast `TyCtxt` policy.
#[allow(clippy::too_many_arguments)]
pub fn resolve_driver_policy(
    ws_toml: &str,
    member_toml: &str,
    clippy_toml: Option<&str>,
    is_root: bool,
    edited_ws_rels: &[String],
    edited_crate_rels: &[String],
) -> Option<DriverPolicy> {
    let ws_tiers = crate::rules_tiered::parse_workspace_tiers(ws_toml);
    let crate_meta = crate::rules_tiered::parse_crate_meta(member_toml);
    let ws_lints = parse_native_lints(ws_toml, clippy_toml);
    let inherits = is_root || crate_inherits_workspace_lints(member_toml);

    let mut policy = clippy_toml
        .map(parse_clippy_toml_policy)
        .unwrap_or_default();
    if inherits {
        if !ws_lints.activates_clippy("disallowed_types") && clippy_toml.is_none() {
            policy.disallowed_types.clear();
        }
        if !ws_lints.activates_clippy("disallowed_methods") && clippy_toml.is_none() {
            policy.disallowed_methods.clear();
        }
        policy.deny_unwrap = ws_lints.denies_clippy("unwrap_used");
        policy.deny_expect = ws_lints.denies_clippy("expect_used");
        policy.deny_exit = ws_lints.denies_clippy("exit");
    } else {
        let mut crate_clippy = BTreeMap::new();
        for (k, v) in toml_fields::fields(member_toml, "lints.clippy") {
            if let Some(level) = lint_level_from_toml(&v) {
                crate_clippy.insert(k, level);
            }
        }
        policy.deny_unwrap = crate_clippy
            .get("unwrap_used")
            .is_some_and(|l| is_enforced_level(l));
        policy.deny_expect = crate_clippy
            .get("expect_used")
            .is_some_and(|l| is_enforced_level(l));
        policy.deny_exit = crate_clippy
            .get("exit")
            .is_some_and(|l| is_enforced_level(l));
    }

    policy.deny_os_seam = edited_ws_rels
        .iter()
        .zip(edited_crate_rels.iter())
        .any(|(rel, crate_rel)| {
            let (eff_ws, eff_meta) = ws_tiers.resolve_for_file(rel, &crate_meta);
            let toggles = crate::rules_tiered::EffectiveToggles::for_crate(&eff_ws, &eff_meta);
            let os_enabled = toggles
                .enable
                .iter()
                .any(|t| t == "os_seam" || t.starts_with("os_seam::"));
            os_enabled && !eff_meta.file_allows_os(crate_rel)
        });

    (!policy.is_empty()).then_some(policy)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NativeLintConfig {
    pub rust_levels: BTreeMap<String, String>,
    pub clippy_levels: BTreeMap<String, String>,
    pub has_clippy_toml: bool,
    pub clippy_toml_disallowed: bool,
}

fn lint_level_from_toml(raw_val: &str) -> Option<String> {
    let val = raw_val.trim();
    if let Some(s) = toml_fields::string_value(val) {
        return Some(s);
    }
    if let Some(inner) = val.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let mut rest = Some(inner);
        while let Some(part) = rest {
            let (entry, next) = toml_fields::split_outside_quotes(part, ',');
            if let (k, Some(v)) = toml_fields::split_outside_quotes(entry, '=')
                && k.trim() == "level"
            {
                return toml_fields::string_value(v);
            }
            rest = next;
        }
    }
    None
}

fn is_enforced_level(level: &str) -> bool {
    matches!(level, "deny" | "forbid")
}

fn is_active_level(level: &str) -> bool {
    matches!(level, "warn" | "deny" | "forbid")
}

/// Parse `[workspace.lints.rust]`, `[workspace.lints.clippy]`, and optional `clippy.toml`.
pub fn parse_native_lints(workspace_cargo_toml: &str, clippy_toml: Option<&str>) -> NativeLintConfig {
    let mut cfg = NativeLintConfig::default();
    for (k, v) in toml_fields::fields(workspace_cargo_toml, "workspace.lints.rust") {
        if let Some(level) = lint_level_from_toml(&v) {
            cfg.rust_levels.insert(k, level);
        }
    }
    for (k, v) in toml_fields::fields(workspace_cargo_toml, "workspace.lints.clippy") {
        if let Some(level) = lint_level_from_toml(&v) {
            cfg.clippy_levels.insert(k, level);
        }
    }
    if let Some(raw) = clippy_toml {
        cfg.has_clippy_toml = true;
        let active: String = raw
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        cfg.clippy_toml_disallowed = active.contains("disallowed-types")
            || active.contains("disallowed-methods")
            || active.contains("disallowed-macros");
    }
    cfg
}

/// Returns true if a member crate's `Cargo.toml` inherits `[lints] workspace = true`
/// (or sets `[lints.rust] unsafe_code = "forbid"` explicitly).
pub fn crate_inherits_workspace_lints(member_cargo_toml: &str) -> bool {
    toml_fields::fields(member_cargo_toml, "lints")
        .into_iter()
        .any(|(k, v)| k == "workspace" && v.trim() == "true")
}

pub fn crate_has_native_forbid_unsafe(
    member_cargo_toml: &str,
    ws_lints: &NativeLintConfig,
    is_workspace_root: bool,
) -> bool {
    if toml_fields::fields(member_cargo_toml, "lints.rust")
        .into_iter()
        .any(|(k, v)| k == "unsafe_code" && lint_level_from_toml(&v).as_deref() == Some("forbid"))
    {
        return true;
    }
    let inherits = crate_inherits_workspace_lints(member_cargo_toml) || is_workspace_root;
    inherits
        && ws_lints
            .rust_levels
            .get("unsafe_code")
            .is_some_and(|l| l == "forbid")
}

impl NativeLintConfig {
    pub fn denies_clippy(&self, lint: &str) -> bool {
        self.clippy_levels
            .get(lint)
            .is_some_and(|l| is_enforced_level(l))
    }

    pub fn activates_clippy(&self, lint: &str) -> bool {
        self.clippy_levels
            .get(lint)
            .is_some_and(|l| is_active_level(l))
    }
}

/// Audit `[workspace.lints]`, `clippy.toml`, and member `[lints] workspace = true`
/// when `native_lints` is enabled in `[workspace.metadata.carnage]`.
pub fn audit_native_lint_config(
    ws_tiers: &WorkspaceTiers,
    ws_lints: &NativeLintConfig,
    members: &[(String, String, bool, bool)],
) -> Vec<BuildConfigGap> {
    let mut gaps = Vec::new();
    let mut required_clippy: Vec<(&str, &str)> = Vec::new();
    if ws_tiers.safe {
        required_clippy.extend([
            ("unwrap_used", "Enable `unwrap_used = \"deny\"` in `[workspace.lints.clippy]`"),
            ("expect_used", "Enable `expect_used = \"deny\"` in `[workspace.lints.clippy]`"),
            ("panic", "Enable `panic = \"deny\"` in `[workspace.lints.clippy]`"),
            ("todo", "Enable `todo = \"deny\"` in `[workspace.lints.clippy]`"),
            ("dbg_macro", "Enable `dbg_macro = \"deny\"` in `[workspace.lints.clippy]`"),
            (
                "let_underscore_must_use",
                "Enable `let_underscore_must_use = \"deny\"` in `[workspace.lints.clippy]`",
            ),
            (
                "undocumented_unsafe_blocks",
                "Enable `undocumented_unsafe_blocks = \"deny\"` in `[workspace.lints.clippy]`",
            ),
            (
                "disallowed_methods",
                "Enable `disallowed_methods = \"deny\"` in `[workspace.lints.clippy]`",
            ),
            (
                "disallowed_types",
                "Enable `disallowed_types = \"deny\"` in `[workspace.lints.clippy]`",
            ),
        ]);
    }
    if ws_tiers.live {
        required_clippy.push((
            "await_holding_lock",
            "Enable `await_holding_lock = \"deny\"` in `[workspace.lints.clippy]`",
        ));
    }
    if ws_tiers.fast {
        required_clippy.push((
            "large_enum_variant",
            "Enable `large_enum_variant = \"deny\"` in `[workspace.lints.clippy]`",
        ));
    }
    for (lint, suggestion) in required_clippy {
        if !ws_lints.activates_clippy(lint) {
            gaps.push(BuildConfigGap {
                build_system: "clippy".to_owned(),
                check: lint.to_owned(),
                file: "Cargo.toml".to_owned(),
                suggestion: suggestion.to_owned(),
            });
        }
    }
    if ws_tiers.safe && (!ws_lints.has_clippy_toml || !ws_lints.clippy_toml_disallowed) {
        gaps.push(BuildConfigGap {
            build_system: "clippy".to_owned(),
            check: "clippy_toml".to_owned(),
            file: "clippy.toml".to_owned(),
            suggestion: "Add `clippy.toml` with `disallowed-types` / `disallowed-methods`".to_owned(),
        });
    }
    for (crate_name, member_toml, is_root, has_override_grant) in members {
        if *is_root || *has_override_grant {
            continue;
        }
        if !crate_inherits_workspace_lints(member_toml) {
            gaps.push(BuildConfigGap {
                build_system: "lints".to_owned(),
                check: ["missing_workspace_lints::", crate_name.as_str()].concat(),
                file: [crate_name.as_str(), "/Cargo.toml"].concat(),
                suggestion: "Add `[lints]\nworkspace = true` so member inherits `[workspace.lints]`"
                    .to_owned(),
            });
        }
    }
    gaps
}

pub(crate) fn policy_lint(entry: &syn::Meta) -> bool {
    let path = match entry {
        syn::Meta::Path(path) => path,
        syn::Meta::NameValue(nv) => &nv.path,
        syn::Meta::List(_) => return false,
    };
    let tail = path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::");
    matches!(
        tail.as_str(),
        "unsafe_code"
            | "warnings"
            | "clippy::disallowed_types"
            | "clippy::disallowed_methods"
            | "clippy::disallowed_macros"
            | "clippy::unwrap_used"
            | "clippy::expect_used"
            | "clippy::panic"
            | "clippy::exit"
            | "clippy::let_underscore_must_use"
            | "clippy::indexing_slicing"
            | "clippy::await_holding_lock"
            | "clippy::undocumented_unsafe_blocks"
            | "clippy::cast_possible_truncation"
            | "clippy::all"
    )
}

pub(crate) fn attr_escapes_policy_lint(attr: &Attribute) -> bool {
    if attr.path().is_ident("allow") || attr.path().is_ident("expect") {
        return attr
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::token::Comma>::parse_terminated,
            )
            .is_ok_and(|entries| entries.iter().any(policy_lint));
    }
    if attr.path().is_ident("cfg_attr") {
        let Ok(entries) = attr.parse_args_with(
            syn::punctuated::Punctuated::<syn::Meta, syn::token::Comma>::parse_terminated,
        ) else {
            return false;
        };
        let mut iter = entries.iter();
        let Some(predicate) = iter.next() else {
            return false;
        };
        if cfg_meta_requires_test(predicate) {
            return false;
        }
        return iter.any(|nested| {
            let syn::Meta::List(list) = nested else {
                return false;
            };
            (list.path.is_ident("allow") || list.path.is_ident("expect"))
                && list
                    .parse_args_with(
                        syn::punctuated::Punctuated::<syn::Meta, syn::token::Comma>::parse_terminated,
                    )
                    .is_ok_and(|inner| inner.iter().any(policy_lint))
        });
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules_tiered::{
        TieredOptions, audit_tiered_file, parse_crate_meta, parse_workspace_tiers,
    };

    fn audit_src(src: &str) -> BTreeSet<String> {
        let parsed = syn::parse_file(src).expect("fixture");
        audit_os_seam_file("src/app.rs", &parsed)
    }

    #[test]
    fn os_seam_catches_evasions_and_ignores_valid_code() {
        let bad = audit_src(
            r#"
            use std::os::unix::fs as ufs;
            use std::os::unix::fs::*;
            use std::os::{unix::fs::symlink, raw::c_int};
            extern crate libc as c;
            use std::env as e;
            use std::process::Command as Cmd;

            #[cfg(all(unix, not(target_os = "ios")))]
            fn a() {
                let _ = ufs::symlink("a", "b");
                let _ = std::os::r#unix::fs::symlink("a", "b");
                let _ = e::var("HOME");
                let _ = std::env::var_os("USERPROFILE");
                let _ = Cmd::new("sh").arg("-c").arg("echo hi");
                let _ = std::process::Command::new("rustc").arg("-Wl,-rpath,/tmp");
            }

            #[cfg(any(test, unix))]
            fn prod_and_test() {}

            #[cfg_attr(windows, inline)]
            fn b() {
                if cfg!(windows) {
                    let _ = libc::getpid();
                }
            }
            "#,
        );
        assert!(bad.contains("os_seam src/app.rs::<module>::std_os"));
        assert!(bad.contains("os_seam src/app.rs::<module>::os_crate"));
        assert!(bad.contains("os_seam src/app.rs::a::os_cfg"));
        assert!(bad.contains("os_seam src/app.rs::a::std_os"));
        assert!(bad.contains("os_seam src/app.rs::a::os_env"));
        assert!(bad.contains("os_seam src/app.rs::a::os_shell"));
        assert!(bad.contains("os_seam src/app.rs::a::os_linker"));
        assert!(bad.contains("os_seam src/app.rs::prod_and_test::os_cfg"));
        assert!(bad.contains("os_seam src/app.rs::b::os_cfg"));
        assert!(bad.contains("os_seam src/app.rs::b::os_crate"));

        // Zero false positives on portable ABI, arch/feature cfgs, test-only code, Win32 guest strings, and local vars.
        let clean = audit_src(
            r#"
            use std::os::raw::c_int;

            #[cfg(target_arch = "aarch64")]
            #[cfg(feature = "simd")]
            fn portable(x: c_int) -> &'static str {
                let windows = x + 1;
                let metal = windows > 0;
                if metal { "kernel32.dll" } else { "demo.exe" }
            }

            fn strings_not_env() -> (&'static str, &'static str) {
                ("HOME", "sh")
            }

            #[cfg(all(test, unix))]
            mod tests {
                use std::os::unix::fs::PermissionsExt;
                #[test]
                fn ok_in_test() {
                    let _ = std::env::var("HOME");
                    let _ = std::process::Command::new("sh");
                }
            }
            "#,
        );
        assert!(clean.is_empty(), "unexpected false positives: {clean:?}");
    }

    #[test]
    fn os_seam_manifest_flags_unconditional_and_ungranted_os_deps() {
        let manifest = r#"
[package]
name = "demo"
version = "0.1.0"

[dependencies]
serde = "1"
libc = "0.2"
rustix.workspace = true

[dependencies.winapi]
version = "0.3"

[target.'cfg(target_os = "macos")'.dependencies]
mach2 = "0.4"

[dev-dependencies]
nix = "0.29"
"#;
        let denied = audit_os_seam_manifest("demo", manifest, false);
        assert!(denied.contains("os_seam demo::unconditional_os_dep::libc"));
        assert!(denied.contains("os_seam demo::os_dep::libc"));
        assert!(denied.contains("os_seam demo::unconditional_os_dep::rustix"));
        assert!(denied.contains("os_seam demo::os_dep::rustix"));
        assert!(denied.contains("os_seam demo::unconditional_os_dep::winapi"));
        assert!(denied.contains("os_seam demo::os_dep::winapi"));
        assert!(denied.contains("os_seam demo::os_dep::mach2"));
        assert!(!denied.iter().any(|k| k.contains("unconditional_os_dep::mach2")));
        assert!(!denied.iter().any(|k| k.contains("nix")));

        let allowed = audit_os_seam_manifest("demo", manifest, true);
        assert!(allowed.contains("os_seam demo::unconditional_os_dep::libc"));
        assert!(allowed.contains("os_seam demo::unconditional_os_dep::rustix"));
        assert!(allowed.contains("os_seam demo::unconditional_os_dep::winapi"));
        assert!(!allowed.iter().any(|k| k.contains("::os_dep::")));
    }

    #[test]
    fn allow_os_scoping_and_tcb_conflict() {
        let meta = parse_crate_meta(
            r#"[package.metadata.carnage]
allow_os = ["platform", "seed::os"]"#,
        );
        assert!(meta.file_allows_os("src/platform.rs"));
        assert!(meta.file_allows_os("src/seed/os.rs"));
        assert!(!meta.file_allows_os("src/platform_extra.rs"));
        assert!(!meta.file_allows_os("src/other/platform.rs"));

        let conflict = parse_crate_meta(
            r#"[package.metadata.carnage]
tcb = true
allow_os = ["platform"]"#,
        );
        assert!(
            conflict
                .config_conflicts("core")
                .contains("tcb core::conflicting_grants")
        );
    }

    #[test]
    fn escape_catches_allow_expect_cfg_attr_and_new_policy_lints() {
        let src = r#"
            #[allow(clippy::disallowed_macros)]
            fn a() {}

            #[expect(clippy::disallowed_methods, reason = "seam")]
            fn b() {}

            #[allow(clippy::exit)]
            fn c() {}

            #[expect(clippy::let_underscore_must_use)]
            fn d() {}

            #[cfg_attr(not(test), allow(clippy::unwrap_used))]
            fn e() {}

            #[cfg_attr(test, allow(clippy::unwrap_used))]
            fn test_only_ok() {}
        "#;
        let parsed = syn::parse_file(src).expect("fixture");
        let (_, keys) = audit_tiered_file(
            "demo",
            "src/lib.rs",
            &parsed,
            TieredOptions {
                safe: true,
                ..Default::default()
            },
        );
        for name in ["a", "b", "c", "d", "e"] {
            assert!(
                keys.contains(&format!("escape src/lib.rs::{name}::allow")),
                "missing escape for {name} in {keys:?}"
            );
        }
        assert!(!keys.contains("escape src/lib.rs::test_only_ok::allow"));
    }

    #[test]
    fn unsorted_read_dir_flags_unsorted_and_allows_sorted_or_btree() {
        let src = r#"
            use std::collections::BTreeSet;
            use std::fs;
            use std::path::Path;

            fn bad_direct(p: &Path) {
                for entry in fs::read_dir(p).unwrap() {
                    let _ = entry;
                }
            }

            fn bad_local(p: &Path) {
                let rd = fs::read_dir(p).unwrap();
                for entry in rd.flatten() {
                    let _ = entry;
                }
            }

            fn bad_if_let(p: &Path) {
                if let Ok(rd) = fs::read_dir(p) {
                    for entry in rd {
                        let _ = entry;
                    }
                }
            }

            fn ok_sorted_push(p: &Path) -> Vec<String> {
                let mut names = Vec::new();
                for entry in fs::read_dir(p).unwrap().flatten() {
                    names.push(entry.file_name().to_string_lossy().into_owned());
                }
                names.sort();
                names
            }

            fn ok_btree(p: &Path) -> BTreeSet<String> {
                let mut names = BTreeSet::new();
                for entry in fs::read_dir(p).unwrap().flatten() {
                    names.insert(entry.file_name().to_string_lossy().into_owned());
                }
                names
            }

            fn ok_collect_sort(p: &Path) {
                let mut entries: Vec<_> = fs::read_dir(p).unwrap().collect();
                entries.sort_by_key(|_| 0usize);
                for entry in entries {
                    let _ = entry;
                }
            }
        "#;
        let parsed = syn::parse_file(src).expect("fixture");
        let (_, keys) = audit_tiered_file(
            "demo",
            "src/lib.rs",
            &parsed,
            TieredOptions {
                unsorted_read_dir: true,
                ..Default::default()
            },
        );
        assert_eq!(
            keys,
            BTreeSet::from([
                "verify src/lib.rs::bad_direct::unsorted_read_dir".to_owned(),
                "verify src/lib.rs::bad_if_let::unsorted_read_dir".to_owned(),
                "verify src/lib.rs::bad_local::unsorted_read_dir".to_owned(),
            ])
        );
    }

    #[test]
    fn native_lints_parser_and_audit_detect_missing_config() {
        let ws_toml = r#"
[workspace]
members = ["a", "b"]

[workspace.metadata.carnage]
packs = ["fast", "safe", "live"]
enable = ["native_lints"]

[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = { level = "deny", priority = -1 }
"#;
        let tiers = parse_workspace_tiers(ws_toml);
        let lints = parse_native_lints(ws_toml, None);
        assert!(lints.denies_clippy("unwrap_used"));
        assert!(lints.denies_clippy("expect_used"));
        assert!(!lints.denies_clippy("panic"));
        let members = vec![
            ("a".to_owned(), "[lints]\nworkspace = true\n".to_owned(), false, false),
            ("b".to_owned(), "[package]\nname = \"b\"\n".to_owned(), false, false),
        ];
        assert!(crate_has_native_forbid_unsafe(&members[0].1, &lints, false));
        assert!(!crate_has_native_forbid_unsafe(&members[1].1, &lints, false));
        let gaps = audit_native_lint_config(&tiers, &lints, &members);
        let checks: BTreeSet<String> = gaps
            .iter()
            .map(|g| format!("{}::{}", g.build_system, g.check))
            .collect();
        assert!(checks.contains("clippy::panic"));
        assert!(checks.contains("clippy::await_holding_lock"));
        assert!(checks.contains("clippy::large_enum_variant"));
        assert!(checks.contains("clippy::clippy_toml"));
        assert!(checks.contains("lints::missing_workspace_lints::b"));
        assert!(!checks.contains("lints::missing_workspace_lints::a"));
        assert!(!checks.contains("clippy::unwrap_used"));
    }
}
