//! Fast `< 0.5 ms` `TyCtxt` policy pass for `carnage-driver`.
//!
//! Mirrors exact `DefId` / `Adt` policy lints from `clippy.toml` and `[workspace.lints]`
//! (`disallowed_methods`, `disallowed_types`, `unwrap_used`, `expect_used`, `exit`) plus
//! `os_seam` on already-typechecked edited functions.

use std::collections::BTreeSet;

use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::HirId;
use rustc_middle::ty::{self, TyCtxt};
use serde::{Deserialize, Serialize};

use crate::try_resolve_callee;

rustc_lint_defs::declare_tool_lint! { pub clippy::DISALLOWED_METHODS, Allow, "carnage policy mirror of clippy::disallowed_methods" }
rustc_lint_defs::declare_tool_lint! { pub clippy::DISALLOWED_TYPES, Allow, "carnage policy mirror of clippy::disallowed_types" }
rustc_lint_defs::declare_tool_lint! { pub clippy::UNWRAP_USED, Allow, "carnage policy mirror of clippy::unwrap_used" }
rustc_lint_defs::declare_tool_lint! { pub clippy::EXPECT_USED, Allow, "carnage policy mirror of clippy::expect_used" }
rustc_lint_defs::declare_tool_lint! { pub clippy::EXIT, Allow, "carnage policy mirror of clippy::exit" }

/// Register the mirrored `clippy::*` tool lints so `rustc`'s `LintParser` preserves
/// `#[allow(clippy::...)]`, `#[expect(clippy::...)]`, and `#[allow(clippy::all)]`
/// attributes instead of discarding unknown tool lints.
pub fn register_policy_lints(lint_store: &mut rustc_lint::LintStore) {
    let lints = [
        DISALLOWED_METHODS,
        DISALLOWED_TYPES,
        UNWRAP_USED,
        EXPECT_USED,
        EXIT,
    ];
    lint_store.register_lints(&lints);
    let ids: Vec<rustc_lint_defs::LintId> = lints
        .iter()
        .map(|l| rustc_lint_defs::LintId::of(l))
        .collect();
    lint_store.register_group(true, "clippy::all", Some("clippy_all"), ids);
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct PolicyRequest {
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

impl PolicyRequest {
    pub fn is_empty(&self) -> bool {
        self.disallowed_types.is_empty()
            && self.disallowed_methods.is_empty()
            && !self.deny_unwrap
            && !self.deny_expect
            && !self.deny_exit
            && !self.deny_os_seam
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub struct PolicyViolation {
    pub lint: String,
    pub def_path: String,
    pub target: String,
}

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
];

const OS_CRATES: &[&str] = &[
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

/// Strip generic turbofish/angle-bracket segments from a `tcx.def_path_str` output
/// (e.g. `core::option::Option::<i32>::unwrap` -> `core::option::Option::unwrap`).
pub fn strip_generics(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut depth = 0usize;
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if depth == 0 && bytes[i..].starts_with(b"::<") {
            depth = 1;
            i += 3;
            continue;
        }
        match bytes[i] {
            b'<' => depth += 1,
            b'>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(bytes[i] as char),
            _ => {}
        }
        i += 1;
    }
    out
}

fn split_crate_and_rest(path: &str) -> (&str, &str) {
    path.split_once("::").unwrap_or((path, ""))
}

fn std_equiv_crate(actual: &str, configured: &str) -> bool {
    if actual == configured {
        return true;
    }
    matches!(
        (actual, configured),
        ("core" | "alloc", "std") | ("std", "core" | "alloc")
    )
}

/// Exact normalized `DefPath` matcher bridging `std::` re-exports of `core::`/`alloc::` items
/// (such as `alloc::collections::linked_list::LinkedList` matching `std::collections::LinkedList`).
pub fn def_path_matches_configured(actual_raw: &str, configured_raw: &str) -> bool {
    let actual = strip_generics(actual_raw);
    let configured = configured_raw.trim().trim_start_matches("::");
    if actual == configured {
        return true;
    }
    let (a_crate, a_rest) = split_crate_and_rest(&actual);
    let (c_crate, c_rest) = split_crate_and_rest(configured);
    if !std_equiv_crate(a_crate, c_crate) {
        return false;
    }
    if a_rest == c_rest {
        return true;
    }
    // Handle standard-library private single-module re-exports like
    // `alloc::collections::linked_list::LinkedList` vs `std::collections::LinkedList`
    // and `std::sys::...` vs `std::...`: compare all segments except one private
    // snake_case parent segment immediately before the type/fn name.
    let a_segs: Vec<&str> = a_rest.split("::").collect();
    let c_segs: Vec<&str> = c_rest.split("::").collect();
    if a_segs.len() == c_segs.len() + 1
        && a_segs.last() == c_segs.last()
        && a_segs[..c_segs.len() - 1] == c_segs[..c_segs.len() - 1]
    {
        return true;
    }
    false
}

fn is_os_seam_def_path(actual_raw: &str) -> bool {
    let actual = strip_generics(actual_raw);
    let segs: Vec<&str> = actual.split("::").collect();
    let Some(&first) = segs.first() else {
        return false;
    };
    if OS_CRATES.contains(&first) {
        return true;
    }
    first == "std"
        && segs.get(1) == Some(&"os")
        && segs.get(2).is_some_and(|s| OS_STD_SUBMODULES.contains(s))
}

fn is_unwrap_def_path(actual: &str) -> bool {
    let s = strip_generics(actual);
    matches!(
        s.as_str(),
        "core::option::Option::unwrap"
            | "std::option::Option::unwrap"
            | "core::result::Result::unwrap"
            | "std::result::Result::unwrap"
    )
}

fn is_expect_def_path(actual: &str) -> bool {
    let s = strip_generics(actual);
    matches!(
        s.as_str(),
        "core::option::Option::expect"
            | "std::option::Option::expect"
            | "core::result::Result::expect"
            | "std::result::Result::expect"
    )
}

fn is_exit_def_path(actual: &str) -> bool {
    strip_generics(actual) == "std::process::exit"
}

#[cfg(not(carnage_rustc_1_103))]
fn snippet_allows_lint(snippet: &str, lint: &str) -> bool {
    let Ok(parsed) = syn::parse_str::<syn::File>(&format!("{snippet}\nfn _dummy() {{}}")) else {
        // Handle inner attributes (`#![allow(...)]`).
        let Ok(inner_file) = syn::parse_str::<syn::File>(snippet) else {
            return false;
        };
        return attrs_allow_lint(&inner_file.attrs, lint);
    };
    parsed
        .items
        .first()
        .and_then(|item| match item {
            syn::Item::Fn(f) => Some(attrs_allow_lint(&f.attrs, lint)),
            _ => None,
        })
        .unwrap_or(false)
}

#[cfg(not(carnage_rustc_1_103))]
fn meta_matches_lint(meta: &syn::Meta, lint: &str) -> bool {
    let path = match meta {
        syn::Meta::Path(p) => p,
        syn::Meta::NameValue(nv) => &nv.path,
        syn::Meta::List(_) => return false,
    };
    let tail = path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::");
    tail == lint || tail == "clippy::all" || tail == "warnings"
}

#[cfg(not(carnage_rustc_1_103))]
fn attrs_allow_lint(attrs: &[syn::Attribute], lint: &str) -> bool {
    for attr in attrs {
        if (attr.path().is_ident("allow") || attr.path().is_ident("expect"))
            && attr
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                )
                .is_ok_and(|entries| entries.iter().any(|m| meta_matches_lint(m, lint)))
        {
            return true;
        }
    }
    false
}

#[cfg(not(carnage_rustc_1_103))]
fn snippet_is_test_attr(snippet: &str) -> bool {
    let compact: String = snippet.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "#[test]"
        || compact.ends_with("::test]")
        || compact.contains("#[cfg(test)]")
        || compact.contains("#[cfg(all(test,")
        || compact.contains(",test))]")
}

#[cfg(carnage_rustc_1_103)]
fn node_context_flags<'tcx>(tcx: TyCtxt<'tcx>, hir_id: HirId, lint: &str) -> (bool, bool) {
    use rustc_attr_ir::lint::LintCheckKind;
    use rustc_attr_ir::{Attribute, AttributeKind};
    let mut allowed = false;
    let mut in_test = false;
    for id in std::iter::once(hir_id).chain(tcx.hir_parent_id_iter(hir_id)) {
        for attr in tcx.hir_attrs(id) {
            if let Attribute::Parsed(kind) = attr {
                match kind {
                    AttributeKind::LintCheck(checks) => {
                        for check in checks {
                            if matches!(check.kind, LintCheckKind::Allow | LintCheckKind::Expect) {
                                let name = check.lint_name_normalized.name.as_str();
                                let matched = match (check.lint_name_normalized.tool, lint.split_once("::")) {
                                    (Some(tool), Some((t, n))) => {
                                        tool.as_str() == t && (name == n || name == "all")
                                    }
                                    (None, _) => name == "warnings" || name == lint,
                                    _ => false,
                                };
                                if matched {
                                    allowed = true;
                                }
                            }
                        }
                    }
                    AttributeKind::RustcTestMarker(_) | AttributeKind::RustcTestEntrypointMarker => {
                        in_test = true;
                    }
                    _ => {}
                }
            }
        }
        if allowed && in_test {
            break;
        }
    }
    (allowed, in_test)
}

#[cfg(not(carnage_rustc_1_103))]
fn node_context_flags<'tcx>(tcx: TyCtxt<'tcx>, hir_id: HirId, lint: &str) -> (bool, bool) {
    let sm = tcx.sess.source_map();
    let mut allowed = false;
    let mut in_test = false;
    for id in std::iter::once(hir_id).chain(tcx.hir_parent_id_iter(hir_id)) {
        for attr in tcx.hir_attrs(id) {
            if let Ok(snippet) = sm.span_to_snippet(attr.span) {
                if !allowed && snippet_allows_lint(&snippet, lint) {
                    allowed = true;
                }
                if !in_test && snippet_is_test_attr(&snippet) {
                    in_test = true;
                }
            }
        }
        if allowed && in_test {
            break;
        }
    }
    (allowed, in_test)
}

fn check_callee<'tcx>(
    tcx: TyCtxt<'tcx>,
    caller_path: &str,
    hir_id: HirId,
    resolved: DefId,
    policy: &PolicyRequest,
    out: &mut BTreeSet<PolicyViolation>,
) {
    let raw_target = tcx.def_path_str(resolved);
    let target = strip_generics(&raw_target);

    for disallowed in &policy.disallowed_methods {
        if def_path_matches_configured(&target, disallowed) {
            let (allowed, _) = node_context_flags(tcx, hir_id, "clippy::disallowed_methods");
            if !allowed {
                out.insert(PolicyViolation {
                    lint: "clippy::disallowed_methods".to_owned(),
                    def_path: caller_path.to_owned(),
                    target: disallowed.clone(),
                });
            }
        }
    }

    if policy.deny_unwrap && is_unwrap_def_path(&target) {
        let (allowed, in_test) = node_context_flags(tcx, hir_id, "clippy::unwrap_used");
        if !allowed && !(policy.allow_unwrap_in_tests && in_test) {
            out.insert(PolicyViolation {
                lint: "clippy::unwrap_used".to_owned(),
                def_path: caller_path.to_owned(),
                target: target.clone(),
            });
        }
    }

    if policy.deny_expect && is_expect_def_path(&target) {
        let (allowed, in_test) = node_context_flags(tcx, hir_id, "clippy::expect_used");
        if !allowed && !(policy.allow_expect_in_tests && in_test) {
            out.insert(PolicyViolation {
                lint: "clippy::expect_used".to_owned(),
                def_path: caller_path.to_owned(),
                target: target.clone(),
            });
        }
    }

    if policy.deny_exit && is_exit_def_path(&target) {
        let (allowed, _) = node_context_flags(tcx, hir_id, "clippy::exit");
        if !allowed {
            out.insert(PolicyViolation {
                lint: "clippy::exit".to_owned(),
                def_path: caller_path.to_owned(),
                target: target.clone(),
            });
        }
    }

    if policy.deny_os_seam && is_os_seam_def_path(&target) {
        let (_, in_test) = node_context_flags(tcx, hir_id, "os_seam");
        if !in_test {
            out.insert(PolicyViolation {
                lint: "os_seam".to_owned(),
                def_path: caller_path.to_owned(),
                target,
            });
        }
    }
}

/// Audit a single already-typechecked `LocalDefId` against `PolicyRequest` in `< 0.5 ms`.
pub fn audit_def_policy<'tcx>(
    tcx: TyCtxt<'tcx>,
    local_def_id: LocalDefId,
    policy: &PolicyRequest,
    out: &mut BTreeSet<PolicyViolation>,
) {
    if policy.is_empty() || tcx.is_typeck_child(local_def_id.to_def_id()) {
        return;
    }
    if tcx.hir_maybe_body_owned_by(local_def_id).is_none() {
        return;
    }

    let caller_path = tcx.def_path_str(local_def_id.to_def_id());
    let typeck = tcx.typeck(local_def_id);
    let owner_id = rustc_hir::OwnerId {
        def_id: local_def_id,
    };

    for (local_id, &ty) in typeck
        .node_types()
        .items()
        .into_sorted_stable_ord_by_key(|(id, _)| id)
    {
        let hir_id = HirId {
            owner: owner_id,
            local_id,
        };

        #[cfg(carnage_rustc_1_103)]
        let fn_def = match ty.kind() {
            ty::FnDef(callee_def_id, args) => {
                args.no_bound_vars().map(|args| (callee_def_id, args))
            }
            _ => None,
        };
        #[cfg(not(carnage_rustc_1_103))]
        let fn_def = match ty.kind() {
            &ty::FnDef(callee_def_id, args) => Some((callee_def_id, args)),
            _ => None,
        };
        if let Some((callee_def_id, args)) = fn_def {
            let resolved = try_resolve_callee(tcx, local_def_id, callee_def_id, args);
            check_callee(tcx, &caller_path, hir_id, resolved, policy, out);
        }

        if !policy.disallowed_types.is_empty() || policy.deny_os_seam {
            for arg in ty.walk() {
                let Some(inner_ty) = arg.as_type() else {
                    continue;
                };
                let ty::Adt(adt_def, _) = inner_ty.kind() else {
                    continue;
                };
                let adt_path = strip_generics(&tcx.def_path_str(adt_def.did()));
                for disallowed in &policy.disallowed_types {
                    if def_path_matches_configured(&adt_path, disallowed) {
                        let (allowed, _) =
                            node_context_flags(tcx, hir_id, "clippy::disallowed_types");
                        if !allowed {
                            out.insert(PolicyViolation {
                                lint: "clippy::disallowed_types".to_owned(),
                                def_path: caller_path.clone(),
                                target: disallowed.clone(),
                            });
                        }
                    }
                }
                if policy.deny_os_seam && is_os_seam_def_path(&adt_path) {
                    let (_, in_test) = node_context_flags(tcx, hir_id, "os_seam");
                    if !in_test {
                        out.insert(PolicyViolation {
                            lint: "os_seam".to_owned(),
                            def_path: caller_path.clone(),
                            target: adt_path,
                        });
                    }
                }
            }
        }
    }

    for (local_id, &res) in typeck
        .type_dependent_defs()
        .items()
        .into_sorted_stable_ord_by_key(|(id, _)| id)
    {
        if let Ok((DefKind::Fn | DefKind::AssocFn, callee_def_id)) = res {
            let hir_id = HirId {
                owner: owner_id,
                local_id,
            };
            let resolved = if let Some(args) = typeck.node_args_opt(hir_id) {
                try_resolve_callee(tcx, local_def_id, callee_def_id, args)
            } else {
                callee_def_id
            };
            check_callee(tcx, &caller_path, hir_id, resolved, policy, out);
        }
    }
}

pub fn format_policy_violations(violations: &[PolicyViolation]) -> String {
    let mut out = String::new();
    for v in violations {
        out.push_str("error[");
        out.push_str(&v.lint);
        out.push_str("]: ");
        out.push_str(&v.def_path);
        out.push_str(" uses disallowed `");
        out.push_str(&v.target);
        out.push_str("`\n");
    }
    out
}
