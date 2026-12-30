use super::*;
use std::path::Path;

#[test]
fn bench_ws_callgraph_scopes_compute_score_inner() {
    let ws = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/bench-ws");
    if !ws.exists() {
        return;
    }
    let state = WorkspaceState::discover(&ws).unwrap();
    let cg = CallGraph::build(&state);
    let plan = cg.impacted_tests(&["bench-core::compute_score_inner".into()]);
    let imp_names: BTreeSet<&str> = plan
        .impacted_tests
        .iter()
        .map(|t| t.test_name.as_str())
        .collect();
    let skip_names: BTreeSet<&str> = plan
        .skipped_tests
        .iter()
        .map(|t| t.test_name.as_str())
        .collect();

    assert!(imp_names.contains("tests::test_compute_score_basic"));
    assert!(imp_names.contains("tests::test_engine_quick_score"));
    assert!(imp_names.contains("tests::test_handle_request"));
    assert!(imp_names.contains("tests::test_run_sample"));

    // Unrelated tests MUST be skipped!
    assert!(skip_names.contains("tests::test_format_label_unrelated"));
    assert!(skip_names.contains("tests::test_const_and_rpit"));
    assert!(skip_names.contains("tests::test_render_rows_unrelated"));
}

#[test]
fn symbol_diff_unreferenced_pub_fn_impacts_only_defining_crate() {
    let ws = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/bench-ws");
    if !ws.exists() {
        return;
    }
    let state = WorkspaceState::discover(&ws).unwrap();
    let old = SymbolIndex::build(&state);
    let mut new = old.clone();

    // `bench-core::iter_weights` is exported but unreferenced by downstream crates.
    assert!(old.exported_hashes.contains_key("bench-core::iter_weights"));
    assert!(!old.reverse_refs.contains_key("bench-core::iter_weights"));

    new.exported_hashes
        .insert("bench-core::iter_weights".into(), "changed-hash".into());
    let impacted = impacted_crates_for_symbol_diff(&old, &new);
    let expected: BTreeSet<String> = ["bench-core".to_string()].into_iter().collect();
    assert_eq!(
        impacted, expected,
        "expected only defining crate, got {impacted:?}"
    );
}

#[test]
fn symbol_diff_compute_score_impacts_only_referencing_crates() {
    let ws = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/bench-ws");
    if !ws.exists() {
        return;
    }
    let state = WorkspaceState::discover(&ws).unwrap();
    let old = SymbolIndex::build(&state);
    let mut new = old.clone();

    assert!(old.exported_hashes.contains_key("bench-core::compute_score"));
    assert!(old.exported_hashes.contains_key("bench-core::Record"));
    assert!(old.exported_hashes.contains_key("bench-core::Scorer"));

    new.exported_hashes
        .insert("bench-core::compute_score".into(), "changed-hash".into());
    let impacted = impacted_crates_for_symbol_diff(&old, &new);
    let expected: BTreeSet<String> = ["bench-core".to_string(), "bench-engine".to_string()]
        .into_iter()
        .collect();
    assert_eq!(impacted, expected);

    // Removing a referenced symbol yields the same impacted crate set.
    let mut removed = old.clone();
    removed.exported_hashes.remove("bench-core::compute_score");
    assert_eq!(impacted_crates_for_symbol_diff(&old, &removed), expected);
}

#[test]
fn symbol_diff_adding_unused_pub_fn_scopes_to_defining_crate_only() {
    let old = SymbolIndex::default();
    let mut new = SymbolIndex::default();
    new.exported_hashes
        .insert("label::brand_new_helper".into(), "hash_v1".into());
    let impacted = impacted_crates_for_symbol_diff(&old, &new);
    assert_eq!(impacted, BTreeSet::from(["label".to_string()]));
}

#[test]
fn symbol_diff_reexport_and_wildcard_rdeps_never_false_green() {
    let mut old = SymbolIndex::default();
    old.exported_hashes
        .insert("label::check_target_name".into(), "hash_v1".into());
    old.conservative_rdeps
        .entry("label".into())
        .or_default()
        .insert("loading".into());
    let mut new = old.clone();
    new.exported_hashes
        .insert("label::check_target_name".into(), "hash_v2".into());
    let impacted = impacted_crates_for_symbol_diff(&old, &new);
    assert!(
        impacted.contains("label"),
        "defining crate must always be checked"
    );
    assert!(
        impacted.contains("loading"),
        "downstream crate with `pub use label` must fail closed and be checked"
    );
}

#[test]
fn symbol_index_qualifies_submodule_files_and_tracks_renamed_deps() {
    let ws = std::env::temp_dir().join(format!(
        "carnage_sym_mod_rename_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/a\", \"crates/b\"]\n",
    )
    .unwrap();
    fs::create_dir_all(ws.join("crates/a/src")).unwrap();
    fs::write(
        ws.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(ws.join("crates/a/src/lib.rs"), "pub mod foo;\n").unwrap();
    fs::write(
        ws.join("crates/a/src/foo.rs"),
        "pub fn bar(x: i32) -> i32 { x }\n",
    )
    .unwrap();

    fs::create_dir_all(ws.join("crates/b/src")).unwrap();
    fs::write(
        ws.join("crates/b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nrenamed_a = { package = \"a\", path = \"../a\" }\n",
    )
    .unwrap();
    fs::write(
        ws.join("crates/b/src/lib.rs"),
        "pub fn call() -> i32 { renamed_a::foo::bar(1) }\n",
    )
    .unwrap();

    let state = WorkspaceState::discover(&ws).unwrap();
    let idx = SymbolIndex::build(&state);
    assert!(
        idx.exported_hashes.contains_key("a::foo::bar"),
        "submodule symbol must be qualified as a::foo::bar, got {:?}",
        idx.exported_hashes.keys().collect::<Vec<_>>()
    );
    assert!(
        idx.conservative_rdeps
            .get("a")
            .is_some_and(|s| s.contains("b")),
        "renamed dependency crate `b` must be in conservative_rdeps for `a`: {:?}",
        idx.conservative_rdeps
    );
    let _ = fs::remove_dir_all(&ws);
}

#[allow(clippy::disallowed_types)]
fn tmp_ws(tag: &str, pkg: &str) -> PathBuf {
    let ws = std::env::temp_dir().join(format!(
        "carnage_cg_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        format!("[package]\nname = \"{pkg}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
    )
    .unwrap();
    ws
}

#[test]
fn integration_test_does_not_collide_with_mod_test_unit_test() {
    let ws = tmp_ws("integ_collision", "demo");
    fs::create_dir_all(ws.join("tests")).unwrap();
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn f() -> u64 { 1 }\n#[cfg(test)]\nmod test { mod api { #[test] fn works() {} } }\n",
    )
    .unwrap();
    fs::write(
        ws.join("tests/api.rs"),
        "#[test]\nfn works() { assert_eq!(demo::f(), 1); }\n",
    )
    .unwrap();

    let cg = CallGraph::build(&WorkspaceState::discover(&ws).unwrap());
    assert_eq!(
        cg.tests.len(),
        2,
        "distinct unit and integration tests: {:?}",
        cg.tests
    );
    let plan = cg.impacted_tests(&["demo::f".into()]);
    assert_eq!(plan.impacted_tests.len(), 1);
    assert_eq!(plan.impacted_tests[0].test_target.as_deref(), Some("api"));
    assert_eq!(plan.impacted_tests[0].test_name, "works");
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn repeated_include_expands_both_modules() {
    let ws = tmp_ws("repeat_include", "rep");
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn compute(b: bool) -> u64 { if b { 1 } else { 0 } }\n#[cfg(test)]\nmod a { include!(\"case.rs\"); }\n#[cfg(test)]\nmod b { include!(\"case.rs\"); }\n",
    )
    .unwrap();
    fs::write(
        ws.join("src/case.rs"),
        "#[test]\nfn check() { assert_eq!(super::compute(module_path!().ends_with(\"::b\")), 0); }\n",
    )
    .unwrap();

    let cg = CallGraph::build(&WorkspaceState::discover(&ws).unwrap());
    let names: BTreeSet<&str> = cg.tests.iter().map(|t| t.test_name.as_str()).collect();
    assert_eq!(names, BTreeSet::from(["a::check", "b::check"]));
    let plan = cg.impacted_tests(&["rep::compute".into()]);
    let imp: BTreeSet<&str> = plan
        .impacted_tests
        .iter()
        .map(|t| t.test_name.as_str())
        .collect();
    assert_eq!(imp, BTreeSet::from(["a::check", "b::check"]));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn proptest_strategy_dependency_marks_property_test_impacted() {
    let ws = tmp_ws("proptest_strat", "prop_demo");
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn f() -> u64 { 1 }\npub fn cfg_cases() -> u32 { 4 }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    proptest! {\n        #![proptest_config(cfg_cases())]\n        #[test]\n        fn law(x in Just(f())) { prop_assert_eq!(x, 1); }\n    }\n}\n",
    )
    .unwrap();

    let cg = CallGraph::build(&WorkspaceState::discover(&ws).unwrap());
    assert!(
        cg.impacted_tests(&["prop_demo::f".into()])
            .impacted_tests
            .iter()
            .any(|t| t.test_name == "tests::law")
    );
    assert!(
        cg.impacted_tests(&["prop_demo::cfg_cases".into()])
            .impacted_tests
            .iter()
            .any(|t| t.test_name == "tests::law")
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn lib_and_bin_same_named_tests_never_collide() {
    let ws = tmp_ws("lib_bin_collision", "dual");
    fs::create_dir_all(ws.join("src/bin")).unwrap();
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn f() -> u64 { 1 }\n#[test]\nfn same_name() {}\n",
    )
    .unwrap();
    fs::write(
        ws.join("src/main.rs"),
        "fn main() {}\n#[test]\nfn same_name() { assert_eq!(dual::f(), 1); }\n",
    )
    .unwrap();
    fs::write(
        ws.join("src/bin/extra.rs"),
        "fn main() {}\n#[test]\nfn same_name() { assert_eq!(dual::f(), 1); }\n",
    )
    .unwrap();

    let cg = CallGraph::build(&WorkspaceState::discover(&ws).unwrap());
    assert_eq!(
        cg.tests.len(),
        3,
        "lib, main bin, and extra bin tests must remain distinct: {:?}",
        cg.tests
    );
    let plan = cg.impacted_tests(&["dual::f".into()]);
    let targets: BTreeSet<TestTarget> = plan.impacted_tests.iter().map(TestEntry::target).collect();
    assert_eq!(
        targets,
        BTreeSet::from([TestTarget::Bin("dual".into()), TestTarget::Bin("extra".into())])
    );
    assert_eq!(plan.skipped_tests.len(), 1);
    assert_eq!(plan.skipped_tests[0].target(), TestTarget::Lib);
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn included_independent_integration_test_target_stays_in_callgraph() {
    let ws = tmp_ws("inc_integ_target", "inc_integ");
    fs::create_dir_all(ws.join("tests")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn f() -> u64 { 1 }\n").unwrap();
    fs::write(
        ws.join("tests/common.rs"),
        "#[test]\nfn shared_case() { assert_eq!(inc_integ::f(), 1); }\n",
    )
    .unwrap();
    fs::write(
        ws.join("tests/api.rs"),
        "include!(\"common.rs\");\n#[test]\nfn api_only() { assert_eq!(1, 1); }\n",
    )
    .unwrap();

    let cg = CallGraph::build(&WorkspaceState::discover(&ws).unwrap());
    let targets: BTreeSet<(TestTarget, String)> = cg
        .tests
        .iter()
        .map(|t| (t.target(), t.test_name.clone()))
        .collect();
    assert!(targets.contains(&(TestTarget::Integration("api".into()), "shared_case".into())));
    assert!(targets.contains(&(
        TestTarget::Integration("common".into()),
        "shared_case".into()
    )));
    let imp_targets: BTreeSet<TestTarget> = cg
        .impacted_tests(&["inc_integ::f".into()])
        .impacted_tests
        .iter()
        .map(TestEntry::target)
        .collect();
    assert_eq!(
        imp_targets,
        BTreeSet::from([
            TestTarget::Integration("api".into()),
            TestTarget::Integration("common".into()),
        ])
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn proptest_nested_strategy_macro_marks_crate_unresolved() {
    let ws = tmp_ws("proptest_nested_mac", "prop_mac");
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn f() -> u64 { 1 }\nmacro_rules! strat { () => { Just(f()) }; }\n#[cfg(test)]\nmod tests { use super::*; proptest! { #[test] fn law(x in strat!()) { prop_assert_eq!(x, 1); } } }\n",
    )
    .unwrap();
    assert!(
        collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws).unwrap())
            .contains("prop_mac")
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn proptest_aliased_vec_strategy_macro_marks_crate_unresolved() {
    let ws = tmp_ws("proptest_alias_vec", "prop_vec");
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn f() -> u64 { 1 }\nmod foo { #[macro_export] macro_rules! bar { () => { crate::f() }; } pub use bar; }\n#[cfg(test)]\nmod tests { use crate::foo::bar as vec; proptest! { #[test] fn law(x in vec!()) { prop_assert_eq!(x, 1); } } }\n",
    )
    .unwrap();
    assert!(
        collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws).unwrap())
            .contains("prop_vec")
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn root_wrapper_macro_injecting_calls_into_test_marks_crate_unresolved() {
    let ws = tmp_ws("root_wrap_mac", "wrap_mac");
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn f() -> u64 { 1 }\nmacro_rules! wrap_test { (#[test] fn $n:ident() { $($b:tt)* }) => { #[test] fn $n() { assert_eq!(f(), 1); $($b)* } }; }\nwrap_test! { #[test] fn t() {} }\n",
    )
    .unwrap();
    let state = WorkspaceState::discover(&ws).unwrap();
    assert!(collect_unresolved_test_macro_crates(&state).contains("wrap_mac"));
    assert!(CallGraph::build(&state).tests.is_empty());
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn expression_include_inside_assert_eq_marks_crate_unresolved() {
    let ws = tmp_ws("expr_inc_assert", "inc_assert");
    fs::write(ws.join("src/n.inc"), "1u64\n").unwrap();
    fs::write(
        ws.join("src/lib.rs"),
        "#[test]\nfn check() { assert_eq!(include!(\"n.inc\"), 1); }\n",
    )
    .unwrap();
    assert!(
        collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws).unwrap())
            .contains("inc_assert")
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn use_as_alias_call_marks_test_impacted_for_original_fn() {
    let ws = tmp_ws("use_as_alias", "alias_demo");
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn g() -> i64 { 1 }\npub fn h() -> i64 { 2 }\n#[cfg(test)]\nmod tests {\n    use super::g as alias;\n    #[test]\n    fn test_a() { assert_eq!(alias(), 1); }\n    #[test]\n    fn test_nested() { if true { use super::h as h_alias; assert_eq!(h_alias(), 2); } }\n    #[test]\n    fn test_unrelated() { assert_eq!(1, 1); }\n}\n",
    )
    .unwrap();
    let cg = CallGraph::build(&WorkspaceState::discover(&ws).unwrap());
    let res_g = cg.impacted_tests(&["alias_demo::g".into()]);
    let imp_g: BTreeSet<&str> = res_g
        .impacted_tests
        .iter()
        .map(|t| t.test_name.as_str())
        .collect();
    assert_eq!(imp_g, BTreeSet::from(["tests::test_a"]));
    let res_h = cg.impacted_tests(&["alias_demo::h".into()]);
    let imp_h: BTreeSet<&str> = res_h
        .impacted_tests
        .iter()
        .map(|t| t.test_name.as_str())
        .collect();
    assert_eq!(imp_h, BTreeSet::from(["tests::test_nested"]));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn custom_path_proptest_wrapper_fails_closed_as_unresolved() {
    let ws = tmp_ws("custom_proptest", "cust_prop");
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn f() -> u64 { 1 }\nmod custom { #[macro_export] macro_rules! proptest { ($($tt:tt)*) => { $($tt)* }; } pub use proptest; }\ncustom::proptest! { #[test] fn t() {} }\n",
    )
    .unwrap();
    let state = WorkspaceState::discover(&ws).unwrap();
    assert!(collect_unresolved_test_macro_crates(&state).contains("cust_prop"));
    assert!(CallGraph::build(&state).tests.is_empty());
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn nested_block_scoped_macro_alias_shadows_builtin_vec() {
    let ws = tmp_ws("nested_block_vec", "blk_vec");
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn f() -> u64 { 1 }\nmod foo { #[macro_export] macro_rules! bar { () => { crate::f() }; } pub use bar; }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn hidden_in_block() { { use crate::foo::bar as vec; assert_eq!(vec!(), 1); } }\n    #[test]\n    fn hidden_in_if() { if true { use crate::foo::bar as assert_eq; assert_eq!(); } }\n}\n",
    )
    .unwrap();
    assert!(
        collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws).unwrap())
            .contains("blk_vec")
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn trait_impl_and_default_method_sinks_flag_unresolved_trait_dispatch_without_colliding_on_pub_fn() {
    let ws = tmp_ws("trait_dispatch_sinks", "tdemo");
    fs::write(
        ws.join("src/lib.rs"),
        r#"use std::fmt;
use std::ops::{Add, Deref};

pub struct Score(pub u32);
pub struct Wrap(pub u32);

fn add_inner(x: u32, y: u32) -> u32 { x + y }
fn fmt_inner(x: u32) -> u32 { x + 1 }
fn deref_inner(w: &Wrap) -> &u32 { &w.0 }
fn drop_inner() {}
fn default_inner() -> u32 { 7 }

pub fn add(x: u32, y: u32) -> u32 { x + y }

impl Add for Score {
    type Output = Score;
    fn add(self, rhs: Score) -> Score { Score(add_inner(self.0, rhs.0)) }
}
impl fmt::Display for Score {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", fmt_inner(self.0)) }
}
impl Deref for Wrap {
    type Target = u32;
    fn deref(&self) -> &u32 { deref_inner(self) }
}
impl Drop for Score {
    fn drop(&mut self) { drop_inner(); }
}
pub trait Compute {
    fn compute(&self) -> u32 { default_inner() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direct_pub_add() { assert_eq!(add(1, 2), 3); }
    #[test]
    fn unrelated() { assert_eq!(1, 1); }
}
"#,
    )
    .unwrap();

    let cg = CallGraph::build(&WorkspaceState::discover(&ws).unwrap());
    for sym in [
        "tdemo::add_inner",
        "tdemo::fmt_inner",
        "tdemo::deref_inner",
        "tdemo::drop_inner",
        "tdemo::default_inner",
    ] {
        let plan = cg.impacted_tests(&[sym.into()]);
        assert!(
            plan.has_unresolved_trait_dispatch,
            "{sym} reaches a trait-impl/default sink and must set has_unresolved_trait_dispatch"
        );
    }

    // Same-named free `pub fn add` MUST NOT collide with `impl Add for Score { fn add }`.
    let direct_plan = cg.impacted_tests(&["tdemo::add".into()]);
    assert!(
        !direct_plan.has_unresolved_trait_dispatch,
        "free pub fn add must not collide with trait impl method key"
    );
    let imp: BTreeSet<&str> = direct_plan
        .impacted_tests
        .iter()
        .map(|t| t.test_name.as_str())
        .collect();
    assert_eq!(imp, BTreeSet::from(["tests::direct_pub_add"]));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn non_test_helper_invoking_external_macro_marks_crate_unresolved() {
    let ws = tmp_ws("helper_ext_macro", "helper_mac");
    fs::write(
        ws.join("src/lib.rs"),
        "fn answer() -> u32 { provider::add_scores!(1, 2) }\n#[test]\nfn via_helper() { assert_eq!(answer(), 3); }\n",
    )
    .unwrap();
    assert!(
        collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws).unwrap())
            .contains("helper_mac")
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn static_const_and_associated_const_tables_wire_edges_and_opaque_sinks() {
    let ws = tmp_ws("static_const_tables", "tbl_demo");
    fs::write(
        ws.join("src/lib.rs"),
        r#"pub fn f_static(x: u32) -> u32 { x + 1 }
pub fn f_const(x: u32) -> u32 { x + 2 }
pub fn f_inherent(x: u32) -> u32 { x + 3 }
pub fn f_trait_impl(x: u32) -> u32 { x + 4 }
pub fn f_trait_def(x: u32) -> u32 { x + 5 }
pub fn f_anon_const(x: u32) -> u32 { x + 6 }
pub fn f_used_static(x: u32) -> u32 { x + 7 }
pub fn f_link_section(x: u32) -> u32 { x + 8 }

pub static TABLE: [fn(u32) -> u32; 1] = [f_static];
pub const FN_PTR: fn(u32) -> u32 = f_const;
pub struct Holder;
impl Holder {
    pub const HANDLER: fn(u32) -> u32 = f_inherent;
}
pub trait Dispatch {
    const DEF: fn(u32) -> u32 = f_trait_def;
    const IMPL_C: fn(u32) -> u32;
}
impl Dispatch for Holder {
    const IMPL_C: fn(u32) -> u32 = f_trait_impl;
}
const _: [fn(u32) -> u32; 1] = [f_anon_const];
#[used]
static USED_HOOK: fn(u32) -> u32 = f_used_static;
#[link_section = ".custom_hooks"]
static SEC_HOOK: fn(u32) -> u32 = f_link_section;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn via_table() { assert_eq!(TABLE[0](1), 2); }
    #[test]
    fn via_const() { assert_eq!(FN_PTR(1), 3); }
    #[test]
    fn via_inherent() { assert_eq!((Holder::HANDLER)(1), 4); }
    #[test]
    fn unrelated() { assert_eq!(1, 1); }
}
"#,
    )
    .unwrap();

    let cg = CallGraph::build(&WorkspaceState::discover(&ws).unwrap());

    let cases = [
        ("tbl_demo::f_static", "tests::via_table"),
        ("tbl_demo::f_const", "tests::via_const"),
        ("tbl_demo::f_inherent", "tests::via_inherent"),
    ];
    for (sym, expected) in cases {
        let plan = cg.impacted_tests(&[sym.into()]);
        assert!(
            !plan.has_unresolved_trait_dispatch,
            "{sym} should stay precisely scoped without opaque sink"
        );
        let imp: BTreeSet<&str> = plan
            .impacted_tests
            .iter()
            .map(|t| t.test_name.as_str())
            .collect();
        assert_eq!(imp, BTreeSet::from([expected]), "{sym} impacted tests");
    }

    for opaque_sym in [
        "tbl_demo::f_trait_impl",
        "tbl_demo::f_trait_def",
        "tbl_demo::f_anon_const",
        "tbl_demo::f_used_static",
        "tbl_demo::f_link_section",
    ] {
        let plan = cg.impacted_tests(&[opaque_sym.into()]);
        assert!(
            plan.has_unresolved_trait_dispatch,
            "{opaque_sym} must mark has_unresolved_trait_dispatch"
        );
    }

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn custom_derive_and_proc_macro_attributes_mark_crate_unresolved_while_builtins_stay_safe() {
    let unresolved_cases = [
        (
            "custom_derive",
            "#[derive(Debug, MyTrait)]\npub struct Foo;\n",
        ),
        (
            "serde_field_attr",
            "pub struct Foo { #[serde(default = \"my_default\")] pub x: u32 }\nfn my_default() -> u32 { 1 }\n",
        ),
        (
            "tokio_test_attr",
            "#[tokio::test]\nasync fn t() {}\n",
        ),
        (
            "cfg_attr_custom",
            "#[cfg_attr(test, my_attr)]\npub fn f() {}\n",
        ),
        (
            "derive_with_bang",
            "#[derive(foo!())]\npub struct Foo;\n",
        ),
        (
            "shadowed_debug_derive",
            "use other::Debug;\n#[derive(Debug)]\npub struct Foo;\n",
        ),
    ];

    for (tag, src) in unresolved_cases {
        let ws = tmp_ws(tag, tag);
        fs::write(ws.join("src/lib.rs"), src).unwrap();
        let state = WorkspaceState::discover(&ws).unwrap();
        assert!(
            collect_unresolved_test_macro_crates(&state).contains(tag),
            "{tag}: expected crate to be marked unresolved"
        );
        let _ = fs::remove_dir_all(&ws);
    }

    let ws_safe = tmp_ws("builtin_attrs_safe", "safe_attrs");
    fs::write(
        ws_safe.join("src/lib.rs"),
        r#"#![allow(dead_code)]
use std::fmt::Debug;

/// Doc comment parses as `#[doc = "..."]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(C)]
#[must_use]
pub struct Safe(pub u32);

#[derive(core::fmt::Debug)]
pub struct CoreDebug(pub u32);

#[inline(never)]
#[cold]
#[track_caller]
pub fn work(s: Safe) -> u32 {
    s.0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore]
    fn ignored_case() {
        assert_eq!(work(Safe(1)), 1);
    }
}
"#,
    )
    .unwrap();
    let state = WorkspaceState::discover(&ws_safe).unwrap();
    assert!(
        !collect_unresolved_test_macro_crates(&state).contains("safe_attrs"),
        "pure built-in inert attrs and std derives must NOT mark crate unresolved"
    );
    let _ = fs::remove_dir_all(&ws_safe);
}

#[test]
fn fn_local_and_const_block_trait_impls_emit_opaque_trait_dispatch_sinks() {
    let ws = tmp_ws("fn_local_impl_unit", "local_impl");
    fs::write(
        ws.join("src/lib.rs"),
        r#"pub struct GlobalScore(pub u32);
pub struct ConstScore(pub u32);

pub fn combine_fn(x: u32, y: u32) -> u32 { x + y }
pub fn combine_const(x: u32, y: u32) -> u32 { x + y }
pub fn add(x: u32, y: u32) -> u32 { x + y }

pub fn setup() {
    impl std::ops::Add for GlobalScore {
        type Output = GlobalScore;
        fn add(self, rhs: GlobalScore) -> GlobalScore {
            GlobalScore(combine_fn(self.0, rhs.0))
        }
    }
}

const _: () = {
    impl std::ops::Add for ConstScore {
        type Output = ConstScore;
        fn add(self, rhs: ConstScore) -> ConstScore {
            ConstScore(combine_const(self.0, rhs.0))
        }
    }
};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direct_add() { assert_eq!(add(1, 2), 3); }
    #[test]
    fn unrelated() { assert_eq!(1, 1); }
}
"#,
    )
    .unwrap();

    let cg = CallGraph::build(&WorkspaceState::discover(&ws).unwrap());
    assert!(
        cg.impacted_tests(&["local_impl::combine_fn".into()])
            .has_unresolved_trait_dispatch,
        "fn-local impl Add must mark combine_fn as reaching opaque trait dispatch"
    );
    assert!(
        cg.impacted_tests(&["local_impl::combine_const".into()])
            .has_unresolved_trait_dispatch,
        "const-block impl Add must mark combine_const as reaching opaque trait dispatch"
    );
    let direct = cg.impacted_tests(&["local_impl::add".into()]);
    assert!(
        !direct.has_unresolved_trait_dispatch,
        "free pub fn add must not collide with fn-local impl Add"
    );
    let imp: BTreeSet<&str> = direct
        .impacted_tests
        .iter()
        .map(|t| t.test_name.as_str())
        .collect();
    assert_eq!(imp, BTreeSet::from(["tests::direct_add"]));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn item_macro_in_testless_lib_and_impl_emitting_local_macro_fail_closed() {
    // 1A: Item::Macro in test-less lib.rs with test only in tests/it.rs.
    let ws1 = tmp_ws("testless_lib_mac", "tless_mac");
    fs::create_dir_all(ws1.join("tests")).unwrap();
    fs::write(
        ws1.join("src/lib.rs"),
        r#"pub struct Foo(pub u32);
fn combine(x: u32, y: u32) -> u32 { x + y }
macro_rules! make_add {
    ($t:ty) => {
        impl std::ops::Add for $t {
            type Output = $t;
            fn add(self, rhs: $t) -> $t { Self(combine(self.0, rhs.0)) }
        }
    };
}
make_add!(Foo);
"#,
    )
    .unwrap();
    fs::write(
        ws1.join("tests/it.rs"),
        "#[test]\nfn it() { assert_eq!((tless_mac::Foo(1) + tless_mac::Foo(2)).0, 3); }\n",
    )
    .unwrap();
    assert!(
        collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws1).unwrap())
            .contains("tless_mac"),
        "Item::Macro in test-less lib.rs must mark crate unresolved"
    );
    let _ = fs::remove_dir_all(&ws1);

    // 1B: `!`-free local macro_rules! containing impl/trait/extern/static/const/mod/use/# in fn body.
    let bad_local_macros = [
        (
            "local_mac_impl",
            "pub struct S;\nmacro_rules! reg { ($t:ty) => { impl std::ops::Add for $t { type Output = $t; fn add(self, _: $t) -> $t { self } } }; }\nfn dead() { reg!(S); }\n",
        ),
        (
            "local_mac_trait",
            "macro_rules! mk { () => { trait T { fn f() {} } }; }\nfn dead() { mk!(); }\n",
        ),
        (
            "local_mac_extern",
            "macro_rules! mk { () => { extern \"C\" fn f() {} }; }\nfn dead() { mk!(); }\n",
        ),
        (
            "local_mac_static",
            "macro_rules! mk { () => { static X: u32 = 1; }; }\nfn dead() { mk!(); }\n",
        ),
        (
            "local_mac_const",
            "macro_rules! mk { () => { const X: u32 = 1; }; }\nfn dead() { mk!(); }\n",
        ),
        (
            "local_mac_mod",
            "macro_rules! mk { () => { mod m {} }; }\nfn dead() { mk!(); }\n",
        ),
        (
            "local_mac_use",
            "macro_rules! mk { () => { use std::fmt; }; }\nfn dead() { mk!(); }\n",
        ),
        (
            "local_mac_hash",
            "macro_rules! mk { () => { #[derive(Debug)] struct X; }; }\nfn dead() { mk!(); }\n",
        ),
    ];
    for (tag, src) in bad_local_macros {
        let ws = tmp_ws(tag, tag);
        fs::write(ws.join("src/lib.rs"), src).unwrap();
        assert!(
            collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws).unwrap())
                .contains(tag),
            "{tag}: local macro_rules! with disallowed item/attr token must fail closed"
        );
        let _ = fs::remove_dir_all(&ws);
    }

    // Control: pure expression local macro_rules! stays allowed.
    let ws_ok = tmp_ws("local_mac_pure_expr", "pure_expr_mac");
    fs::write(
        ws_ok.join("src/lib.rs"),
        "macro_rules! dbl { ($x:expr) => { $x + $x }; }\npub fn f(x: u32) -> u32 { dbl!(x) }\n",
    )
    .unwrap();
    assert!(
        !collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws_ok).unwrap())
            .contains("pure_expr_mac"),
        "pure expression local macro_rules! should stay allowed"
    );
    let _ = fs::remove_dir_all(&ws_ok);
}

#[test]
fn glob_macro_use_extern_crate_and_std_shadowing_fail_closed() {
    let cases = [
        (
            "ext_glob_derive",
            "use evil::*;\n#[derive(Debug)]\npub struct S;\n",
        ),
        (
            "ext_glob_println",
            "use evil::*;\npub fn f() { println!(\"hi\"); }\n",
        ),
        (
            "multi_seg_super_glob",
            "use evil as alias;\nmod sub { use super::alias::*; }\n",
        ),
        ("attr_macro_use", "#[macro_use]\nmod helper {}\n"),
        ("extern_crate_item", "extern crate std;\n"),
        ("local_mod_std", "mod std {}\n"),
        ("rename_to_std", "use evil as std;\n"),
    ];
    for (tag, src) in cases {
        let ws = tmp_ws(tag, tag);
        fs::write(ws.join("src/lib.rs"), src).unwrap();
        assert!(
            collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws).unwrap())
                .contains(tag),
            "{tag}: must mark crate unresolved"
        );
        let _ = fs::remove_dir_all(&ws);
    }

    // Cargo.toml renamed dep shadowing `std` / `core` / `alloc`.
    let ws_dep = tmp_ws("cargo_toml_shadow_std", "shadow_std_dep");
    fs::write(
        ws_dep.join("Cargo.toml"),
        "[package]\nname = \"shadow_std_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nstd = { package = \"evil\", path = \"../evil\" }\n",
    )
    .unwrap();
    fs::write(
        ws_dep.join("src/lib.rs"),
        "#[derive(std::fmt::Debug)]\npub struct S;\n",
    )
    .unwrap();
    assert!(
        collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws_dep).unwrap())
            .contains("shadow_std_dep"),
        "Cargo.toml dependency named `std` must mark crate unresolved"
    );
    let _ = fs::remove_dir_all(&ws_dep);
}

#[test]
fn hidden_attr_in_std_macro_tokens_and_proptest_fail_closed() {
    let cases = [
        (
            "hash_in_assert",
            "#[test]\nfn t() { assert!({ #[derive(evil::X)] struct S; S::run() }); }\n",
        ),
        (
            "impl_in_assert",
            "pub struct G(pub u32);\n#[test]\nfn t() { assert!({ impl std::ops::Add for G { type Output = G; fn add(self, r: G) -> G { G(self.0 + r.0) } } true }); }\n",
        ),
        (
            "proptest_block",
            "proptest! { #[test] fn t(x in 0..10u32) { prop_assert_eq!(x, x); } }\n",
        ),
        (
            "prop_assert_call",
            "#[test]\nfn t() { prop_assert_eq!(1, 1); }\n",
        ),
    ];
    for (tag, src) in cases {
        let ws = tmp_ws(tag, tag);
        fs::write(ws.join("src/lib.rs"), src).unwrap();
        assert!(
            collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws).unwrap())
                .contains(tag),
            "{tag}: must mark crate unresolved"
        );
        let _ = fs::remove_dir_all(&ws);
    }

    // Control: `#` inside string literals / format specifiers (`{:#?}`, `r#"..."#`) stays safe.
    let ws_ok = tmp_ws("hash_in_str_literal", "str_lit_hash");
    fs::write(
        ws_ok.join("src/lib.rs"),
        "pub fn f(x: u32) -> String { format!(\"{x:#?}\") }\n#[cfg(test)]\nmod tests { use super::*; #[test] fn t() { assert_eq!(r#\"#ok\"#, \"#ok\"); assert!(!f(1).is_empty()); } }\n",
    )
    .unwrap();
    assert!(
        !collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws_ok).unwrap())
            .contains("str_lit_hash"),
        "`#` inside string literals must not trigger false positive"
    );
    let _ = fs::remove_dir_all(&ws_ok);
}

#[test]
fn opaque_link_attr_on_fn_and_impl_fn_emits_opaque_sink() {
    let ws = tmp_ws("opaque_fn_link_attrs", "ffi_sinks");
    fs::write(
        ws.join("src/lib.rs"),
        r#"pub fn target_export() -> u32 { 1 }
pub fn target_no_mangle() -> u32 { 2 }
pub fn target_section() -> u32 { 3 }
pub fn target_used() -> u32 { 4 }
pub fn target_impl_export() -> u32 { 5 }
pub fn target_nested_export() -> u32 { 6 }
pub fn direct() -> u32 { 7 }

#[export_name = "c_entry"]
pub extern "C" fn f_export() -> u32 { target_export() }

#[no_mangle]
pub extern "C" fn f_no_mangle() -> u32 { target_no_mangle() }

#[link_section = ".init_custom"]
pub fn f_section() -> u32 { target_section() }

#[used]
pub fn f_used() -> u32 { target_used() }

pub struct Holder;
impl Holder {
    #[export_name = "c_method"]
    pub extern "C" fn m_export() -> u32 { target_impl_export() }
}

pub fn dead_wrapper() {
    #[export_name = "c_nested"]
    pub extern "C" fn nested() -> u32 { target_nested_export() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direct_case() { assert_eq!(direct(), 7); }
}
"#,
    )
    .unwrap();

    let cg = CallGraph::build(&WorkspaceState::discover(&ws).unwrap());
    for sym in [
        "ffi_sinks::target_export",
        "ffi_sinks::target_no_mangle",
        "ffi_sinks::target_section",
        "ffi_sinks::target_used",
        "ffi_sinks::target_impl_export",
        "ffi_sinks::target_nested_export",
    ] {
        assert!(
            cg.impacted_tests(&[sym.into()])
                .has_unresolved_trait_dispatch,
            "{sym} called by opaque-linked fn must set has_unresolved_trait_dispatch"
        );
    }

    let direct_plan = cg.impacted_tests(&["ffi_sinks::direct".into()]);
    assert!(!direct_plan.has_unresolved_trait_dispatch);
    let imp: BTreeSet<&str> = direct_plan
        .impacted_tests
        .iter()
        .map(|t| t.test_name.as_str())
        .collect();
    assert_eq!(imp, BTreeSet::from(["tests::direct_case"]));
    let _ = fs::remove_dir_all(&ws);
}
