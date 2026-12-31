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
fn symbol_diff_submodule_imports_impact_consumers_on_nested_sig_change() {
    let dir = std::env::temp_dir().join(format!(
        "carnage_issue108_submod_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    for rel in [
        "dep/src/a",
        "c_direct/src",
        "c_alias/src",
        "c_group/src",
        "c_nested/src",
        "c_self/src",
        "c_unrelated/src",
    ] {
        fs::create_dir_all(dir.join(rel)).unwrap();
    }
    fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"dep\", \"c_direct\", \"c_alias\", \"c_group\", \"c_nested\", \"c_self\", \"c_unrelated\"]\n",
    )
    .unwrap();
    fs::write(
        dir.join("dep/Cargo.toml"),
        "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        dir.join("dep/src/lib.rs"),
        "pub mod sub;\npub mod a;\npub fn other() -> u64 { 0 }\n",
    )
    .unwrap();
    fs::write(dir.join("dep/src/sub.rs"), "pub fn ping() -> u64 { 1 }\n").unwrap();
    fs::write(dir.join("dep/src/a/mod.rs"), "pub mod b;\n").unwrap();
    fs::write(dir.join("dep/src/a/b.rs"), "pub fn deep() -> u64 { 2 }\n").unwrap();

    for (name, body) in [
        ("c_direct", "use dep::sub;\npub fn call() -> u64 { sub::ping() }\n"),
        ("c_alias", "use dep::sub as s;\npub fn call() -> u64 { s::ping() }\n"),
        ("c_group", "use dep::{other, sub};\npub fn call() -> u64 { other() + sub::ping() }\n"),
        ("c_nested", "use dep::a::b;\npub fn call() -> u64 { b::deep() }\n"),
        ("c_self", "use dep::sub::{self};\npub fn call() -> u64 { sub::ping() }\n"),
        ("c_unrelated", "use dep::other;\npub fn call() -> u64 { other() }\n"),
    ] {
        fs::write(
            dir.join(format!("{name}/Cargo.toml")),
            format!(
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndep = {{ path = \"../dep\" }}\n"
            ),
        )
        .unwrap();
        fs::write(dir.join(format!("{name}/src/lib.rs")), body).unwrap();
    }

    let state_old = WorkspaceState::discover(&dir).unwrap();
    let old = SymbolIndex::build(&state_old);

    fs::write(
        dir.join("dep/src/sub.rs"),
        "pub fn ping(_extra: u8) -> u64 { 1 }\n",
    )
    .unwrap();
    let state_new = WorkspaceState::discover(&dir).unwrap();
    let new = SymbolIndex::build(&state_new);

    let impacted = impacted_crates_for_symbol_diff(&old, &new);
    for expected in ["dep", "c_direct", "c_alias", "c_group", "c_self"] {
        assert!(
            impacted.contains(expected),
            "expected `{expected}` in impacted set for dep::sub::ping change, got {impacted:?}"
        );
    }
    assert!(
        !impacted.contains("c_unrelated"),
        "unrelated consumer should remain skipped, got {impacted:?}"
    );
    assert!(
        !impacted.contains("c_nested"),
        "consumer of dep::a::b should not be impacted by dep::sub::ping, got {impacted:?}"
    );

    fs::write(
        dir.join("dep/src/a/b.rs"),
        "pub fn deep(_extra: u8) -> u64 { 2 }\n",
    )
    .unwrap();
    let state_deep = WorkspaceState::discover(&dir).unwrap();
    let deep = SymbolIndex::build(&state_deep);
    let impacted_deep = impacted_crates_for_symbol_diff(&new, &deep);
    assert!(
        impacted_deep.contains("c_nested"),
        "expected `c_nested` for dep::a::b::deep change, got {impacted_deep:?}"
    );
    assert!(!impacted_deep.contains("c_unrelated"));

    let _ = fs::remove_dir_all(&dir);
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
fn simple_local_macro_nested_in_builtin_macro_is_allowed_unless_qualified() {
    let ws_ok = tmp_ws("nested_local_macro_ok", "local_ok");
    fs::write(
        ws_ok.join("src/lib.rs"),
        "pub struct Rec(pub i64);\n#[macro_export]\nmacro_rules! make_rec { ($x:expr) => { $crate::Rec($x) }; }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn builds_vec() {\n        let xs = vec![make_rec!(1), make_rec!(2)];\n        assert_eq!(xs.len(), 2);\n    }\n}\n",
    )
    .unwrap();
    assert!(
        !collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws_ok).unwrap())
            .contains("local_ok"),
        "unqualified simple local macro inside vec![...] must stay on fast path"
    );
    let _ = fs::remove_dir_all(&ws_ok);

    let ws_qual = tmp_ws("nested_local_macro_qual", "local_qual");
    fs::write(
        ws_qual.join("src/lib.rs"),
        "pub struct Rec(pub i64);\n#[macro_export]\nmacro_rules! make_rec { ($x:expr) => { $crate::Rec($x) }; }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn calls_qualified() {\n        let xs = vec![ext::make_rec!(1)];\n        assert_eq!(xs.len(), 1);\n    }\n}\n",
    )
    .unwrap();
    assert!(
        collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws_qual).unwrap())
            .contains("local_qual"),
        "qualified ext::make_rec! inside vec![...] must fail closed"
    );
    let _ = fs::remove_dir_all(&ws_qual);

    let ws_alias = tmp_ws("nested_local_macro_alias", "local_alias");
    fs::write(
        ws_alias.join("src/lib.rs"),
        "pub struct Rec(pub i64);\n#[macro_export]\nmacro_rules! make_rec { ($x:expr) => { $crate::Rec($x) }; }\n#[cfg(test)]\nmod tests {\n    use external::evil as make_rec;\n    #[test]\n    fn calls_shadowed() {\n        let xs = vec![make_rec!(1)];\n        assert_eq!(xs.len(), 1);\n    }\n}\n",
    )
    .unwrap();
    assert!(
        collect_unresolved_test_macro_crates(&WorkspaceState::discover(&ws_alias).unwrap())
            .contains("local_alias"),
        "external alias shadowing local macro must fail closed"
    );
    let _ = fs::remove_dir_all(&ws_alias);
}
