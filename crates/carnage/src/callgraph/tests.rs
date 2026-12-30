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

#[allow(clippy::disallowed_types)]
fn tmp_two_crate_ws(tag: &str, provider_lib: &str, client_lib: &str) -> PathBuf {
    let ws = std::env::temp_dir().join(format!(
        "carnage_sym_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(ws.join("crates/provider/src")).unwrap();
    fs::create_dir_all(ws.join("crates/client/src")).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/provider\", \"crates/client\"]\n",
    )
    .unwrap();
    fs::write(
        ws.join("crates/provider/Cargo.toml"),
        "[package]\nname = \"provider\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(ws.join("crates/provider/src/lib.rs"), provider_lib).unwrap();
    fs::write(
        ws.join("crates/client/Cargo.toml"),
        "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nprovider = { path = \"../provider\" }\n",
    )
    .unwrap();
    fs::write(ws.join("crates/client/src/lib.rs"), client_lib).unwrap();
    ws
}

#[test]
fn symbol_diff_module_import_and_sub_glob_impacts_client() {
    let provider_v1 = "pub mod sub {\n    pub fn existing() -> i32 { 1 }\n}\npub fn value() -> i32 { 7 }\n";
    let provider_v2 = "pub mod sub {\n    pub fn existing() -> i32 { 1 }\n    pub fn added() -> i32 { 2 }\n}\npub fn value() -> i32 { 7 }\n";

    // Sibling 1a: `use provider::sub; use sub::*;`
    let ws1 = tmp_two_crate_ws(
        "mod_sub_glob",
        provider_v1,
        "use provider::sub;\nuse sub::*;\npub fn call() -> i32 { existing() }\n",
    );
    let old1 = SymbolIndex::build(&WorkspaceState::discover(&ws1).unwrap());
    fs::write(ws1.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
    let new1 = SymbolIndex::build(&WorkspaceState::discover(&ws1).unwrap());
    let impacted1 = impacted_crates_for_symbol_diff(&old1, &new1);
    assert!(
        impacted1.contains("client"),
        "adding provider::sub::added must impact client with `use provider::sub; use sub::*;`: {impacted1:?}"
    );
    let _ = fs::remove_dir_all(&ws1);

    // Sibling 1b: `use provider::sub::{self}; use sub::*;`
    let ws2 = tmp_two_crate_ws(
        "mod_sub_self",
        provider_v1,
        "use provider::sub::{self};\nuse sub::*;\npub fn call() -> i32 { existing() }\n",
    );
    let old2 = SymbolIndex::build(&WorkspaceState::discover(&ws2).unwrap());
    fs::write(ws2.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
    let new2 = SymbolIndex::build(&WorkspaceState::discover(&ws2).unwrap());
    let impacted2 = impacted_crates_for_symbol_diff(&old2, &new2);
    assert!(
        impacted2.contains("client"),
        "adding provider::sub::added must impact client with `use provider::sub::{{self}};`: {impacted2:?}"
    );
    let _ = fs::remove_dir_all(&ws2);

    // Skip control: explicit item import `use provider::value;` + `use provider::sub::existing;`
    // MUST NOT be impacted when adding `provider::sub::added` or `provider::other`.
    let ws3 = tmp_two_crate_ws(
        "explicit_skip_ctrl",
        provider_v1,
        "use provider::value;\nuse provider::sub::existing;\npub fn call() -> i32 { value() + existing() }\n",
    );
    let old3 = SymbolIndex::build(&WorkspaceState::discover(&ws3).unwrap());
    fs::write(
        ws3.join("crates/provider/src/lib.rs"),
        format!("{provider_v2}pub fn other() -> i32 {{ 9 }}\n"),
    )
    .unwrap();
    let new3 = SymbolIndex::build(&WorkspaceState::discover(&ws3).unwrap());
    let impacted3 = impacted_crates_for_symbol_diff(&old3, &new3);
    assert_eq!(
        impacted3,
        BTreeSet::from(["provider".to_string()]),
        "explicit non-module imports must retain 100% skip rate: {impacted3:?}"
    );
    let _ = fs::remove_dir_all(&ws3);
}

#[test]
fn symbol_diff_extern_crate_alias_impacts_client() {
    let provider_v1 = "pub fn value() -> i32 { 1 }\n";
    let provider_v2 = "pub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n";
    let ws = tmp_two_crate_ws(
        "extern_crate_alias",
        provider_v1,
        "extern crate provider as p;\nuse p::*;\npub fn call() -> i32 { value() }\n",
    );
    let old = SymbolIndex::build(&WorkspaceState::discover(&ws).unwrap());
    fs::write(ws.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
    let new = SymbolIndex::build(&WorkspaceState::discover(&ws).unwrap());
    let impacted = impacted_crates_for_symbol_diff(&old, &new);
    assert!(
        impacted.contains("client"),
        "extern crate provider as p must mark client impacted on added symbol: {impacted:?}"
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn symbol_diff_macro_invocation_impacts_client_and_preserves_std_macro_skip() {
    let provider_v1 = "pub fn value() -> i32 { 1 }\n";
    let provider_v2 = "pub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n";

    // Sibling 3a: macro invocation passing dep ident in tokens.
    let ws1 = tmp_two_crate_ws(
        "macro_dep_token",
        provider_v1,
        "macro_rules! import_dep { ($c:ident) => { use $c::*; }; }\nimport_dep!(provider);\npub fn call() -> i32 { value() }\n",
    );
    let old1 = SymbolIndex::build(&WorkspaceState::discover(&ws1).unwrap());
    fs::write(ws1.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
    let new1 = SymbolIndex::build(&WorkspaceState::discover(&ws1).unwrap());
    let impacted1 = impacted_crates_for_symbol_diff(&old1, &new1);
    assert!(
        impacted1.contains("client"),
        "macro referencing provider in tokens must mark client impacted: {impacted1:?}"
    );
    let _ = fs::remove_dir_all(&ws1);

    // Skip control: explicit `use provider::value;` + std macros (`println!`, `format!`, `vec!`)
    // MUST still skip `client` when adding `provider::added`.
    let ws2 = tmp_two_crate_ws(
        "macro_std_skip_ctrl",
        provider_v1,
        "use provider::value;\npub fn call() -> String {\n    let v = vec![value()];\n    println!(\"{:?}\", v);\n    format!(\"{}\", v[0])\n}\n",
    );
    let old2 = SymbolIndex::build(&WorkspaceState::discover(&ws2).unwrap());
    fs::write(ws2.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
    let new2 = SymbolIndex::build(&WorkspaceState::discover(&ws2).unwrap());
    let impacted2 = impacted_crates_for_symbol_diff(&old2, &new2);
    assert_eq!(
        impacted2,
        BTreeSet::from(["provider".to_string()]),
        "std macros without provider tokens must not break explicit-import skip control: {impacted2:?}"
    );
    let _ = fs::remove_dir_all(&ws2);
}

#[test]
fn symbol_diff_shadowed_std_macro_and_macro_use_impact_client() {
    let provider_v1 = "#[macro_export]\nmacro_rules! println { () => { use $crate::*; }; }\npub fn value() -> i32 { 1 }\n";
    let provider_v2 = "#[macro_export]\nmacro_rules! println { () => { use $crate::*; }; }\npub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n";

    // S0a: `use provider::println; println!();` shadows std `println!`
    let ws1 = tmp_two_crate_ws(
        "shadowed_println",
        provider_v1,
        "use provider::println;\nprintln!();\npub fn call() -> i32 { value() }\n",
    );
    let old1 = SymbolIndex::build(&WorkspaceState::discover(&ws1).unwrap());
    fs::write(ws1.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
    let new1 = SymbolIndex::build(&WorkspaceState::discover(&ws1).unwrap());
    let impacted1 = impacted_crates_for_symbol_diff(&old1, &new1);
    assert!(
        impacted1.contains("client"),
        "shadowed `use provider::println; println!();` must impact client: {impacted1:?}"
    );
    let _ = fs::remove_dir_all(&ws1);

    // S0b: `UseTree::Glob` (`use local::*;`) + unqualified `println!();`
    let ws2 = tmp_two_crate_ws(
        "glob_shadowed_println",
        provider_v1,
        "mod local { pub use provider::println; }\nuse local::*;\nprintln!();\npub fn call() -> i32 { value() }\n",
    );
    let old2 = SymbolIndex::build(&WorkspaceState::discover(&ws2).unwrap());
    fs::write(ws2.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
    let new2 = SymbolIndex::build(&WorkspaceState::discover(&ws2).unwrap());
    let impacted2 = impacted_crates_for_symbol_diff(&old2, &new2);
    assert!(
        impacted2.contains("client"),
        "glob-shadowed `println!()` must impact client: {impacted2:?}"
    );
    let _ = fs::remove_dir_all(&ws2);

    // S0c: `#[macro_use]` attribute + unqualified `println!();`
    let ws3 = tmp_two_crate_ws(
        "macro_use_shadowed_println",
        provider_v1,
        "#[macro_use]\nmod m {\n    macro_rules! println { () => {}; }\n}\nprintln!();\npub fn call() -> i32 { 1 }\n",
    );
    let old3 = SymbolIndex::build(&WorkspaceState::discover(&ws3).unwrap());
    fs::write(ws3.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
    let new3 = SymbolIndex::build(&WorkspaceState::discover(&ws3).unwrap());
    let impacted3 = impacted_crates_for_symbol_diff(&old3, &new3);
    assert!(
        impacted3.contains("client"),
        "`#[macro_use]` with unqualified `println!()` must fail closed: {impacted3:?}"
    );
    let _ = fs::remove_dir_all(&ws3);

    // S0d: nested custom macro call inside std macro args (`println!("{}", bad_helper!())`)
    let provider_nested_v1 = "#[macro_export]\nmacro_rules! bad_helper { () => {{ use $crate::*; value() }}; }\npub fn value() -> i32 { 1 }\n";
    let provider_nested_v2 = "#[macro_export]\nmacro_rules! bad_helper { () => {{ use $crate::*; value() }}; }\npub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n";
    let ws4 = tmp_two_crate_ws(
        "nested_macro_in_println",
        provider_nested_v1,
        "use provider::bad_helper;\npub fn call() { println!(\"{}\", bad_helper!()); }\n",
    );
    let old4 = SymbolIndex::build(&WorkspaceState::discover(&ws4).unwrap());
    fs::write(ws4.join("crates/provider/src/lib.rs"), provider_nested_v2).unwrap();
    let new4 = SymbolIndex::build(&WorkspaceState::discover(&ws4).unwrap());
    let impacted4 = impacted_crates_for_symbol_diff(&old4, &new4);
    assert!(
        impacted4.contains("client"),
        "nested macro `println!(\"{{}}\", bad_helper!())` must impact client: {impacted4:?}"
    );
    let _ = fs::remove_dir_all(&ws4);

    // S0e: multi-segment nested path ending in `::std::vec!()` (`println!("{}", my_mod::std::vec!())`)
    let ws4b = tmp_two_crate_ws(
        "nested_my_mod_std_vec",
        provider_nested_v1,
        "mod my_mod { pub mod std { pub use provider::bad_helper as vec; } }\npub fn call() { println!(\"{}\", my_mod::std::vec!()); }\n",
    );
    let old4b = SymbolIndex::build(&WorkspaceState::discover(&ws4b).unwrap());
    fs::write(ws4b.join("crates/provider/src/lib.rs"), provider_nested_v2).unwrap();
    let new4b = SymbolIndex::build(&WorkspaceState::discover(&ws4b).unwrap());
    let impacted4b = impacted_crates_for_symbol_diff(&old4b, &new4b);
    assert!(
        impacted4b.contains("client"),
        "nested `println!(\"{{}}\", my_mod::std::vec!())` must impact client: {impacted4b:?}"
    );
    let _ = fs::remove_dir_all(&ws4b);

    // Skip control: `println!("{}", !flag)` and `assert!(a != b)` must still skip client!
    let ws5 = tmp_two_crate_ws(
        "println_bang_expr_skip",
        "pub fn value() -> i32 { 1 }\n",
        "use provider::value;\npub fn call(flag: bool) -> i32 {\n    println!(\"{}\", !flag);\n    if !flag { assert!(value() != 0); }\n    value()\n}\n",
    );
    let old5 = SymbolIndex::build(&WorkspaceState::discover(&ws5).unwrap());
    fs::write(
        ws5.join("crates/provider/src/lib.rs"),
        "pub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n",
    )
    .unwrap();
    let new5 = SymbolIndex::build(&WorkspaceState::discover(&ws5).unwrap());
    let impacted5 = impacted_crates_for_symbol_diff(&old5, &new5);
    assert_eq!(
        impacted5,
        BTreeSet::from(["provider".to_string()]),
        "`println!(\"{{}}\", !flag)` and `a != b` must still skip client: {impacted5:?}"
    );
    let _ = fs::remove_dir_all(&ws5);
}

#[test]
fn symbol_diff_custom_derive_and_proc_macro_attrs_impact_client() {
    let provider_v1 = "pub fn value() -> i32 { 1 }\n";
    let provider_v2 = "pub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n";

    for (tag, client_lib) in [
        (
            "custom_derive",
            "use provider::value;\n#[derive(Debug, MyDerive)]\npub struct S;\npub fn call() -> i32 { value() }\n",
        ),
        (
            "custom_proc_attr",
            "use provider::value;\n#[my_attr]\npub fn call() -> i32 { value() }\n",
        ),
        (
            "cfg_attr_custom_derive",
            "use provider::value;\n#[cfg_attr(test, derive(MyDerive))]\npub struct S;\npub fn call() -> i32 { value() }\n",
        ),
        (
            "cfg_attr_custom_attr",
            "use provider::value;\n#[cfg_attr(test, my_attr)]\npub fn call() -> i32 { value() }\n",
        ),
    ] {
        let ws = tmp_two_crate_ws(tag, provider_v1, client_lib);
        let old = SymbolIndex::build(&WorkspaceState::discover(&ws).unwrap());
        fs::write(ws.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
        let new = SymbolIndex::build(&WorkspaceState::discover(&ws).unwrap());
        let impacted = impacted_crates_for_symbol_diff(&old, &new);
        assert!(
            impacted.contains("client"),
            "[{tag}] custom derive / proc-macro attr must mark client impacted: {impacted:?}"
        );
        let _ = fs::remove_dir_all(&ws);
    }

    // Skip control: std built-in derives + inert attributes + inert cfg_attr must still skip client.
    let ws_ctrl = tmp_two_crate_ws(
        "inert_attrs_skip_ctrl",
        provider_v1,
        "use provider::value;\n#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]\n#[allow(dead_code)]\n#[cfg_attr(test, allow(unused))]\npub struct S(i32);\n#[inline(never)]\npub fn call() -> i32 { value() }\n",
    );
    let old_ctrl = SymbolIndex::build(&WorkspaceState::discover(&ws_ctrl).unwrap());
    fs::write(ws_ctrl.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
    let new_ctrl = SymbolIndex::build(&WorkspaceState::discover(&ws_ctrl).unwrap());
    let impacted_ctrl = impacted_crates_for_symbol_diff(&old_ctrl, &new_ctrl);
    assert_eq!(
        impacted_ctrl,
        BTreeSet::from(["provider".to_string()]),
        "inert built-in attrs and std derives must retain skip control: {impacted_ctrl:?}"
    );
    let _ = fs::remove_dir_all(&ws_ctrl);
}

#[test]
fn symbol_diff_renamed_dep_shadowing_std_impacts_all_deps() {
    for root in ["std", "core", "alloc"] {
        let ws = std::env::temp_dir().join(format!(
            "carnage_sym_rename_{root}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("crates/provider/src")).unwrap();
        fs::create_dir_all(ws.join("crates/evil/src")).unwrap();
        fs::create_dir_all(ws.join("crates/client/src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/provider\", \"crates/evil\", \"crates/client\"]\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/provider/Cargo.toml"),
            "[package]\nname = \"provider\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/provider/src/lib.rs"),
            "pub fn value() -> i32 { 1 }\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/evil/Cargo.toml"),
            "[package]\nname = \"evil\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/evil/src/lib.rs"),
            "#[macro_export]\nmacro_rules! println { () => { use provider::*; }; }\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/client/Cargo.toml"),
            format!(
                "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nprovider = {{ path = \"../provider\" }}\n{root} = {{ package = \"evil\", path = \"../evil\" }}\n"
            ),
        )
        .unwrap();
        fs::write(
            ws.join("crates/client/src/lib.rs"),
            format!("::{root}::println!();\npub fn call() -> i32 {{ value() }}\n"),
        )
        .unwrap();

        let old = SymbolIndex::build(&WorkspaceState::discover(&ws).unwrap());
        fs::write(
            ws.join("crates/provider/src/lib.rs"),
            "pub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n",
        )
        .unwrap();
        let new = SymbolIndex::build(&WorkspaceState::discover(&ws).unwrap());
        let impacted = impacted_crates_for_symbol_diff(&old, &new);
        assert!(
            impacted.contains("client"),
            "renamed dep `{root} = {{ package = \"evil\" }}` with `::{root}::println!()` must fail closed to client: {impacted:?}"
        );

        // Finding 3 (S0): `use std::println; println!()` when `std` is a renamed dep must also fail closed.
        fs::write(
            ws.join("crates/provider/src/lib.rs"),
            "pub fn value() -> i32 { 1 }\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/client/src/lib.rs"),
            format!("use {root}::println;\nprintln!();\npub fn call() -> i32 {{ value() }}\n"),
        )
        .unwrap();
        let old_use = SymbolIndex::build(&WorkspaceState::discover(&ws).unwrap());
        fs::write(
            ws.join("crates/provider/src/lib.rs"),
            "pub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n",
        )
        .unwrap();
        let new_use = SymbolIndex::build(&WorkspaceState::discover(&ws).unwrap());
        let impacted_use = impacted_crates_for_symbol_diff(&old_use, &new_use);
        assert!(
            impacted_use.contains("client"),
            "renamed dep `{root}` with `use {root}::println; println!()` must fail closed to client: {impacted_use:?}"
        );
        let _ = fs::remove_dir_all(&ws);
    }
}

#[test]
fn symbol_diff_verifier_s0_and_s1_regressions() {
    let provider_v1 = "pub fn value() -> i32 { 1 }\n";
    let provider_v2 = "pub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n";

    // Finding 1 (S0): attribute on `use` item (`#[evil] use std::fmt;`)
    // Finding 2 (S0): shadowed `#[derive(Debug)]` via `use evil::X as Debug;` or glob
    // Finding 4 (S0): attribute inside std macro args (`assert!({ #[derive(evil::X)] struct S; true })`)
    for (tag, client_lib) in [
        (
            "attr_on_use_item",
            "#[evil]\nuse std::fmt;\nuse provider::value;\npub fn call() -> i32 { value() }\n",
        ),
        (
            "shadowed_derive_rename",
            "use evil::X as Debug;\nuse provider::value;\n#[derive(Debug)]\npub struct S;\npub fn call() -> i32 { value() }\n",
        ),
        (
            "shadowed_derive_glob",
            "mod local { pub use evil::X as Debug; }\nuse local::*;\nuse provider::value;\n#[derive(Debug)]\npub struct S;\npub fn call() -> i32 { value() }\n",
        ),
        (
            "attr_inside_std_macro_arg",
            "use provider::value;\npub fn call() -> i32 { assert!({ #[derive(evil::X)] struct S; true }); value() }\n",
        ),
    ] {
        let ws = tmp_two_crate_ws(tag, provider_v1, client_lib);
        let old = SymbolIndex::build(&WorkspaceState::discover(&ws).unwrap());
        fs::write(ws.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
        let new = SymbolIndex::build(&WorkspaceState::discover(&ws).unwrap());
        let impacted = impacted_crates_for_symbol_diff(&old, &new);
        assert!(
            impacted.contains("client"),
            "[{tag}] must fail closed and impact client: {impacted:?}"
        );
        let _ = fs::remove_dir_all(&ws);
    }

    // Skip control: `use std::fmt::Debug; #[derive(Debug)]` + `println!("{:#?}", value())`
    // must still skip client!
    let ws_ctrl = tmp_two_crate_ws(
        "std_debug_and_pretty_fmt_skip",
        provider_v1,
        "use std::fmt::Debug;\nuse provider::value;\n#[derive(Debug)]\npub struct S(i32);\npub fn call() -> i32 { println!(\"{:#?}\", value()); value() }\n",
    );
    let old_ctrl = SymbolIndex::build(&WorkspaceState::discover(&ws_ctrl).unwrap());
    fs::write(ws_ctrl.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
    let new_ctrl = SymbolIndex::build(&WorkspaceState::discover(&ws_ctrl).unwrap());
    let impacted_ctrl = impacted_crates_for_symbol_diff(&old_ctrl, &new_ctrl);
    assert_eq!(
        impacted_ctrl,
        BTreeSet::from(["provider".to_string()]),
        "`use std::fmt::Debug; #[derive(Debug)]` and `println!(\"{{:#?}}\")` must keep skip control: {impacted_ctrl:?}"
    );
    let _ = fs::remove_dir_all(&ws_ctrl);

    // Finding 5 (S1): multi-segment external path (`provider::E::V` and `provider::S::new()`)
    // must impact client when `pub enum E` or `pub struct S` changes!
    let ws_enum = tmp_two_crate_ws(
        "enum_variant_path_prefix",
        "pub enum E { V }\npub struct S(pub i32);\nimpl S { pub fn new() -> Self { Self(1) } }\n",
        "pub fn use_enum() { let _ = provider::E::V; }\npub fn use_struct() { let _ = provider::S::new(); }\n",
    );
    let old_enum = SymbolIndex::build(&WorkspaceState::discover(&ws_enum).unwrap());
    let mut new_enum = old_enum.clone();
    new_enum
        .exported_hashes
        .insert("provider::E".into(), "changed-enum".into());
    assert!(
        impacted_crates_for_symbol_diff(&old_enum, &new_enum).contains("client"),
        "editing `pub enum E` must impact client referencing `provider::E::V`"
    );
    let mut new_struct = old_enum.clone();
    new_struct
        .exported_hashes
        .insert("provider::S".into(), "changed-struct".into());
    assert!(
        impacted_crates_for_symbol_diff(&old_enum, &new_struct).contains("client"),
        "editing `pub struct S` must impact client referencing `provider::S::new()`"
    );
    let _ = fs::remove_dir_all(&ws_enum);

    // Finding 5b (S1): `use provider::Color::Red;` must record ancestor `provider::Color`
    // so editing `pub enum Color` impacts `client`!
    let ws_use_enum = tmp_two_crate_ws(
        "use_enum_variant_ancestor",
        "pub enum Color { Red, Blue }\n",
        "use provider::Color::Red;\npub fn f() { let _ = Red; }\n",
    );
    let old_color = SymbolIndex::build(&WorkspaceState::discover(&ws_use_enum).unwrap());
    let mut new_color = old_color.clone();
    new_color
        .exported_hashes
        .insert("provider::Color".into(), "changed-color".into());
    assert!(
        impacted_crates_for_symbol_diff(&old_color, &new_color).contains("client"),
        "editing `pub enum Color` must impact client with `use provider::Color::Red;`"
    );
    let _ = fs::remove_dir_all(&ws_use_enum);
}
