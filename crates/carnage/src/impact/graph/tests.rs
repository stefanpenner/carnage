use super::*;

fn closure(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn scopes_direct_and_transitive_callers_with_witness() {
    let mut g = TokenGraph::default();
    g.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        r#"
            fn helper() -> i32 { 42 }
            fn mid() -> i32 { helper() + 1 }
            fn unrelated() -> i32 { 7 }
            #[test] fn test_hit() { assert_eq!(mid(), 43); }
            #[test] fn test_miss() { assert_eq!(unrelated(), 7); }
            "#,
    );
    let res = g.query_impact(&closure(&["demo"]), &["helper".into()]);
    let GraphQueryResult::Scoped { hits } = res else {
        panic!("expected scoped, got {res:?}");
    };
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].target_label, "test:demo:lib::test_hit");
    assert!(hits[0].witness_chain.len() >= 3);
}

#[test]
fn follows_use_rename_alias_chain() {
    let mut g = TokenGraph::default();
    g.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        r#"
            mod a { pub fn secret() -> i32 { 1 } }
            use a::secret as hidden_alias;
            #[test] fn test_aliased() { assert_eq!(hidden_alias(), 1); }
            "#,
    );
    let res = g.query_impact(&closure(&["demo"]), &["secret".into()]);
    let GraphQueryResult::Scoped { hits } = res else {
        panic!("expected scoped, got {res:?}");
    };
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].target_label, "test:demo:lib::test_aliased");
}

#[test]
fn fails_closed_on_all_four_boundaries() {
    // Boundary 1: unknown external macro
    let mut g1 = TokenGraph::default();
    g1.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "fn helper() -> i32 { 1 }\n#[test] fn t() { mystery_macro!(); }\n",
    );
    assert!(matches!(
        g1.query_impact(&closure(&["demo"]), &["helper".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::HiddenSyntax
    ));

    // Boundary 2: transitive impl Trait (Display / Drop)
    let mut g2 = TokenGraph::default();
    g2.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "fn helper() -> &'static str { \"ok\" }\nstruct S;\nimpl std::fmt::Display for S { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(helper()) } }\n",
    );
    assert!(matches!(
        g2.query_impact(&closure(&["demo"]), &["helper".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::ImplicitDispatch
    ));

    // Boundary 3a: static initializer
    let mut g3 = TokenGraph::default();
    g3.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "fn helper() -> i32 { 1 }\nstatic VAL: std::sync::LazyLock<i32> = std::sync::LazyLock::new(helper);\n",
    );
    assert!(matches!(
        g3.query_impact(&closure(&["demo"]), &["helper".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::ImplicitEntry
    ));

    // Boundary 3b: main() reachability
    let mut g4 = TokenGraph::default();
    g4.add_source_file(
        "demo",
        "src/main.rs",
        &TargetKind::Bin("demo".into()),
        "",
        "fn helper() -> i32 { 1 }\nfn main() { let _ = helper(); }\n",
    );
    assert!(matches!(
        g4.query_impact(&closure(&["demo"]), &["helper".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::ImplicitEntry
    ));

    // Boundary 3c: #[no_mangle] FFI export
    let mut g5 = TokenGraph::default();
    g5.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "fn helper() -> i32 { 1 }\n#[no_mangle] pub extern \"C\" fn exported() -> i32 { helper() }\n",
    );
    assert!(matches!(
        g5.query_impact(&closure(&["demo"]), &["helper".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::ImplicitEntry
    ));
}

#[test]
fn test_calling_another_test_is_included() {
    let mut g = TokenGraph::default();
    g.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        r#"
            #[test] fn test_a() { assert_eq!(1, 1); }
            #[test] fn test_b() { test_a(); }
            #[test] fn test_c() { assert_eq!(2, 2); }
            "#,
    );
    let res = g.query_impact(&closure(&["demo"]), &["test_a".into()]);
    let GraphQueryResult::Scoped { hits } = res else {
        panic!("expected scoped");
    };
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].target_label, "test:demo:lib::test_b");
}

#[test]
fn unary_not_after_keywords_is_not_treated_as_macro_call() {
    let mut g = TokenGraph::default();
    g.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        r#"
            fn helper(x: bool) -> bool {
                if !(x) { return !(x); }
                while !(x) { break; }
                false
            }
            #[test] fn t_hit() { assert!(!helper(true)); }
            #[test] fn t_other() { assert!(true); }
            "#,
    );
    let res = g.query_impact(&closure(&["demo"]), &["helper".into()]);
    let GraphQueryResult::Scoped { hits } = res else {
        panic!("if !(x) must not trigger Boundary 1, got {res:?}");
    };
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].target_label, "test:demo:lib::t_hit");
}

#[test]
fn fails_closed_when_editing_self_boundary_fn_directly() {
    // Editing an `extern "C" fn` with zero Rust callers MUST still hit Boundary 3!
    let mut g_ffi = TokenGraph::default();
    g_ffi.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "pub extern \"C\" fn cb(x: i32) -> i32 { x + 1 }\n#[test] fn t_other() { assert_eq!(1, 1); }\n",
    );
    assert!(matches!(
        g_ffi.query_impact(&closure(&["demo"]), &["cb".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::ImplicitEntry
    ));

    // Editing `fn main()` directly with zero Rust callers MUST still hit Boundary 3!
    let mut g_main = TokenGraph::default();
    g_main.add_source_file(
        "demo",
        "src/main.rs",
        &TargetKind::Bin("demo".into()),
        "",
        "fn main() { println!(\"hi\"); }\n#[test] fn t_other() { assert_eq!(1, 1); }\n",
    );
    assert!(matches!(
        g_main.query_impact(&closure(&["demo"]), &["main".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::ImplicitEntry
    ));

    // Raw-ident `fn r#type()` edited via stripped gate name `"type"` MUST match callers AND FFI boundaries!
    let mut g_raw = TokenGraph::default();
    g_raw.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "fn r#type() -> u8 { 1 }\n#[test] fn t_raw() { assert_eq!(r#type(), 1); }\n",
    );
    let res_raw = g_raw.query_impact(&closure(&["demo"]), &["type".into()]);
    let GraphQueryResult::Scoped { hits } = res_raw else {
        panic!("expected scoped hit for r#type, got {res_raw:?}");
    };
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].target_label, "test:demo:lib::t_raw");

    let mut g_raw_ffi = TokenGraph::default();
    g_raw_ffi.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "pub extern \"C\" fn r#type() -> u8 { 1 }\n#[test] fn t_other() { assert_eq!(1, 1); }\n",
    );
    assert!(matches!(
        g_raw_ffi.query_impact(&closure(&["demo"]), &["type".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::ImplicitEntry
    ));

    // Raw-ident local macro `macro_rules! r#type` MUST link caller `r#type!()` -> `leaf`!
    let mut g_raw_mac = TokenGraph::default();
    g_raw_mac.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "fn leaf() -> bool { true }\nmacro_rules! r#type { () => { leaf() } }\n#[test] fn t_mac() { assert!(r#type!()); }\n",
    );
    let res_mac = g_raw_mac.query_impact(&closure(&["demo"]), &["leaf".into()]);
    let GraphQueryResult::Scoped { hits } = res_mac else {
        panic!("expected scoped hit through macro_rules! r#type, got {res_mac:?}");
    };
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].target_label, "test:demo:lib::t_mac");

    // Non-ASCII identifier (Kelvin sign U+212A normalizing to `K`) MUST fail closed on Boundary 1!
    let mut g_kelvin = TokenGraph::default();
    g_kelvin.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "fn K() {}\n#[test] fn t() { \u{212a}(); }\n",
    );
    assert!(matches!(
        g_kelvin.query_impact(&closure(&["demo"]), &["K".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::HiddenSyntax
    ));

    // Trait default associated const (`trait T { const F: fn() = leaf; }`) MUST hit Boundary 2!
    let mut g_tconst = TokenGraph::default();
    g_tconst.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "fn leaf() {}\ntrait T { const F: fn() = leaf; }\n",
    );
    assert!(matches!(
        g_tconst.query_impact(&closure(&["demo"]), &["leaf".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::ImplicitDispatch
    ));

    // Item-level local macro (`pass! { #[test] fn t() { leaf() } }`) MUST fail closed on Boundary 1!
    let mut g_pass = TokenGraph::default();
    g_pass.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "fn leaf() {}\nmacro_rules! pass { ($i:item) => { $i } }\npass! { #[test] fn t() { leaf(); } }\n",
    );
    assert!(matches!(
        g_pass.query_impact(&closure(&["demo"]), &["leaf".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::HiddenSyntax
    ));

    // Associated impl-level macro (`impl S { pass! { fn n() -> u8 { leaf() } } }`) MUST fail closed!
    let mut g_impl_mac = TokenGraph::default();
    g_impl_mac.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "fn leaf() -> u8 { 1 }\nstruct S;\nmacro_rules! pass { ($i:item) => { $i } }\nimpl S { pass! { fn n() -> u8 { leaf() } } }\n#[test] fn t() { assert_eq!(S::n(), 1); }\n",
    );
    assert!(matches!(
        g_impl_mac.query_impact(&closure(&["demo"]), &["leaf".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::HiddenSyntax
    ));

    // Nested `impl S` inside fn body MUST hit ImplicitDispatch boundary!
    let mut g_nested_impl = TokenGraph::default();
    g_nested_impl.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "fn leaf() -> u8 { 1 }\nstruct S;\nfn unused() { impl S { fn n() -> u8 { leaf() } } }\n#[test] fn t() { assert_eq!(S::n(), 1); }\n",
    );
    assert!(matches!(
        g_nested_impl.query_impact(&closure(&["demo"]), &["leaf".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::ImplicitDispatch
    ));

    // Same-line trait impl + inherent impl MUST NOT overwrite the trait impl's ImplicitDispatch boundary!
    let mut g_same_line = TokenGraph::default();
    g_same_line.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "fn leaf() -> u8 { 1 }\nstruct S;\nimpl std::ops::Neg for S { type Output=u8; fn neg(self)->u8 {leaf()} } impl S { fn neg(self)->u8 {0} }\n#[test] fn t() { assert_eq!(-S, 1); }\n",
    );
    assert!(matches!(
        g_same_line.query_impact(&closure(&["demo"]), &["leaf".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::ImplicitDispatch
    ));

    // Pass-5: hidden `impl` inside const type, fn signature array length, and macro args MUST fail closed!
    for hidden_impl_case in [
        "fn leaf() -> u8 { 1 }\nstruct S;\nconst DEAD: [(); { impl S { fn n() -> u8 { leaf() } } 0 }] = [];\n#[test] fn t() { assert_eq!(S::n(), 1); }\n",
        "fn leaf() -> u8 { 1 }\nstruct S;\nfn unused(_: [(); { impl S { fn n() -> u8 { leaf() } } 0 }]) {}\n#[test] fn t() { assert_eq!(S::n(), 1); }\n",
        "fn leaf() -> u8 { 1 }\nstruct S;\nfn unused() { assert!({ impl S { fn n() -> u8 { leaf() } } true }); }\n#[test] fn t() { assert_eq!(S::n(), 1); }\n",
    ] {
        let mut g = TokenGraph::default();
        g.add_source_file("demo", "src/lib.rs", &TargetKind::Lib, "", hidden_impl_case);
        assert!(
            matches!(
                g.query_impact(&closure(&["demo"]), &["leaf".into()]),
                GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::ImplicitDispatch
            ),
            "hidden impl must fail closed: {hidden_impl_case}"
        );
    }

    // Pass-5: `#[test] fn r#match()` MUST preserve raw `r#match` in its libtest label!
    let mut g_raw_test = TokenGraph::default();
    g_raw_test.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "fn leaf() {}\n#[test] fn r#match() { leaf(); }\n",
    );
    let GraphQueryResult::Scoped { hits } =
        g_raw_test.query_impact(&closure(&["demo"]), &["leaf".into()])
    else {
        panic!("expected scoped hit for r#match test");
    };
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].target_label, "test:demo:lib::r#match");

    // Pass-6: type-position macro containing `impl` (`type T = arr!({ impl S ... })`) MUST fail closed!
    let mut g_ty_mac = TokenGraph::default();
    g_ty_mac.add_source_file(
        "demo",
        "src/lib.rs",
        &TargetKind::Lib,
        "",
        "fn leaf() -> u8 { 1 }\nstruct S;\nmacro_rules! arr { ($e:expr) => { [(); $e] } }\ntype T = arr!({ impl S { fn n() -> u8 { leaf() } } 0 });\n#[test] fn t() { assert_eq!(S::n(), 1); }\n",
    );
    assert!(matches!(
        g_ty_mac.query_impact(&closure(&["demo"]), &["leaf".into()]),
        GraphQueryResult::FailClosed(w) if w.boundary == BoundaryKind::ImplicitDispatch
    ));
}
