use carnage::gate::*;
use syn::ItemFn;

const BASE_SRC: &str = r#"
pub fn compute(x: i64, y: i64) -> i64 {
    compute_inner(x, y)
}

#[inline(never)]
fn compute_inner(x: i64, y: i64) -> i64 {
    x + y + 1
}

pub fn iter_vals(xs: &[i64]) -> impl Iterator<Item = i64> + '_ {
    xs.iter().copied()
}

pub const fn magic() -> u32 {
    1
}

fn generic_helper<T>(v: T) -> T {
    v
}

#[inline]
fn inlined_helper(x: i64) -> i64 {
    x * 2
}

macro_rules! mk {
    ($x:expr) => { $x + 1 };
}
"#;

#[test]
fn private_body_edit_is_body_only() {
    let prev = fingerprint_source(BASE_SRC).unwrap();
    let edited = BASE_SRC.replace("x + y + 1", "x + y + 2");
    let curr = fingerprint_source(&edited).unwrap();
    assert_eq!(
        evaluate_gate(&prev, &curr),
        GateDecision::BodyOnly {
            changed_fns: vec!["compute_inner".into()]
        }
    );
}

#[test]
fn no_edit_is_no_change() {
    let prev = fingerprint_source(BASE_SRC).unwrap();
    let curr = fingerprint_source(BASE_SRC).unwrap();
    assert_eq!(evaluate_gate(&prev, &curr), GateDecision::NoChange);
}

#[test]
fn signature_edit_triggers_fallback() {
    let prev = fingerprint_source(BASE_SRC).unwrap();
    let edited = BASE_SRC.replace("fn compute_inner(x: i64, y: i64) -> i64", "fn compute_inner(x: i64, y: i32) -> i64");
    let curr = fingerprint_source(&edited).unwrap();
    assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
}

#[test]
fn pub_fn_body_edit_is_body_only() {
    let prev = fingerprint_source(BASE_SRC).unwrap();
    let edited = BASE_SRC.replace("compute_inner(x, y)", "compute_inner(x, y) + 0");
    let curr = fingerprint_source(&edited).unwrap();
    assert_eq!(
        evaluate_gate(&prev, &curr),
        GateDecision::BodyOnly {
            changed_fns: vec!["compute".into()]
        }
    );
}

#[test]
fn pub_fn_signature_edit_triggers_fallback() {
    let prev = fingerprint_source(BASE_SRC).unwrap();
    let edited = BASE_SRC.replace(
        "pub fn compute(x: i64, y: i64) -> i64",
        "pub fn compute(x: i64, y: i32) -> i64",
    );
    let curr = fingerprint_source(&edited).unwrap();
    assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));

    let vis_edited = BASE_SRC.replace(
        "pub fn compute(x: i64, y: i64) -> i64",
        "pub(crate) fn compute(x: i64, y: i64) -> i64",
    );
    let vis_curr = fingerprint_source(&vis_edited).unwrap();
    assert!(matches!(evaluate_gate(&prev, &vis_curr), GateDecision::Fallback { .. }));
}

#[test]
fn pub_inline_fn_edit_triggers_fallback() {
    let src = r#"
#[inline]
pub fn fast_add(x: i64, y: i64) -> i64 {
    x + y
}
"#;
    let prev = fingerprint_source(src).unwrap();
    let edited = src.replace("x + y", "x + y + 1");
    let curr = fingerprint_source(&edited).unwrap();
    assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
}

#[test]
fn rpit_edit_triggers_fallback() {
    let prev = fingerprint_source(BASE_SRC).unwrap();
    let edited = BASE_SRC.replace("xs.iter().copied()", "xs.iter().map(|v| *v)");
    let curr = fingerprint_source(&edited).unwrap();
    assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
}

#[test]
fn const_fn_edit_triggers_fallback() {
    let prev = fingerprint_source(BASE_SRC).unwrap();
    let edited = BASE_SRC.replace("pub const fn magic() -> u32 {\n    1\n}", "pub const fn magic() -> u32 {\n    2\n}");
    let curr = fingerprint_source(&edited).unwrap();
    assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
}

#[test]
fn generic_fn_edit_triggers_fallback() {
    let prev = fingerprint_source(BASE_SRC).unwrap();
    let edited = BASE_SRC.replace("fn generic_helper<T>(v: T) -> T {\n    v\n}", "fn generic_helper<T>(v: T) -> T {\n    let x = v; x\n}");
    let curr = fingerprint_source(&edited).unwrap();
    assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
}

#[test]
fn inline_fn_edit_triggers_fallback() {
    let prev = fingerprint_source(BASE_SRC).unwrap();
    let edited = BASE_SRC.replace("x * 2", "x * 3");
    let curr = fingerprint_source(&edited).unwrap();
    assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
}

#[test]
fn macro_edit_triggers_fallback() {
    let prev = fingerprint_source(BASE_SRC).unwrap();
    let edited = BASE_SRC.replace("$x + 1", "$x + 2");
    let curr = fingerprint_source(&edited).unwrap();
    assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
}

#[test]
fn nested_impl_in_private_body_triggers_fallback() {
    let prev = fingerprint_source(BASE_SRC).unwrap();
    let edited = BASE_SRC.replace("x + y + 1", "struct Local; impl Default for Local { fn default() -> Self { Local } } x + y + 1");
    let curr = fingerprint_source(&edited).unwrap();
    assert!(matches!(evaluate_gate(&prev, &curr), GateDecision::Fallback { .. }));
}

#[test]
fn syntax_error_fails_closed() {
    let bad = BASE_SRC.replace("x + y + 1", "x + y + ");
    assert!(fingerprint_source(&bad).is_err());
}

const TEST_MOD_SRC: &str = r#"
pub fn add(a: i64, b: i64) -> i64 {
    a + b
}

#[test]
fn top_level_test() {
    assert_eq!(add(1, 2), 3);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn helper(v: i64) -> i64 {
        v + 1
    }

    #[test]
    fn test_a() {
        assert_eq!(add(2, 3), 5);
    }

    #[test]
    fn test_b() {
        assert_eq!(helper(4), 5);
    }

    #[test]
    #[should_panic]
    fn test_panics() {
        panic!("boom");
    }

    #[test]
    #[ignore]
    fn test_ignored() {
        assert_eq!(1, 1);
    }
}
"#;

#[test]
fn cfg_test_body_edit_is_test_only() {
    let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
    let edited = TEST_MOD_SRC.replace("assert_eq!(add(2, 3), 5);", "assert_eq!(add(2, 4), 6);");
    let curr = fingerprint_source(&edited).unwrap();
    assert_eq!(
        evaluate_gate(&prev, &curr),
        GateDecision::TestOnly {
            changed_tests: vec!["tests::test_a".into()]
        }
    );
}

#[test]
fn top_level_test_body_edit_is_test_only() {
    let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
    let edited = TEST_MOD_SRC.replace("assert_eq!(add(1, 2), 3);", "assert_eq!(add(1, 3), 4);");
    let curr = fingerprint_source(&edited).unwrap();
    assert_eq!(
        evaluate_gate(&prev, &curr),
        GateDecision::TestOnly {
            changed_tests: vec!["top_level_test".into()]
        }
    );
}

#[test]
fn test_helper_edit_triggers_fallback() {
    let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
    let edited = TEST_MOD_SRC.replace("v + 1", "v + 2");
    let curr = fingerprint_source(&edited).unwrap();
    assert!(matches!(
        evaluate_gate(&prev, &curr),
        GateDecision::Fallback { .. }
    ));
}

#[test]
fn test_use_import_edit_triggers_fallback() {
    let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
    let edited = TEST_MOD_SRC.replace("use super::*;", "use super::add;");
    let curr = fingerprint_source(&edited).unwrap();
    assert!(matches!(
        evaluate_gate(&prev, &curr),
        GateDecision::Fallback { .. }
    ));
}

#[test]
fn should_panic_and_ignore_edits_trigger_fallback() {
    let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
    let edited_panic = TEST_MOD_SRC.replace("panic!(\"boom\");", "panic!(\"bang\");");
    assert!(matches!(
        evaluate_gate(&prev, &fingerprint_source(&edited_panic).unwrap()),
        GateDecision::Fallback { .. }
    ));
    let added_should_panic = TEST_MOD_SRC.replace(
        "#[test]\n    fn test_a()",
        "#[test]\n    #[should_panic]\n    fn test_a()",
    );
    assert!(matches!(
        evaluate_gate(&prev, &fingerprint_source(&added_should_panic).unwrap()),
        GateDecision::Fallback { .. }
    ));
    let edited_ignore = TEST_MOD_SRC.replace("assert_eq!(1, 1);", "assert_eq!(2, 2);");
    assert!(matches!(
        evaluate_gate(&prev, &fingerprint_source(&edited_ignore).unwrap()),
        GateDecision::Fallback { .. }
    ));
}

#[test]
fn adding_new_test_triggers_fallback() {
    let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
    let edited = TEST_MOD_SRC.replace(
        "fn test_b() {\n        assert_eq!(helper(4), 5);\n    }",
        "fn test_b() {\n        assert_eq!(helper(4), 5);\n    }\n    #[test]\n    fn test_c() { assert_eq!(1, 1); }",
    );
    let curr = fingerprint_source(&edited).unwrap();
    assert!(matches!(
        evaluate_gate(&prev, &curr),
        GateDecision::Fallback { .. }
    ));
}

#[test]
fn nested_item_in_test_body_triggers_fallback() {
    let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
    let edited = TEST_MOD_SRC.replace(
        "assert_eq!(add(2, 3), 5);",
        "static X: i64 = 5; assert_eq!(add(2, 3), X);",
    );
    let curr = fingerprint_source(&edited).unwrap();
    assert!(matches!(
        evaluate_gate(&prev, &curr),
        GateDecision::Fallback { .. }
    ));
}

#[test]
fn prod_and_test_body_edit_together_triggers_fallback() {
    let prev = fingerprint_source(TEST_MOD_SRC).unwrap();
    let edited = TEST_MOD_SRC
        .replace("a + b", "a.wrapping_add(b)")
        .replace("assert_eq!(add(2, 3), 5);", "assert_eq!(add(2, 4), 6);");
    let curr = fingerprint_source(&edited).unwrap();
    assert!(matches!(
        evaluate_gate(&prev, &curr),
        GateDecision::Fallback { .. }
    ));
}

#[test]
fn crate_interface_svh_hex_format_and_order_independence() {
    let fp_lib = fingerprint_source(BASE_SRC).unwrap();
    let fp_sub = fingerprint_source("pub fn sub(a: i64, b: i64) -> i64 { a - b }").unwrap();

    let h_ab = crate_interface_svh_hex(&[("lib.rs", &fp_lib), ("sub.rs", &fp_sub)]);
    let h_ba = crate_interface_svh_hex(&[("sub.rs", &fp_sub), ("lib.rs", &fp_lib)]);

    assert_eq!(h_ab, h_ba, "SVH must be independent of input slice order");
    assert_eq!(h_ab.len(), 16, "SVH hex must be 16 chars");
    assert!(
        h_ab.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')),
        "SVH hex must be lowercase hex: {h_ab}"
    );
    assert_ne!(
        u64::from_str_radix(&h_ab, 16).unwrap(),
        0,
        "SVH must be non-zero"
    );
}

#[test]
fn crate_interface_svh_hex_identical_on_concrete_body_edit() {
    let src_v1 = r#"
pub struct Acc(i64);
impl Acc {
    pub fn bump(&self, d: i64) -> i64 {
        self.0 + d
    }
}
pub fn compute(x: i64, y: i64) -> i64 {
    compute_inner(x, y)
}
fn compute_inner(x: i64, y: i64) -> i64 {
    x + y + 1
}
"#;
    let src_v2 = src_v1
        .replace("self.0 + d", "self.0.wrapping_add(d).wrapping_add(7)")
        .replace("x + y + 1", "x.saturating_add(y).saturating_add(99)");

    let fp1 = fingerprint_source(src_v1).unwrap();
    let fp2 = fingerprint_source(&src_v2).unwrap();
    let svh1 = crate_interface_svh_hex(&[("lib.rs", &fp1)]);
    let svh2 = crate_interface_svh_hex(&[("lib.rs", &fp2)]);
    assert_eq!(svh1, svh2, "concrete body edits must keep SVH identical");
}

#[test]
fn crate_interface_svh_hex_changes_on_all_interface_edits() {
    let base = r#"
pub struct Item {
    pub x: i64,
}

pub fn concrete(a: i64, b: i64) -> i64 {
    a + b
}

fn generic_fn<T>(v: T) -> T {
    v
}

#[inline]
fn inlined_fn(x: i64) -> i64 {
    x * 2
}

pub const fn const_val() -> u32 {
    1
}

pub async fn async_val(x: i64) -> i64 {
    x + 1
}

pub fn rpit_vals(xs: &[i64]) -> impl Iterator<Item = i64> + '_ {
    xs.iter().copied()
}

macro_rules! bump {
    ($x:expr) => { $x + 1 };
}
"#;
    let fp_base = fingerprint_source(base).unwrap();
    let svh_base = crate_interface_svh_hex(&[("lib.rs", &fp_base)]);

    let cases: &[(&str, String)] = &[
        (
            "signature",
            base.replace(
                "pub fn concrete(a: i64, b: i64) -> i64",
                "pub fn concrete(a: i64, b: i32) -> i64",
            ),
        ),
        ("struct", base.replace("pub x: i64,", "pub x: u64,")),
        (
            "generic",
            base.replace("fn generic_fn<T>(v: T) -> T {\n    v\n}", "fn generic_fn<T>(v: T) -> T {\n    let out = v; out\n}"),
        ),
        ("inline", base.replace("x * 2", "x * 3")),
        (
            "const",
            base.replace(
                "pub const fn const_val() -> u32 {\n    1\n}",
                "pub const fn const_val() -> u32 {\n    2\n}",
            ),
        ),
        (
            "async",
            base.replace(
                "pub async fn async_val(x: i64) -> i64 {\n    x + 1\n}",
                "pub async fn async_val(x: i64) -> i64 {\n    x + 2\n}",
            ),
        ),
        (
            "rpit",
            base.replace("xs.iter().copied()", "xs.iter().map(|v| *v)"),
        ),
        ("macro", base.replace("$x + 1", "$x + 2")),
    ];

    for (label, edited) in cases {
        let fp = fingerprint_source(edited).unwrap();
        let svh = crate_interface_svh_hex(&[("lib.rs", &fp)]);
        assert_ne!(
            svh_base, svh,
            "{label} edit must produce a DIFFERENT SVH hex"
        );
    }

    // Type::Macro in signature and TAIT in module must fail closed.
    let macro_ty_base = "pub fn f() -> my_ty!() { 1 }\n";
    let macro_ty_edit = "pub fn f() -> my_ty!() { 2 }\n";
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(macro_ty_base).unwrap(),
            &fingerprint_source(macro_ty_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));

    let tait_base = "type Hidden = impl Copy;\nfn define() -> Hidden { 1u8 }\n";
    let tait_edit = "type Hidden = impl Copy;\nfn define() -> Hidden { 2u8 }\n";
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(tait_base).unwrap(),
            &fingerprint_source(tait_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));
}

#[test]
fn unsafe_cfg_allow_and_lifetime_only_generics_are_eligible_for_body_isolation() {
    let parse_fn = |code: &str| -> ItemFn { syn::parse_str(code).unwrap() };

    // Allowed: unsafe fn
    let f_unsafe = parse_fn("pub unsafe fn raw_add(a: i64, b: i64) -> i64 { a + b }");
    assert_eq!(check_fn_isolation_eligibility(&f_unsafe), Ok(()));

    // Allowed: #[cfg(...)], #[allow(...)], #[expect(...)], #[warn(...)], #[must_use], #[cold], #[deprecated]
    let f_cfg = parse_fn("#[cfg(target_os = \"macos\")] pub fn mac_only(x: i64) -> i64 { x + 1 }");
    assert_eq!(check_fn_isolation_eligibility(&f_cfg), Ok(()));

    let f_allow = parse_fn("#[allow(dead_code)] #[must_use] #[cold] fn helper(x: i64) -> i64 { x }");
    assert_eq!(check_fn_isolation_eligibility(&f_allow), Ok(()));

    // Allowed: lifetime-only generics (including lifetime where-bounds)
    let f_lt = parse_fn("pub fn first<'a>(x: &'a str) -> &'a str { x }");
    assert_eq!(check_fn_isolation_eligibility(&f_lt), Ok(()));

    let f_lt_where = parse_fn("pub fn pick<'a, 'b>(x: &'a str, _y: &'b str) -> &'a str where 'b: 'a { x }");
    assert_eq!(check_fn_isolation_eligibility(&f_lt_where), Ok(()));

    // Still disallowed: #[inline], #[cfg_attr(...)], type/const generics, type where-bounds, const fn
    let f_inline = parse_fn("#[inline] fn fast(x: i64) -> i64 { x }");
    assert!(check_fn_isolation_eligibility(&f_inline).is_err());

    let f_cfg_attr = parse_fn("#[cfg_attr(release, inline)] fn maybe_inline(x: i64) -> i64 { x }");
    assert!(check_fn_isolation_eligibility(&f_cfg_attr).is_err());

    let f_type_gen = parse_fn("fn generic<T>(x: T) -> T { x }");
    assert!(check_fn_isolation_eligibility(&f_type_gen).is_err());

    let f_const_gen = parse_fn("fn const_gen<const N: usize>() -> usize { N }");
    assert!(check_fn_isolation_eligibility(&f_const_gen).is_err());

    let f_where_type = parse_fn("fn where_ty<'a>(x: &'a str) -> &'a str where &'a str: Copy { x }");
    assert!(check_fn_isolation_eligibility(&f_where_type).is_err());

    let f_const = parse_fn("const fn c() -> u32 { 1 }");
    assert!(check_fn_isolation_eligibility(&f_const).is_err());

    // Body edits on unsafe / #[cfg] / lifetime-only fns are BodyOnly (iface_hash unchanged)
    let src = r#"
#[cfg(target_os = "macos")]
pub unsafe fn raw_len<'a>(s: &'a str) -> usize {
    s.len()
}
"#;
    let fp_base = fingerprint_source(src).unwrap();
    let fp_body = fingerprint_source(&src.replace("s.len()", "s.len() + 1")).unwrap();
    assert_eq!(fp_base.interface_hash, fp_body.interface_hash);
    assert_eq!(
        evaluate_gate(&fp_base, &fp_body),
        GateDecision::BodyOnly {
            changed_fns: vec!["raw_len".into()]
        }
    );

    // Changing #[cfg(...)] or `unsafe` MUST change interface_hash and trigger Fallback
    let fp_cfg_changed = fingerprint_source(
        &src.replace("target_os = \"macos\"", "target_os = \"linux\""),
    )
    .unwrap();
    assert_ne!(fp_base.interface_hash, fp_cfg_changed.interface_hash);
    assert!(matches!(
        evaluate_gate(&fp_base, &fp_cfg_changed),
        GateDecision::Fallback { .. }
    ));

    let fp_unsafe_removed = fingerprint_source(&src.replace("pub unsafe fn", "pub fn")).unwrap();
    assert_ne!(fp_base.interface_hash, fp_unsafe_removed.interface_hash);
    assert!(matches!(
        evaluate_gate(&fp_base, &fp_unsafe_removed),
        GateDecision::Fallback { .. }
    ));
}

#[test]
fn extern_c_fn_is_eligible_for_body_isolation_and_abi_change_invalidates_interface_hash() {
    let f_extern_c: ItemFn =
        syn::parse_str("extern \"C\" fn cb(x: i32) -> i32 { x + 1 }").unwrap();
    assert_eq!(check_fn_isolation_eligibility(&f_extern_c), Ok(()));

    let base = "pub extern \"C\" fn cb(x: i32) -> i32 {\n    x + 1\n}\n";
    let body_edit = "pub extern \"C\" fn cb(x: i32) -> i32 {\n    x + 2\n}\n";
    let abi_edit = "pub extern \"system\" fn cb(x: i32) -> i32 {\n    x + 1\n}\n";

    let fp_base = fingerprint_source(base).unwrap();
    let fp_body = fingerprint_source(body_edit).unwrap();
    let fp_abi = fingerprint_source(abi_edit).unwrap();

    assert_eq!(fp_base.interface_hash, fp_body.interface_hash);
    assert_eq!(
        evaluate_gate(&fp_base, &fp_body),
        GateDecision::BodyOnly {
            changed_fns: vec!["cb".into()]
        }
    );

    assert_ne!(fp_base.interface_hash, fp_abi.interface_hash);
    assert!(matches!(
        evaluate_gate(&fp_base, &fp_abi),
        GateDecision::Fallback { .. }
    ));
}

#[test]
fn duplicate_cfg_twins_fail_closed_never_no_change() {
    let base = r#"
#[cfg(feature = "a")]
pub fn twin(x: i32) -> i32 { x + 1 }

#[cfg(not(feature = "a"))]
pub fn twin(x: i32) -> i32 { x + 2 }
"#;
    // Editing the FIRST twin previously overwrote the map key and returned `NoChange`!
    let edit_first = base.replace("x + 1", "x + 99");
    let edit_second = base.replace("x + 2", "x + 88");
    let fp_base = fingerprint_source(base).unwrap();
    assert!(fp_base.private_bodies.is_empty());
    assert!(matches!(
        evaluate_gate(&fp_base, &fingerprint_source(&edit_first).unwrap()),
        GateDecision::Fallback { .. }
    ));
    assert!(matches!(
        evaluate_gate(&fp_base, &fingerprint_source(&edit_second).unwrap()),
        GateDecision::Fallback { .. }
    ));

    // Same for duplicate `#[cfg]` methods across two inherent impl blocks.
    let impl_dup = r#"
pub struct S;
impl S {
#[cfg(unix)]
pub fn m(&self) -> i32 { 1 }
#[cfg(windows)]
pub fn m(&self) -> i32 { 2 }
}
"#;
    let fp_impl = fingerprint_source(impl_dup).unwrap();
    assert!(matches!(
        evaluate_gate(&fp_impl, &fingerprint_source(&impl_dup.replace("1", "10")).unwrap()),
        GateDecision::Fallback { .. }
    ));

    // Distinct methods across two inherent impl blocks MUST remain eligible!
    let split_impls = r#"
pub struct S;
impl S {
pub fn a(&self) -> i32 { 1 }
}
impl S {
pub fn b(&self) -> i32 { 2 }
}
"#;
    let fp_s1 = fingerprint_source(split_impls).unwrap();
    let fp_s2 = fingerprint_source(&split_impls.replace("1", "42")).unwrap();
    assert_eq!(
        evaluate_gate(&fp_s1, &fp_s2),
        GateDecision::BodyOnly {
            changed_fns: vec!["S::a".into()]
        }
    );
}

#[test]
fn body_leak_finder_rejects_nested_attrs_raw_macros_test_macro_ty_and_atpit() {
    let disallowed_fns = [
        "fn f() { #[derive(Custom)] struct Local; }",
        "fn f() { #[link_section = \"x\"] const C: u8 = 1; }",
        "fn f() { #[path = \"evil.rs\"] mod inner {} }",
        "fn f() { #[cfg(test)] mod inner {} }",
        "fn f() -> &'static str { r#include_str!(\"x.txt\") }",
        "fn f() { r#macro_rules! m { () => {} } }",
        "fn f() { assert!({ impl S { pub fn n() -> u8 { 1 } } true }); }",
        "fn f() { assert!({ #[no_mangle] fn leaked() {} true }); }",
    ];
    for src in disallowed_fns {
        let item: ItemFn = syn::parse_str(src).unwrap();
        assert!(
            check_fn_isolation_eligibility(&item).is_err(),
            "must reject leaky body: {src}"
        );
    }

    // Test isolation must reject `Type::Macro` in signature and raw-ident asset macros.
    let t_mac_ty: ItemFn = syn::parse_str("#[test] fn t() -> my_ty!() { () }").unwrap();
    assert!(check_test_isolation_eligibility(&t_mac_ty).is_err());

    let t_raw_inc: ItemFn =
        syn::parse_str("#[test] fn t() { let _ = r#include_str!(\"a.txt\"); }").unwrap();
    assert!(check_test_isolation_eligibility(&t_raw_inc).is_err());

    // ATPIT (`impl Trait for S { type Out = impl Copy; }`) must fail closed for sibling fns.
    let atpit_base = r#"
trait Tr { type Out; }
struct S;
impl Tr for S { type Out = impl Copy; }
fn define() -> <S as Tr>::Out { 1u8 }
"#;
    let atpit_edit = atpit_base.replace("1u8", "2u8");
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(atpit_base).unwrap(),
            &fingerprint_source(&atpit_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));
}

#[test]
fn lifetime_impl_benign_attrs_pub_inline_mod_and_raw_idents_match_header_parity() {
    let base = r#"
pub struct Gauge<'a> {
pub label: &'a str,
}

#[allow(dead_code)]
#[doc = "gauge methods"]
impl<'a> Gauge<'a> {
pub fn render_gauge(&self) -> usize {
    self.label.len()
}
}

impl<'a, 'b> Gauge<'a>
where
'b: 'a,
{
pub fn pick(&self, other: &'b str) -> usize {
    other.len() + 1
}
}

pub mod inner {
pub struct Sub<'a>(pub &'a str);
impl<'a> Sub<'a> {
    pub fn r#match(&self) -> usize {
        self.0.len() + 2
    }
}
}

impl<'a> inner::Sub<'a> {
    pub fn extra(&self) -> usize {
        3
    }
}
"#;
    let fp_base = fingerprint_source(base).unwrap();
    let hdr_base = carnage::header::strip_concrete_bodies(base).unwrap();

    let body_edits: &[(&str, &str, &str)] = &[
        ("self.label.len()", "self.label.len() + 10", "Gauge::render_gauge"),
        ("other.len() + 1", "other.len() + 20", "Gauge::pick"),
        ("self.0.len() + 2", "self.0.len() + 30", "inner::Sub::match"),
        ("        3\n", "        33\n", "inner::Sub::extra"),
    ];
    for (old, new, expected_fn) in body_edits {
        let edited = base.replace(old, new);
        let fp_edit = fingerprint_source(&edited).unwrap();
        assert_eq!(
            evaluate_gate(&fp_base, &fp_edit),
            GateDecision::BodyOnly {
                changed_fns: vec![(*expected_fn).into()]
            },
            "expected BodyOnly for {expected_fn}"
        );
        let hdr_edit = carnage::header::strip_concrete_bodies(&edited).unwrap();
        assert_eq!(
            hdr_base, hdr_edit,
            "gate/header parity violated for {expected_fn}"
        );
    }

    // Editing impl attrs, lifetime where clause, or inline mod visibility MUST Fallback!
    for iface_edit in [
        base.replace("#[allow(dead_code)]", "#[allow(unused)]"),
        base.replace("'b: 'a,", "'a: 'b,"),
        base.replace("pub mod inner", "pub(crate) mod inner"),
        base.replace("pub mod inner", "pub unsafe mod inner"),
    ] {
        let fp_edit = fingerprint_source(&iface_edit).unwrap();
        assert!(matches!(
            evaluate_gate(&fp_base, &fp_edit),
            GateDecision::Fallback { .. }
        ));
    }

    // Unsafe / disallowed syntax MUST still fail closed!
    let unsafe_cases: &[(&str, &str)] = &[
        (
            "struct G<'a>(&'a str); impl<'a> G<'a> where &'a str: Copy { fn f(&self) -> u8 { 1 } }",
            "1",
        ),
        (
            "struct G<T>(T); impl<T> G<T> { fn f(&self) -> u8 { 1 } }",
            "1",
        ),
        (
            "struct B<'a, const N: usize>(&'a [u8; N]); impl<'a, const N: usize> B<'a, N> { fn f(&self) -> u8 { 1 } }",
            "1",
        ),
        (
            "struct B<'a, const N: usize>(&'a [u8; N]); impl<'a> B<'a, 16> { fn f(&self) -> u8 { 1 } }",
            "1",
        ),
        (
            "impl<'a> my_ty!('a) { fn f(&self) -> u8 { 1 } }",
            "1",
        ),
        (
            "impl crate::Gauge { fn f(&self) -> u8 { 1 } }",
            "1",
        ),
        (
            "#[cfg(feature = \"x\")] impl Foo { fn f(&self) -> u8 { 1 } }",
            "1",
        ),
        (
            "#[cfg_attr(all(), allow(dead_code))] impl Foo { fn f(&self) -> u8 { 1 } }",
            "1",
        ),
        (
            "#[track_caller] pub fn f() -> u8 { 1 }",
            "1",
        ),
        (
            "trait Tr { fn f(&self) -> u8; } struct Foo; impl Tr for Foo { fn f(&self) -> u8 { 1 } }",
            "1",
        ),
        (
            "unsafe impl Foo { fn f(&self) -> u8 { 1 } }",
            "1",
        ),
    ];
    for (src, needle) in unsafe_cases {
        let edited = src.replacen(needle, "2", 1);
        assert!(
            matches!(
                evaluate_gate(
                    &fingerprint_source(src).unwrap(),
                    &fingerprint_source(&edited).unwrap(),
                ),
                GateDecision::Fallback { .. }
            ),
            "unsafe syntax MUST fail closed: {src}"
        );
    }
}

#[test]
fn astra_pass2_macro_defaultness_unicode_column_and_unsafe_mod_regressions() {
    // 1. Non-std macro inside body (even behind #[cfg(any())]) MUST fail closed!
    let mac_base = r#"
pub struct S;
macro_rules! install { () => {{ impl S { pub fn n() {} } }}; }
pub fn f() { #[cfg(any())] let _ = install!(); }
"#;
    let mac_edit = mac_base.replace("any()", "all()");
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(mac_base).unwrap(),
            &fingerprint_source(&mac_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));

    // 1b. Shadowed std macro (`macro_rules! assert`) inside file MUST fail closed!
    let shadow_base = r#"
macro_rules! assert { ($e:expr) => { $e }; }
pub fn f() { assert!(true); }
"#;
    let shadow_edit = shadow_base.replace("true", "false");
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(shadow_base).unwrap(),
            &fingerprint_source(&shadow_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));

    // 2. Adding `default` to an inherent impl method MUST fail closed (never NoChange)!
    let def_base = "struct S;\nimpl S { fn f() {} }\n";
    let def_edit = "struct S;\nimpl S { default fn f() {} }\n";
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(def_base).unwrap(),
            &fingerprint_source(def_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));

    // 3. Non-ASCII identifiers (NFC/NFD safety) MUST fail closed!
    let uni_base = "fn caf\u{00e9}() -> u8 { 1 }\n";
    let uni_edit = "fn caf\u{00e9}() -> u8 { 2 }\n";
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(uni_base).unwrap(),
            &fingerprint_source(uni_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));

    // 4. Single-space column shift before `column!()` MUST return `Fallback` (NEVER `NoChange`!)
    let col_base = "#[test] fn t(){let c=column!();assert_eq!(c,22);}\n";
    let col_edit = "#[test] fn t(){let c= column!();assert_eq!(c,22);}\n";
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(col_base).unwrap(),
            &fingerprint_source(col_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));

    // 5. `unsafe mod hidden {}` MUST NOT be dropped by `header::strip_concrete_bodies`!
    let unsafe_mod_src = "unsafe mod hidden {}\npub fn keep() -> u8 { 1 }\n";
    let stripped = carnage::header::strip_concrete_bodies(unsafe_mod_src).unwrap();
    assert!(
        stripped.contains("hidden"),
        "unsafe mod must NOT be dropped by strip_concrete_bodies: {stripped}"
    );
}

#[test]
fn astra_pass3_nested_macro_shadowed_core_aliased_column_and_anon_const_impl_regressions() {
    // 1. Nested custom macro inside std macro args (`assert!(install!())`) MUST fail closed!
    let nested_base = r#"
pub struct S;
macro_rules! install { () => {{ impl S { pub fn n() {} } true }}; }
pub fn f() { #[cfg(any())] assert!(install!()); }
"#;
    let nested_edit = nested_base.replace("any()", "all()");
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(nested_base).unwrap(),
            &fingerprint_source(&nested_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));

    // 2. Local macro calling shadowed `assert!` MUST fail closed!
    let wrap_base = r#"
pub struct S;
macro_rules! assert { ($x:ident) => {{ impl S { pub fn $x() {} } }}; }
macro_rules! wrap { ($x:ident) => { assert!($x) }; }
pub fn f() { wrap!(old); }
"#;
    let wrap_edit = wrap_base.replace("wrap!(old)", "wrap!(new)");
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(wrap_base).unwrap(),
            &fingerprint_source(&wrap_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));

    // 3. Shadowed `mod core` re-exporting a custom `assert!` MUST fail closed!
    let core_base = r#"
pub struct S;
mod core {
    macro_rules! m { ($x:ident) => {{ impl crate::S { pub fn $x() {} } }}; }
    pub(crate) use m as assert;
}
pub fn f() { core::assert!(old); }
"#;
    let core_edit = core_base.replace("old", "new");
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(core_base).unwrap(),
            &fingerprint_source(&core_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));

    // 4. Aliased `use std::column as c;` + single space shift MUST fail closed in BOTH gate and header!
    let col_base = "use std::column as c;\npub const C:u32=c!();\n";
    let col_edit = "use std::column as c;\npub const C:u32= c!();\n";
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(col_base).unwrap(),
            &fingerprint_source(col_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));
    assert_ne!(
        carnage::header::strip_concrete_bodies(col_base).unwrap(),
        carnage::header::strip_concrete_bodies(col_edit).unwrap(),
        "header must preserve whitespace sensitivity for aliased column!()"
    );

    // 5. `const _: () = { impl S { pub fn old() {} } };` MUST NOT be dropped by `header::strip_concrete_bodies`!
    let anon_base = "pub struct S;\nconst _: () = { impl S { pub fn old() {} } };\n";
    let anon_edit = "pub struct S;\nconst _: () = { impl S { pub fn new() {} } };\n";
    assert_ne!(
        carnage::header::strip_concrete_bodies(anon_base).unwrap(),
        carnage::header::strip_concrete_bodies(anon_edit).unwrap(),
        "anonymous const containing impl block must NOT be dropped"
    );
}

#[test]
fn astra_pass4_metavar_macro_extern_core_indirect_loc_raw_shadow_and_const_ty_regressions() {
    // 1. Local macro assembling macro call from metavariables (`$m $b ($x)`) MUST fail closed!
    let mv_base = r#"
pub struct S;
macro_rules! install { ($x:ident) => {{ impl S { pub fn $x() {} } }}; }
macro_rules! wrap { ($m:ident,$b:tt,$x:ident) => { $m $b ($x) }; }
pub fn f() { wrap!(install,!,old); }
"#;
    let mv_edit = mv_base.replace("old", "new");
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(mv_base).unwrap(),
            &fingerprint_source(&mv_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));

    // 2. `extern crate self as core;` shadowing `core::assert!` MUST fail closed!
    let ec_base = r#"
extern crate self as core;
pub struct S;
#[macro_export]
macro_rules! assert { ($x:ident) => {{ impl S { pub fn $x() {} } }}; }
pub fn f() { core::assert!(old); }
"#;
    let ec_edit = ec_base.replace("old", "new");
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(ec_base).unwrap(),
            &fingerprint_source(&ec_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));

    // 3. Indirect location reflection (`at!(column)` & `Location::caller()`) MUST fail closed on space shift!
    let ind_base = "macro_rules! at { ($m:ident) => { $m!() }; }\npub const N:u32=at!(column);\n";
    let ind_edit = "macro_rules! at { ($m:ident) => { $m!() }; }\npub const N:u32= at!(column);\n";
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(ind_base).unwrap(),
            &fingerprint_source(ind_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));
    assert_ne!(
        carnage::header::strip_concrete_bodies(ind_base).unwrap(),
        carnage::header::strip_concrete_bodies(ind_edit).unwrap(),
    );

    // 4. `macro_rules! r#assert` MUST be detected by `gate` AND both `header` modes!
    let raw_sh_base = "pub struct S;\nmacro_rules! r#assert { ($x:ident) => {{ impl S { pub fn $x() {} } }}; }\npub fn f() { assert!(old); }\n";
    let raw_sh_edit = raw_sh_base.replace("old", "new");
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(raw_sh_base).unwrap(),
            &fingerprint_source(&raw_sh_edit).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));
    assert_ne!(
        carnage::header::strip_concrete_bodies(raw_sh_base).unwrap(),
        carnage::header::strip_concrete_bodies(&raw_sh_edit).unwrap(),
    );
    assert_ne!(
        carnage::header::strip_concrete_bodies_turbine(raw_sh_base).unwrap(),
        carnage::header::strip_concrete_bodies_turbine(&raw_sh_edit).unwrap(),
    );

    // 5. Const type containing an `impl` block MUST NOT be dropped by `header::strip_concrete_bodies`!
    let cty_base = "pub struct S;\nconst DEAD: [(); { impl S { pub fn old() {} } 0 }] = [];\n";
    let cty_edit = cty_base.replace("old", "new");
    assert_ne!(
        carnage::header::strip_concrete_bodies(cty_base).unwrap(),
        carnage::header::strip_concrete_bodies(&cty_edit).unwrap(),
    );
}

#[test]
fn astra_pass5_abs_core_nested_use_imported_macro_raw_alias_stringify_and_type_alias_regressions() {
    let prefix = "pub struct S;\nmacro_rules! m { ($x:ident) => {{ impl S { pub fn $x() {} } }} }\n";

    // 1. Absolute `::core::assert!` with `extern crate self as core;` MUST fail closed!
    let c1 = format!("{prefix}extern crate self as core;\nuse m as assert;\npub fn f() {{ ::core::assert!(old); }}\n");
    assert!(matches!(
        evaluate_gate(&fingerprint_source(&c1).unwrap(), &fingerprint_source(&c1.replace("old", "new")).unwrap()),
        GateDecision::Fallback { .. }
    ));

    // 2. Local `use` shadowing inside macro argument (`assert!({ use m as assert; ... })`) MUST fail closed!
    let c2 = format!("{prefix}pub fn f() {{ assert!({{ use m as assert; assert!(old); true }}); }}\n");
    assert!(matches!(
        evaluate_gate(&fingerprint_source(&c2).unwrap(), &fingerprint_source(&c2.replace("old", "new")).unwrap()),
        GateDecision::Fallback { .. }
    ));

    // 3. Unrelated nested `mod d { macro_rules! w }` MUST NOT bless imported `use m as w;`!
    let c3 = format!("{prefix}mod d {{ macro_rules! w {{ () => {{()}} }} }}\nuse m as w;\npub fn f() {{ w!(old); }}\n");
    assert!(matches!(
        evaluate_gate(&fingerprint_source(&c3).unwrap(), &fingerprint_source(&c3.replace("old", "new")).unwrap()),
        GateDecision::Fallback { .. }
    ));

    // 4. `use m as r#assert;` MUST be caught by BOTH header modes!
    let c4 = format!("{prefix}use m as r#assert;\npub fn f() {{ assert!(old); }}\n");
    let c4_edit = c4.replace("old", "new");
    assert_ne!(
        carnage::header::strip_concrete_bodies(&c4).unwrap(),
        carnage::header::strip_concrete_bodies(&c4_edit).unwrap(),
    );
    assert_ne!(
        carnage::header::strip_concrete_bodies_turbine(&c4).unwrap(),
        carnage::header::strip_concrete_bodies_turbine(&c4_edit).unwrap(),
    );

    // 5. Private fn calling shadowed `assert!` MUST NOT be dropped by `header::strip_concrete_bodies`!
    let c5 = format!("{prefix}use m as assert;\nfn dead() {{ assert!(old); }}\n");
    assert_ne!(
        carnage::header::strip_concrete_bodies(&c5).unwrap(),
        carnage::header::strip_concrete_bodies(&c5.replace("old", "new")).unwrap(),
    );

    // 6. Whitespace inside `stringify!(a+b)` vs `stringify!(a + b)` MUST fail closed in gate AND header!
    let c6a = "pub const X: &str = stringify!(a+b);\n";
    let c6b = "pub const X: &str = stringify!(a + b);\n";
    assert!(matches!(
        evaluate_gate(&fingerprint_source(c6a).unwrap(), &fingerprint_source(c6b).unwrap()),
        GateDecision::Fallback { .. }
    ));
    assert_ne!(
        carnage::header::strip_concrete_bodies(c6a).unwrap(),
        carnage::header::strip_concrete_bodies(c6b).unwrap(),
    );

    // 7. Private `type X = [(); { impl super::S { ... } 0 }];` inside private `mod dead` MUST NOT be dropped!
    let c7 = "pub struct S;\nmod dead { type X = [(); { impl super::S { pub fn old() {} } 0 }]; }\n";
    assert_ne!(
        carnage::header::strip_concrete_bodies(c7).unwrap(),
        carnage::header::strip_concrete_bodies(&c7.replace("old", "new")).unwrap(),
    );

    // Pass-6 regressions:
    // a. Raw test fn `#[test] fn r#match()` preserves `r#match` key for libtest exact filters!
    let r_base = "#[test] fn r#match() { assert_eq!(1, 1); }\n";
    let r_edit = "#[test] fn r#match() { assert_eq!(1, 2); }\n";
    assert_eq!(
        evaluate_gate(&fingerprint_source(r_base).unwrap(), &fingerprint_source(r_edit).unwrap()),
        GateDecision::TestOnly {
            changed_tests: vec!["r#match".into()]
        }
    );

    // b. Inner `mod d { macro_rules! w }` shadowing outer `macro_rules! w` MUST fail closed!
    let nested_w = "pub struct S;\nmacro_rules! w { () => {()} }\nmod d {\n    macro_rules! w { ($x:ident) => {{ impl crate::S { pub fn $x() {} } }} }\n    pub fn f() { w!(old); }\n}\n";
    assert!(matches!(
        evaluate_gate(
            &fingerprint_source(nested_w).unwrap(),
            &fingerprint_source(&nested_w.replace("old", "new")).unwrap(),
        ),
        GateDecision::Fallback { .. }
    ));

    // c. Private fn with `impl` inside signature array length MUST NOT be dropped by header!
    let sig_impl = "pub struct S;\nfn dead(_: [(); { impl S { pub fn old() {} } 0 }]) {}\n";
    assert_ne!(
        carnage::header::strip_concrete_bodies(sig_impl).unwrap(),
        carnage::header::strip_concrete_bodies(&sig_impl.replace("old", "new")).unwrap(),
    );

    // d. Shadowed `macro_rules! dbg` MUST be detected by `header::strip_concrete_bodies`!
    let dbg_sh = "pub struct S;\nmacro_rules! dbg { ($x:ident) => {{ impl S { pub fn $x() {} } }} }\npub fn f() { dbg!(old); }\n";
    assert_ne!(
        carnage::header::strip_concrete_bodies(dbg_sh).unwrap(),
        carnage::header::strip_concrete_bodies(&dbg_sh.replace("old", "new")).unwrap(),
    );
}
