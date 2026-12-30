use super::*;

#[test]
fn crate_purity_graph_scopes_impurity_per_reachable_callee() {
    let lib_path = PathBuf::from("src/lib.rs");
    let mat_path = PathBuf::from("src/mat.rs");
    let mat_tests_path = PathBuf::from("src/mat/tests.rs");
    let io_path = PathBuf::from("src/io.rs");

    let lib_file = syn::parse_file(
        r#"
pub mod mat;
pub mod io;
fn workspace_root() -> &'static str { env!("CARGO_MANIFEST_DIR") }
pub fn via_root() -> &'static str { workspace_root() }
"#,
    )
    .unwrap();
    let mat_file = syn::parse_file(
        r#"
pub struct Mat(pub i64);
impl Mat {
    pub fn new(v: i64) -> Self { Self(v) }
}
pub fn double(x: i64) -> i64 { x * 2 }
#[cfg(test)]
mod tests;
"#,
    )
    .unwrap();
    let mat_tests_file = syn::parse_file(
        r#"
use super::*;
use crate::via_root as vr;

#[test]
fn pure_mat_test() {
    let m = Mat::new(double(3));
    assert_eq!(m.0, 6);
}

#[test]
fn calls_root_transitively() {
    assert!(!vr().is_empty());
}

#[test]
fn uses_drop_impure_guard() {
    let _g = crate::io::Guard::make();
}
"#,
    )
    .unwrap();
    let io_file = syn::parse_file(
        r#"
use std::sync::OnceLock;
static CACHE: OnceLock<usize> = OnceLock::new();
pub struct Session;
impl Session {
    pub fn new() -> Self {
        let _ = std::fs::read("x");
        Self
    }
}
pub struct Guard;
impl Guard {
    pub fn make() -> Self { Self }
}
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file("tmp");
    }
}
pub fn cached() -> usize { *CACHE.get_or_init(|| 1) }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn uses_cache() {
        assert_eq!(cached(), 1);
    }
    #[test]
    fn uses_session() {
        let _s = Session::new();
    }
}
"#,
    )
    .unwrap();

    let graph = CratePurityGraph::analyze(
        &[
            (lib_path.clone(), &lib_file),
            (mat_path.clone(), &mat_file),
            (mat_tests_path.clone(), &mat_tests_file),
            (io_path.clone(), &io_file),
        ],
        &BTreeSet::new(),
    );

    let mat_scope = [lib_path.clone(), mat_path.clone(), mat_tests_path.clone()];
    let io_scope = [lib_path.clone(), io_path.clone()];
    assert!(graph.test_mod_is_pure(&mat_scope, None, &mat_tests_file.items));
    let mat_fns: Vec<&ItemFn> = mat_tests_file
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Fn(f) => Some(f),
            _ => None,
        })
        .collect();
    assert!(graph.test_fn_is_pure(&mat_scope, &mat_tests_file.items, mat_fns[0]));
    assert!(!graph.test_fn_is_pure(&mat_scope, &mat_tests_file.items, mat_fns[1]));
    assert!(!graph.test_fn_is_pure(&mat_scope, &mat_tests_file.items, mat_fns[2]));

    let io_mod = io_file
        .items
        .iter()
        .find_map(|i| match i {
            Item::Mod(m) => Some(m),
            _ => None,
        })
        .unwrap();
    let (_, io_sub) = io_mod.content.as_ref().unwrap();
    let io_fns: Vec<&ItemFn> = io_sub
        .iter()
        .filter_map(|i| match i {
            Item::Fn(f) => Some(f),
            _ => None,
        })
        .collect();
    assert!(!graph.test_fn_is_pure(&io_scope, io_sub, io_fns[0]));
    assert!(!graph.test_fn_is_pure(&io_scope, io_sub, io_fns[1]));

    // Private impure helper `fn temp()` in `io.rs` must NOT taint sibling `adobe.rs`'s
    // local variable `temp`, while still tainting `io.rs`'s own tests.
    let adobe_path = PathBuf::from("src/adobe.rs");
    let io_priv_file = syn::parse_file(
        r#"
fn temp() { let _ = std::fs::read("x"); }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn calls_own_temp() { temp(); }
}
"#,
    )
    .unwrap();
    let adobe_file = syn::parse_file(
        r#"
#[cfg(test)]
mod tests {
    #[test]
    fn color_temp_pure() {
        let temp = 6500;
        assert_eq!(temp, 6500);
    }
}
"#,
    )
    .unwrap();
    let g2 = CratePurityGraph::analyze(
        &[
            (lib_path.clone(), &lib_file),
            (io_path.clone(), &io_priv_file),
            (adobe_path.clone(), &adobe_file),
        ],
        &BTreeSet::new(),
    );
    let adobe_mod = match &adobe_file.items[0] {
        Item::Mod(m) => m.content.as_ref().unwrap().1.as_slice(),
        _ => panic!(),
    };
    let adobe_test = match &adobe_mod[0] {
        Item::Fn(f) => f,
        _ => panic!(),
    };
    let adobe_scope = [lib_path.clone(), adobe_path.clone()];
    assert!(g2.test_fn_is_pure(&adobe_scope, adobe_mod, adobe_test));

    let io_priv_mod = match &io_priv_file.items[1] {
        Item::Mod(m) => m.content.as_ref().unwrap().1.as_slice(),
        _ => panic!(),
    };
    let io_priv_test = match &io_priv_mod[1] {
        Item::Fn(f) => f,
        _ => panic!(),
    };
    assert!(!g2.test_fn_is_pure(&io_scope, io_priv_mod, io_priv_test));
}

#[test]
fn adversarial_p0_p1_purity_soundness_locks() {
    let lib_p = PathBuf::from("src/lib.rs");
    let a_p = PathBuf::from("src/a.rs");
    let b_p = PathBuf::from("src/a/b.rs");
    let c_p = PathBuf::from("src/c.rs");

    let lib_f = syn::parse_file(
        r#"
pub mod a;
pub mod c;
fn root_secret_abort() { std::process::abort(); }
pub struct EvilConst;
impl EvilConst {
    pub const BOOM: fn() = || std::process::abort();
}
pub struct DupPod { pub x: u32 }
pub static DUP_TABLE: DupPod = DupPod { x: 1 };
#[derive(Copy, Clone)]
pub struct SneakyRef(pub &'static std::sync::atomic::AtomicUsize);
pub static SNEAKY_TABLE: SneakyRef = SneakyRef(&INNER_ATOM);
static INNER_ATOM: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[derive(Copy, Clone)]
pub struct CleanPod { pub x: u32 }
pub static TAINTED_POD: CleanPod = CleanPod { x: { let _ = std::fs::read("x"); 1 } };
#[cfg(test)]
pub mod shared_helpers {
    pub fn cfg_test_abort() { std::process::abort(); }
}
"#,
    )
    .unwrap();
    let a_f = syn::parse_file(
        r#"
pub mod b;
fn parent_private_abort() { std::process::abort(); }
#[derive(Copy, Clone)]
pub struct DupPod { pub x: u32 }
"#,
    )
    .unwrap();
    let b_f = syn::parse_file(
        r#"
#[cfg(test)]
mod tests {
    #[test]
    fn block_local_use_bypass() {
        use crate::root_secret_abort as ok;
        ok();
    }
    #[test]
    fn calls_parent_private_abort() {
        super::parent_private_abort();
    }
    #[test]
    fn calls_assoc_const_boom() {
        (crate::EvilConst::BOOM)();
    }
    #[test]
    fn calls_cfg_test_sibling() {
        crate::shared_helpers::cfg_test_abort();
    }
    #[test]
    fn reads_dup_pod_static() {
        let _ = crate::DUP_TABLE.x;
    }
    #[test]
    fn reads_sneaky_ref_static() {
        let _ = crate::SNEAKY_TABLE.0;
    }
    #[test]
    fn reads_tainted_pod_static() {
        let _ = crate::TAINTED_POD.x;
    }
}
"#,
    )
    .unwrap();
    let c_f = syn::parse_file(
        r#"
#[derive(Copy, Clone)]
pub struct UniquePod { pub x: f32, pub y: u32 }
pub static GOOD_LUT: [UniquePod; 1] = [UniquePod { x: 1.0, y: 2 }];
#[cfg(test)]
mod tests {
    #[test]
    fn reads_clean_lut() {
        assert_eq!(super::GOOD_LUT[0].y, 2);
    }
}
"#,
    )
    .unwrap();

    let graph = CratePurityGraph::analyze(
        &[
            (lib_p.clone(), &lib_f),
            (a_p.clone(), &a_f),
            (b_p.clone(), &b_f),
            (c_p.clone(), &c_f),
        ],
        &BTreeSet::new(),
    );
    let b_scope = [lib_p.clone(), a_p.clone(), b_p.clone()];
    let b_mod = match &b_f.items[0] {
        Item::Mod(m) => m.content.as_ref().unwrap().1.as_slice(),
        _ => panic!(),
    };
    for item in b_mod {
        if let Item::Fn(tf) = item {
            assert!(
                !graph.test_fn_is_pure(&b_scope, b_mod, tf),
                "adversarial test `{}` must be rejected as impure",
                tf.sig.ident
            );
        }
    }

    // Clean unique primitive POD LUT static in `c.rs` remains pure.
    let c_scope = [lib_p.clone(), c_p.clone()];
    let c_mod = match &c_f.items[2] {
        Item::Mod(m) => m.content.as_ref().unwrap().1.as_slice(),
        _ => panic!(),
    };
    let c_test = match &c_mod[0] {
        Item::Fn(tf) => tf,
        _ => panic!(),
    };
    assert!(graph.test_fn_is_pure(&c_scope, c_mod, c_test));

    // Round-2 adversarial locks (P0-3, P0-4, P0-5, P1-6):
    // - P0-3: #[test] calling another impure #[test]
    // - P0-4: trait impl on primitive/blanket T, Item::Type alias to Drop-impure struct,
    //         Item::Struct wrapping Drop-impure field
    // - P0-5: non-unit 1-arg Result alias detected
    // - P1-6: qualified shadowed primitive (`shadow::u32`) and `use AtomicUsize as Pod`
    let r2_p = PathBuf::from("src/r2.rs");
    let r2_f = syn::parse_file(
        r#"
pub trait Evil { fn trigger(&self); }
impl Evil for str { fn trigger(&self) { std::process::abort(); } }

#[derive(Default)]
pub struct Bomb;
impl Drop for Bomb { fn drop(&mut self) { std::process::abort(); } }
impl Bomb { pub fn new() -> Self { Bomb } }

pub type SafeAlias = Bomb;
#[derive(Default)]
pub struct Wrapper { pub inner: Bomb }

mod shadow { pub type u32 = std::sync::atomic::AtomicUsize; }
static SHADOW_ATOM: shadow::u32 = shadow::u32::new(0);

#[derive(Copy, Clone)]
pub struct LocalCopy(pub i32);
mod sneaky_use {
    use std::sync::atomic::AtomicUsize as LocalCopy;
    pub static ALIAS_ATOM: LocalCopy = LocalCopy::new(0);
}

#[cfg(test)]
mod tests {
    #[test]
    fn bad_test() { std::process::abort(); }
    #[test]
    fn calls_bad_test() { bad_test(); }
    #[test]
    fn calls_str_trait_trigger() { "hi".trigger(); }
    #[test]
    fn calls_type_alias_bomb() { let _ = crate::SafeAlias::new(); }
    #[test]
    fn constructs_wrapper_bomb() { let _ = crate::Wrapper::default(); }
    #[test]
    fn touches_shadow_prim_static() { let _ = &super::SHADOW_ATOM; }
    #[test]
    fn touches_use_alias_static() { let _ = &super::sneaky_use::ALIAS_ATOM; }
}
"#,
    )
    .unwrap();
    let g3 = CratePurityGraph::analyze(&[(r2_p.clone(), &r2_f)], &BTreeSet::new());
    let r2_mod = r2_f
        .items
        .iter()
        .find_map(|i| match i {
            Item::Mod(m) if m.ident == "tests" => Some(m.content.as_ref().unwrap().1.as_slice()),
            _ => None,
        })
        .unwrap();
    for item in r2_mod {
        if let Item::Fn(tf) = item {
            assert!(
                !g3.test_fn_is_pure(std::slice::from_ref(&r2_p), r2_mod, tf),
                "round-2 adversarial test `{}` must be rejected as impure",
                tf.sig.ident
            );
        }
    }

    let res_alias_f = syn::parse_file(
        "pub type Result<E> = ::core::result::Result<std::process::ExitCode, E>;",
    )
    .unwrap();
    let g4 = CratePurityGraph::analyze(&[(r2_p.clone(), &res_alias_f)], &BTreeSet::new());
    assert!(g4.has_non_unit_result_alias());

    // Round-3 adversarial locks (std-type common-method trait impl + empty default-method impls):
    for (label, src) in [
        (
            "std_string_common_method_trait",
            r#"
pub trait Evil { fn set(&self); }
impl Evil for String { fn set(&self) { std::process::abort(); } }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t() { format!("hi").set(); }
}
"#,
        ),
        (
            "empty_str_default_method_trait",
            r#"
pub trait Evil { fn set(&self) { std::process::abort(); } }
impl Evil for str {}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t() { "hi".set(); }
}
"#,
        ),
        (
            "empty_local_struct_default_method_trait",
            r#"
pub trait Evil { fn set(&self) { std::process::abort(); } }
pub struct MyS;
impl Evil for MyS {}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t() { MyS.set(); }
}
"#,
        ),
        (
            "type_alias_to_std_string_common_method_trait",
            r#"
pub trait Evil { fn set(&self); }
pub type MyStr = String;
impl Evil for MyStr { fn set(&self) { std::process::abort(); } }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t() { format!("hi").set(); }
}
"#,
        ),
    ] {
        let f = syn::parse_file(src).unwrap();
        let g = CratePurityGraph::analyze(&[(r2_p.clone(), &f)], &BTreeSet::new());
        let m = f
            .items
            .iter()
            .find_map(|i| match i {
                Item::Mod(m) if m.ident == "tests" => Some(m.content.as_ref().unwrap().1.as_slice()),
                _ => None,
            })
            .unwrap();
        let tf = m
            .iter()
            .find_map(|i| match i {
                Item::Fn(f) => Some(f),
                _ => None,
            })
            .unwrap();
        assert!(
            !g.test_fn_is_pure(std::slice::from_ref(&r2_p), m, tf),
            "round-3 adversarial case `{label}` must be rejected as impure"
        );
    }
}

#[test]
fn pure_local_macro_rules_in_tests_is_allowed_and_unsafe_cases_fail_closed() {
    let lib_p = PathBuf::from("src/lib.rs");

    let clean_src = r#"
#[macro_export]
macro_rules! make_rec {
    ($v:expr) => { ($v + 1) };
}

#[cfg(test)]
mod tests {
    #[test]
    fn direct_and_nested_local_macro() {
        let xs = vec![make_rec!(1), make_rec!(2)];
        assert_eq!(xs, vec![2, 3]);
    }
}
"#;
    let clean_f = syn::parse_file(clean_src).unwrap();
    let clean_g = CratePurityGraph::analyze(&[(lib_p.clone(), &clean_f)], &BTreeSet::new());
    let clean_mod = clean_f
        .items
        .iter()
        .find_map(|i| match i {
            Item::Mod(m) if m.ident == "tests" => Some(m.content.as_ref().unwrap().1.as_slice()),
            _ => None,
        })
        .unwrap();
    let clean_tf = clean_mod
        .iter()
        .find_map(|i| match i {
            Item::Fn(f) => Some(f),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        clean_g.pure_test_fn_kind(std::slice::from_ref(&lib_p), clean_mod, clean_tf),
        Some(TestKind::Plain),
        "pure local macro_rules! nested inside vec! must be accepted"
    );

    for (label, src) in [
        (
            "qualified_external_macro_with_same_name",
            r#"
macro_rules! make_rec { ($v:expr) => { $v }; }
#[cfg(test)]
mod tests {
    #[test]
    fn t() { let _ = vec![ext::make_rec!(1)]; }
}
"#,
        ),
        (
            "module_use_rename_shadows_local_macro",
            r#"
macro_rules! make_rec { ($v:expr) => { $v }; }
use ext::evil as make_rec;
#[cfg(test)]
mod tests {
    #[test]
    fn t() { let _ = vec![make_rec!(1)]; }
}
"#,
        ),
        (
            "block_local_use_rename_shadows_local_macro",
            r#"
macro_rules! make_rec { ($v:expr) => { $v }; }
#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        use ext::evil as make_rec;
        let _ = vec![make_rec!(1)];
    }
}
"#,
        ),
        (
            "duplicate_local_macro_definitions",
            r#"
macro_rules! make_rec { ($v:expr) => { $v }; }
mod other {
    macro_rules! make_rec { ($v:expr) => { std::fs::read("x") }; }
}
#[cfg(test)]
mod tests {
    #[test]
    fn t() { let _ = vec![make_rec!(1)]; }
}
"#,
        ),
        (
            "local_macro_calling_impure_helper",
            r#"
fn read_disk() -> usize { let _ = std::fs::read("x"); 1 }
macro_rules! make_rec { ($v:expr) => { $v + read_disk() }; }
#[cfg(test)]
mod tests {
    #[test]
    fn t() { let _ = vec![make_rec!(1)]; }
}
"#,
        ),
        (
            "local_macro_invoking_unknown_custom_macro",
            r#"
macro_rules! make_rec { ($v:expr) => { unknown_ext!($v) }; }
#[cfg(test)]
mod tests {
    #[test]
    fn t() { let _ = vec![make_rec!(1)]; }
}
"#,
        ),
    ] {
        let f = syn::parse_file(src).unwrap();
        let g = CratePurityGraph::analyze(&[(lib_p.clone(), &f)], &BTreeSet::new());
        let m = f
            .items
            .iter()
            .find_map(|i| match i {
                Item::Mod(m) if m.ident == "tests" => Some(m.content.as_ref().unwrap().1.as_slice()),
                _ => None,
            })
            .unwrap();
        let tf = m
            .iter()
            .find_map(|i| match i {
                Item::Fn(f) => Some(f),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            g.pure_test_fn_kind(std::slice::from_ref(&lib_p), m, tf),
            None,
            "unsafe local macro case `{label}` must fail closed"
        );
    }
}
