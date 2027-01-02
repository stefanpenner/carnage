use super::*;

fn resolve_rustc() -> String {
    let raw = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    if Path::new(&raw).exists() {
        return raw;
    }
    // Under Bazel test sandboxes, `$(RUSTC)` is an execpath (`bazel-out/.../external/<repo>/...`).
    if let Some((_, rest)) = raw.split_once("external/") {
        let candidate = PathBuf::from("..").join(rest);
        if candidate.exists() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    raw
}

#[test]
fn header_rmeta_sha256_is_identical_across_body_edits_and_changes_on_sig_edit() {
    let base = std::env::temp_dir().join(format!("carnage_turbine_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let src_dir = base.join("src");
    let out_dir = base.join("out");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    let lib_rs = src_dir.join("lib.rs");
    let rmeta_v1 = out_dir.join("libdemo_v1.rmeta");
    let rmeta_v2 = out_dir.join("libdemo_v2.rmeta");
    let rmeta_v3 = out_dir.join("libdemo_v3.rmeta");

    let rustc = resolve_rustc();
    let emit = |out: &Path| {
        let args = vec![
            rustc.clone(),
            "--crate-name".to_string(),
            "demo".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--emit=metadata".to_string(),
            "-o".to_string(),
            out.to_string_lossy().into_owned(),
            lib_rs.to_string_lossy().into_owned(),
        ];
        assert_eq!(run_header_wrapper(&args), ExitCode::SUCCESS);
        blake3::hash(&fs::read(out).unwrap()).to_hex().to_string()
    };

    // v1: initial implementation
    fs::write(
        &lib_rs,
        "pub struct Counter(u64);\nimpl Counter {\n    pub fn next(&self, x: u64) -> u64 { self.0 + x }\n}\npub fn add(a: i64, b: i64) -> i64 { a + b }\n",
    )
    .unwrap();
    let h1 = emit(&rmeta_v1);

    // v2: 10-line body edit + comments + brand new private helper fn + #[cfg(test)] module
    fs::write(
        &lib_rs,
        "pub struct Counter(u64);\nimpl Counter {\n    pub fn next(&self, x: u64) -> u64 {\n        // multi-line body change\n        let tmp = self.0.wrapping_add(x);\n        helper(tmp)\n    }\n}\nfn helper(v: u64) -> u64 { v.wrapping_mul(3) ^ 0xdeadbeef }\npub fn add(a: i64, b: i64) -> i64 {\n    let s = a.saturating_add(b);\n    s.saturating_add(42)\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn checks_add() { assert_eq!(add(1, 2), 3); }\n}\n",
    )
    .unwrap();
    let h2 = emit(&rmeta_v2);

    // v3: signature edit (i64 -> u64)
    fs::write(
        &lib_rs,
        "pub struct Counter(u64);\nimpl Counter {\n    pub fn next(&self, x: u64) -> u64 { self.0 + x }\n}\npub fn add(a: u64, b: u64) -> u64 { a + b }\n",
    )
    .unwrap();
    let h3 = emit(&rmeta_v3);

    assert_eq!(h1, h2, "concrete body edit must produce IDENTICAL .rmeta digest (Bazel/RBE early cutoff!)");
    assert_ne!(h1, h3, "signature edit must change .rmeta digest");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn header_supports_rules_rust_process_wrapper_double_dash_forwarding() {
    let base = std::env::temp_dir().join(format!(
        "carnage_turbine_pw_test_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let src_dir = base.join("src");
    let out_dir = base.join("out");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    let lib_rs = src_dir.join("lib.rs");
    fs::write(&lib_rs, "pub fn one_line(x: usize) -> usize { x + 180 }\n").unwrap();
    let rmeta = out_dir.join("libpw.rmeta");

    // Simulate `rules_rust` process_wrapper invocation using `/usr/bin/env -- <rustc> ...`
    let rustc = resolve_rustc();
    let args = vec![
        "--".to_string(),
        "/usr/bin/env".to_string(),
        "--".to_string(),
        rustc,
        "--crate-name".to_string(),
        "pw_demo".to_string(),
        "--edition".to_string(),
        "2021".to_string(),
        "--crate-type".to_string(),
        "lib".to_string(),
        "--emit=metadata".to_string(),
        "-o".to_string(),
        rmeta.to_string_lossy().into_owned(),
        lib_rs.to_string_lossy().into_owned(),
    ];
    assert_eq!(run_header_wrapper(&args), ExitCode::SUCCESS);
    assert!(rmeta.exists());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn header_passes_through_when_emitting_link() {
    assert!(is_metadata_only_emit(&[
        "--emit=metadata".to_string(),
    ]));
    assert!(is_metadata_only_emit(&[
        "--emit=dep-info,metadata".to_string(),
    ]));
    assert!(!is_metadata_only_emit(&[
        "--emit=dep-info,metadata,link".to_string(),
    ]));
    assert!(!is_metadata_only_emit(&["--emit=link".to_string()]));
    assert!(!is_metadata_only_emit(&[]));
}

#[test]
fn header_allows_rules_rust_quit_on_rmeta_with_emit_link() {
    let pw_args = vec![
        "--rustc-quit-on-rmeta".to_string(),
        "true".to_string(),
    ];
    assert!(has_quit_on_rmeta(&pw_args));
    assert!(has_quit_on_rmeta(&[
        "--rustc-quit-on-rmeta=true".to_string()
    ]));
    assert!(!has_quit_on_rmeta(&[
        "--rustc-quit-on-rmeta".to_string(),
        "false".to_string(),
    ]));

    // End-to-end: simulate `process_wrapper --rustc-quit-on-rmeta true -- rustc --emit=dep-info,metadata,link`
    // via a tiny shell shim that skips `--rustc-quit-on-rmeta true --` and runs rustc --emit=metadata.
    let base = std::env::temp_dir().join(format!(
        "carnage_turbine_quit_rmeta_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let src_dir = base.join("src");
    let out_dir = base.join("out");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    let lib_rs = src_dir.join("lib.rs");
    fs::write(&lib_rs, "pub fn answer(x: u64) -> u64 { x + 42 }\n").unwrap();
    let rmeta = out_dir.join("libqrm.rmeta");
    let rustc = resolve_rustc();

    let args = vec![
        "--".to_string(),
        "/bin/sh".to_string(),
        "-c".to_string(),
        "shift 2; exec \"$@\"".to_string(),
        "--rustc-quit-on-rmeta".to_string(),
        "true".to_string(),
        "--".to_string(),
        rustc,
        "--crate-name".to_string(),
        "qrm".to_string(),
        "--edition".to_string(),
        "2021".to_string(),
        "--crate-type".to_string(),
        "lib".to_string(),
        "--emit=dep-info,metadata,link".to_string(),
        "--out-dir".to_string(),
        out_dir.to_string_lossy().into_owned(),
        lib_rs.to_string_lossy().into_owned(),
    ];
    assert_eq!(run_header_wrapper(&args), ExitCode::SUCCESS);
    assert!(rmeta.exists());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn header_falls_back_cleanly_on_parent_relative_include_str() {
    let base = std::env::temp_dir().join(format!(
        "carnage_turbine_parent_inc_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let src_dir = base.join("src");
    let out_dir = base.join("out");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    fs::write(base.join("data.txt"), "hello-starlift").unwrap();
    let lib_rs = src_dir.join("lib.rs");
    fs::write(
        &lib_rs,
        "pub const DATA: &str = include_str!(\"../data.txt\");\npub fn len() -> usize { DATA.len() }\n",
    )
    .unwrap();
    let rmeta = out_dir.join("libparent_inc.rmeta");
    let rustc = resolve_rustc();

    let args = vec![
        rustc,
        "--crate-name".to_string(),
        "parent_inc".to_string(),
        "--edition".to_string(),
        "2021".to_string(),
        "--crate-type".to_string(),
        "lib".to_string(),
        "--emit=metadata".to_string(),
        "-o".to_string(),
        rmeta.to_string_lossy().into_owned(),
        lib_rs.to_string_lossy().into_owned(),
    ];
    assert_eq!(run_header_wrapper(&args), ExitCode::SUCCESS);
    assert!(rmeta.exists());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn header_handles_rules_rust_quit_on_rmeta_with_paramfile() {
    let base = std::env::temp_dir().join(format!(
        "carnage_turbine_paramfile_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let src_dir = base.join("src");
    let out_dir = base.join("out");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    let lib_rs = src_dir.join("lib.rs");
    let params_path = base.join("rustc.params");
    let rmeta_v1 = out_dir.join("libpf_v1.rmeta");
    let rmeta_v2 = out_dir.join("libpf_v2.rmeta");
    let rustc = resolve_rustc();

    let run_once = |rmeta_out: &Path| {
        let params_content = format!(
            "--crate-name\npf_demo\n--edition\n2021\n--crate-type\nlib\n--emit=metadata\n-o\n{}\n{}\n",
            rmeta_out.display(),
            lib_rs.display()
        );
        fs::write(&params_path, params_content).unwrap();
        let args = vec![
            "--".to_string(),
            "/bin/sh".to_string(),
            "-c".to_string(),
            "shift 2; exec \"$@\"".to_string(),
            "--rustc-quit-on-rmeta".to_string(),
            "true".to_string(),
            "--".to_string(),
            rustc.clone(),
            format!("@{}", params_path.display()),
        ];
        assert_eq!(run_header_wrapper(&args), ExitCode::SUCCESS);
        blake3::hash(&fs::read(rmeta_out).unwrap()).to_hex().to_string()
    };

    fs::write(&lib_rs, "pub fn calc(x: u64) -> u64 { x + 1 }\n").unwrap();
    let h1 = run_once(&rmeta_v1);

    fs::write(
        &lib_rs,
        "pub fn calc(x: u64) -> u64 {\n    // body edit inside @paramfile\n    x.wrapping_add(99)\n}\n",
    )
    .unwrap();
    let h2 = run_once(&rmeta_v2);

    assert_eq!(h1, h2, "@paramfile concrete body edit must produce identical .rmeta SHA-256");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn cfg_test_stripping_only_matches_exact_cfg_test() {
    let src = r#"
#[cfg(test)]
mod unit_tests {
fn helper() {}
}
#[cfg(not(test))]
pub fn prod_only() -> usize { 1 }
#[cfg(any(test, feature = "x"))]
pub fn any_test_or_x() -> usize { 2 }
#[cfg(feature = "testing")]
pub fn feature_testing() -> usize { 3 }
"#;
    let stripped = strip_concrete_bodies(src).expect("valid rust");
    assert!(!stripped.contains("unit_tests"), "exact #[cfg(test)] must be stripped");
    assert!(stripped.contains("prod_only"), "#[cfg(not(test))] must be preserved");
    assert!(stripped.contains("any_test_or_x"), "#[cfg(any(test, ...))] must be preserved");
    assert!(stripped.contains("feature_testing"), "#[cfg(feature = \"testing\")] must be preserved");
}

#[test]
fn parent_relative_check_ignores_ordinary_string_literals() {
    let normal = r#"pub fn check_target_name(name: &str) -> bool { !name.starts_with("../") }"#;
    assert!(!has_parent_relative_ref(normal));

    let inc = r#"pub const X: &str = include_str!("../data.txt");"#;
    assert!(has_parent_relative_ref(inc));

    let mod_path = r#"#[path = "../shared.rs"] mod shared;"#;
    assert!(has_parent_relative_ref(mod_path));
}

#[test]
fn inherent_impl_soundness_rejects_apit_no_mangle_and_nested_impl() {
    let src = r#"
pub struct S;
impl S {
pub fn concrete(&self, x: i64) -> i64 {
    let marker_concrete = x + 1;
    marker_concrete
}
pub fn with_apit(&self, s: impl AsRef<str>) -> usize {
    let marker_apit = s.as_ref().len();
    marker_apit
}
#[no_mangle]
pub fn exported(&self) -> i64 {
    let marker_no_mangle = 42;
    marker_no_mangle
}
pub fn with_nested_impl(&self) -> i64 {
    struct Local;
    impl Default for Local {
        fn default() -> Self { Local }
    }
    let marker_nested_impl = 7;
    marker_nested_impl
}
}
"#;
    let stripped = strip_concrete_bodies(src).expect("valid rust");
    assert!(
        !stripped.contains("marker_concrete"),
        "concrete inherent method must be stripped"
    );
    assert!(
        stripped.contains("marker_apit"),
        "inherent method with APIT (`impl AsRef<str>`) must NOT be stripped"
    );
    assert!(
        stripped.contains("marker_no_mangle"),
        "inherent method with #[no_mangle] must NOT be stripped"
    );
    assert!(
        stripped.contains("marker_nested_impl"),
        "inherent method with nested `impl` in body must NOT be stripped"
    );
}

#[test]
fn unreferenced_private_inline_mod_is_dropped_and_referenced_is_kept() {
    let unref_v1 = r#"
pub fn api(x: i64) -> i64 {
x + 1
}
mod scratch_internal {
fn helper_a(v: i64) -> i64 { v + 1 }
const K: i64 = 10;
}
"#;
    let unref_v2 = r#"
pub fn api(x: i64) -> i64 {
x + 2
}
mod scratch_internal {
fn helper_a(v: i64) -> i64 { v * 99 }
fn helper_b(v: i64) -> i64 { v - 3 }
const K: i64 = 42;
}
"#;
    let s1 = strip_concrete_bodies(unref_v1).expect("valid rust");
    let s2 = strip_concrete_bodies(unref_v2).expect("valid rust");
    assert_eq!(
        s1, s2,
        "unreferenced private inline mod edits must yield identical stripped source"
    );
    assert!(
        !s1.contains("scratch_internal"),
        "unreferenced private inline mod must be dropped"
    );

    let referenced = r#"
pub const fn api(x: i64) -> i64 {
kept_internal::VAL + x
}
mod kept_internal {
const VAL: i64 = 7;
}
"#;
    let s_ref = strip_concrete_bodies(referenced).expect("valid rust");
    assert!(
        s_ref.contains("kept_internal"),
        "referenced private inline mod must be kept"
    );

    let unsafe_mods = r#"
pub fn api(x: i64) -> i64 { x }
mod with_impl {
struct Local;
impl Local { fn f(&self) {} }
}
mod with_export {
#[no_mangle]
fn sym() {}
}
mod with_pub_item {
pub(super) const Z: i64 = 1;
}
"#;
    let s_unsafe = strip_concrete_bodies(unsafe_mods).expect("valid rust");
    assert!(s_unsafe.contains("with_impl"), "mod with impl must NOT be dropped");
    assert!(s_unsafe.contains("with_export"), "mod with #[no_mangle] must NOT be dropped");
    assert!(s_unsafe.contains("with_pub_item"), "mod with non-private item must NOT be dropped");
}

#[test]
fn compute_tree_interface_svh_hex_and_header_wrapper_wiring() {
    let base = std::env::temp_dir().join(format!(
        "carnage_tree_svh_test_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let src_dir = base.join("src");
    let sub_dir = src_dir.join("sub");
    fs::create_dir_all(&sub_dir).unwrap();

    let lib_rs = src_dir.join("lib.rs");
    let sub_rs = sub_dir.join("mod.rs");
    fs::write(&lib_rs, "mod sub;\npub fn add(a: i64, b: i64) -> i64 { a + b }\n").unwrap();
    fs::write(&sub_rs, "pub fn mul(a: i64, b: i64) -> i64 { a * b }\n").unwrap();

    let svh1 = compute_tree_interface_svh_hex(&src_dir).expect("valid tree");
    assert_eq!(svh1.len(), 16);

    // Concrete body edit -> identical SVH
    fs::write(&sub_rs, "pub fn mul(a: i64, b: i64) -> i64 { a.wrapping_mul(b) }\n").unwrap();
    let svh2 = compute_tree_interface_svh_hex(&src_dir).expect("valid tree");
    assert_eq!(svh1, svh2, "concrete body edit must preserve tree interface SVH");

    // Verify run_header_wrapper_inner passes CARNAGE_SVH_HEX when turbine_svh=true
    // for both metadata-only (shadow-stripped) and link (passthrough) invocations.
    let capture_meta = base.join("svh_meta.txt");
    let args_meta = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        format!(
            "printf '%s|%s' \"$CARNAGE_SVH_HEX\" \"$3\" > {}",
            capture_meta.display()
        ),
        "--".to_string(),
        "rustc".to_string(),
        "--emit=metadata".to_string(),
        lib_rs.to_string_lossy().into_owned(),
    ];
    assert_eq!(run_header_wrapper_inner(&args_meta, true), ExitCode::SUCCESS);
    let meta_out = fs::read_to_string(&capture_meta).unwrap();
    let (meta_svh, meta_rs) = meta_out.split_once('|').unwrap();
    assert_eq!(
        meta_svh, svh1,
        "metadata action must pass exact CARNAGE_SVH_HEX"
    );
    assert!(
        meta_rs.contains("carnage_header_"),
        "metadata action must pass shadow-stripped .rs path, got: {meta_rs}"
    );

    let capture_link = base.join("svh_link.txt");
    let args_link = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        format!(
            "printf '%s|%s' \"$CARNAGE_SVH_HEX\" \"$3\" > {}",
            capture_link.display()
        ),
        "--".to_string(),
        "rustc".to_string(),
        "--emit=link".to_string(),
        lib_rs.to_string_lossy().into_owned(),
    ];
    assert_eq!(run_header_wrapper_inner(&args_link, true), ExitCode::SUCCESS);
    let link_out = fs::read_to_string(&capture_link).unwrap();
    let (link_svh, link_rs) = link_out.split_once('|').unwrap();
    assert_eq!(
        link_svh, svh1,
        "link action must pass the exact same CARNAGE_SVH_HEX"
    );
    assert_eq!(
        link_rs,
        lib_rs.to_string_lossy(),
        "link action must keep original .rs path"
    );

    // Signature edit -> different SVH
    fs::write(&sub_rs, "pub fn mul(a: u64, b: u64) -> u64 { a * b }\n").unwrap();
    let svh3 = compute_tree_interface_svh_hex(&src_dir).expect("valid tree");
    assert_ne!(svh1, svh3, "signature edit must change tree interface SVH");

    // Parse error -> fail closed
    fs::write(&sub_rs, "pub fn broken( {").unwrap();
    assert!(
        compute_tree_interface_svh_hex(&src_dir).is_err(),
        "parse error must fail closed"
    );

    // Non-.rs asset edit changes SVH; --cfg flag edit changes SVH; env!() fails closed.
    fs::write(&sub_rs, "pub fn mul(a: i64, b: i64) -> i64 { a * b }\n").unwrap();
    fs::write(src_dir.join("data.txt"), "v1").unwrap();
    let svh_asset1 = compute_tree_interface_svh_hex(&src_dir).unwrap();
    fs::write(src_dir.join("data.txt"), "v2").unwrap();
    let svh_asset2 = compute_tree_interface_svh_hex(&src_dir).unwrap();
    assert_ne!(svh_asset1, svh_asset2, "asset change must change SVH");

    let svh_cfg1 = compute_tree_interface_svh_hex_with_args(
        &src_dir,
        &["--cfg".into(), "feature=\"a\"".into()],
    )
    .unwrap();
    let svh_cfg2 = compute_tree_interface_svh_hex_with_args(
        &src_dir,
        &["--cfg".into(), "feature=\"b\"".into()],
    )
    .unwrap();
    assert_ne!(svh_cfg1, svh_cfg2, "--cfg change must change SVH");

    // Literal `env!()` is hashed from the action environment and keeps SVH valid.
    fs::write(&sub_rs, "pub fn ver() -> &'static str { env!(\"CARGO_PKG_VERSION\") }\n").unwrap();
    assert!(
        compute_tree_interface_svh_hex(&src_dir).is_ok(),
        "literal env! macro should hash env var into SVH"
    );

    // Dynamic `include!(concat!(...))` cannot be resolved statically and must fail closed.
    fs::write(&sub_rs, "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n").unwrap();
    assert!(
        compute_tree_interface_svh_hex(&src_dir).is_err(),
        "dynamic include! macro must fail closed for static SVH"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn private_mod_with_const_impl_or_proc_macro_is_not_dropped() {
    let src = r#"
pub struct S;
mod sneaky_const {
const _: () = {
    impl Default for super::S {
        fn default() -> Self { super::S }
    }
};
}
mod sneaky_attr {
#[ctor_like]
fn init() {}
}
pub fn api() -> S { S }
"#;
    let out = strip_concrete_bodies(src).unwrap();
    assert!(out.contains("sneaky_const"), "const impl mod must not be dropped: {out}");
    assert!(out.contains("sneaky_attr"), "proc-macro mod must not be dropped: {out}");
}

#[test]
fn action_a_and_action_b_paramfiles_compute_identical_carnage_svh_hex() {
    let base = std::env::temp_dir().join(format!(
        "carnage_svh_parity_pf_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let src_dir = base.join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let lib_rs = src_dir.join("lib.rs");
    fs::write(&lib_rs, "pub fn answer(x: u64) -> u64 { x + 1 }\n").unwrap();

    let pf_a = base.join("action_a.params");
    let pf_b = base.join("action_b.params");
    fs::write(
        &pf_a,
        format!(
            "--crate-name\ndemo\n--edition=2021\n--crate-type=lib\n-Copt-level=0\n-Ccodegen-units=1\n--emit=dep-info,metadata,link\n{}\n",
            lib_rs.display()
        ),
    )
    .unwrap();
    fs::write(
        &pf_b,
        format!(
            "--crate-name\ndemo\n--edition=2021\n--crate-type=lib\n-Copt-level=1\n-Ccodegen-units=16\n-Cdebuginfo=2\n-Clto=thin\n--emit=dep-info,link\n{}\n",
            lib_rs.display()
        ),
    )
    .unwrap();

    let out_a = base.join("svh_a.txt");
    let out_b = base.join("svh_b.txt");
    let args_a = vec![
        "--".to_string(),
        "/bin/sh".to_string(),
        "-c".to_string(),
        format!("printf '%s' \"$CARNAGE_SVH_HEX\" > {}", out_a.display()),
        "--rustc-quit-on-rmeta".to_string(),
        "true".to_string(),
        "--".to_string(),
        "rustc".to_string(),
        format!("@{}", pf_a.display()),
    ];
    let args_b = vec![
        "--".to_string(),
        "/bin/sh".to_string(),
        "-c".to_string(),
        format!("printf '%s' \"$CARNAGE_SVH_HEX\" > {}", out_b.display()),
        "--".to_string(),
        "rustc".to_string(),
        format!("@{}", pf_b.display()),
    ];
    assert_eq!(run_header_wrapper_inner(&args_a, true), ExitCode::SUCCESS);
    assert_eq!(run_header_wrapper_inner(&args_b, true), ExitCode::SUCCESS);

    let svh_a = fs::read_to_string(&out_a).unwrap();
    let svh_b = fs::read_to_string(&out_b).unwrap();
    assert_eq!(svh_a.len(), 16, "Action A SVH must be 16 hex chars: {svh_a:?}");
    assert_eq!(
        svh_a, svh_b,
        "Action A (RustcMetadata) and Action B (Rustc) must compute identical CARNAGE_SVH_HEX"
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn extract_consumer_used_symbols_fails_closed_on_glob_import() {
    let consumer_ok = r#"
        use win32_core::{Handle, NtStatus};
        pub fn run() -> u32 { win32_core::check_handle(Handle(1)) }
    "#;
    let used = extract_consumer_used_symbols(&[consumer_ok], "win32_core").unwrap();
    assert!(used.contains("Handle"));
    assert!(used.contains("NtStatus"));
    assert!(used.contains("check_handle"));

    let consumer_glob = "use win32_core::*; pub fn f() {}";
    assert!(
        extract_consumer_used_symbols(&[consumer_glob], "win32_core").is_none(),
        "glob import must fail closed to None"
    );
}

#[test]
fn prune_pub_items_for_consumer_drops_unused_and_keeps_transitive_deps() {
    let crate_a_v1 = r#"
        pub struct Inner(pub u32);
        pub struct Handle(pub Inner);
        impl Handle {
            pub fn raw(&self) -> u32 { self.0.0 }
        }
        pub fn check_handle(h: Handle) -> u32 { h.raw() }
        pub fn unused_audio_api(x: i32) -> i32 { x + 1 }
        pub struct UnusedComObj { pub id: u64 }
    "#;
    let crate_a_v2_unused_sig_edit = r#"
        pub struct Inner(pub u32);
        pub struct Handle(pub Inner);
        impl Handle {
            pub fn raw(&self) -> u32 { self.0.0 }
        }
        pub fn check_handle(h: Handle) -> u32 { h.raw() }
        pub fn unused_audio_api(x: i64, y: &str) -> Result<i64, String> { Ok(x) }
        pub struct UnusedComObj { pub id: u128, pub name: String }
    "#;
    let crate_a_v3_used_sig_edit = r#"
        pub struct Inner(pub u32);
        pub struct Handle(pub Inner);
        impl Handle {
            pub fn raw(&self) -> u32 { self.0.0 }
        }
        pub fn check_handle(h: Handle, extra: bool) -> u32 { h.raw() }
        pub fn unused_audio_api(x: i32) -> i32 { x + 1 }
        pub struct UnusedComObj { pub id: u64 }
    "#;

    let consumer_b = "use win32_core::check_handle; pub fn f(h: win32_core::Handle) -> u32 { check_handle(h) }";
    let used = extract_consumer_used_symbols(&[consumer_b], "win32_core").unwrap();

    let p1 = prune_pub_items_for_consumer(crate_a_v1, &used).unwrap();
    let p2 = prune_pub_items_for_consumer(crate_a_v2_unused_sig_edit, &used).unwrap();
    let p3 = prune_pub_items_for_consumer(crate_a_v3_used_sig_edit, &used).unwrap();

    assert!(p1.contains("struct Inner"), "transitive type dep Inner must be kept");
    assert!(p1.contains("impl Handle"), "impl block for kept type Handle must be kept");
    assert!(!p1.contains("unused_audio_api"), "unused pub fn must be pruned");
    assert!(!p1.contains("UnusedComObj"), "unused pub struct must be pruned");
    assert_eq!(p1, p2, "editing unused pub fn/struct must produce bit-identical pruned header");
    assert_ne!(p1, p3, "editing used pub fn signature must change pruned header");
}

#[test]
fn pinned_svh_matches_across_pruned_rmeta_and_full_rlib_args() {
    let args_rmeta = vec![
        "--crate-name".into(),
        "win32_core".into(),
        "--edition".into(),
        "2021".into(),
        "--emit=metadata".into(),
    ];
    let args_rlib = vec![
        "--crate-name".into(),
        "win32_core".into(),
        "--edition".into(),
        "2021".into(),
        "-C".into(),
        "opt-level=3".into(),
        "--emit=link".into(),
    ];
    let s1 = compute_pinned_crate_svh_hex(&args_rmeta);
    let s2 = compute_pinned_crate_svh_hex(&args_rlib);
    assert_eq!(s1.len(), 16);
    assert_eq!(s1, s2, "pinned SVH must match across pruned .rmeta and full .rlib");
}

#[test]
fn compute_changed_test_filter_narrows_test_edits_and_fails_closed_on_prod_edit() {
    let v1 = r#"
        pub fn add(a: i32, b: i32) -> i32 { a + b }
        #[cfg(test)]
        mod tests {
            use super::*;
            #[test]
            fn test_one() { assert_eq!(add(1, 1), 2); }
            #[test]
            fn test_two() { assert_eq!(add(2, 2), 4); }
        }
    "#;
    let v2_test_only = r#"
        pub fn add(a: i32, b: i32) -> i32 { a + b }
        #[cfg(test)]
        mod tests {
            use super::*;
            #[test]
            fn test_one() { assert_eq!(add(1, 2), 3); }
            #[test]
            fn test_two() { assert_eq!(add(2, 2), 4); }
        }
    "#;
    let v3_prod_edit = r#"
        pub fn add(a: i32, b: i32) -> i32 { a.wrapping_add(b) }
        #[cfg(test)]
        mod tests {
            use super::*;
            #[test]
            fn test_one() { assert_eq!(add(1, 1), 2); }
            #[test]
            fn test_two() { assert_eq!(add(2, 2), 4); }
        }
    "#;

    assert_eq!(
        compute_changed_test_filter(v1, v2_test_only),
        Some(vec!["test_one".to_string()])
    );
    assert_eq!(
        compute_changed_test_filter(v1, v3_prod_edit),
        None,
        "production edit must fail closed to None (run full suite)"
    );
}

#[test]
fn unreferenced_private_use_is_dropped_while_pub_use_and_sig_use_are_kept() {
    let v1 = r#"
        use std::path::PathBuf;
        use std::io::Write as _;
        pub use std::fmt::Display;

        pub fn check_path(p: PathBuf) -> bool { p.exists() }
    "#;
    let v2_with_body_only_use = r#"
        use std::path::PathBuf;
        use std::collections::HashMap;
        use std::io::Write as _;
        pub use std::fmt::Display;

        pub fn check_path(p: PathBuf) -> bool {
            let _m: HashMap<u8, u8> = HashMap::new();
            p.exists()
        }
    "#;
    let s1 = strip_concrete_bodies(v1).unwrap();
    let s2 = strip_concrete_bodies(v2_with_body_only_use).unwrap();
    assert_eq!(s1, s2, "body-only private use must not change stripped header");
    assert!(s1.contains("PathBuf"), "signature-referenced use must be kept");
    assert!(s1.contains("Write as _"), "trait-in-scope `as _` use must be kept");
    assert!(s1.contains("pub use std :: fmt :: Display"), "pub use must be kept");
}

#[test]
fn unreferenced_private_const_is_dropped_while_pub_and_sig_const_are_kept() {
    let v1 = r#"
        const BUF_LEN: usize = 16;
        pub const API_VER: u32 = 1;
        pub fn make_buf() -> [u8; BUF_LEN] { [0; BUF_LEN] }
    "#;
    let v2_with_body_const = r#"
        const BUF_LEN: usize = 16;
        const BODY_ONLY_MAGIC: u8 = 0x42;
        pub const API_VER: u32 = 1;
        pub fn make_buf() -> [u8; BUF_LEN] { [BODY_ONLY_MAGIC; BUF_LEN] }
    "#;
    let s1 = strip_concrete_bodies(v1).unwrap();
    let s2 = strip_concrete_bodies(v2_with_body_const).unwrap();
    assert_eq!(s1, s2, "body-only private const must not change stripped header");
    assert!(s1.contains("BUF_LEN"), "signature-referenced const must be kept");
    assert!(s1.contains("pub const API_VER"), "pub const must be kept");
}

#[test]
fn private_trait_use_is_kept_when_unstripped_generic_body_remains() {
    let src = r#"
        use std::fmt::Write;

        pub fn render_generic<T: core::fmt::Display>(val: T) -> String {
            let mut out = String::new();
            let _ = write!(out, "{val}");
            out
        }
    "#;
    let stripped = strip_concrete_bodies(src).unwrap();
    assert!(
        stripped.contains("use std :: fmt :: Write ;"),
        "trait use required by unstripped generic body must be kept:\n{stripped}"
    );
}

#[test]
fn turbine_mode_strips_multi_statement_def_index_free_bodies_and_preserves_def_allocating_bodies()
{
    let v1 = r#"
        use std::collections::BTreeMap;
        const PRIV_MAGIC: u64 = 7;
        fn helper(x: u64) -> u64 {
            let mut acc = x + PRIV_MAGIC;
            if acc > 10 {
                acc = acc.wrapping_mul(3);
            } else {
                acc = acc.wrapping_add(1);
            }
            for i in 0..4u64 {
                acc = acc.wrapping_add(i);
            }
            match acc & 3 {
                0 => acc,
                _ => acc ^ 1,
            }
        }
        pub fn with_closure(v: &[u64]) -> Vec<u64> {
            v.iter().map(|x| x + 1).collect()
        }
        pub fn with_repeat() -> u8 {
            let buf = [0u8; 16];
            buf[0]
        }
        pub fn with_macro(x: u64) -> Vec<u64> {
            vec![x, x + 1]
        }
        pub fn with_inner_const(x: u64) -> u64 {
            const K: u64 = 9;
            x + K
        }
        pub fn after_all(x: u64) -> u64 {
            let y = helper(x);
            y.wrapping_add(2)
        }
    "#;
    let v2_multi_stmt_edit = r#"
        use std::collections::BTreeMap;
        const PRIV_MAGIC: u64 = 7;
        fn helper(x: u64) -> u64 {
            let mut total = x.wrapping_add(99);
            while total > 50 {
                total -= 10;
            }
            total
        }
        pub fn with_closure(v: &[u64]) -> Vec<u64> {
            v.iter().map(|x| x + 1).collect()
        }
        pub fn with_repeat() -> u8 {
            let buf = [0u8; 16];
            buf[0]
        }
        pub fn with_macro(x: u64) -> Vec<u64> {
            vec![x, x + 1]
        }
        pub fn with_inner_const(x: u64) -> u64 {
            const K: u64 = 9;
            x + K
        }
        pub fn after_all(x: u64) -> u64 {
            let a = helper(x);
            let b = a.wrapping_mul(5);
            b
        }
    "#;

    let s1 = strip_concrete_bodies_turbine(v1).unwrap();
    let s2 = strip_concrete_bodies_turbine(v2_multi_stmt_edit).unwrap();
    assert_eq!(
        s1, s2,
        "multi-statement DefIndex-free edits must produce identical Turbine headers"
    );
    // Private items must be preserved in Turbine mode (no DefIndex shift, child module imports intact).
    assert!(s1.contains("use std :: collections :: BTreeMap ;"));
    assert!(s1.contains("const PRIV_MAGIC : u64 = 7 ;"));
    assert!(s1.contains("fn helper (x : u64) -> u64 { loop { } }"));
    assert!(s1.contains("pub fn after_all (x : u64) -> u64 { loop { } }"));
    // DefId-counted bodies strip to exact closure / anon-const stubs; zero-DefId std macros strip to `{ loop {} }`.
    assert!(
        s1.contains("pub fn with_closure (v : & [u64]) -> Vec < u64 > { let _ = | | { } ; loop { } }"),
        "1-closure body must strip to 1-closure DefId stub, got:\n{s1}"
    );
    assert!(
        s1.contains("pub fn with_repeat () -> u8 { let _ : [() ; 0] ; loop { } }"),
        "1-repeat body must strip to 1-anon-const DefId stub, got:\n{s1}"
    );
    // Macro invocations allocate sequential `LocalExpnId`s in `rustc` and must remain verbatim
    // in Turbine SVH mode so downstream `SyntaxContext` decoding never hits a missing `ExpnId`.
    assert!(
        s1.contains("vec ! [x , x + 1]"),
        "macro body must fail closed to preserve LocalExpnId parity, got:\n{s1}"
    );
    // Inner items cannot be DefId-counted syntactically and must remain verbatim.
    assert!(s1.contains("const K : u64 = 9"), "inner item body must not be stripped");
}

#[test]
fn turbine_mode_strips_concrete_trait_impl_and_fails_closed_on_macros_and_doc_macros() {
    let v1 = r#"
        pub struct Foo(pub u64);
        impl Default for Foo {
            fn default() -> Self {
                Self(1)
            }
        }
        pub fn closure_body_edit(v: &[u64]) -> Vec<u64> {
            v.iter().map(|x| x + 1).collect()
        }
        pub fn macro_body(v: &[u64]) -> Vec<u64> {
            vec![v.len() as u64]
        }
        pub fn doc_macro_attr_body(x: u64) -> u64 {
            #[doc = concat!("a", "b")]
            let y = x + 1;
            y
        }
    "#;
    let v2 = r#"
        pub struct Foo(pub u64);
        impl Default for Foo {
            fn default() -> Self {
                let base = 2u64;
                Self(base.wrapping_mul(3))
            }
        }
        pub fn closure_body_edit(v: &[u64]) -> Vec<u64> {
            let mut out = Vec::new();
            for item in v.iter().map(|x| x.wrapping_mul(9)) {
                out.push(item);
            }
            out
        }
        pub fn macro_body(v: &[u64]) -> Vec<u64> {
            vec![v.len() as u64]
        }
        pub fn doc_macro_attr_body(x: u64) -> u64 {
            #[doc = concat!("a", "b")]
            let y = x + 1;
            y
        }
    "#;
    let s1 = strip_concrete_bodies_turbine(v1).unwrap();
    let s2 = strip_concrete_bodies_turbine(v2).unwrap();
    assert_eq!(
        s1, s2,
        "concrete macro-free trait impl and same-count closure edits must yield identical Turbine headers"
    );
    assert!(s1.contains("vec ! [v . len () as u64]"), "macro body must fail closed");
    assert!(s1.contains("concat ! (\"a\" , \"b\")"), "doc macro attr inside body must fail closed");

    // Shadowing `format!` via local `macro_rules! format` must fail closed.
    let shadowed = r#"
        macro_rules! format { ($e:expr) => { $e }; }
        pub fn uses_shadowed(x: u64) -> u64 { format!(x + 1) }
    "#;
    let ss = strip_concrete_bodies_turbine(shadowed).unwrap();
    assert!(
        ss.contains("format ! (x + 1)"),
        "shadowed std macro name must fail closed, got:\n{ss}"
    );

    // Adversarial Phase-1 DefId allocators must fail closed:
    // - `for<'a>` HRTB lifetimes (allocates LifetimeParam DefId)
    // - `async || {}` (allocates 2 DefIds in Edition 2024)
    // - turbofish const generic inside std macro (`assert_eq!(id::<4>(), 4)`)
    let adversarial = r#"
        pub fn with_hrtb() {
            let _: Option<for<'a> fn(&'a u64) -> &'a u64> = None;
        }
        pub fn with_async_closure() {
            let _ = async || {};
        }
        pub fn with_turbofish_in_macro() {
            assert_eq!(id::<4>(), 4);
        }
    "#;
    let sa = strip_concrete_bodies_turbine(adversarial).unwrap();
    assert!(sa.contains("for < 'a >"), "HRTB inside body must fail closed, got:\n{sa}");
    assert!(sa.contains("async | |"), "async closure must fail closed, got:\n{sa}");
    assert!(sa.contains("id ::< 4 >"), "turbofish inside macro must fail closed, got:\n{sa}");

    // External glob import (`use external_dep::*;`) can shadow std macros and must fail closed.
    let glob_shadowed = r#"
        use external_dep::*;
        pub fn with_glob_shadowed_format(x: u64) -> String {
            format!("{x}")
        }
    "#;
    let sg = strip_concrete_bodies_turbine(glob_shadowed).unwrap();
    assert!(
        sg.contains("format ! (\"{x}\")"),
        "std macro under external glob import must fail closed, got:\n{sg}"
    );
}

#[test]
fn turbine_svh_falls_back_to_passthrough_when_svh_unavailable_and_changes_on_new_closure() {
    let base = std::env::temp_dir().join(format!(
        "carnage_turbine_defindex_svh_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let src_dir = base.join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let lib_rs = src_dir.join("lib.rs");

    // 1. Multi-statement DefIndex-free edit keeps SVH identical; adding a closure changes SVH.
    fs::write(
        &lib_rs,
        "pub fn f(x: u64) -> u64 { let a = x + 1; if a > 2 { a } else { 0 } }\npub fn g() -> u64 { 1 }\n",
    )
    .unwrap();
    let svh1 = compute_tree_interface_svh_hex(&src_dir).unwrap();
    fs::write(
        &lib_rs,
        "pub fn f(x: u64) -> u64 { let b = x * 3; b + 9 }\npub fn g() -> u64 { 1 }\n",
    )
    .unwrap();
    let svh2 = compute_tree_interface_svh_hex(&src_dir).unwrap();
    assert_eq!(svh1, svh2, "multi-statement DefIndex-free body edit must keep SVH");

    fs::write(
        &lib_rs,
        "pub fn f(x: u64) -> u64 { let c = |y: u64| y + 1; c(x) }\npub fn g() -> u64 { 1 }\n",
    )
    .unwrap();
    let svh3 = compute_tree_interface_svh_hex(&src_dir).unwrap();
    assert_ne!(
        svh1, svh3,
        "introducing a closure (new DefIndex) must change Turbine SVH"
    );

    // 2. When dynamic include!(concat!(...)) prevents SVH derivation, turbine_svh=true must
    //    pass through the original path verbatim.
    fs::write(
        &lib_rs,
        "include!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\"));\npub fn ver() -> u64 { 1 }\n",
    )
    .unwrap();
    let capture = base.join("passthrough.txt");
    let args = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        format!(
            "printf '%s|%s' \"$CARNAGE_SVH_HEX\" \"$3\" > {}",
            capture.display()
        ),
        "--".to_string(),
        "rustc".to_string(),
        "--emit=metadata".to_string(),
        lib_rs.to_string_lossy().into_owned(),
    ];
    assert_eq!(run_header_wrapper_inner(&args, true), ExitCode::SUCCESS);
    let out = fs::read_to_string(&capture).unwrap();
    let (svh_out, rs_out) = out.split_once('|').unwrap();
    assert!(svh_out.is_empty(), "unavailable SVH must not set CARNAGE_SVH_HEX");
    assert_eq!(
        rs_out,
        lib_rs.to_string_lossy(),
        "unavailable SVH in turbine mode must pass through original source unstripped"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn turbine_mirrored_shadow_supports_parent_path_include_and_env_and_ignores_cfg_test() {
    // 1. Ordinary string literals near `path` identifiers and `#[cfg(test)]` parent refs
    //    must not trigger `has_parent_relative_ref`.
    let false_pos = r#"
        fn zip_slip_paths() {
            for bad in ["", "../evil.exe", "a/../../evil.exe"] {
                let _ = bad;
            }
        }
        #[cfg(test)]
        #[path = "../tests/unit.rs"]
        mod unit_tests;
    "#;
    assert!(
        !has_parent_relative_ref(false_pos),
        "ordinary strings and #[cfg(test)] #[path] must not trigger parent-ref rejection"
    );

    // 2. Relative-path crate with external `#[path = "../../other/helper.rs"]`,
    //    `include_str!("../data.txt")`, literal `include!("frag.rs")`, and
    //    `env!("CARGO_PKG_VERSION")` compiles cleanly via mirrored shadow tree and
    //    keeps SVH + `.rmeta` identical across concrete body edits while invalidating
    //    SVH when external files change.
    let rel_base = PathBuf::from(format!(
        "target/carnage_mirrored_turbine_test_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&rel_base);
    let crate_a_src = rel_base.join("crates/crate_a/src");
    let crate_b_src = rel_base.join("crates/crate_b/src");
    let out_dir = rel_base.join("out");
    fs::create_dir_all(&crate_a_src).unwrap();
    fs::create_dir_all(&crate_b_src).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    fs::write(
        crate_b_src.join("helper.rs"),
        "pub fn ext_magic() -> u64 { 42 }\n",
    )
    .unwrap();
    fs::write(rel_base.join("crates/crate_a/data.txt"), "v1-data").unwrap();
    fs::write(crate_a_src.join("frag.rs"), "pub const FRAG: u64 = 7;\n").unwrap();

    let lib_rs = crate_a_src.join("lib.rs");
    let write_lib = |body: &str| {
        fs::write(
            &lib_rs,
            format!(
                r#"
#[path = "../../crate_b/src/helper.rs"]
pub mod helper;
include!("frag.rs");
pub const DATA: &str = include_str!("../data.txt");
pub fn ver() -> Option<&'static str> {{ option_env!("CARGO_PKG_VERSION") }}
pub fn compute(v: &[u64]) -> Vec<u64> {{
{body}
}}
"#
            ),
        )
        .unwrap();
    };

    write_lib("v.iter().map(|x| x + helper::ext_magic() + FRAG).collect()");
    let svh1 = compute_tree_interface_svh_hex(&crate_a_src).unwrap();

    let rustc = resolve_rustc();
    let run_meta = |out_name: &str| {
        let out_rmeta = out_dir.join(out_name);
        let args = vec![
            rustc.clone(),
            "--crate-name".to_string(),
            "crate_a".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--emit=metadata".to_string(),
            "-o".to_string(),
            out_rmeta.to_string_lossy().into_owned(),
            lib_rs.to_string_lossy().into_owned(),
        ];
        assert_eq!(run_header_wrapper_inner(&args, true), ExitCode::SUCCESS);
        blake3::hash(&fs::read(&out_rmeta).unwrap())
            .to_hex()
            .to_string()
    };
    let meta1 = run_meta("libcrate_a_v1.rmeta");

    // Edit body of `compute` keeping 1 closure -> SVH and `.rmeta` stay identical.
    write_lib("let d = DATA.len() as u64; v.iter().map(|x| x.wrapping_mul(3) + d).collect()");
    let svh2 = compute_tree_interface_svh_hex(&crate_a_src).unwrap();
    let meta2 = run_meta("libcrate_a_v2.rmeta");
    assert_eq!(svh1, svh2, "body edit must keep SVH identical");
    assert_eq!(meta1, meta2, "body edit must keep mirrored .rmeta identical");

    // Editing external `#[path]` target, `data.txt`, or `frag.rs` must change SVH.
    fs::write(
        crate_b_src.join("helper.rs"),
        "pub fn ext_magic() -> u64 { 99 }\n",
    )
    .unwrap();
    let svh3 = compute_tree_interface_svh_hex(&crate_a_src).unwrap();
    assert_ne!(svh1, svh3, "external #[path] edit must invalidate SVH");

    fs::write(rel_base.join("crates/crate_a/data.txt"), "v2-data").unwrap();
    let svh4 = compute_tree_interface_svh_hex(&crate_a_src).unwrap();
    assert_ne!(svh3, svh4, "external include_str! edit must invalidate SVH");

    fs::write(crate_a_src.join("frag.rs"), "pub const FRAG: u64 = 8;\n").unwrap();
    let svh5 = compute_tree_interface_svh_hex(&crate_a_src).unwrap();
    assert_ne!(svh4, svh5, "include! fragment edit must invalidate SVH");

    let _ = fs::remove_dir_all(&rel_base);
}

#[test]
fn optimized_opt_levels_bypass_turbine_and_respect_last_flag_precedence() {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
    assert!(!has_optimized_opt_level(&s(&["--crate-type=rlib"])));
    assert!(!has_optimized_opt_level(&s(&["-Copt-level=0"])));
    assert!(!has_optimized_opt_level(&s(&["--codegen=opt-level=1"])));
    assert!(has_optimized_opt_level(&s(&["-O"])));
    assert!(has_optimized_opt_level(&s(&["-C", "opt-level=2"])));
    assert!(has_optimized_opt_level(&s(&["--codegen=opt-level=3"])));
    assert!(has_optimized_opt_level(&s(&["-Copt-level=s"])));
    assert!(has_optimized_opt_level(&s(&["-Copt-level=z"])));
    // Last flag wins, matching rustc CLI precedence (e.g. wasm32 -Copt-level=z after fastbuild -Copt-level=1).
    assert!(has_optimized_opt_level(&s(&[
        "--codegen=opt-level=1",
        "-Copt-level=z"
    ])));
    assert!(!has_optimized_opt_level(&s(&[
        "--codegen=opt-level=3",
        "-Copt-level=1"
    ])));

    // Paramfile support: resolve_turbine_plan must return None when @params has opt-level=3.
    let dir = std::env::temp_dir().join(format!(
        "carnage_opt_bypass_test_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();
    let pf = dir.join("args.params");
    fs::write(&pf, "--crate-name=demo\n--codegen=opt-level=3\n").unwrap();
    let pf_arg = format!("@{}", pf.display());
    assert!(
        resolve_turbine_plan(&dir, &[], std::slice::from_ref(&pf_arg), true).is_none(),
        "opt-level=3 in @paramfile must bypass Turbine"
    );
    fs::write(&pf, "--crate-name=demo\n--codegen=opt-level=1\n").unwrap();
    assert!(
        resolve_turbine_plan(&dir, &[], &[pf_arg], true).is_some(),
        "opt-level=1 in @paramfile must keep Turbine active"
    );
    let _ = fs::remove_dir_all(&dir);
}
