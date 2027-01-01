use std::process::Command;
use super::*;

#[test]
fn sanitize_member_manifest_strips_non_lib_targets() {
    let raw = r#"[package]
name = "exec"
version = "0.1.0"
edition = "2021"

[[example]]
name = "digests"
path = "examples/digests.rs"

[[bench]]
name = "perf"

[[bin]]
name = "exec-cli"

[[test]]
name = "integration"

[dependencies]
label = { path = "../label" }
"#;
    let out = sanitize_member_manifest(raw);
    assert!(out.contains("autobins = false"));
    assert!(out.contains("autoexamples = false"));
    assert!(out.contains("autotests = false"));
    assert!(out.contains("autobenches = false"));
    assert!(!out.contains("[[example]]"));
    assert!(!out.contains("digests"));
    assert!(!out.contains("[[bench]]"));
    assert!(!out.contains("[[bin]]"));
    assert!(!out.contains("[[test]]"));
    assert!(out.contains("[dependencies]"));
    assert!(out.contains("label = { path = \"../label\" }"));
}

#[test]
fn sanitize_member_manifest_strips_root_workspace_and_default_run() {
    let raw = r#"[workspace]
members = [".", "fast-jpeg"]
resolver = "2"

[package]
name = "spacetime"
version = "0.1.0"
edition = "2021"
default-run = "spacetime"

[dependencies]
serde = "1"

[profile.release]
debug = "line-tables-only"

[patch.crates-io]
block = { path = "third_party/block" }
"#;
    let out = sanitize_member_manifest(raw);
    assert!(out.contains("autobins = false"));
    assert!(!out.contains("[workspace]"));
    assert!(!out.contains("default-run"));
    assert!(!out.contains("[profile.release]"));
    assert!(!out.contains("[patch.crates-io]"));
    assert!(out.contains("serde = \"1\""));
}

#[test]
fn mirror_workspace_assets_preserves_nested_json_and_prunes_stale_entries() {
    let base = std::env::temp_dir().join(format!("carnage_assets_{}", std::process::id()));
    let ws = base.join("ws");
    let shadow = base.join("shadow");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(ws.join("src/nested")).unwrap();
    fs::write(ws.join("src/flags.json"), "{}").unwrap();
    fs::write(ws.join("src/nested/data.txt"), "hello").unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn f() {}").unwrap();
    fs::write(ws.join("README.md"), "# readme\n").unwrap();

    let canon_ws = fs::canonicalize(&ws).unwrap();
    let canon_src = fs::canonicalize(ws.join("src")).unwrap();
    let canon_lib = fs::canonicalize(ws.join("src/lib.rs")).unwrap();
    let owned_dirs = BTreeSet::from([canon_ws, canon_src]);
    let owned_files = BTreeSet::from([canon_lib]);

    mirror_workspace_assets(&ws, &shadow, &owned_dirs, &owned_files, true);

    assert!(shadow.join("src/flags.json").exists());
    assert!(shadow.join("src/nested/data.txt").exists());
    assert!(shadow.join("README.md").exists());
    assert!(!shadow.join("src/lib.rs").exists());

    // Delete `README.md` and confirm stale mirrored entry is pruned on next mirror pass.
    fs::remove_file(ws.join("README.md")).unwrap();
    mirror_workspace_assets(&ws, &shadow, &owned_dirs, &owned_files, true);
    assert!(!shadow.join("README.md").exists());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn transform_instruments_u64_i32_bool_and_preserves_pub_vis() {
    let src = "pub fn is_valid(x: u64, y: i32) -> bool { x > 0 && y >= 0 }\n";
    let mut patch_arms = Vec::new();
    let mut test_arms = Vec::new();
    let mut patchable = BTreeSet::new();
    let mut tests = BTreeSet::new();
    let out = transform_crate_lib(
        "demo",
        "demo",
        src,
        &mut patch_arms,
        &mut test_arms,
        &mut patchable,
        &mut tests,
        true,
    )
    .unwrap();
    assert!(patchable.contains("demo::is_valid"));
    assert!(out.contains("pub fn is_valid"));
    assert!(out.contains("extern \"C-unwind\" fn(u64, i32) -> bool"));
    assert!(out.contains("Ordering::Relaxed"));
    assert!(out.contains("Ordering::Release"));
}

#[test]
fn transform_preserves_cfg_test_struct_fields_for_workspace_wrapper() {
    let src = r#"
pub struct Waits {
#[cfg(test)]
pub lane_locks: usize,
}
/// Symlink non-member top-level workspace directories (e.g. `third_party/`) into the shadow
/// workspace root so `include_dir!("$CARGO_MANIFEST_DIR/../../...")` resolves cleanly.
fn symlink_root_assets(ws_root: &Path, shadow_root: &Path) {
let Ok(entries) = fs::read_dir(ws_root) else {
    return;
};
for entry in entries.flatten() {
    let name = entry.file_name();
    let name_str = name.to_string_lossy();
    if matches!(
        name_str.as_ref(),
        "target" | ".git" | ".carnage" | "local" | "Cargo.toml" | "Cargo.lock"
    ) {
        continue;
    }
    let Ok(ft) = entry.file_type() else {
        continue;
    };
    if !ft.is_dir() {
        continue;
    }
    let dst = shadow_root.join(&name);
    if dst.symlink_metadata().is_ok() {
        continue;
    }
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(entry.path(), &dst);
    }
}
}

#[cfg(test)]
mod tests {
use super::*;
#[test]
fn reads_cfg_test_field() {
    let w = Waits { lane_locks: 1 };
    assert_eq!(w.lane_locks, 1);
}
}
"#;
    let mut patch_arms = Vec::new();
    let mut test_arms = Vec::new();
    let mut patchable = BTreeSet::new();
    let mut tests = BTreeSet::new();
    let out = transform_crate_lib(
        "engine",
        "engine",
        src,
        &mut patch_arms,
        &mut test_arms,
        &mut patchable,
        &mut tests,
        true,
    )
    .unwrap();
    assert!(out.contains("lane_locks"));
    assert!(tests.contains("engine::tests::reads_cfg_test_field"));
}

#[test]
fn mirror_workspace_assets_clones_or_links_third_party_and_skips_excluded() {
    let base = std::env::temp_dir().join(format!(
        "carnage_mirror_assets_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let ws = base.join("ws");
    let shadow = base.join("shadow");
    fs::create_dir_all(ws.join("third_party/builtins_bzl")).unwrap();
    fs::write(ws.join("third_party/builtins_bzl/a.bzl"), "# bzl").unwrap();
    for excluded in ["target", ".git", ".carnage", "local"] {
        fs::create_dir_all(ws.join(excluded)).unwrap();
    }
    fs::create_dir_all(ws.join("crates")).unwrap();
    fs::write(ws.join("Cargo.toml"), "[workspace]\n").unwrap();
    fs::write(ws.join("Cargo.lock"), "").unwrap();

    let canon_ws = fs::canonicalize(&ws).unwrap();
    let canon_crates = fs::canonicalize(ws.join("crates")).unwrap();
    let owned_dirs = BTreeSet::from([canon_ws, canon_crates]);
    let owned_files = BTreeSet::new();

    mirror_workspace_assets(&ws, &shadow, &owned_dirs, &owned_files, true);

    assert!(shadow.join("third_party/builtins_bzl/a.bzl").exists());
    assert!(!shadow.join("target").exists());
    assert!(!shadow.join(".git").exists());
    assert!(!shadow.join(".carnage").exists());
    assert!(!shadow.join("local").exists());
    assert!(!shadow.join("Cargo.lock").exists());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn sanitize_member_manifest_merges_non_cyclic_dev_deps_and_skips_cycles() {
    let raw = r#"[package]
name = "analysis"
version = "0.1.0"

[dependencies]
label = { path = "../label" }

[dev-dependencies]
modules = { path = "../modules" }
label = { path = "../label" }
cyclic_parent = { path = "../cyclic_parent" }
"#;
    let mut cyclic = BTreeSet::new();
    cyclic.insert("analysis".to_string());
    cyclic.insert("cyclic_parent".to_string());

    let out = sanitize_member_manifest_with_dev_deps(raw, &cyclic).unwrap();
    assert!(out.contains("modules = { path = \"../modules\" }"));
    assert!(!out.contains("[dev-dependencies]"));
    assert!(!out.contains("cyclic_parent"));
    // `label` must not be duplicated
    assert_eq!(out.matches("label =").count(), 1);
}

#[test]
fn transform_instruments_str_and_result_with_native_rust_fn_abi() {
    let src = "pub fn check_target_name(name: &str) -> Result<(), String> { if name.is_empty() { Err(\"empty\".into()) } else { Ok(()) } }\n";
    let mut patch_arms = Vec::new();
    let mut test_arms = Vec::new();
    let mut patchable = BTreeSet::new();
    let mut tests = BTreeSet::new();
    let out = transform_crate_lib(
        "label",
        "label",
        src,
        &mut patch_arms,
        &mut test_arms,
        &mut patchable,
        &mut tests,
        true,
    )
    .unwrap();
    assert!(patchable.contains("label::check_target_name"));
    assert!(out.contains("#[inline(never)]"));
    assert!(out.contains("SLOT_0"));
    assert!(out.contains("let __carnage_f: fn(& str) -> Result < () , String >"));
    assert!(out.contains("Ordering::Relaxed"));
}

#[test]
fn transform_does_not_duplicate_inline_never() {
    let src = "#[inline(never)]\npub fn keep_once(x: i64) -> i64 { x + 1 }\n";
    let mut patch_arms = Vec::new();
    let mut test_arms = Vec::new();
    let mut patchable = BTreeSet::new();
    let mut tests = BTreeSet::new();
    let out = transform_crate_lib(
        "demo",
        "demo",
        src,
        &mut patch_arms,
        &mut test_arms,
        &mut patchable,
        &mut tests,
        true,
    )
    .unwrap();
    assert_eq!(out.matches("inline").count(), 1);
}

#[test]
fn transform_preserves_crate_attrs_and_dedups_multiple_cfg_test_mods() {
    let src = r#"
#![forbid(unsafe_code)]
pub fn add(a: i64, b: i64) -> i64 { a + b }
#[cfg(test)]
mod tests_a {
#[test]
fn t1() {}
}
#[cfg(test)]
mod tests_b {
#[test]
fn t2() {}
}
"#;
    let mut patch_arms = Vec::new();
    let mut test_arms = Vec::new();
    let mut patchable = BTreeSet::new();
    let mut tests = BTreeSet::new();
    let out = transform_crate_lib(
        "label",
        "label",
        src,
        &mut patch_arms,
        &mut test_arms,
        &mut patchable,
        &mut tests,
        true,
    )
    .unwrap();
    assert!(out.contains("forbid"));
    assert!(out.contains("mod tests_a"));
    assert!(out.contains("mod tests_b"));
    assert!(out.contains("__carnage_bridge_"));
    assert!(tests.contains("label::tests_a::t1"));
    assert!(tests.contains("label::tests_b::t2"));
}

#[test]
fn resolve_patch_fn_chain_supports_private_submodules_and_fails_closed_on_ineligible() {
    let root_path = PathBuf::from("__virtual__/src/lib.rs");
    let ext_path = PathBuf::from("__virtual__/src/ext.rs");
    let ext_src = "pub fn parse_len(s: &str) -> usize { s.len() }\nfn hidden_ext(s: &str) -> usize { s.len() }\n";
    let lib_src = r#"
fn root_fn(s: &str) -> usize { s.len() }
unsafe fn bad_unsafe() -> usize { 0 }
fn bad_generic<T>(x: T) -> T { x }
#[cfg(unix)]
fn bad_cfg() -> usize { 0 }
mod sub {
    fn private_sub(s: &str) -> usize { s.len() }
    mod private_nested {
        fn deep_private(s: &str) -> usize { s.len() }
    }
}
mod ext;
"#;
    let parsed_files = vec![
        (root_path.clone(), lib_src.to_string(), syn::parse_file(lib_src).unwrap()),
        (ext_path.clone(), ext_src.to_string(), syn::parse_file(ext_src).unwrap()),
    ];

    assert_eq!(
        resolve_patch_fn_chain("demo", &root_path, &parsed_files, "demo::root_fn")
            .unwrap()
            .steps
            .len(),
        0
    );
    assert_eq!(
        resolve_patch_fn_chain("demo", &root_path, &parsed_files, "demo::sub::private_sub")
            .unwrap()
            .steps
            .len(),
        1
    );
    assert_eq!(
        resolve_patch_fn_chain(
            "demo",
            &root_path,
            &parsed_files,
            "demo::sub::private_nested::deep_private"
        )
        .unwrap()
        .steps
        .len(),
        2
    );
    assert_eq!(
        resolve_patch_fn_chain("demo", &root_path, &parsed_files, "demo::ext::hidden_ext")
            .unwrap()
            .target_file,
        ext_path
    );

    // Unsafe, generic, #[cfg]-gated, wrong-crate, and missing fns must fail closed.
    assert!(resolve_patch_fn_chain("demo", &root_path, &parsed_files, "demo::bad_unsafe").is_err());
    assert!(resolve_patch_fn_chain("demo", &root_path, &parsed_files, "demo::bad_generic").is_err());
    assert!(resolve_patch_fn_chain("demo", &root_path, &parsed_files, "demo::bad_cfg").is_err());
    assert!(resolve_patch_fn_chain("demo", &root_path, &parsed_files, "other::root_fn").is_err());
    assert!(resolve_patch_fn_chain("demo", &root_path, &parsed_files, "demo::missing").is_err());
}

#[test]
fn compile_rustc_patch_compiles_str_fn_and_submodule_fn_into_callable_pointers() {
    let base = std::env::temp_dir().join(format!(
        "carnage_rustc_patch_e2e_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let crate_src = base.join("crates/patch_demo/src");
    fs::create_dir_all(&crate_src).unwrap();

    fs::write(
        base.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/patch_demo\"]\n",
    )
    .unwrap();
    fs::write(
        base.join("crates/patch_demo/Cargo.toml"),
        "[package]\nname = \"patch_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let initial_lib = r#"
pub fn count_chars(s: &str) -> usize {
s.len()
}

pub mod sub {
pub fn trimmed_len(s: &str) -> usize {
    s.trim().len()
}
#[allow(dead_code)]
fn private_helper(s: &str) -> usize {
    s.len()
}
}

#[cfg(test)]
mod tests {
use super::*;
#[test]
fn check_count() {
    assert_eq!(count_chars("hello"), 5);
}
}
"#;
    fs::write(crate_src.join("lib.rs"), initial_lib).unwrap();

    let state = WorkspaceState::discover(&base).unwrap();
    let mut hr = HotRunner::build_and_load(&state).unwrap();
    assert!(hr.patchable_fns.contains("patch_demo::count_chars"));
    assert!(hr.run_test("patch_demo::tests::check_count").unwrap());

    // Verify shadow workspace Cargo.toml applies `-O1` harness + `-O2` deps profile split.
    let shadow_toml_path = hr.plan.shadow_ws_root.join("Cargo.toml");
    let shadow_toml = fs::read_to_string(&shadow_toml_path).unwrap();
    let shadow_doc: toml_edit::DocumentMut = shadow_toml.parse().unwrap();
    assert_eq!(shadow_doc["profile"]["dev"]["opt-level"].as_integer(), Some(1));
    assert_eq!(
        shadow_doc["profile"]["dev"]["package"]["*"]["opt-level"].as_integer(),
        Some(2)
    );
    assert!(!shadow_toml.contains("__carnage_patch"));

    // Edit root `&str -> usize` body and compile Path B dylib via `compile_rustc_patch_dylib`.
    let edited_lib = initial_lib.replace("s.len()", "s.len() + 10");
    fs::write(crate_src.join("lib.rs"), edited_lib).unwrap();

    let dylib_path = hr
        .compile_rustc_patch_dylib(&state, "patch_demo", "patch_demo::count_chars")
        .unwrap();
    assert!(dylib_path.is_file());
    let used_direct_rustc = hr.plan.patch_inc_dir.join("patch_demo").is_dir();
    if !used_direct_rustc {
        let shadow_toml_after_patch = fs::read_to_string(&shadow_toml_path).unwrap();
        let patch_doc: toml_edit::DocumentMut = shadow_toml_after_patch.parse().unwrap();
        assert_eq!(
            patch_doc["profile"]["dev"]["package"]["__carnage_patch"]["opt-level"].as_integer(),
            Some(0)
        );
    }

    // Before activating a slot patch, verify submodule and private submodule fns also compile.
    let sub_dylib = hr
        .compile_rustc_patch_dylib(&state, "patch_demo", "patch_demo::sub::trimmed_len")
        .unwrap();
    assert!(sub_dylib.is_file());

    let priv_dylib = hr
        .compile_rustc_patch_dylib(&state, "patch_demo", "patch_demo::sub::private_helper")
        .unwrap();
    assert!(priv_dylib.is_file());

    // Patching the live slot inside the worker makes the warm test observe the edit immediately.
    hr.patch_dylib("patch_demo::count_chars", &dylib_path).unwrap();
    assert!(!hr.run_test("patch_demo::tests::check_count").unwrap());

    // Re-patching the SAME active function succeeds cleanly.
    hr.compile_and_patch_rustc(&state, "patch_demo", "patch_demo::count_chars")
        .unwrap();

    // P0 #6 soundness lock: once `count_chars` is active-patched, Path B for a DIFFERENT
    // function must fail closed so stale pre-edit `.rlib` slots cannot be called.
    let multi_err = hr
        .compile_rustc_patch_dylib(&state, "patch_demo", "patch_demo::sub::trimmed_len")
        .expect_err("Path B must fail closed when a different function is already active-patched");
    assert!(multi_err.contains("failing closed"), "{multi_err}");

    // Missing or wrong-crate functions still fail closed cleanly.
    assert!(
        hr.compile_rustc_patch_dylib(&state, "patch_demo", "patch_demo::sub::missing_fn")
            .is_err()
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn hot_runner_rustflags_disables_bitcode_and_caps_lints_on_dev_builds() {
    assert_eq!(
        hot_runner_rustflags(),
        "-C embed-bitcode=no --cap-lints=allow"
    );
}

#[test]
fn transform_accepts_result_and_should_panic_and_rejects_ignore_async_unsafe() {
    let src = r#"
pub fn f() -> u64 { 1 }

#[cfg(test)]
mod tests {
use super::*;

#[test]
fn plain_ok() {
    assert_eq!(f(), 1);
}

#[test]
fn returns_result() -> Result<(), &'static str> {
    if f() == 1 { Ok(()) } else { Err("wrong") }
}

#[test]
#[should_panic]
fn expects_panic() {
    panic!("boom");
}

#[test]
#[should_panic(expected = "boom")]
fn expects_panic_msg() {
    panic!("boom");
}

#[test]
#[ignore]
fn ignored_test() {
    assert_eq!(f(), 1);
}

#[test]
async fn async_test() {
    assert_eq!(f(), 1);
}

#[test]
unsafe fn unsafe_test() {
    assert_eq!(f(), 1);
}
}
"#;
    let mut patch_arms = Vec::new();
    let mut test_arms = Vec::new();
    let mut patchable = BTreeSet::new();
    let mut tests = BTreeSet::new();
    let _out = transform_crate_lib(
        "demo",
        "demo",
        src,
        &mut patch_arms,
        &mut test_arms,
        &mut patchable,
        &mut tests,
        true,
    )
    .unwrap();
    assert_eq!(
        tests,
        BTreeSet::from([
            "demo::tests::plain_ok".to_string(),
            "demo::tests::returns_result".to_string(),
            "demo::tests::expects_panic".to_string(),
            "demo::tests::expects_panic_msg".to_string(),
        ]),
        "pure plain, Result, and should_panic tests must register while ignore/async/unsafe fail closed: {tests:?}"
    );
}

#[test]
fn build_shadow_rustflags_preserves_user_flags_and_fails_closed_on_conflicts() {
    assert_eq!(
        build_shadow_rustflags(None, None).unwrap(),
        ShadowRustflags::Rustflags("-C embed-bitcode=no --cap-lints=allow".into())
    );
    assert_eq!(
        build_shadow_rustflags(Some("--cfg audit"), None).unwrap(),
        ShadowRustflags::Rustflags("--cfg audit -C embed-bitcode=no --cap-lints=allow".into())
    );
    assert_eq!(
        build_shadow_rustflags(Some("-D warnings -F unsafe_code"), None).unwrap(),
        ShadowRustflags::Rustflags(
            "-D warnings -F unsafe_code -C embed-bitcode=no --cap-lints=allow".into()
        )
    );
    assert_eq!(
        build_shadow_rustflags(Some("--ignored"), Some("--cfg\x1faudit")).unwrap(),
        ShadowRustflags::EncodedRustflags(
            "--cfg\x1faudit\x1f-C\x1fembed-bitcode=no\x1f--cap-lints=allow".into()
        )
    );
    assert!(
        build_shadow_rustflags(None, Some("--cfg\x1faudit\x1f-Cembed-bitcode=yes"))
            .is_err()
    );
    assert!(
        build_shadow_rustflags(None, Some("-Z\x1fcodegen-backend=llvm")).is_err()
    );
    assert!(
        build_shadow_rustflags(Some("-Zcodegen_backend=cranelift"), None).is_err()
    );
    assert!(
        build_shadow_rustflags(None, Some("-Z\x1fcodegen_backend=cranelift")).is_err()
    );
    assert!(build_shadow_rustflags(Some("-C lto=fat"), None).is_err());
    assert!(build_shadow_rustflags(Some("-C panic=abort"), None).is_err());
    assert!(build_shadow_rustflags(Some("-Cpanic=abort"), None).is_err());
    assert!(
        build_shadow_rustflags(None, Some("-C\x1fpanic=abort")).is_err()
    );
    assert!(build_shadow_rustflags(Some("--cap-lints=deny"), None).is_err());
    assert!(toml_sets_dev_panic_abort("[profile.dev]\npanic = \"abort\"\n"));
    assert!(toml_sets_dev_panic_abort("profile.dev.panic = \"abort\"\n"));
    assert!(toml_sets_dev_panic_abort("profile.test.panic = 'abort'\n"));
    assert!(!toml_sets_dev_panic_abort("[profile.release]\npanic = \"abort\"\n"));
    assert!(toml_sets_dev_codegen_non_llvm(
        "[profile.dev]\ncodegen-backend = \"cranelift\"\n"
    ));
    assert!(!toml_sets_dev_codegen_non_llvm(
        "[profile.dev]\ncodegen-backend = \"llvm\"\n"
    ));
}

#[test]
fn cargo_config_rustflags_fails_closed_for_shadow_builds() {
    #[allow(clippy::disallowed_types)]
    let uniq = format!(
        "carnage_cfg_rustflags_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let ws = std::env::temp_dir().join(&uniq);
    fs::create_dir_all(ws.join(".cargo")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"cfg_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn f() -> u64 { 1 }\n").unwrap();

    // 1. `[build] rustflags` in `.cargo/config.toml` must fail closed.
    let cfg_path = ws.join(".cargo/config.toml");
    fs::write(&cfg_path, "[build]\nrustflags = [\"--cfg\", \"audit\"]\n").unwrap();
    assert_eq!(
        find_cargo_config_rustflags(&ws).as_deref(),
        Some(fs::canonicalize(&cfg_path).unwrap().as_path())
    );
    let state = WorkspaceState::discover(&ws).unwrap();
    let err = HotRunner::build_and_load(&state)
        .err()
        .expect("HotRunner must fail closed when .cargo/config.toml sets [build] rustflags");
    assert!(
        err.contains("cargo config rustflags"),
        "unexpected error: {err}"
    );

    // 2. `[target.*] rustflags` in ancestor `.cargo/config` must also fail closed.
    fs::remove_file(&cfg_path).unwrap();
    let legacy_cfg = ws.join(".cargo/config");
    fs::write(
        &legacy_cfg,
        "[target.'cfg(all())']\nrustflags = [\"--cfg\", \"audit\"]\n",
    )
    .unwrap();
    assert!(find_cargo_config_rustflags(&ws.join("src")).is_some());
    assert!(ensure_no_cargo_config_rustflags(&ws).is_err());

    // 3. Quoted TOML keys (`"rustflags"`, `'rustflags'`, `["build"]`, dotted & inline tables)
    // must also fail closed.
    for cfg_src in [
        "[build]\n\"rustflags\" = [\"--cfg\", \"audit\"]\n",
        "[\"build\"]\n'rustflags' = [\"--cfg\", \"audit\"]\n",
        "[target.'cfg(target_os = \"macos\")']\n\"rustflags\" = [\"--cfg\", \"audit\"]\n",
        "target.'cfg(target_os = \"macos\")'.\"rustflags\" = [\"--cfg\", \"audit\"]\n",
        "build = { \"rustflags\" = [\"--cfg\", \"audit\"] }\n",
    ] {
        fs::write(&legacy_cfg, cfg_src).unwrap();
        assert!(
            find_cargo_config_rustflags(&ws).is_some(),
            "quoted TOML rustflags must be detected: {cfg_src}"
        );
        assert!(ensure_no_cargo_config_rustflags(&ws).is_err());
    }

    // 4. Config without rustflags (e.g., jobs / linker only) must NOT trip.
    fs::write(&legacy_cfg, "[build]\njobs = 4\n# rustflags = [\"--cfg\"]\n").unwrap();
    assert!(find_cargo_config_rustflags(&ws).is_none());

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn transform_handles_no_std_missing_docs_cfg_dups_by_ref_lifetimes_and_manifest_dir() {
    let src = r#"
#![no_std]
#![deny(missing_docs)]
#![deny(non_upper_case_globals)]

/// Plain concrete fn must use `::core::` (never `std::`) and carry `#[allow(missing_docs)]`.
pub fn ok_fn(x: i64) -> i64 { x.wrapping_add(1) }

/// Duplicate `#[cfg]`-gated names must NOT emit duplicate `CARNAGE_SLOT_*` statics.
#[cfg(unix)]
pub fn plat() -> i64 { 1 }
#[cfg(not(unix))]
pub fn plat() -> i64 { 2 }

/// Early-bound lifetime generics must NOT emit invalid fn-pointer transmutation.
pub fn lifetime_bound<'a, 'b: 'a>(x: &'a str, _y: &'b str) -> &'a str { x }

/// By-ref parameter must NOT emit mismatched trampoline call.
pub fn by_ref_param(ref x: i64) -> i64 { *x }

#[cfg(test)]
mod tests {
use super::*;

#[test]
fn pure_test() {
    assert_eq!(ok_fn(1), 2);
}

#[test]
fn manifest_dir_test() {
    let _d = env!("CARGO_MANIFEST_DIR");
}
}
"#;
    let mut patch_arms = Vec::new();
    let mut test_arms = Vec::new();
    let mut patchable = BTreeSet::new();
    let mut tests = BTreeSet::new();
    let out = transform_crate_lib(
        "nostd_demo",
        "nostd_demo",
        src,
        &mut patch_arms,
        &mut test_arms,
        &mut patchable,
        &mut tests,
        true,
    )
    .unwrap();

    assert!(patchable.contains("nostd_demo::ok_fn"));
    assert!(!patchable.contains("nostd_demo::plat"));
    assert!(!patchable.contains("nostd_demo::lifetime_bound"));
    assert!(!patchable.contains("nostd_demo::by_ref_param"));
    assert!(out.contains("::core::sync::atomic::AtomicUsize"));
    assert!(out.contains("::core::mem::transmute"));
    assert!(!out.contains("std::sync::atomic"));
    assert!(!out.contains("std::mem::transmute"));
    assert!(out.contains("non_upper_case_globals"));
    assert!(out.contains("missing_docs"));
    // Pure test registers; CARGO_MANIFEST_DIR test fails closed to `cargo test`.
    assert!(tests.contains("nostd_demo::tests::pure_test"));
    assert!(
        !tests.contains("nostd_demo::tests::manifest_dir_test"),
        "CARGO_MANIFEST_DIR test must skip hot test registration: {tests:?}"
    );
    syn::parse_file(&out).expect("transformed shadow source must parse as valid Rust");
}

#[test]
fn sanitize_manifest_preserves_multiline_dev_deps_and_detects_proc_macro() {
    let raw = r#"[package]
name = "multi"
version = "0.1.0"
edition = "2024"

[dependencies]
serde = "1"

[dev-dependencies]
proptest = {
version = "1",
default-features = false,
}

[target.'cfg(unix)'.dev-dependencies]
libc = "0.2"
"#;
    let out = sanitize_member_manifest(raw);
    assert!(out.contains("proptest = {"), "{out}");
    assert!(out.contains("default-features = false,"), "{out}");
    assert!(!out.contains("[dev-dependencies]"), "{out}");
    assert!(!out.contains("[target.'cfg(unix)'.dev-dependencies]"), "{out}");

    assert!(manifest_is_proc_macro_or_non_rust_lib(
        "[package]\nname = \"pm\"\n[lib]\nproc-macro = true\n"
    ));
    assert!(manifest_is_proc_macro_or_non_rust_lib(
        "[package]\nname = \"c\"\n[lib]\ncrate-type = [\"cdylib\"]\n"
    ));
    assert!(!manifest_is_proc_macro_or_non_rust_lib(
        "[package]\nname = \"r\"\n[lib]\ncrate-type = [\"rlib\", \"cdylib\"]\n"
    ));
}

#[test]
fn compile_rustc_patch_supports_edition_2024_with_forbid_unsafe_and_deny_missing_docs() {
    let base = std::env::temp_dir().join(format!(
        "carnage_ed2024_patch_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let crate_src = base.join("crates/ed24/src");
    fs::create_dir_all(&crate_src).unwrap();

    fs::write(
        base.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/ed24\"]\n\n[workspace.lints.rust]\nmissing_docs = \"deny\"\n",
    )
    .unwrap();
    fs::write(
        base.join("crates/ed24/Cargo.toml"),
        "[package]\nname = \"ed24\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lints]\nworkspace = true\n",
    )
    .unwrap();
    let initial_lib = r#"//! Edition 2024 crate.
#![forbid(unsafe_code)]

/// Double a string length.
pub fn doubled_len(s: &str) -> usize {
s.len() * 2
}

#[cfg(test)]
mod tests {
use super::*;
#[test]
fn check_doubled() {
    assert_eq!(doubled_len("abc"), 6);
}
}
"#;
    fs::write(crate_src.join("lib.rs"), initial_lib).unwrap();

    let state = WorkspaceState::discover(&base).unwrap();
    let mut hr = HotRunner::build_and_load(&state).unwrap();
    assert!(hr.patchable_fns.contains("ed24::doubled_len"));
    assert!(hr.run_test("ed24::tests::check_doubled").unwrap());

    let edited_lib = initial_lib.replace("s.len() * 2", "s.len() * 3");
    fs::write(crate_src.join("lib.rs"), edited_lib).unwrap();
    hr.compile_and_patch_rustc(&state, "ed24", "ed24::doubled_len")
        .expect("Edition 2024 + forbid(unsafe_code) + deny(missing_docs) must patch cleanly");
    assert!(!hr.run_test("ed24::tests::check_doubled").unwrap());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn issue5_hot_runner_builds_with_workspace_lints_forbid_unsafe_edition_2024() {
    #[allow(clippy::disallowed_types)]
    let uniq = format!(
        "carnage_issue5_ws_lints_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let ws = std::env::temp_dir().join(&uniq);
    fs::create_dir_all(ws.join("crates/core_lib/src")).unwrap();

    fs::write(
        ws.join("Cargo.toml"),
        r#"[workspace]
resolver = "3"
members = ["crates/core_lib"]

[workspace.lints.rust]
unsafe_code = "forbid"
"#,
    )
    .unwrap();
    fs::write(
        ws.join("crates/core_lib/Cargo.toml"),
        r#"[package]
name = "core_lib"
version = "0.1.0"
edition = "2024"

[lints]
workspace = true
"#,
    )
    .unwrap();
    let initial_lib = r#"pub fn compute(x: i64) -> i64 {
x + 1
}

pub fn label(s: &str) -> usize {
s.len()
}

#[cfg(test)]
mod tests {
use super::*;

#[test]
fn check_compute() {
    assert_eq!(compute(41), 42);
}

#[test]
fn check_label() {
    assert_eq!(label("abc"), 3);
}
}
"#;
    fs::write(ws.join("crates/core_lib/src/lib.rs"), initial_lib).unwrap();

    let state = WorkspaceState::discover(&ws).unwrap();
    let mut hr = HotRunner::build_and_load(&state)
        .expect("HotRunner must build when workspace forbids unsafe_code and member inherits [lints] workspace = true");
    assert!(hr.patchable_fns.contains("core_lib::compute"));
    assert!(hr.patchable_fns.contains("core_lib::label"));
    assert!(hr.run_test("core_lib::tests::check_compute").unwrap());
    assert!(hr.run_test("core_lib::tests::check_label").unwrap());

    // Path B rustc patch on Edition 2024 + workspace lints must also compile and patch cleanly.
    let edited_lib = initial_lib.replace("s.len()", "s.len() + 7");
    fs::write(ws.join("crates/core_lib/src/lib.rs"), &edited_lib).unwrap();
    hr.compile_and_patch_rustc(&state, "core_lib", "core_lib::label")
        .expect("compile_and_patch_rustc must succeed under edition 2024 + workspace unsafe_code forbid");
    assert!(!hr.run_test("core_lib::tests::check_label").unwrap());

    // Real workspace must still enforce `unsafe_code = "forbid"`!
    let unsafe_edit = format!("{initial_lib}\npub fn bad() {{ unsafe {{}} }}\n");
    fs::write(ws.join("crates/core_lib/src/lib.rs"), unsafe_edit).unwrap();
    let real_check = Command::new("cargo")
        .args(["check", "--offline"])
        .current_dir(&ws)
        .output()
        .unwrap();
    assert!(
        !real_check.status.success(),
        "real workspace cargo check must still forbid unsafe_code"
    );
    let stderr = String::from_utf8_lossy(&real_check.stderr);
    assert!(
        stderr.contains("unsafe_code") || stderr.contains("unsafe"),
        "expected unsafe_code forbid error, got: {stderr}"
    );

    let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn issue5_sibling1_member_lints_forbid_and_crate_attr_forbid_unsafe() {
    #[allow(clippy::disallowed_types)]
    let uniq = format!(
        "carnage_issue5_sib1_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let ws = std::env::temp_dir().join(&uniq);
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        r#"[package]
name = "member_forbid"
version = "0.1.0"
edition = "2024"

[lints.rust]
unsafe_code = "forbid"
"#,
    )
    .unwrap();
    let lib_src = r#"#![forbid(unsafe_code)]

pub fn greet(name: &str) -> usize {
name.len()
}

#[forbid(unsafe_code)]
pub mod strict_mod {
pub fn loud(name: &str) -> usize {
    name.len() * 2
}
}

#[cfg(test)]
mod tests {
use super::*;
#[test]
fn check_greet() {
    assert_eq!(greet("hi"), 2);
    assert_eq!(strict_mod::loud("hi"), 4);
}
}
"#;
    fs::write(ws.join("src/lib.rs"), lib_src).unwrap();

    let state = WorkspaceState::discover(&ws).unwrap();
    let mut hr = HotRunner::build_and_load(&state)
        .expect("HotRunner must build with member [lints.rust], #![forbid], and module #[forbid]");
    assert!(hr.run_test("member_forbid::tests::check_greet").unwrap());

    fs::write(
        ws.join("src/lib.rs"),
        lib_src.replace("name.len()", "name.len() + 1"),
    )
    .unwrap();
    let mod_dylib = hr
        .compile_rustc_patch_dylib(&state, "member_forbid", "member_forbid::strict_mod::loud")
        .expect("compile_rustc_patch_dylib must succeed for module-level #[forbid(unsafe_code)]");
    assert!(mod_dylib.is_file());

    hr.compile_and_patch_rustc(&state, "member_forbid", "member_forbid::greet")
        .expect("compile_and_patch_rustc must succeed under #![forbid(unsafe_code)] via --cap-lints=allow");
    assert!(!hr.run_test("member_forbid::tests::check_greet").unwrap());

    let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn issue5_sibling2_inline_table_and_subtable_forbid_unsafe() {
    #[allow(clippy::disallowed_types)]
    let uniq = format!(
        "carnage_issue5_sib2_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let ws = std::env::temp_dir().join(&uniq);
    fs::create_dir_all(ws.join("crates/inline_crate/src")).unwrap();
    fs::create_dir_all(ws.join("crates/subtable_crate/src")).unwrap();

    fs::write(
        ws.join("Cargo.toml"),
        r#"[workspace]
resolver = "3"
members = ["crates/inline_crate", "crates/subtable_crate"]

[workspace.lints.rust]
unsafe_code = { level = "forbid", priority = -1 }
"#,
    )
    .unwrap();
    fs::write(
        ws.join("crates/inline_crate/Cargo.toml"),
        r#"[package]
name = "inline_crate"
version = "0.1.0"
edition = "2024"

[lints]
workspace = true
"#,
    )
    .unwrap();
    fs::write(
        ws.join("crates/inline_crate/src/lib.rs"),
        "pub fn f(x: i64) -> i64 { x * 2 }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn ok() { assert_eq!(f(3), 6); }\n}\n",
    )
    .unwrap();

    fs::write(
        ws.join("crates/subtable_crate/Cargo.toml"),
        r#"[package]
name = "subtable_crate"
version = "0.1.0"
edition = "2021"

[lints.rust.unsafe_code]
level = "forbid"
priority = -1
"#,
    )
    .unwrap();
    fs::write(
        ws.join("crates/subtable_crate/src/lib.rs"),
        "pub fn g(x: i64) -> i64 { x + 5 }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn ok() { assert_eq!(g(1), 6); }\n}\n",
    )
    .unwrap();

    let state = WorkspaceState::discover(&ws).unwrap();
    let hr = HotRunner::build_and_load(&state)
        .expect("HotRunner must build with inline-table and sub-table unsafe_code = forbid");
    assert!(hr.run_test("inline_crate::tests::ok").unwrap());
    assert!(hr.run_test("subtable_crate::tests::ok").unwrap());

    let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn issue5_sibling3_workspace_dependencies_subtable_inheritance() {
    #[allow(clippy::disallowed_types)]
    let uniq = format!(
        "carnage_issue5_sib3_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let ws = std::env::temp_dir().join(&uniq);
    fs::create_dir_all(ws.join("crates/dep_foo/src")).unwrap();
    fs::create_dir_all(ws.join("crates/app/src")).unwrap();

    fs::write(
        ws.join("Cargo.toml"),
        r#"[workspace]
resolver = "3"
members = ["crates/dep_foo", "crates/app"]

[workspace.dependencies.dep_foo]
path = "crates/dep_foo"

[workspace.lints.rust]
unsafe_code = "forbid"
"#,
    )
    .unwrap();
    fs::write(
        ws.join("crates/dep_foo/Cargo.toml"),
        r#"[package]
name = "dep_foo"
version = "0.1.0"
edition = "2024"

[lints]
workspace = true
"#,
    )
    .unwrap();
    fs::write(
        ws.join("crates/dep_foo/src/lib.rs"),
        "pub fn base(x: i64) -> i64 { x + 10 }\n",
    )
    .unwrap();

    fs::write(
        ws.join("crates/app/Cargo.toml"),
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"

[dependencies]
dep_foo.workspace = true

[lints]
workspace = true
"#,
    )
    .unwrap();
    fs::write(
        ws.join("crates/app/src/lib.rs"),
        "pub fn run(x: i64) -> i64 { dep_foo::base(x) * 2 }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn check_run() { assert_eq!(run(5), 30); }\n}\n",
    )
    .unwrap();

    let state = WorkspaceState::discover(&ws).unwrap();
    let hr = HotRunner::build_and_load(&state)
        .expect("HotRunner must preserve [workspace.dependencies.<name>] sub-tables");
    assert!(hr.run_test("app::tests::check_run").unwrap());

    let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn issue5_multiline_inline_table_and_kebab_case_unsafe_code_build() {
    #[allow(clippy::disallowed_types)]
    let uniq = format!(
        "carnage_issue5_multiline_kebab_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let ws = std::env::temp_dir().join(&uniq);
    fs::create_dir_all(ws.join("crates/ml_crate/src")).unwrap();
    fs::create_dir_all(ws.join("crates/kebab_crate/src")).unwrap();

    fs::write(
        ws.join("Cargo.toml"),
        r#"[workspace]
resolver = "3"
members = ["crates/ml_crate", "crates/kebab_crate"]

[workspace.lints.rust]
unsafe_code = {
# multi-line TOML-1.1 inline table
level = "forbid",
priority = -1,
}
"#,
    )
    .unwrap();
    fs::write(
        ws.join("crates/ml_crate/Cargo.toml"),
        r#"[package]
name = "ml_crate"
version = "0.1.0"
edition = "2024"

[lints]
workspace = true
"#,
    )
    .unwrap();
    fs::write(
        ws.join("crates/ml_crate/src/lib.rs"),
        "pub fn f(x: i64) -> i64 { x + 1 }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn ok() { assert_eq!(f(1), 2); }\n}\n",
    )
    .unwrap();

    fs::write(
        ws.join("crates/kebab_crate/Cargo.toml"),
        r#"[package]
name = "kebab_crate"
version = "0.1.0"
edition = "2024"

[lints.rust]
unsafe-code = "forbid"
"#,
    )
    .unwrap();
    fs::write(
        ws.join("crates/kebab_crate/src/lib.rs"),
        "pub fn g(x: i64) -> i64 { x + 2 }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn ok() { assert_eq!(g(1), 3); }\n}\n",
    )
    .unwrap();

    let state = WorkspaceState::discover(&ws).unwrap();
    let hr = HotRunner::build_and_load(&state)
        .expect("HotRunner must build with multi-line TOML-1.1 inline table and kebab-case unsafe-code = forbid");
    assert!(hr.run_test("ml_crate::tests::ok").unwrap());
    assert!(hr.run_test("kebab_crate::tests::ok").unwrap());

    let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn span_preserving_splicing_keeps_exact_line_numbers_across_items_and_inline_mods() {
    let src = r#"#![forbid(unsafe_code)]
// line 2 comment
pub fn f_one(x: i64) -> i64 {
let line_in_f1 = line!();
x + line_in_f1 as i64
}

mod inline_sub {
fn inner(s: &str) -> usize {
    let line_in_inner = line!();
    s.len() + line_in_inner as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_inner() {
        assert_eq!(line!(), 19);
        assert!(inner("a") > 0);
    }
}
}

pub fn after_inline_mod(x: i64) -> i64 {
let line_after = line!();
x + line_after as i64
}
"#;
    let mut patch_arms = Vec::new();
    let mut test_arms = Vec::new();
    let mut patchable = BTreeSet::new();
    let mut tests = BTreeSet::new();
    let out = transform_crate_lib(
        "span_keep",
        "span_keep",
        src,
        &mut patch_arms,
        &mut test_arms,
        &mut patchable,
        &mut tests,
        true,
    )
    .unwrap();

    assert!(patchable.contains("span_keep::f_one"));
    assert!(patchable.contains("span_keep::inline_sub::inner"));
    assert!(patchable.contains("span_keep::after_inline_mod"));
    assert!(tests.contains("span_keep::inline_sub::tests::check_inner"));

    // Verify every user marker stayed on its EXACT 1-based line number.
    let orig_line = |needle: &str| {
        src.lines()
            .enumerate()
            .find_map(|(i, l)| l.contains(needle).then_some(i + 1))
            .unwrap()
    };
    let out_line = |needle: &str| {
        out.lines()
            .enumerate()
            .find_map(|(i, l)| l.contains(needle).then_some(i + 1))
            .unwrap()
    };
    for marker in [
        "let line_in_f1 = line!();",
        "let line_in_inner = line!();",
        "assert_eq!(line!(), 19);",
        "let line_after = line!();",
    ] {
        assert_eq!(
            out_line(marker),
            orig_line(marker),
            "line number shifted for `{marker}`"
        );
    }
    syn::parse_file(&out).expect("span-preserved shadow source must parse cleanly");
}

#[test]
fn resolve_scalar_patch_fn_handles_repeated_mod_names_path_attrs_and_sig_mismatch() {
    let base = std::env::temp_dir().join(format!(
        "carnage_resolve_scalar_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("src")).unwrap();
    fs::write(
        base.join("Cargo.toml"),
        "[package]\nname = \"dup_mod\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        base.join("src/lib.rs"),
        r#"pub mod foo;
#[path = "custom.rs"]
pub mod pathed;
pub fn non_scalar(s: &str) -> usize { s.len() }
"#,
    )
    .unwrap();
    // Same-named inline submodule `foo::foo::bar` (1 arg) vs parent `foo::bar` (2 args).
    fs::write(
        base.join("src/foo.rs"),
        r#"pub fn bar(a: i64, b: i64) -> i64 { a + b }
pub mod foo {
    pub fn bar(x: i64) -> i64 { x + 1 }
}
"#,
    )
    .unwrap();
    fs::write(
        base.join("src/custom.rs"),
        r#"pub fn bar(x: i64) -> i64 { x * 2 }
pub mod pathed {
    pub fn bar(a: i64, b: bool) -> i64 { if b { a } else { 0 } }
}
"#,
    )
    .unwrap();

    let state = WorkspaceState::discover(&base).unwrap();
    let mut hr = HotRunner::build_and_load(&state).unwrap();

    // P0-1: repeated module name `dup_mod::foo::foo::bar` resolves to the 1-arg inner fn,
    // NEVER the 2-arg outer `foo::bar`.
    let inner_bar = hr
        .resolve_scalar_patch_fn(&state, "dup_mod", "dup_mod::foo::foo::bar")
        .expect("nested same-named module scalar fn must resolve accurately");
    assert_eq!(inner_bar.sig.inputs.len(), 1);

    // P0-1: `#[path = "custom.rs"] pub mod pathed;` resolves `dup_mod::pathed::bar` to the
    // 1-arg top-level fn in custom.rs, NEVER the 2-arg `mod pathed { fn bar }`.
    let pathed_bar = hr
        .resolve_scalar_patch_fn(&state, "dup_mod", "dup_mod::pathed::bar")
        .expect("pathed module scalar fn must resolve accurately");
    assert_eq!(pathed_bar.sig.inputs.len(), 1);

    // P0-2: once Path B patches `dup_mod::non_scalar`, Tier-1 scalar resolution AND `patch_scalar`
    // for any DIFFERENT function (`dup_mod::foo::foo::bar`) must fail closed!
    hr.compile_and_patch_rustc(&state, "dup_mod", "dup_mod::non_scalar")
        .unwrap();
    assert!(!hr.can_accept_patch("dup_mod::foo::foo::bar"));
    assert!(
        hr.resolve_scalar_patch_fn(&state, "dup_mod", "dup_mod::foo::foo::bar")
            .is_err()
    );
    assert!(
        hr.patch_scalar(&state, "dup_mod", "dup_mod::foo::foo::bar", "h1")
            .is_err()
    );

    let _ = fs::remove_dir_all(crate::workspace::cache_dir(&base));
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adversarial_p0_p1_bridge_abi_path_and_env_locks() {
    // P1 #9: Generated bridge uses `::core::option::Option`, so user `struct Option;` compiles.
    let src = r#"
pub struct Option;
pub fn f(x: i64) -> i64 { x + 1 }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t() { assert_eq!(f(1), 2); }
}
"#;
    let mut patch_arms = Vec::new();
    let mut test_arms = Vec::new();
    let mut patchable = BTreeSet::new();
    let mut tests = BTreeSet::new();
    let out = transform_crate_lib(
        "opt_shadow",
        "opt_shadow",
        src,
        &mut patch_arms,
        &mut test_arms,
        &mut patchable,
        &mut tests,
        true,
    )
    .unwrap();
    assert!(out.contains("::core::option::Option"));
    syn::parse_file(&out).expect("bridge with shadowed Option must parse");

    // P1 #10: Inline `#[path]` mod must fail closed (not register tests/patches);
    // out-of-line `#[path = "alt/custom.rs"] mod foo;` must resolve child `mod child;`
    // under `alt/child.rs` (parent dir of custom.rs), not `alt/custom/child.rs`.
    let base = std::env::temp_dir().join(format!(
        "carnage_p1_path_abi_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("src/alt")).unwrap();
    fs::write(
        base.join("Cargo.toml"),
        "[package]\nname = \"path_lock\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        base.join("src/lib.rs"),
        r#"pub fn scalar_fn(x: i64) -> i64 { x + 1 }
#[path = "alt/custom.rs"]
pub mod foo;
#[path = "alt"]
pub mod inline_pathed {
    pub fn should_skip(x: i64) -> i64 { x }
    #[cfg(test)]
    mod tests {
        #[test]
        fn inline_path_test() {}
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn check_scalar() { assert_eq!(super::scalar_fn(1), 2); }
}
"#,
    )
    .unwrap();
    fs::write(
        base.join("src/alt/custom.rs"),
        "pub mod child;\npub fn custom_fn() -> i64 { child::leaf_val() }\n",
    )
    .unwrap();
    fs::write(
        base.join("src/alt/child.rs"),
        r#"pub fn leaf_val() -> i64 { 42 }
#[cfg(test)]
mod tests {
    #[test]
    fn child_ok() { assert_eq!(super::leaf_val(), 42); }
}
"#,
    )
    .unwrap();

    let state = WorkspaceState::discover(&base).unwrap();
    let mut hr = HotRunner::build_and_load(&state).unwrap();
    assert!(hr.is_c_unwind_scalar_slot("path_lock::scalar_fn"));
    assert!(hr.registered_tests.contains("path_lock::foo::child::tests::child_ok"));
    assert!(hr.run_test("path_lock::foo::child::tests::child_ok").unwrap());
    assert!(!hr.patchable_fns.contains("path_lock::inline_pathed::should_skip"));
    assert!(!hr.registered_tests.contains("path_lock::inline_pathed::tests::inline_path_test"));

    // P0 #5: Editing `scalar_fn` to introduce a glob import inside the body (shadowing scalar
    // primitives) flips its ABI classification from CUnwindScalar -> NativeRust;
    // `compile_rustc_patch` must fail closed instead of transmuting across ABIs.
    fs::write(
        base.join("src/lib.rs"),
        r#"pub fn scalar_fn(x: i64) -> i64 { use std::ops::*; x + 2 }
#[path = "alt/custom.rs"]
pub mod foo;
#[path = "alt"]
pub mod inline_pathed {
    pub fn should_skip(x: i64) -> i64 { x }
}
"#,
    )
    .unwrap();
    let abi_err = hr
        .compile_rustc_patch_dylib(&state, "path_lock", "path_lock::scalar_fn")
        .expect_err("ABI flip from CUnwindScalar to scalar-shadowed must fail closed");
    assert!(abi_err.contains("slot ABI"), "{abi_err}");

    let _ = fs::remove_dir_all(crate::workspace::cache_dir(&base));
    let _ = fs::remove_dir_all(&base);

    // P1 #11 + P1-7: Shadow rustc env capture allowlist rejects secrets, tokens, and proxies.
    assert!(crate::check::is_captured_shadow_rustc_env_key("CARGO_PKG_NAME"));
    assert!(crate::check::is_captured_shadow_rustc_env_key("OUT_DIR"));
    assert!(crate::check::is_captured_shadow_rustc_env_key("SDKROOT"));
    assert!(!crate::check::is_captured_shadow_rustc_env_key("GITHUB_TOKEN"));
    assert!(!crate::check::is_captured_shadow_rustc_env_key("AWS_SECRET_ACCESS_KEY"));
    assert!(!crate::check::is_captured_shadow_rustc_env_key("OPENAI_API_KEY"));
    assert!(!crate::check::is_captured_shadow_rustc_env_key("CARGO_REGISTRY_TOKEN"));
    assert!(!crate::check::is_captured_shadow_rustc_env_key("CARGO_REGISTRIES_PRIVATE_TOKEN"));
    assert!(!crate::check::is_captured_shadow_rustc_env_key("CARGO_HTTP_PROXY"));
}

fn toolchain_is_usable(tc: &str) -> bool {
    let rustc_ok = Command::new("rustc")
        .arg(format!("+{tc}"))
        .arg("-vV")
        .output()
        .is_ok_and(|o| o.status.success());
    let cargo_ok = Command::new("cargo")
        .arg(format!("+{tc}"))
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    rustc_ok && cargo_ok
}

fn find_alternate_installed_toolchain(prefer_nightly: bool) -> Option<String> {
    let out = Command::new("rustup")
        .args(["toolchain", "list"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut non_default = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains("(default)") || trimmed.contains("(active") {
            continue;
        }
        if let Some(name) = trimmed.split_whitespace().next()
            && toolchain_is_usable(name)
        {
            non_default.push(name.to_string());
        }
    }
    if prefer_nightly {
        non_default.into_iter().find(|n| n.starts_with("nightly"))
    } else {
        non_default
            .iter()
            .find(|n| !n.starts_with("nightly"))
            .cloned()
            .or_else(|| non_default.into_iter().next())
    }
}

#[test]
fn issue84_pinned_non_default_toolchain_loads_and_hot_patches() {
    let Some(alt_tc) = find_alternate_installed_toolchain(false) else {
        return;
    };
    let Some(carnage_exe) = resolve_shadow_wrapper_exe() else {
        return;
    };
    #[allow(clippy::disallowed_types)]
    let uniq = format!(
        "carnage_issue84_tc_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let parent = std::env::temp_dir().join(&uniq);
    let ws = parent.join("ws");
    let cache_dir = parent.join("cache");
    let target_dir = parent.join("target");
    let crate_src = ws.join("crates/a/src");
    fs::create_dir_all(&crate_src).unwrap();
    // Pin in an ANCESTOR directory to verify both root and ancestor rust-toolchain.toml resolution.
    fs::write(
        parent.join("rust-toolchain.toml"),
        format!("[toolchain]\nchannel = \"{alt_tc}\"\n"),
    )
    .unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\n",
    )
    .unwrap();
    fs::write(
        ws.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        crate_src.join("lib.rs"),
        "pub fn add(x: i64, y: i64) -> i64 { x.wrapping_add(y) }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn adds() { assert_eq!(super::add(1, 2), 3); }\n}\n",
    )
    .unwrap();

    let run_carnage = |args: &[&str]| {
        Command::new(&carnage_exe)
            .args(args)
            .current_dir(&ws)
            .env_remove("RUSTUP_TOOLCHAIN")
            .env_remove("RUSTC")
            .env_remove("CARGO")
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env("CARNAGE_CACHE_DIR", &cache_dir)
            .env("CARGO_TARGET_DIR", &target_dir)
            .env("CARNAGE_HOT_RUNNER_WAIT_SECS", "120")
            .output()
            .expect("spawn carnage")
    };

    let warm = run_carnage(&["test", "--json", "-w", ws.to_str().unwrap()]);
    assert!(
        warm.status.success(),
        "baseline test failed under pinned toolchain {alt_tc}:\n{}\n{}",
        String::from_utf8_lossy(&warm.stdout),
        String::from_utf8_lossy(&warm.stderr)
    );
    let st_out = run_carnage(&["status", "--json", "-w", ws.to_str().unwrap()]);
    assert!(st_out.status.success());
    let st: serde_json::Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert_eq!(
        st["hot_runner_ready"].as_bool(),
        Some(true),
        "HotRunner must load under pinned toolchain {alt_tc}: {st}"
    );
    assert!(st["hot_runner_error"].is_null(), "status={st}");

    // Edit body and confirm daemon-hot-patch succeeds under the pinned toolchain.
    fs::write(
        crate_src.join("lib.rs"),
        "pub fn add(x: i64, y: i64) -> i64 { x.wrapping_add(y).wrapping_add(0) }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn adds() { assert_eq!(super::add(1, 2), 3); }\n}\n",
    )
    .unwrap();
    let hot = run_carnage(&["test", "--json", "-w", ws.to_str().unwrap()]);
    assert!(hot.status.success());
    let rep: serde_json::Value = serde_json::from_slice(&hot.stdout).unwrap();
    assert_eq!(
        rep["mode"].as_str(),
        Some("daemon-hot-patch"),
        "expected daemon-hot-patch under pinned toolchain {alt_tc}: {rep}"
    );
    assert!(rep["fallback_reason"].is_null(), "rep={rep}");

    let _ = run_carnage(&["stop", "-w", ws.to_str().unwrap()]);
    let _ = fs::remove_dir_all(&parent);
}

#[test]
fn issue27_nightly_toolchain_failing_hot_patch_reports_failure_without_aborting() {
    let Some(nightly_tc) = find_alternate_installed_toolchain(true) else {
        return;
    };
    let Some(carnage_exe) = resolve_shadow_wrapper_exe() else {
        return;
    };
    #[allow(clippy::disallowed_types)]
    let uniq = format!(
        "carnage_issue27_nightly_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let root = std::env::temp_dir().join(&uniq);
    let ws = root.join("ws");
    let cache_dir = root.join("cache");
    let target_dir = root.join("target");
    let crate_src = ws.join("crates/a/src");
    fs::create_dir_all(&crate_src).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\n",
    )
    .unwrap();
    fs::write(
        ws.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        crate_src.join("lib.rs"),
        "pub fn add(x: i64, y: i64) -> i64 { x.wrapping_add(y) }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn adds() { assert_eq!(super::add(1, 2), 3); }\n}\n",
    )
    .unwrap();

    let run_carnage = |args: &[&str]| {
        Command::new(&carnage_exe)
            .args(args)
            .current_dir(&ws)
            .env("RUSTUP_TOOLCHAIN", &nightly_tc)
            .env_remove("RUSTC")
            .env_remove("CARGO")
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env("CARNAGE_CACHE_DIR", &cache_dir)
            .env("CARGO_TARGET_DIR", &target_dir)
            .env("CARNAGE_HOT_RUNNER_WAIT_SECS", "120")
            .output()
            .expect("spawn carnage")
    };

    let warm = run_carnage(&["test", "--json", "-w", ws.to_str().unwrap()]);
    assert!(
        warm.status.success(),
        "baseline test failed under {nightly_tc}:\n{}\n{}",
        String::from_utf8_lossy(&warm.stdout),
        String::from_utf8_lossy(&warm.stderr)
    );

    // Edit `add` to break the assertion under nightly (even when rustc-codegen-cranelift is installed).
    fs::write(
        crate_src.join("lib.rs"),
        "pub fn add(x: i64, y: i64) -> i64 { x.wrapping_sub(y) }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn adds() { assert_eq!(super::add(1, 2), 3); }\n}\n",
    )
    .unwrap();
    let fail = run_carnage(&["test", "--json", "-w", ws.to_str().unwrap()]);
    assert_eq!(fail.status.code(), Some(101), "expected exit 101, not signal abort");
    let fail_rep: serde_json::Value = serde_json::from_slice(&fail.stdout).unwrap();
    assert_eq!(fail_rep["mode"].as_str(), Some("daemon-hot-patch"), "{fail_rep}");
    assert_eq!(fail_rep["ok"].as_bool(), Some(false), "{fail_rep}");
    assert!(fail_rep["fallback_reason"].is_null(), "{fail_rep}");

    // Restore passing body and verify worker stayed alive on daemon-hot-patch.
    fs::write(
        crate_src.join("lib.rs"),
        "pub fn add(x: i64, y: i64) -> i64 { x.wrapping_add(y) }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn adds() { assert_eq!(super::add(1, 2), 3); }\n}\n",
    )
    .unwrap();
    let ok = run_carnage(&["test", "--json", "-w", ws.to_str().unwrap()]);
    assert!(ok.status.success());
    let ok_rep: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(ok_rep["mode"].as_str(), Some("daemon-hot-patch"), "{ok_rep}");
    assert_eq!(ok_rep["ok"].as_bool(), Some(true), "{ok_rep}");
    assert!(ok_rep["fallback_reason"].is_null(), "{ok_rep}");

    let _ = run_carnage(&["stop", "-w", ws.to_str().unwrap()]);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn issue85_structured_toml_merges_dotted_subtable_and_renamed_dev_deps_and_fails_closed_on_conflicts()
{
    // 1. Exact #85 repro: `a.workspace = true` + `[dev-dependencies] a = { workspace = true, features = ["test-support"] }`.
    let dotted = r#"[package]
name = "b"
version = "0.1.0"
edition = "2024"

[dependencies]
a.workspace = true

[dev-dependencies]
a = { workspace = true, features = ["test-support"] }
"#;
    let out = sanitize_member_manifest(dotted);
    let parsed: toml_edit::DocumentMut = out.parse().expect("valid TOML output");
    let a = parsed["dependencies"]["a"].as_table_like().unwrap();
    assert_eq!(a.get("workspace").and_then(toml_edit::Item::as_bool), Some(true));
    let feats: Vec<&str> = a
        .get("features")
        .and_then(toml_edit::Item::as_array)
        .unwrap()
        .iter()
        .filter_map(toml_edit::Value::as_str)
        .collect();
    assert_eq!(feats, vec!["test-support"]);
    assert!(parsed.get("dev-dependencies").is_none());

    // 2. `[dependencies.a]` subtable + `[dev-dependencies.a]` subtable merges features deterministically.
    let subtables = r#"[package]
name = "b"
version = "0.1.0"

[dependencies.a]
workspace = true
features = ["base"]
default-features = false

[dev-dependencies.a]
workspace = true
features = ["base", "test-support"]
default-features = true
"#;
    let out_sub = sanitize_member_manifest(subtables);
    let parsed_sub: toml_edit::DocumentMut = out_sub.parse().expect("valid TOML output");
    let a_sub = parsed_sub["dependencies"]["a"].as_table_like().unwrap();
    let feats_sub: Vec<&str> = a_sub
        .get("features")
        .and_then(toml_edit::Item::as_array)
        .unwrap()
        .iter()
        .filter_map(toml_edit::Value::as_str)
        .collect();
    assert_eq!(feats_sub, vec!["base", "test-support"]);
    assert_eq!(
        a_sub
            .get("default-features")
            .and_then(toml_edit::Item::as_bool),
        Some(true)
    );

    // 3. Renamed `package = "..."` alias preserves alias key and merges features.
    let renamed = r#"[package]
name = "b"
version = "0.1.0"

[dependencies]
alias_a = { package = "a", path = "../a" }

[dev-dependencies]
alias_a = { package = "a", path = "../a", features = ["test-support"] }
"#;
    let out_ren = sanitize_member_manifest(renamed);
    let parsed_ren: toml_edit::DocumentMut = out_ren.parse().expect("valid TOML output");
    let a_ren = parsed_ren["dependencies"]["alias_a"].as_table_like().unwrap();
    assert_eq!(a_ren.get("package").and_then(toml_edit::Item::as_str), Some("a"));
    let feats_ren: Vec<&str> = a_ren
        .get("features")
        .and_then(toml_edit::Item::as_array)
        .unwrap()
        .iter()
        .filter_map(toml_edit::Value::as_str)
        .collect();
    assert_eq!(feats_ren, vec!["test-support"]);

    // 4. Optional normal dependency promoted by dev-dependency fails closed.
    let opt_conflict = r#"[package]
name = "b"
version = "0.1.0"

[dependencies]
a = { path = "../a", optional = true }

[dev-dependencies]
a = { path = "../a", features = ["test-support"] }
"#;
    let err = sanitize_member_manifest_with_dev_deps(opt_conflict, &BTreeSet::new())
        .expect_err("optional normal dep promoted by dev-dep must fail closed");
    assert!(err.contains("optional"), "{err}");

    // 5. Conflicting `package` names on the same alias fail closed.
    let pkg_conflict = r#"[package]
name = "b"
version = "0.1.0"

[dependencies]
a = { package = "real_a", path = "../a" }

[dev-dependencies]
a = { package = "other_a", path = "../other" }
"#;
    let err2 = sanitize_member_manifest_with_dev_deps(pkg_conflict, &BTreeSet::new())
        .expect_err("conflicting package names must fail closed");
    assert!(err2.contains("conflicting `package`"), "{err2}");
}

#[test]
fn issue67_bin_only_root_package_builds_member_lib_with_preserved_layout() {
    #[allow(clippy::disallowed_types)]
    let uniq = format!(
        "carnage_issue67_bin_root_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let ws = std::env::temp_dir().join(&uniq);
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("crates/core_lib/src")).unwrap();
    fs::create_dir_all(ws.join("crates/shared")).unwrap();
    fs::write(ws.join("crates/shared/num.txt"), "42\n").unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"root_cli\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_lib\"]\n",
    )
    .unwrap();
    fs::write(ws.join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(
        ws.join("crates/core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws.join("crates/core_lib/src/lib.rs"),
        "const NUM: &str = include_str!(\"../../shared/num.txt\");\npub fn answer() -> &'static str { NUM.trim() }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn checks_answer() { assert_eq!(super::answer(), \"42\"); }\n}\n",
    )
    .unwrap();

    let state = WorkspaceState::discover(&ws).unwrap();
    let hr = HotRunner::build_and_load(&state)
        .expect("HotRunner must strip bin-only root [package] and build lib member cleanly");
    assert!(hr.run_test("core_lib::tests::checks_answer").unwrap());

    let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
    let _ = fs::remove_dir_all(&ws);
}
