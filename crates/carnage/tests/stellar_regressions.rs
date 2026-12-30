//! Permanent regression tests for the `stellar_mesh_v2` field report:
//! 1. `build.rs` + `include!(concat!(env!("OUT_DIR"), "/..."))` must NOT force no-change checks
//!    to `fallback-full`, must NOT degrade edits in sibling clean crates (`grad_core`) to
//!    `daemon-symbol-direct`, and MUST fail closed when the `rerun-if-changed` spec file changes.
//! 2. `carnage check` on a fresh daemon must NEVER spawn `HotRunner` eagerly (zero disk/CPU tax).
//! 3. `carnage compare` must fail loud on broken workspaces instead of falsely reporting `0.0 ms`
//!    and `E0308 (MISSED)`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use carnage::check::CheckReport;
use carnage::daemon::TestReport;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempWs {
    root: PathBuf,
}

impl TempWs {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let uniq = format!("{prefix}_{}_{seq}", std::process::id());
        let root = std::env::temp_dir().join(uniq);
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }
}

impl Drop for TempWs {
    fn drop(&mut self) {
        let _ = Command::new(carnage_bin())
            .args(["stop", "-w"])
            .arg(&self.root)
            .output();
        let _ = fs::remove_dir_all(carnage::workspace::cache_dir(&self.root));
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn carnage_bin() -> &'static str {
    env!("CARGO_BIN_EXE_carnage")
}

fn build_stellar_fixture(root: &Path) {
    fs::create_dir_all(root.join("spec")).unwrap();
    fs::write(
        root.join("spec/protocol.proto"),
        "pub const PROTO_VER: i64 = 1;\n",
    )
    .unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/grad_core\", \"crates/grad_market_data\", \"crates/grad_app\"]\n",
    )
    .unwrap();

    fs::create_dir_all(root.join("crates/grad_core/src")).unwrap();
    fs::write(
        root.join("crates/grad_core/Cargo.toml"),
        "[package]\nname = \"grad_core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/grad_core/src/lib.rs"),
        "pub fn risk_score(x: i64) -> i64 {\n    x * 2 + 1\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn risk_works() { assert_eq!(risk_score(10), 21); }\n}\n",
    )
    .unwrap();

    fs::create_dir_all(root.join("crates/grad_market_data/src")).unwrap();
    fs::write(
        root.join("crates/grad_market_data/Cargo.toml"),
        "[package]\nname = \"grad_market_data\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n\n[dependencies]\ngrad_core = { path = \"../grad_core\" }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/grad_market_data/build.rs"),
        "use std::{env, fs, path::Path};\nfn main() {\n    let spec = Path::new(\"../../spec/protocol.proto\");\n    println!(\"cargo:rerun-if-changed={}\", spec.display());\n    let body = fs::read_to_string(spec).expect(\"spec/protocol.proto missing\");\n    let out = env::var(\"OUT_DIR\").unwrap();\n    fs::write(Path::new(&out).join(\"proto.rs\"), body).unwrap();\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/grad_market_data/src/lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/proto.rs\"));\n\npub fn market_risk(x: i64) -> i64 {\n    grad_core::risk_score(x) + PROTO_VER\n}\n",
    )
    .unwrap();

    fs::create_dir_all(root.join("crates/grad_app/src")).unwrap();
    fs::write(
        root.join("crates/grad_app/Cargo.toml"),
        "[package]\nname = \"grad_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ngrad_market_data = { path = \"../grad_market_data\" }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/grad_app/src/lib.rs"),
        "pub fn run_app(x: i64) -> i64 {\n    grad_market_data::market_risk(x)\n}\n",
    )
    .unwrap();
}

fn start_daemon(root: &Path) -> Child {
    let mut child = Command::new(carnage_bin())
        .args(["daemon", "-w"])
        .arg(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn carnage daemon");
    for _ in 0..200 {
        let st = Command::new(carnage_bin())
            .args(["status", "-w"])
            .arg(root)
            .output()
            .expect("status");
        if String::from_utf8_lossy(&st.stdout).contains("carnage daemon pid=") {
            return child;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("carnage daemon did not become ready");
}

fn run_check_json(root: &Path) -> (bool, CheckReport) {
    let out = Command::new(carnage_bin())
        .args(["check", "--json", "-w"])
        .arg(root)
        .output()
        .expect("carnage check");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let rep: CheckReport = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid CheckReport JSON: {e}\nstdout={stdout}\nstderr={stderr}"));
    (out.status.success(), rep)
}

fn run_test_json(root: &Path, args: &[&str]) -> (bool, TestReport) {
    let mut cmd = Command::new(carnage_bin());
    cmd.args(["test", "--json", "-w"]).arg(root);
    if !args.is_empty() {
        cmd.arg("--").args(args);
    }
    let out = cmd.output().expect("carnage test");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let rep: TestReport = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid TestReport JSON: {e}\nstdout={stdout}\nstderr={stderr}"));
    (out.status.success(), rep)
}

#[test]
fn out_dir_build_rs_workspace_stays_on_fast_path_and_fails_closed_on_spec_edit() {
    let ws = TempWs::new("carnage_stellar_repro");
    build_stellar_fixture(&ws.root);

    let mut daemon = start_daemon(&ws.root);

    // 1. Daemon startup + check must NOT eagerly create hot_runner (zero disk/CPU tax for check-only).
    let hot_runner_dir = carnage::workspace::cache_dir(&ws.root).join("hot_runner");
    assert!(
        !hot_runner_dir.exists(),
        "hot_runner must stay lazy until `carnage test`, found {}",
        hot_runner_dir.display()
    );

    // 2. No-change warm check MUST hit `daemon-no-change` (not `fallback-full`).
    let (ok, nc) = run_check_json(&ws.root);
    assert!(ok && nc.ok, "no-change check failed: {:?}", nc);
    assert_eq!(
        nc.mode, "daemon-no-change",
        "OUT_DIR build.rs with rerun-if-changed must NOT force no-change to fallback-full: {:?}",
        nc
    );

    // 3. 1-line concrete edit in `grad_core` MUST hit `daemon-body-only` (or driver targeted),
    //    NEVER `daemon-symbol-direct` or `fallback-full`, and MUST skip both rdeps.
    let core_lib = ws.root.join("crates/grad_core/src/lib.rs");
    let orig_core = fs::read_to_string(&core_lib).unwrap();
    fs::write(
        &core_lib,
        orig_core.replace("x * 2 + 1", "let _ = 1;\n    x * 2 + 1"),
    )
    .unwrap();
    let (ok, body) = run_check_json(&ws.root);
    assert!(ok && body.ok, "body edit check failed: {:?}", body);
    assert!(
        body.mode == "daemon-body-only" || body.mode == "daemon-driver-targeted",
        "expected daemon-body-only or daemon-driver-targeted, got {:?}",
        body
    );
    assert_eq!(body.skipped_rdeps.len(), 2, "expected 2 skipped rdeps: {:?}", body);
    assert!(
        !hot_runner_dir.exists(),
        "hot_runner must still stay unbuilt after check-only edits"
    );

    // 4. Editing `spec/protocol.proto` (without touching any `.rs` file) MUST fail closed
    //    and catch a broken generated constant (0 false greens!).
    let spec = ws.root.join("spec/protocol.proto");
    fs::write(&spec, "pub const PROTO_VER: &str = \"broken\";\n").unwrap();
    let (ok, spec_broken) = run_check_json(&ws.root);
    assert!(
        !ok && !spec_broken.ok,
        "editing rerun-if-changed spec/protocol.proto to mismatched type MUST fail: {:?}",
        spec_broken
    );
    assert_eq!(spec_broken.mode, "fallback-full");

    // Restore valid spec and verify TWO consecutive checks (fallback-full -> daemon-no-change).
    fs::write(&spec, "pub const PROTO_VER: i64 = 1;\n").unwrap();
    let (ok, spec_fixed) = run_check_json(&ws.root);
    assert!(ok && spec_fixed.ok, "restored spec failed: {:?}", spec_fixed);
    let (ok, nc_after_spec) = run_check_json(&ws.root);
    assert!(ok && nc_after_spec.ok, "no-change after spec failed: {:?}", nc_after_spec);
    assert_eq!(nc_after_spec.mode, "daemon-no-change");

    // 5. Warm unit test in `grad_core` after baseline MUST NOT fall back due to `dynamic_include`.
    let (ok, base_test) = run_test_json(&ws.root, &["risk_works"]);
    assert!(ok && base_test.ok, "baseline test failed: {:?}", base_test);

    fs::write(
        &core_lib,
        orig_core.replace("x * 2 + 1", "let _ = 2;\n    x * 2 + 1"),
    )
    .unwrap();
    let (ok, warm_test) = run_test_json(&ws.root, &["risk_works"]);
    assert!(ok && warm_test.ok, "warm test failed: {:?}", warm_test);
    assert_ne!(
        warm_test.mode, "fallback-full-test",
        "warm test in grad_core must NOT fall back to fallback-full-test: {:?}",
        warm_test
    );

    let _ = Command::new(carnage_bin())
        .args(["stop", "-w"])
        .arg(&ws.root)
        .output();
    let _ = daemon.wait();
}

#[test]
fn carnage_compare_fails_loud_when_workspace_fails_initial_check() {
    let ws = TempWs::new("carnage_compare_fail_loud");
    fs::create_dir_all(ws.root.join("src")).unwrap();
    fs::write(
        ws.root.join("Cargo.toml"),
        "[package]\nname = \"broken_cmp\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("src/lib.rs"),
        "pub fn broken() -> usize { \"not_usize\" }\n",
    )
    .unwrap();

    let out = Command::new(carnage_bin())
        .args(["compare", "-w"])
        .arg(&ws.root)
        .output()
        .expect("carnage compare");
    assert!(
        !out.status.success(),
        "carnage compare must exit non-zero on broken workspace"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("MISSED"),
        "carnage compare must never falsely print MISSED when warmup fails: {stdout}"
    );
}

#[test]
fn broken_spec_plus_unrelated_unused_pub_fn_never_false_greens() {
    let ws = TempWs::new("carnage_stellar_p0_cutoff");
    build_stellar_fixture(&ws.root);
    let mut daemon = start_daemon(&ws.root);

    let (ok, nc) = run_check_json(&ws.root);
    assert!(ok && nc.ok && nc.mode == "daemon-no-change", "got {nc:?}");

    // Simultaneously break `spec/protocol.proto` AND add an unused `pub fn` to `grad_core`.
    // Symbol cutoff MUST NOT certify `grad_core` alone and MUST NOT absorb the broken spec stamp.
    let spec = ws.root.join("spec/protocol.proto");
    fs::write(&spec, "pub const PROTO_VER: &str = \"broken\";\n").unwrap();
    let core_lib = ws.root.join("crates/grad_core/src/lib.rs");
    let orig_core = fs::read_to_string(&core_lib).unwrap();
    fs::write(
        &core_lib,
        format!("{orig_core}\npub fn unrelated_unused() -> i64 {{ 42 }}\n"),
    )
    .unwrap();

    let (ok1, rep1) = run_check_json(&ws.root);
    assert!(
        !ok1 && !rep1.ok,
        "1st check MUST catch broken spec even alongside unused pub fn: {rep1:?}"
    );
    assert_eq!(rep1.mode, "fallback-full");

    let (ok2, rep2) = run_check_json(&ws.root);
    assert!(
        !ok2 && !rep2.ok,
        "2nd check MUST still fail and NEVER return daemon-no-change: {rep2:?}"
    );

    let _ = Command::new(carnage_bin())
        .args(["stop", "-w"])
        .arg(&ws.root)
        .output();
    let _ = daemon.wait();
}

#[test]
fn directory_rerun_if_changed_tracks_creation_and_edits_fail_closed() {
    let ws = TempWs::new("carnage_stellar_dir_watch");
    build_stellar_fixture(&ws.root);
    // Watch the entire `spec` directory and concatenate all `.proto` files inside it.
    fs::write(
        ws.root.join("crates/grad_market_data/build.rs"),
        r#"use std::{env, fs, path::Path};
fn main() {
    let dir = Path::new("../../spec");
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut combined = String::new();
    let mut paths: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
    paths.sort();
    for p in paths {
        if p.is_file() {
            combined.push_str(&fs::read_to_string(p).unwrap());
            combined.push('\n');
        }
    }
    let out = env::var("OUT_DIR").unwrap();
    fs::write(Path::new(&out).join("proto.rs"), combined).unwrap();
}
"#,
    )
    .unwrap();

    let mut daemon = start_daemon(&ws.root);

    let (ok, nc) = run_check_json(&ws.root);
    assert!(ok && nc.ok && nc.mode == "daemon-no-change", "got {nc:?}");

    // Adding a brand-new broken file inside watched `spec/` MUST trigger fail-closed fallback.
    fs::write(
        ws.root.join("spec/extra.proto"),
        "pub const BROKEN: usize = \"nope\";\n",
    )
    .unwrap();
    let (ok, added) = run_check_json(&ws.root);
    assert!(
        !ok && !added.ok && added.mode == "fallback-full",
        "new broken file in watched dir MUST fail closed: {added:?}"
    );

    let _ = Command::new(carnage_bin())
        .args(["stop", "-w"])
        .arg(&ws.root)
        .output();
    let _ = daemon.wait();
}

#[test]
fn spec_edit_followed_by_test_regenerates_capture_for_next_check() {
    let ws = TempWs::new("carnage_stellar_test_recapture");
    build_stellar_fixture(&ws.root);
    let mut daemon = start_daemon(&ws.root);

    // Edit spec to add a brand-new generated constant `PROTO_V2`, then run `carnage test` (NOT check).
    fs::write(
        ws.root.join("spec/protocol.proto"),
        "pub const PROTO_VER: i64 = 1;\npub const PROTO_V2: i64 = 99;\n",
    )
    .unwrap();
    let (ok, t_rep) = run_test_json(&ws.root, &["risk_works"]);
    assert!(ok && t_rep.ok, "test after spec edit failed: {t_rep:?}");

    // Now use `PROTO_V2` in a body-only edit of `grad_market_data`: capture-target OUT_DIR
    // MUST have been regenerated during `carnage test`, so direct rustc check succeeds!
    let md_lib = ws.root.join("crates/grad_market_data/src/lib.rs");
    let orig_md = fs::read_to_string(&md_lib).unwrap();
    fs::write(
        &md_lib,
        orig_md.replace("PROTO_VER", "PROTO_VER + PROTO_V2"),
    )
    .unwrap();
    let (ok, check_rep) = run_check_json(&ws.root);
    assert!(
        ok && check_rep.ok,
        "direct check after test-time spec edit must see regenerated PROTO_V2: {check_rep:?}"
    );

    // Second consecutive spec edit + workspace test must STILL recapture (never skip after prior state).
    fs::write(
        ws.root.join("spec/protocol.proto"),
        "pub const PROTO_VER: i64 = 1;\npub const PROTO_V2: i64 = 99;\npub const PROTO_V3: i64 = 7;\n",
    )
    .unwrap();
    let (ok, t_rep2) = run_test_json(&ws.root, &["risk_works"]);
    assert!(ok && t_rep2.ok, "2nd test after spec edit failed: {t_rep2:?}");
    fs::write(
        &md_lib,
        orig_md.replace("PROTO_VER", "PROTO_VER + PROTO_V2 + PROTO_V3"),
    )
    .unwrap();
    let (ok, check_rep2) = run_check_json(&ws.root);
    assert!(
        ok && check_rep2.ok,
        "direct check after 2nd consecutive spec+test must see PROTO_V3: {check_rep2:?}"
    );

    let _ = Command::new(carnage_bin())
        .args(["stop", "-w"])
        .arg(&ws.root)
        .output();
    let _ = daemon.wait();
}

#[test]
fn standalone_cached_check_tracks_rerun_env_and_fails_closed_on_untracked_build_rs() {
    let ws = TempWs::new("carnage_standalone_dyn_inc");
    fs::create_dir_all(ws.root.join("src")).unwrap();
    fs::write(
        ws.root.join("Cargo.toml"),
        "[package]\nname = \"dyn_inc\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
    )
    .unwrap();
    // 1. build.rs with explicit `rerun-if-env-changed=DYN_VAL` is now categorically tracked!
    fs::write(
        ws.root.join("build.rs"),
        "use std::{env, fs, path::Path};\nfn main() {\n    println!(\"cargo:rerun-if-env-changed=DYN_VAL\");\n    let v = env::var(\"DYN_VAL\").unwrap_or_else(|_| \"1\".into());\n    let out = env::var(\"OUT_DIR\").unwrap();\n    fs::write(Path::new(&out).join(\"gen.rs\"), format!(\"pub const V: i32 = {v};\")).unwrap();\n}\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("src/lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\npub fn val() -> i32 { V }\n",
    )
    .unwrap();

    // First standalone check warms cached state.json (no daemon running).
    let (ok1, r1) = run_check_json(&ws.root);
    assert!(ok1 && r1.ok, "initial standalone check failed: {r1:?}");

    // Second standalone check with DYN_VAL unchanged hits fast `no-change`!
    let (ok2, r2) = run_check_json(&ws.root);
    assert!(ok2 && r2.ok, "second standalone check failed: {r2:?}");
    assert_eq!(
        r2.mode, "no-change",
        "unchanged rerun-if-env-changed var should hit fast no-change: {r2:?}"
    );

    // Changing DYN_VAL on standalone check MUST fail closed and catch the error!
    let out_bad = Command::new(carnage_bin())
        .args(["check", "--json", "-w"])
        .arg(&ws.root)
        .env("DYN_VAL", "\"broken\"")
        .output()
        .expect("standalone check with bad DYN_VAL");
    let r_bad: CheckReport = serde_json::from_slice(&out_bad.stdout).unwrap();
    assert!(
        !out_bad.status.success() && !r_bad.ok && r_bad.mode == "fallback-full",
        "standalone check MUST fail closed when watched env var changes: {r_bad:?}"
    );

    // 2. A legacy build.rs emitting ZERO rerun-if-* directives MUST fail closed unconditionally.
    fs::write(
        ws.root.join("build.rs"),
        "use std::{env, fs, path::Path};\nfn main() {\n    let out = env::var(\"OUT_DIR\").unwrap();\n    fs::write(Path::new(&out).join(\"gen.rs\"), \"pub const V: i32 = 1;\").unwrap();\n}\n",
    )
    .unwrap();
    let (ok3, r3) = run_check_json(&ws.root);
    assert!(ok3 && r3.ok, "zero-directive warmup failed: {r3:?}");
    let (ok4, r4) = run_check_json(&ws.root);
    assert!(ok4 && r4.ok, "zero-directive recheck failed: {r4:?}");
    assert_eq!(
        r4.mode, "fallback-full",
        "standalone cached check MUST fail closed on build.rs with zero rerun directives: {r4:?}"
    );
}

#[test]
fn check_scoped_interface_break_never_hides_downstream_failure() {
    let ws = TempWs::new("carnage_scoped_iface_break");
    build_stellar_fixture(&ws.root);
    let mut daemon = start_daemon(&ws.root);

    // Break `grad_core::risk_score` signature (still compiles in `grad_core`, breaks `grad_market_data`).
    fs::write(
        ws.root.join("crates/grad_core/src/lib.rs"),
        "pub fn risk_score(x: i64, y: i64) -> i64 {\n    x * 2 + y\n}\n",
    )
    .unwrap();

    // `carnage check -p grad_core` passes for `grad_core` alone.
    let out_p = Command::new(carnage_bin())
        .args(["check", "--json", "-w"])
        .arg(&ws.root)
        .args(["-p", "grad_core"])
        .output()
        .expect("carnage check -p grad_core");
    let rep_p: CheckReport = serde_json::from_slice(&out_p.stdout).unwrap();
    assert!(
        out_p.status.success() && rep_p.ok,
        "expected `-p grad_core` to pass: {rep_p:?}"
    );

    // Next workspace `carnage check` MUST catch the broken downstream `grad_market_data`,
    // NEVER returning `daemon-no-change`!
    let (ok_ws, rep_ws) = run_check_json(&ws.root);
    assert!(
        !ok_ws && !rep_ws.ok,
        "workspace check MUST catch downstream breakage after `-p grad_core`: {rep_ws:?}"
    );

    let _ = Command::new(carnage_bin())
        .args(["stop", "-w"])
        .arg(&ws.root)
        .output();
    let _ = daemon.wait();
}

#[test]
fn daemon_forwards_rerun_if_env_changed_var_to_fallback_cargo() {
    let ws = TempWs::new("carnage_dyn_env_forward");
    fs::create_dir_all(ws.root.join("src")).unwrap();
    fs::write(
        ws.root.join("Cargo.toml"),
        "[package]\nname = \"env_gen\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("build.rs"),
        "use std::{env, fs, path::Path};\nfn main() {\n    println!(\"cargo:rerun-if-env-changed=DYN_VAL\");\n    let v = env::var(\"DYN_VAL\").unwrap_or_else(|_| \"1\".into());\n    let out = env::var(\"OUT_DIR\").unwrap();\n    fs::write(Path::new(&out).join(\"gen.rs\"), format!(\"pub const V: i32 = {v};\")).unwrap();\n}\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("src/lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\npub fn val() -> i32 { V }\n",
    )
    .unwrap();

    let mut daemon = start_daemon(&ws.root);

    // Client passes `DYN_VAL="\"broken\""` (not set in daemon env): fallback cargo MUST see it and fail!
    let out = Command::new(carnage_bin())
        .args(["check", "--json", "-w"])
        .arg(&ws.root)
        .env("DYN_VAL", "\"broken\"")
        .output()
        .expect("carnage check with DYN_VAL");
    let rep: CheckReport = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        !out.status.success() && !rep.ok,
        "client DYN_VAL must reach fallback cargo and fail: {rep:?}"
    );

    let _ = Command::new(carnage_bin())
        .args(["stop", "-w"])
        .arg(&ws.root)
        .output();
    let _ = daemon.wait();
}

#[test]
fn transitive_build_dep_body_edit_fails_closed() {
    let ws = TempWs::new("carnage_transitive_bdep");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/build_util\", \"crates/build_gen\", \"crates/consumer\"]\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("crates/build_util/src")).unwrap();
    fs::write(
        ws.root.join("crates/build_util/Cargo.toml"),
        "[package]\nname = \"build_util\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("crates/build_util/src/lib.rs"),
        "pub fn emit_code() -> &'static str {\n    \"pub const GEN_V: i32 = 1;\"\n}\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("crates/build_gen/src")).unwrap();
    fs::write(
        ws.root.join("crates/build_gen/Cargo.toml"),
        "[package]\nname = \"build_gen\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nbuild_util = { path = \"../build_util\" }\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("crates/build_gen/src/lib.rs"),
        "pub fn gen() -> &'static str {\n    build_util::emit_code()\n}\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("crates/consumer/src")).unwrap();
    fs::write(
        ws.root.join("crates/consumer/Cargo.toml"),
        "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n\n[build-dependencies]\nbuild_gen = { path = \"../build_gen\" }\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("crates/consumer/build.rs"),
        "use std::{env, fs, path::Path};\nfn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    let out = env::var(\"OUT_DIR\").unwrap();\n    fs::write(Path::new(&out).join(\"gen.rs\"), build_gen::gen()).unwrap();\n}\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("crates/consumer/src/lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\npub fn use_gen() -> i32 { GEN_V }\n",
    )
    .unwrap();

    let mut daemon = start_daemon(&ws.root);

    // Body-only edit to transitive build dependency `build_util` emits ill-typed code for `consumer`.
    fs::write(
        ws.root.join("crates/build_util/src/lib.rs"),
        "pub fn emit_code() -> &'static str {\n    \"pub const GEN_V: &str = \\\"broken\\\";\"\n}\n",
    )
    .unwrap();
    let (ok, rep) = run_check_json(&ws.root);
    assert!(
        !ok && !rep.ok && rep.mode == "fallback-full",
        "transitive build-dep body edit MUST fail closed and catch consumer breakage: {rep:?}"
    );

    let _ = Command::new(carnage_bin())
        .args(["stop", "-w"])
        .arg(&ws.root)
        .output();
    let _ = daemon.wait();
}

#[test]
fn include_bytes_out_dir_asset_and_env_contract_fast_and_fail_closed() {
    // Exact `spacetime` pattern: `build.rs` reads a non-Rust asset (`shaders/a.metal`) +
    // `rerun-if-env-changed=SHADER_OPT`, writes `OUT_DIR/shader.bin`, and `src/lib.rs`
    // loads it via `include_bytes!(concat!(env!("OUT_DIR"), "/shader.bin"))`.
    let ws = TempWs::new("carnage_include_bytes_out_dir");
    fs::create_dir_all(ws.root.join("src")).unwrap();
    fs::create_dir_all(ws.root.join("shaders")).unwrap();
    fs::write(ws.root.join("shaders/a.metal"), "OK").unwrap();
    fs::write(
        ws.root.join("Cargo.toml"),
        "[package]\nname = \"shader_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("build.rs"),
        r#"use std::{env, fs, path::Path};
fn main() {
    println!("cargo:rerun-if-changed=shaders/a.metal");
    println!("cargo:rerun-if-env-changed=SHADER_OPT");
    let src = fs::read_to_string("shaders/a.metal").unwrap();
    if src.contains("FAIL") {
        panic!("metal shader compile error");
    }
    let opt = env::var("SHADER_OPT").unwrap_or_else(|_| "O2".into());
    if opt == "BAD" {
        panic!("invalid SHADER_OPT");
    }
    let out = env::var("OUT_DIR").unwrap();
    fs::write(Path::new(&out).join("shader.bin"), format!("{src}:{opt}")).unwrap();
}
"#,
    )
    .unwrap();
    let lib = ws.root.join("src/lib.rs");
    let orig_lib = "const SHADER: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/shader.bin\"));\n\npub fn shader_len() -> usize {\n    SHADER.len()\n}\n";
    fs::write(&lib, orig_lib).unwrap();

    let mut daemon = start_daemon(&ws.root);

    // 1. Clean check hits `daemon-no-change` (even with `rerun-if-env-changed=SHADER_OPT`!).
    let (ok, nc) = run_check_json(&ws.root);
    assert!(ok && nc.ok && nc.mode == "daemon-no-change", "got {nc:?}");

    // 2. Concrete body edit hits `daemon-body-only`.
    fs::write(&lib, orig_lib.replace("SHADER.len()", "SHADER.len() + 1")).unwrap();
    let (ok, body) = run_check_json(&ws.root);
    assert!(
        ok && body.ok && (body.mode == "daemon-body-only" || body.mode == "daemon-driver-targeted"),
        "expected fast body edit with include_bytes! OUT_DIR asset, got {body:?}"
    );

    // 3. Editing `shaders/a.metal` WITHOUT touching any `.rs` file MUST fail closed and catch error!
    fs::write(ws.root.join("shaders/a.metal"), "FAIL").unwrap();
    let (ok, bad_shader) = run_check_json(&ws.root);
    assert!(
        !ok && !bad_shader.ok && bad_shader.mode == "fallback-full",
        "broken .metal asset MUST fail closed: {bad_shader:?}"
    );
    fs::write(ws.root.join("shaders/a.metal"), "OK").unwrap();
    let (ok, fixed) = run_check_json(&ws.root);
    assert!(ok && fixed.ok, "restored .metal failed: {fixed:?}");

    // 4. Changing `SHADER_OPT=BAD` MUST fail closed and catch error!
    let out_bad_env = Command::new(carnage_bin())
        .args(["check", "--json", "-w"])
        .arg(&ws.root)
        .env("SHADER_OPT", "BAD")
        .output()
        .expect("check with SHADER_OPT=BAD");
    let bad_env: CheckReport = serde_json::from_slice(&out_bad_env.stdout).unwrap();
    assert!(
        !out_bad_env.status.success() && !bad_env.ok && bad_env.mode == "fallback-full",
        "changed SHADER_OPT=BAD MUST fail closed: {bad_env:?}"
    );

    // 5. Valid new `SHADER_OPT=O3`: first run recaptures, second run hits `daemon-no-change`!
    let out_o3_1 = Command::new(carnage_bin())
        .args(["check", "--json", "-w"])
        .arg(&ws.root)
        .env("SHADER_OPT", "O3")
        .output()
        .expect("check with SHADER_OPT=O3 #1");
    let rep_o3_1: CheckReport = serde_json::from_slice(&out_o3_1.stdout).unwrap();
    assert!(out_o3_1.status.success() && rep_o3_1.ok, "got {rep_o3_1:?}");

    let out_o3_2 = Command::new(carnage_bin())
        .args(["check", "--json", "-w"])
        .arg(&ws.root)
        .env("SHADER_OPT", "O3")
        .output()
        .expect("check with SHADER_OPT=O3 #2");
    let rep_o3_2: CheckReport = serde_json::from_slice(&out_o3_2.stdout).unwrap();
    assert!(
        out_o3_2.status.success() && rep_o3_2.ok && rep_o3_2.mode == "daemon-no-change",
        "repeat with same SHADER_OPT=O3 must hit daemon-no-change: {rep_o3_2:?}"
    );

    let _ = Command::new(carnage_bin())
        .args(["stop", "-w"])
        .arg(&ws.root)
        .output();
    let _ = daemon.wait();
}

#[test]
fn build_rs_rustc_env_without_out_dir_tracks_inputs_and_fails_closed() {
    // Crate with `cargo:rustc-env=APP_TAG=...` and ZERO `OUT_DIR` references.
    let ws = TempWs::new("carnage_rustc_env_no_out_dir");
    fs::create_dir_all(ws.root.join("src")).unwrap();
    fs::write(ws.root.join("VERSION"), "1").unwrap();
    fs::write(
        ws.root.join("Cargo.toml"),
        "[package]\nname = \"env_only\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("build.rs"),
        r#"use std::fs;
fn main() {
    println!("cargo:rerun-if-changed=VERSION");
    let ver = fs::read_to_string("VERSION").unwrap();
    if ver.trim() == "BAD" {
        panic!("invalid VERSION");
    }
    println!("cargo:rustc-env=APP_TAG={}", ver.trim());
}
"#,
    )
    .unwrap();
    fs::write(
        ws.root.join("src/lib.rs"),
        "pub fn tag() -> &'static str {\n    env!(\"APP_TAG\")\n}\n",
    )
    .unwrap();

    let mut daemon = start_daemon(&ws.root);

    let (ok, nc) = run_check_json(&ws.root);
    assert!(ok && nc.ok && nc.mode == "daemon-no-change", "got {nc:?}");

    // Editing `VERSION` without touching any `.rs` file MUST fail closed!
    fs::write(ws.root.join("VERSION"), "BAD").unwrap();
    let (ok, bad) = run_check_json(&ws.root);
    assert!(
        !ok && !bad.ok && bad.mode == "fallback-full",
        "editing VERSION for cargo:rustc-env build.rs MUST fail closed: {bad:?}"
    );

    let _ = Command::new(carnage_bin())
        .args(["stop", "-w"])
        .arg(&ws.root)
        .output();
    let _ = daemon.wait();
}

#[test]
fn build_rs_without_rerun_directives_fails_closed_and_isolates_clean_sibling() {
    let ws = TempWs::new("carnage_no_rerun_isolate");
    build_stellar_fixture(&ws.root);
    // Replace grad_market_data/build.rs with one that emits ZERO `rerun-if-*` directives.
    fs::write(
        ws.root.join("crates/grad_market_data/build.rs"),
        "use std::{env, fs, path::Path};\nfn main() {\n    let body = fs::read_to_string(\"../../spec/protocol.proto\").unwrap();\n    let out = env::var(\"OUT_DIR\").unwrap();\n    fs::write(Path::new(&out).join(\"proto.rs\"), body).unwrap();\n}\n",
    )
    .unwrap();

    let mut daemon = start_daemon(&ws.root);

    // 1. Workspace check MUST fail closed (`fallback-full`) because grad_market_data has untracked build.rs.
    let (ok, ws_rep) = run_check_json(&ws.root);
    assert!(
        ok && ws_rep.ok && ws_rep.mode == "fallback-full",
        "workspace with zero-directive build.rs must fail closed: {ws_rep:?}"
    );

    // 2. Clean sibling `grad_core` checked with `-p grad_core` MUST still stay on fast path!
    let core_lib = ws.root.join("crates/grad_core/src/lib.rs");
    let orig_core = fs::read_to_string(&core_lib).unwrap();
    fs::write(
        &core_lib,
        orig_core.replace("x * 2 + 1", "let _ = 9;\n    x * 2 + 1"),
    )
    .unwrap();
    let out_p = Command::new(carnage_bin())
        .args(["check", "--json", "-w"])
        .arg(&ws.root)
        .args(["-p", "grad_core"])
        .output()
        .expect("check -p grad_core");
    let rep_p: CheckReport = serde_json::from_slice(&out_p.stdout).unwrap();
    assert!(
        out_p.status.success()
            && rep_p.ok
            && (rep_p.mode == "daemon-body-only" || rep_p.mode == "daemon-driver-targeted"),
        "clean sibling `-p grad_core` must stay on fast path: {rep_p:?}"
    );

    let _ = Command::new(carnage_bin())
        .args(["stop", "-w"])
        .arg(&ws.root)
        .output();
    let _ = daemon.wait();
}

#[test]
fn mixed_lib_and_bin_same_crate_name_and_cargo_toml_edit_with_lockfile() {
    let ws = TempWs::new("carnage_mixed_lib_bin");
    fs::create_dir_all(ws.root.join("src")).unwrap();
    fs::write(
        ws.root.join("Cargo.toml"),
        "[package]\nname = \"mixed_app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("src/lib.rs"),
        "pub fn compute(x: i64) -> i64 {\n    x.wrapping_add(1)\n}\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("src/main.rs"),
        "fn main() {\n    let _ = mixed_app::compute(1);\n}\n",
    )
    .unwrap();

    // Generate Cargo.lock before starting daemon.
    let init = Command::new("cargo")
        .arg("check")
        .current_dir(&ws.root)
        .output()
        .expect("initial cargo check");
    assert!(init.status.success());
    assert!(ws.root.join("Cargo.lock").is_file());

    let mut daemon = start_daemon(&ws.root);

    // 1. Body-only valid edit in src/lib.rs must pass on fast path (not overwritten by main.rs!).
    fs::write(
        ws.root.join("src/lib.rs"),
        "pub fn compute(x: i64) -> i64 {\n    x.wrapping_add(2)\n}\n",
    )
    .unwrap();
    let (ok, rep) = run_check_json(&ws.root);
    assert!(
        ok && rep.ok
            && (rep.mode == "daemon-body-only" || rep.mode == "daemon-driver-targeted"),
        "valid lib.rs body edit in mixed lib+bin crate must pass fast path: {rep:?}"
    );

    // 2. Type error in src/lib.rs MUST be caught (proving lib.rs, not main.rs, was checked).
    fs::write(
        ws.root.join("src/lib.rs"),
        "pub fn compute(x: i64) -> i64 {\n    let _: i64 = \"bad\";\n    x\n}\n",
    )
    .unwrap();
    let (ok_bad, rep_bad) = run_check_json(&ws.root);
    assert!(
        !ok_bad && !rep_bad.ok,
        "type error in lib.rs of mixed lib+bin crate must be rejected: {rep_bad:?}"
    );

    // Restore valid lib.rs.
    fs::write(
        ws.root.join("src/lib.rs"),
        "pub fn compute(x: i64) -> i64 {\n    x.wrapping_add(2)\n}\n",
    )
    .unwrap();
    let (ok_fix, _) = run_check_json(&ws.root);
    assert!(ok_fix);

    // 3. Version bump in Cargo.toml with existing Cargo.lock must NOT fail with `--locked`!
    fs::write(
        ws.root.join("Cargo.toml"),
        "[package]\nname = \"mixed_app\"\nversion = \"0.2.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    let (ok_bump, rep_bump) = run_check_json(&ws.root);
    assert!(
        ok_bump && rep_bump.ok && rep_bump.mode == "fallback-full",
        "Cargo.toml version bump with existing Cargo.lock must succeed without --locked failure: {rep_bump:?}"
    );

    let _ = Command::new(carnage_bin())
        .args(["stop", "-w"])
        .arg(&ws.root)
        .output();
    let _ = daemon.wait();
}
