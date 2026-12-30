//! Regression tests for Issue #6: stale `--extern` metadata in `capture-target`
//! after fast-path signature checks (`daemon-symbol-direct`, `daemon-symbol-scoped`,
//! `carnage-driver`, and `full_cargo_test` fallback without recapture).
//!
//! Every assertion compares `carnage` against real `cargo check` as an independent oracle.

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

fn stop_daemon(root: &Path, mut child: Child) {
    let _ = Command::new(carnage_bin())
        .args(["stop", "-w"])
        .arg(root)
        .output();
    let _ = child.wait();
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

fn run_test_json(root: &Path) -> (bool, TestReport) {
    let out = Command::new(carnage_bin())
        .args(["test", "--json", "-w"])
        .arg(root)
        .output()
        .expect("carnage test");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let rep: TestReport = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid TestReport JSON: {e}\nstdout={stdout}\nstderr={stderr}"));
    (out.status.success(), rep)
}

fn cargo_check_oracle(root: &Path) -> (bool, String) {
    let out = Command::new("cargo")
        .args(["check", "--workspace"])
        .current_dir(root)
        .output()
        .expect("cargo check");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn write_and_bump(path: &Path, content: &str) {
    // Ensure distinct (mtime, len) across fast sequential writes.
    thread::sleep(Duration::from_millis(20));
    fs::write(path, content).unwrap();
}

#[test]
fn issue_6_unused_sig_edit_then_invalid_and_repaired_caller_parity_with_cargo() {
    let ws = TempWs::new("carnage_issue6_repro");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"provider\", \"client\", \"unrelated\"]\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("provider/src")).unwrap();
    fs::write(
        ws.root.join("provider/Cargo.toml"),
        "[package]\nname = \"provider\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let provider_lib = ws.root.join("provider/src/lib.rs");
    fs::write(&provider_lib, "pub fn value() -> u8 {\n    1\n}\n").unwrap();

    fs::create_dir_all(ws.root.join("client/src")).unwrap();
    fs::write(
        ws.root.join("client/Cargo.toml"),
        "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nprovider = { path = \"../provider\" }\n",
    )
    .unwrap();
    let client_main = ws.root.join("client/src/main.rs");
    fs::write(&client_main, "fn main() {}\n").unwrap();

    fs::create_dir_all(ws.root.join("unrelated/src")).unwrap();
    fs::write(
        ws.root.join("unrelated/Cargo.toml"),
        "[package]\nname = \"unrelated\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let unrelated_lib = ws.root.join("unrelated/src/lib.rs");
    fs::write(&unrelated_lib, "pub fn ping() -> i32 {\n    1\n}\n").unwrap();

    let daemon = start_daemon(&ws.root);

    // 1. Baseline passes and matches cargo check.
    let (oracle_ok, _) = cargo_check_oracle(&ws.root);
    let (ok, base) = run_check_json(&ws.root);
    assert!(oracle_ok && ok && base.ok && base.mode == "daemon-no-change", "base={base:?}");

    // 2. Unused signature edit in `provider`: retains `daemon-symbol-direct` fast path (skips `client`).
    write_and_bump(&provider_lib, "pub fn value() -> bool {\n    true\n}\n");
    let (oracle_ok, _) = cargo_check_oracle(&ws.root);
    let (ok, sig_rep) = run_check_json(&ws.root);
    assert_eq!(ok, oracle_ok, "parity failed after unused sig edit: {sig_rep:?}");
    assert!(ok && sig_rep.ok, "unused sig edit failed: {sig_rep:?}");
    assert_eq!(
        sig_rep.mode, "daemon-symbol-direct",
        "unused sig edit must retain daemon-symbol-direct fast path: {sig_rep:?}"
    );
    assert!(
        sig_rep.skipped_rdeps.iter().any(|c| c == "client"),
        "expected client skipped on unused sig edit: {sig_rep:?}"
    );

    // 2b. Unrelated crate body edit MUST still take fast body-only / driver path while `provider` is stale.
    write_and_bump(&unrelated_lib, "pub fn ping() -> i32 {\n    2\n}\n");
    let (ok, unr_rep) = run_check_json(&ws.root);
    assert!(ok && unr_rep.ok, "unrelated body edit failed: {unr_rep:?}");
    assert!(
        unr_rep.mode == "daemon-body-only" || unr_rep.mode == "daemon-driver-targeted",
        "unrelated crate must stay on fast path while provider is stale, got {unr_rep:?}"
    );

    // 3. Edit `client` with INVALID `u8` expectation: MUST fail closed with E0308 (no false green!).
    write_and_bump(&client_main, "fn main() {\n    let _: u8 = provider::value();\n}\n");
    let (oracle_ok, oracle_err) = cargo_check_oracle(&ws.root);
    assert!(!oracle_ok && oracle_err.contains("E0308"), "oracle={oracle_err}");
    let (ok, bad_rep) = run_check_json(&ws.root);
    assert_eq!(ok, oracle_ok, "FALSE GREEN on stale --extern! rep={bad_rep:?}");
    assert!(!bad_rep.ok, "bad_rep must be !ok: {bad_rep:?}");
    assert_eq!(bad_rep.mode, "fallback-full", "expected fallback-full: {bad_rep:?}");
    assert!(
        bad_rep.stderr.contains("E0308"),
        "expected E0308 in stderr, got: {}",
        bad_rep.stderr
    );

    // 3b. Unchanged repeat of invalid `client` MUST STILL fail with E0308 (never `daemon-no-change`).
    let (ok, repeat_rep) = run_check_json(&ws.root);
    assert_eq!(ok, oracle_ok, "FALSE GREEN on unchanged repeat! rep={repeat_rep:?}");
    assert!(!repeat_rep.ok && repeat_rep.mode != "daemon-no-change", "rep={repeat_rep:?}");
    assert!(
        repeat_rep.stderr.contains("E0308"),
        "expected E0308 on repeat, got: {}",
        repeat_rep.stderr
    );

    // 4. Repair `client` to `bool`: MUST pass (parity with `cargo check`).
    write_and_bump(&client_main, "fn main() {\n    let _: bool = provider::value();\n}\n");
    let (oracle_ok, oracle_err) = cargo_check_oracle(&ws.root);
    assert!(oracle_ok, "repaired oracle failed: {oracle_err}");
    let (ok, fixed_rep) = run_check_json(&ws.root);
    assert_eq!(ok, oracle_ok, "FALSE RED on repaired caller! rep={fixed_rep:?}");
    assert!(ok && fixed_rep.ok, "fixed_rep failed: {fixed_rep:?}");
    assert_eq!(fixed_rep.mode, "fallback-full", "expected fallback-full refresh: {fixed_rep:?}");

    // 5. After capture-target refresh, subsequent valid body edit in `client` returns to fast path.
    write_and_bump(&client_main, "fn main() {\n    let _: bool = !provider::value();\n}\n");
    let (ok, fast_rep) = run_check_json(&ws.root);
    assert!(ok && fast_rep.ok, "post-refresh body edit failed: {fast_rep:?}");
    assert!(
        fast_rep.mode == "daemon-body-only" || fast_rep.mode == "daemon-driver-targeted",
        "expected fast path restored after refresh, got {fast_rep:?}"
    );

    stop_daemon(&ws.root, daemon);
}

#[test]
fn transitive_abc_stale_extern_fails_closed_and_preserves_unrelated_fast_path() {
    let ws = TempWs::new("carnage_issue6_abc");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crate_a\", \"crate_b\", \"crate_c\", \"crate_d\"]\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("crate_a/src")).unwrap();
    fs::write(
        ws.root.join("crate_a/Cargo.toml"),
        "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let a_lib = ws.root.join("crate_a/src/lib.rs");
    fs::write(
        &a_lib,
        "pub fn token() -> u8 {\n    1\n}\npub fn stable() -> i32 {\n    10\n}\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("crate_b/src")).unwrap();
    fs::write(
        ws.root.join("crate_b/Cargo.toml"),
        "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncrate_a = { path = \"../crate_a\" }\n",
    )
    .unwrap();
    let b_lib = ws.root.join("crate_b/src/lib.rs");
    fs::write(
        &b_lib,
        "pub fn helper() -> i32 {\n    crate_a::stable()\n}\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("crate_c/src")).unwrap();
    fs::write(
        ws.root.join("crate_c/Cargo.toml"),
        "[package]\nname = \"crate_c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncrate_b = { path = \"../crate_b\" }\n",
    )
    .unwrap();
    let c_main = ws.root.join("crate_c/src/main.rs");
    fs::write(&c_main, "fn main() {\n    let _ = crate_b::helper();\n}\n").unwrap();

    fs::create_dir_all(ws.root.join("crate_d/src")).unwrap();
    fs::write(
        ws.root.join("crate_d/Cargo.toml"),
        "[package]\nname = \"crate_d\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let d_lib = ws.root.join("crate_d/src/lib.rs");
    fs::write(&d_lib, "pub fn indep() -> i32 {\n    1\n}\n").unwrap();

    let daemon = start_daemon(&ws.root);

    // Unused sig edit in A -> daemon-symbol-direct (only A checked; B, C, D skipped).
    write_and_bump(
        &a_lib,
        "pub fn token() -> bool {\n    true\n}\npub fn stable() -> i32 {\n    10\n}\n",
    );
    let (ok, rep_a) = run_check_json(&ws.root);
    assert!(ok && rep_a.ok && rep_a.mode == "daemon-symbol-direct", "rep_a={rep_a:?}");

    // Unrelated crate D still takes fast path.
    write_and_bump(&d_lib, "pub fn indep() -> i32 {\n    2\n}\n");
    let (ok, rep_d) = run_check_json(&ws.root);
    assert!(
        ok && rep_d.ok && (rep_d.mode == "daemon-body-only" || rep_d.mode == "daemon-driver-targeted"),
        "rep_d={rep_d:?}"
    );

    // Transitive consumer C (C -> B -> A, NO direct dep on A) edits body -> MUST fail closed
    // to fallback-full because transitive dep `crate_a` is stale in capture-target!
    write_and_bump(
        &c_main,
        "fn main() {\n    let _ = crate_b::helper() + 1;\n}\n",
    );
    let (ok, rep_c) = run_check_json(&ws.root);
    assert!(ok && rep_c.ok && rep_c.mode == "fallback-full", "rep_c={rep_c:?}");
    assert!(
        rep_c
            .fallback_reason
            .as_deref()
            .is_some_and(|r| r.contains("crate_a")),
        "expected stale dep fallback mentioning crate_a, got {rep_c:?}"
    );

    // Second body edit to C is back on fast path now that capture-target is refreshed.
    write_and_bump(
        &c_main,
        "fn main() {\n    let _ = crate_b::helper() + 2;\n}\n",
    );
    let (ok, rep_c_fast) = run_check_json(&ws.root);
    assert!(
        ok && rep_c_fast.ok
            && (rep_c_fast.mode == "daemon-body-only" || rep_c_fast.mode == "daemon-driver-targeted"),
        "rep={rep_c_fast:?}"
    );

    // Sibling check: unused sig edit in A (`daemon-symbol-direct`), followed by an unused sig edit
    // in B referencing A with stale type (`bool` instead of new `u16`): B MUST NOT replay via
    // `daemon-symbol-direct` against stale capture-target A -> MUST fail closed with E0308!
    write_and_bump(
        &a_lib,
        "pub fn token() -> u16 {\n    7\n}\npub fn stable() -> i32 {\n    10\n}\n",
    );
    let (ok, rep_a2) = run_check_json(&ws.root);
    assert!(ok && rep_a2.ok && rep_a2.mode == "daemon-symbol-direct", "rep_a2={rep_a2:?}");

    write_and_bump(
        &b_lib,
        "pub fn helper() -> i32 {\n    crate_a::stable()\n}\npub fn bad_sig() -> bool {\n    crate_a::token()\n}\n",
    );
    let (oracle_ok, _) = cargo_check_oracle(&ws.root);
    assert!(!oracle_ok);
    let (ok, rep_b_bad) = run_check_json(&ws.root);
    assert_eq!(ok, oracle_ok, "FALSE GREEN on B daemon-symbol-direct vs stale A! rep={rep_b_bad:?}");
    assert_eq!(rep_b_bad.mode, "fallback-full", "rep_b_bad={rep_b_bad:?}");
    assert!(rep_b_bad.stderr.contains("E0308"), "stderr={}", rep_b_bad.stderr);

    write_and_bump(
        &b_lib,
        "pub fn helper() -> i32 {\n    crate_a::stable()\n}\npub fn bad_sig() -> u16 {\n    crate_a::token()\n}\n",
    );
    let (ok, rep_b_ok) = run_check_json(&ws.root);
    assert!(ok && rep_b_ok.ok && rep_b_ok.mode == "fallback-full", "rep_b_ok={rep_b_ok:?}");

    stop_daemon(&ws.root, daemon);
}

#[test]
fn daemon_symbol_scoped_marks_extern_stale_for_downstream_body_edit() {
    let ws = TempWs::new("carnage_issue6_scoped");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"base\", \"mid\", \"leaf\", \"unrelated\"]\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("base/src")).unwrap();
    fs::write(
        ws.root.join("base/Cargo.toml"),
        "[package]\nname = \"base\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let base_lib = ws.root.join("base/src/lib.rs");
    fs::write(&base_lib, "pub fn shared() -> u8 {\n    1\n}\n").unwrap();

    fs::create_dir_all(ws.root.join("mid/src")).unwrap();
    fs::write(
        ws.root.join("mid/Cargo.toml"),
        "[package]\nname = \"mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nbase = { path = \"../base\" }\n",
    )
    .unwrap();
    let mid_lib = ws.root.join("mid/src/lib.rs");
    fs::write(&mid_lib, "pub fn use_shared() -> u8 {\n    base::shared()\n}\n").unwrap();

    fs::create_dir_all(ws.root.join("leaf/src")).unwrap();
    fs::write(
        ws.root.join("leaf/Cargo.toml"),
        "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmid = { path = \"../mid\" }\n",
    )
    .unwrap();
    let leaf_main = ws.root.join("leaf/src/main.rs");
    fs::write(&leaf_main, "fn main() {}\n").unwrap();

    fs::create_dir_all(ws.root.join("unrelated/src")).unwrap();
    fs::write(
        ws.root.join("unrelated/Cargo.toml"),
        "[package]\nname = \"unrelated\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(ws.root.join("unrelated/src/lib.rs"), "pub fn u() -> i32 { 1 }\n").unwrap();

    let daemon = start_daemon(&ws.root);

    // Edit `base` + `mid` signatures simultaneously (`leaf` & `unrelated` don't reference them)
    // -> hits `daemon-symbol-scoped` (runs `cargo check -p base -p mid` into `capture-target/`
    // with WAL + scoped capture recording).
    write_and_bump(&base_lib, "pub fn shared() -> bool {\n    true\n}\n");
    write_and_bump(&mid_lib, "pub fn use_shared() -> bool {\n    base::shared()\n}\n");
    let (ok, scoped_rep) = run_check_json(&ws.root);
    assert!(ok && scoped_rep.ok, "scoped_rep={scoped_rep:?}");
    assert_eq!(
        scoped_rep.mode, "daemon-symbol-scoped",
        "expected daemon-symbol-scoped: {scoped_rep:?}"
    );

    // Now edit `leaf` body expecting stale `u8` -> MUST catch E0308 (no false green!).
    write_and_bump(
        &leaf_main,
        "fn main() {\n    let _: u8 = mid::use_shared();\n}\n",
    );
    let (oracle_ok, _) = cargo_check_oracle(&ws.root);
    assert!(!oracle_ok);
    let (ok, bad_leaf) = run_check_json(&ws.root);
    assert_eq!(ok, oracle_ok, "FALSE GREEN after daemon-symbol-scoped! rep={bad_leaf:?}");
    assert!(!bad_leaf.ok, "rep={bad_leaf:?}");
    assert!(bad_leaf.stderr.contains("E0308"), "stderr={}", bad_leaf.stderr);

    // Repair `leaf` -> passes cleanly (parity with `cargo check`)!
    write_and_bump(
        &leaf_main,
        "fn main() {\n    let _: bool = mid::use_shared();\n}\n",
    );
    let (ok, fixed_leaf) = run_check_json(&ws.root);
    assert!(ok && fixed_leaf.ok, "rep={fixed_leaf:?}");

    stop_daemon(&ws.root, daemon);
}

#[test]
fn full_cargo_test_fallback_marks_extern_stale_for_check_and_test_paths() {
    let ws = TempWs::new("carnage_issue6_test_sibling");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"provider\", \"client\"]\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("provider/src")).unwrap();
    fs::write(
        ws.root.join("provider/Cargo.toml"),
        "[package]\nname = \"provider\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let provider_lib = ws.root.join("provider/src/lib.rs");
    fs::write(&provider_lib, "pub fn value() -> u8 {\n    1\n}\n").unwrap();

    fs::create_dir_all(ws.root.join("client/src")).unwrap();
    fs::write(
        ws.root.join("client/Cargo.toml"),
        "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nprovider = { path = \"../provider\" }\n",
    )
    .unwrap();
    let client_lib = ws.root.join("client/src/lib.rs");
    fs::write(
        &client_lib,
        "pub fn run() -> i32 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn smoke() {\n        assert_eq!(super::run(), 1);\n    }\n}\n",
    )
    .unwrap();

    let daemon = start_daemon(&ws.root);

    // 1. Baseline `carnage test` passes and verifies test baseline.
    let (ok, base_t) = run_test_json(&ws.root);
    assert!(ok && base_t.ok, "base_t={base_t:?}");

    // 2. Signature edit in `provider` absorbed by `carnage test` (`fallback-full-test` runs `cargo test` in `target/`, leaving `capture-target/` stale).
    write_and_bump(&provider_lib, "pub fn value() -> bool {\n    true\n}\n");
    let (ok, sig_t) = run_test_json(&ws.root);
    assert!(ok && sig_t.ok && sig_t.mode == "fallback-full-test", "sig_t={sig_t:?}");

    // 3. Edit `client` body expecting stale `u8`: BOTH `carnage check` and `carnage test` MUST fail with E0308!
    write_and_bump(
        &client_lib,
        "pub fn run() -> i32 {\n    let _: u8 = provider::value();\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn smoke() {\n        assert_eq!(super::run(), 1);\n    }\n}\n",
    );
    let (oracle_ok, _) = cargo_check_oracle(&ws.root);
    assert!(!oracle_ok);

    let (ok_c, bad_c) = run_check_json(&ws.root);
    assert_eq!(ok_c, oracle_ok, "FALSE GREEN in check after cargo test fallback! rep={bad_c:?}");
    assert_eq!(bad_c.mode, "fallback-full", "bad_c={bad_c:?}");
    assert!(bad_c.stderr.contains("E0308"), "stderr={}", bad_c.stderr);

    let (ok_t, bad_t) = run_test_json(&ws.root);
    assert_eq!(ok_t, oracle_ok, "FALSE GREEN in test after cargo test fallback! rep={bad_t:?}");
    assert!(bad_t.stderr.contains("E0308"), "stderr={}", bad_t.stderr);

    // 4. Repair `client` to `bool`: BOTH `carnage test` and `carnage check` pass!
    write_and_bump(
        &client_lib,
        "pub fn run() -> i32 {\n    let _: bool = provider::value();\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn smoke() {\n        assert_eq!(super::run(), 1);\n    }\n}\n",
    );
    let (ok_t, fixed_t) = run_test_json(&ws.root);
    assert!(ok_t && fixed_t.ok, "fixed_t={fixed_t:?}");
    let (ok_c, fixed_c) = run_check_json(&ws.root);
    assert!(ok_c && fixed_c.ok, "fixed_c={fixed_c:?}");

    stop_daemon(&ws.root, daemon);
}

#[test]
fn carnage_driver_path_fails_closed_on_stale_extern_and_preserves_unrelated_driver_fast_path() {
    let Some(driver_bin) = carnage::driver_client::locate_driver_binary() else {
        return;
    };
    let drv_ver = Command::new(&driver_bin)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    let nightly_ver = Command::new("rustc")
        .args(["+nightly", "--version"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    if drv_ver.is_none() || drv_ver != nightly_ver {
        return;
    }

    let ws = TempWs::new("carnage_issue6_driver");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"provider\", \"client\", \"unrelated\"]\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("provider/src")).unwrap();
    fs::write(
        ws.root.join("provider/Cargo.toml"),
        "[package]\nname = \"provider\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let provider_lib = ws.root.join("provider/src/lib.rs");
    fs::write(&provider_lib, "pub fn value() -> u8 {\n    1\n}\n").unwrap();

    fs::create_dir_all(ws.root.join("client/src")).unwrap();
    fs::write(
        ws.root.join("client/Cargo.toml"),
        "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nprovider = { path = \"../provider\" }\n",
    )
    .unwrap();
    let client_main = ws.root.join("client/src/main.rs");
    fs::write(&client_main, "fn main() {}\n").unwrap();

    fs::create_dir_all(ws.root.join("unrelated/src")).unwrap();
    fs::write(
        ws.root.join("unrelated/Cargo.toml"),
        "[package]\nname = \"unrelated\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let unrelated_lib = ws.root.join("unrelated/src/lib.rs");
    fs::write(&unrelated_lib, "pub fn ping() -> i32 {\n    1\n}\n").unwrap();

    let mut daemon = Command::new(carnage_bin())
        .args(["daemon", "-w"])
        .arg(&ws.root)
        .env("RUSTUP_TOOLCHAIN", "nightly")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn nightly carnage daemon");
    let mut ready = false;
    for _ in 0..200 {
        let st = Command::new(carnage_bin())
            .args(["status", "-w"])
            .arg(&ws.root)
            .env("RUSTUP_TOOLCHAIN", "nightly")
            .output()
            .expect("status");
        let stdout = String::from_utf8_lossy(&st.stdout);
        if stdout.contains("carnage daemon pid=") {
            assert!(
                stdout.contains("driver: ready"),
                "expected driver: ready under nightly, got: {stdout}"
            );
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(ready, "nightly carnage daemon did not become ready");

    let run_nightly_check = || -> (bool, CheckReport) {
        let out = Command::new(carnage_bin())
            .args(["check", "--json", "-w"])
            .arg(&ws.root)
            .env("RUSTUP_TOOLCHAIN", "nightly")
            .output()
            .expect("nightly carnage check");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let rep: CheckReport = serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!("invalid CheckReport JSON: {e}\nstdout={stdout}\nstderr={stderr}")
        });
        (out.status.success(), rep)
    };

    // 1. Unused sig edit in `provider` -> `daemon-symbol-direct`.
    write_and_bump(&provider_lib, "pub fn value() -> bool {\n    true\n}\n");
    let (ok, sig_rep) = run_nightly_check();
    assert!(ok && sig_rep.ok && sig_rep.mode == "daemon-symbol-direct", "sig_rep={sig_rep:?}");

    // 2. Body edit in `provider` itself takes fast path (`daemon-driver-targeted`, or
    //    `daemon-body-only` if installed carnage-driver is pre-dep-info) and MUST keep `provider` stale!
    write_and_bump(&provider_lib, "pub fn value() -> bool {\n    false\n}\n");
    let (ok, prov_body) = run_nightly_check();
    assert!(
        ok && prov_body.ok
            && (prov_body.mode == "daemon-driver-targeted" || prov_body.mode == "daemon-body-only"),
        "prov_body={prov_body:?}"
    );
    let expected_fast_mode = prov_body.mode.clone();

    // 3. Body edit in `unrelated` takes the same fast path while `provider` is stale!
    write_and_bump(&unrelated_lib, "pub fn ping() -> i32 {\n    2\n}\n");
    let (ok, unr_body) = run_nightly_check();
    assert!(ok && unr_body.ok && unr_body.mode == expected_fast_mode, "unr_body={unr_body:?}");

    // 4. Invalid body edit in `client` MUST NOT hit `daemon-driver-targeted` false green!
    write_and_bump(&client_main, "fn main() {\n    let _: u8 = provider::value();\n}\n");
    let (ok, bad_client) = run_nightly_check();
    assert!(!ok && !bad_client.ok, "FALSE GREEN via carnage-driver! rep={bad_client:?}");
    assert_eq!(bad_client.mode, "fallback-full", "bad_client={bad_client:?}");
    assert!(bad_client.stderr.contains("E0308"), "stderr={}", bad_client.stderr);

    // 5. Repair `client` -> refreshes capture-target via `fallback-full`.
    write_and_bump(&client_main, "fn main() {\n    let _: bool = provider::value();\n}\n");
    let (ok, ok_client) = run_nightly_check();
    assert!(ok && ok_client.ok && ok_client.mode == "fallback-full", "ok_client={ok_client:?}");

    // 6. Subsequent body edit in `client` returns to fast path!
    write_and_bump(&client_main, "fn main() {\n    let _: bool = !provider::value();\n}\n");
    let (ok, fast_client) = run_nightly_check();
    assert!(
        ok && fast_client.ok && fast_client.mode == expected_fast_mode,
        "expected {expected_fast_mode} restored after refresh, got {fast_client:?}"
    );

    let _ = Command::new(carnage_bin())
        .args(["stop", "-w"])
        .arg(&ws.root)
        .env("RUSTUP_TOOLCHAIN", "nightly")
        .output();
    let _ = daemon.wait();
}

fn run_check_no_daemon_json(root: &Path) -> (bool, CheckReport) {
    let out = Command::new(carnage_bin())
        .args(["check", "--json", "-w"])
        .arg(root)
        .env("CARNAGE_NO_DAEMON", "1")
        .output()
        .expect("CARNAGE_NO_DAEMON=1 carnage check");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let rep: CheckReport = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid CheckReport JSON: {e}\nstdout={stdout}\nstderr={stderr}")
    });
    (out.status.success(), rep)
}

#[test]
fn persisted_extern_stale_survives_file_delete_no_daemon_and_daemon_restart() {
    let ws = TempWs::new("carnage_issue6_persist_s0");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"provider\", \"client\", \"unrelated\"]\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("provider/src")).unwrap();
    fs::write(
        ws.root.join("provider/Cargo.toml"),
        "[package]\nname = \"provider\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let provider_lib = ws.root.join("provider/src/lib.rs");
    let provider_sub = ws.root.join("provider/src/sub.rs");
    fs::write(
        &provider_lib,
        "mod sub;\npub fn value() -> u8 {\n    sub::v()\n}\n",
    )
    .unwrap();
    fs::write(&provider_sub, "pub fn v() -> u8 {\n    1\n}\n").unwrap();

    fs::create_dir_all(ws.root.join("client/src")).unwrap();
    fs::write(
        ws.root.join("client/Cargo.toml"),
        "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nprovider = { path = \"../provider\" }\n",
    )
    .unwrap();
    let client_main = ws.root.join("client/src/main.rs");
    fs::write(&client_main, "fn main() {}\n").unwrap();

    fs::create_dir_all(ws.root.join("unrelated/src")).unwrap();
    fs::write(
        ws.root.join("unrelated/Cargo.toml"),
        "[package]\nname = \"unrelated\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let unrelated_lib = ws.root.join("unrelated/src/lib.rs");
    fs::write(&unrelated_lib, "pub fn ping() -> i32 {\n    1\n}\n").unwrap();

    let daemon = start_daemon(&ws.root);

    // 1. Edit `provider` signature (`u8 -> bool`) AND delete `provider/src/sub.rs` so `carnage test`
    //    triggers `refresh_full()` -> `state.save()` WITHOUT refreshing `capture-target`.
    fs::remove_file(&provider_sub).unwrap();
    write_and_bump(&provider_lib, "pub fn value() -> bool {\n    true\n}\n");
    let (ok, test_rep) = run_test_json(&ws.root);
    assert!(
        ok && test_rep.ok && test_rep.mode == "fallback-full-test",
        "test_rep={test_rep:?}"
    );

    // Persisted `state.json` MUST preserve `captured_interface_hashes` from the last real
    // capture build so `provider` is declaratively detected as stale for `client`.
    let cached = carnage::workspace::WorkspaceState::load_cached(&ws.root)
        .expect("state.json must exist after refresh_full");
    assert!(
        cached.is_crate_capture_stale("provider"),
        "state.json must detect stale capture interface hash for provider: {:?}",
        cached.captured_interface_hashes
    );
    assert_eq!(
        cached.stale_extern_dep_for_crate("client").as_deref(),
        Some("provider")
    );

    // 2. Stop daemon so BOTH standalone `CARNAGE_NO_DAEMON=1` and fresh daemon restart are tested.
    stop_daemon(&ws.root, daemon);

    // 2a. Unrelated crate body edit under `CARNAGE_NO_DAEMON=1` STILL takes fast `body-only`
    //     and MUST preserve `captured_interface_hashes` when saving `state.json`.
    write_and_bump(&unrelated_lib, "pub fn ping() -> i32 {\n    2\n}\n");
    let (ok, unr_standalone) = run_check_no_daemon_json(&ws.root);
    assert!(
        ok && unr_standalone.ok && unr_standalone.mode == "body-only",
        "unrelated standalone body edit should stay fast: {unr_standalone:?}"
    );
    let cached_after_unr = carnage::workspace::WorkspaceState::load_cached(&ws.root).unwrap();
    assert!(
        cached_after_unr.is_crate_capture_stale("provider"),
        "unrelated state.save() must preserve captured_interface_hashes: {:?}",
        cached_after_unr.captured_interface_hashes
    );

    // 2b. Edit `client` with INVALID `u8`: standalone `CARNAGE_NO_DAEMON=1 carnage check` MUST
    //     fail closed to `fallback-full` with E0308 (NO FALSE GREEN!).
    write_and_bump(&client_main, "fn main() {\n    let _: u8 = provider::value();\n}\n");
    let (oracle_ok, _) = cargo_check_oracle(&ws.root);
    assert!(!oracle_ok);
    let (ok, bad_standalone) = run_check_no_daemon_json(&ws.root);
    assert_eq!(
        ok, oracle_ok,
        "FALSE GREEN under CARNAGE_NO_DAEMON=1 after refresh_full! rep={bad_standalone:?}"
    );
    assert_eq!(bad_standalone.mode, "fallback-full", "rep={bad_standalone:?}");
    assert!(
        bad_standalone.stderr.contains("E0308"),
        "stderr={}",
        bad_standalone.stderr
    );

    // 2c. Repeat standalone check with unchanged broken `client` -> MUST STILL fail with E0308.
    let (ok, bad_repeat) = run_check_no_daemon_json(&ws.root);
    assert!(!ok && !bad_repeat.ok && bad_repeat.stderr.contains("E0308"), "rep={bad_repeat:?}");

    // 2d. Repair `client` -> standalone `CARNAGE_NO_DAEMON=1` refreshes `capture-target` and
    //     updates `captured_interface_hashes` in `state.json`, restoring fast `body-only` on the next edit!
    write_and_bump(&client_main, "fn main() {\n    let _: bool = provider::value();\n}\n");
    let (ok, fixed_standalone) = run_check_no_daemon_json(&ws.root);
    assert!(
        ok && fixed_standalone.ok && fixed_standalone.mode == "fallback-full",
        "rep={fixed_standalone:?}"
    );
    let cached_clean = carnage::workspace::WorkspaceState::load_cached(&ws.root).unwrap();
    assert!(
        !cached_clean.has_any_stale_captured_crate(),
        "captured_interface_hashes must match current interfaces after capture refresh: {:?}",
        cached_clean.captured_interface_hashes
    );

    write_and_bump(&client_main, "fn main() {\n    let _: bool = !provider::value();\n}\n");
    let (ok, fast_standalone) = run_check_no_daemon_json(&ws.root);
    assert!(
        ok && fast_standalone.ok && fast_standalone.mode == "body-only",
        "expected standalone body-only restored after refresh, got {fast_standalone:?}"
    );

    // 3. Daemon restart path after `provider` edit + file delete + `carnage test`:
    //    restart daemon -> verify `capture-target` is refreshed and invalid `u8` fails with E0308.
    let daemon2 = start_daemon(&ws.root);
    fs::write(&provider_sub, "pub fn v() -> u16 {\n    7\n}\n").unwrap();
    write_and_bump(
        &provider_lib,
        "mod sub;\npub fn value() -> u16 {\n    sub::v()\n}\n",
    );
    write_and_bump(&client_main, "fn main() {}\n");
    let (ok, test_rep2) = run_test_json(&ws.root);
    assert!(ok && test_rep2.ok, "test_rep2={test_rep2:?}");
    stop_daemon(&ws.root, daemon2);

    let daemon3 = start_daemon(&ws.root);
    write_and_bump(&client_main, "fn main() {\n    let _: bool = provider::value();\n}\n");
    let (ok, bad_restarted) = run_check_json(&ws.root);
    assert!(!ok && !bad_restarted.ok, "FALSE GREEN after daemon restart! rep={bad_restarted:?}");
    assert!(
        bad_restarted.stderr.contains("E0308"),
        "expected E0308 after daemon restart, got {}",
        bad_restarted.stderr
    );
    stop_daemon(&ws.root, daemon3);
}

#[test]
fn handle_test_stale_extern_fallback_refreshes_capture_target_immediately() {
    let ws = TempWs::new("carnage_issue6_test_recapture_s1");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"provider\", \"client\"]\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("provider/src")).unwrap();
    fs::write(
        ws.root.join("provider/Cargo.toml"),
        "[package]\nname = \"provider\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let provider_lib = ws.root.join("provider/src/lib.rs");
    fs::write(&provider_lib, "pub fn value() -> u8 {\n    1\n}\n").unwrap();

    fs::create_dir_all(ws.root.join("client/src")).unwrap();
    fs::write(
        ws.root.join("client/Cargo.toml"),
        "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nprovider = { path = \"../provider\" }\n",
    )
    .unwrap();
    let client_lib = ws.root.join("client/src/lib.rs");
    fs::write(
        &client_lib,
        "pub fn run() -> i32 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn smoke() {\n        assert_eq!(super::run(), 1);\n    }\n}\n",
    )
    .unwrap();

    let daemon = start_daemon(&ws.root);

    // 1. Verify test baseline.
    let (ok, base_t) = run_test_json(&ws.root);
    assert!(ok && base_t.ok, "base_t={base_t:?}");

    // 2. Unused sig edit in `provider` (`u8 -> bool`) via `carnage check` -> `daemon-symbol-direct`
    //    leaves `provider` stale in `capture-target`.
    write_and_bump(&provider_lib, "pub fn value() -> bool {\n    true\n}\n");
    let (ok, sig_c) = run_check_json(&ws.root);
    assert!(ok && sig_c.ok && sig_c.mode == "daemon-symbol-direct", "sig_c={sig_c:?}");

    // 3. Edit `client` body (`let _: bool = provider::value();`) and run `carnage test`.
    //    Stale-extern fallback MUST recapture `capture-target` immediately!
    write_and_bump(
        &client_lib,
        "pub fn run() -> i32 {\n    let _: bool = provider::value();\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn smoke() {\n        assert_eq!(super::run(), 1);\n    }\n}\n",
    );
    let (ok, test_refresh) = run_test_json(&ws.root);
    assert!(ok && test_refresh.ok && test_refresh.mode == "fallback-full-test", "rep={test_refresh:?}");

    // 4. Subsequent `client` body edit via `carnage check` MUST hit fast path (NOT `fallback-full`),
    //    proving `handle_test` refreshed `capture-target` and updated `captured_interface_hashes`!
    write_and_bump(
        &client_lib,
        "pub fn run() -> i32 {\n    let _: bool = !provider::value();\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn smoke() {\n        assert_eq!(super::run(), 1);\n    }\n}\n",
    );
    let (ok, fast_c) = run_check_json(&ws.root);
    assert!(
        ok && fast_c.ok
            && (fast_c.mode == "daemon-body-only" || fast_c.mode == "daemon-driver-targeted"),
        "expected fast path immediately after handle_test recapture, got {fast_c:?}"
    );

    // 5. Invalid `u8` body edit in `client` MUST be caught on the fast path against fresh `bool`!
    write_and_bump(
        &client_lib,
        "pub fn run() -> i32 {\n    let _: u8 = provider::value();\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn smoke() {\n        assert_eq!(super::run(), 1);\n    }\n}\n",
    );
    let (ok, fast_err) = run_check_json(&ws.root);
    assert!(!ok && !fast_err.ok && fast_err.stderr.contains("E0308"), "rep={fast_err:?}");
    assert!(
        fast_err.mode == "daemon-body-only-error" || fast_err.mode == "daemon-driver-error",
        "expected fast error against fresh capture-target, got {fast_err:?}"
    );

    // 6. S1 specific: even when `handle_test` enters `full_cargo_test(..., was_fallback=true)`
    //    (e.g. a signature edit in `client` while `provider` is ALREADY stale!), it MUST still
    //    recapture `capture-target` immediately!
    write_and_bump(&provider_lib, "pub fn value() -> u16 {\n    7\n}\n");
    write_and_bump(
        &client_lib,
        "pub fn run() -> i32 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn smoke() {\n        assert_eq!(super::run(), 1);\n    }\n}\n",
    );
    let (ok, reset_c) = run_check_json(&ws.root);
    assert!(ok && reset_c.ok, "reset_c={reset_c:?}");

    // Make `provider` stale (`u16 -> u32`) via `daemon-symbol-direct`.
    write_and_bump(&provider_lib, "pub fn value() -> u32 {\n    9\n}\n");
    let (ok, sig_c2) = run_check_json(&ws.root);
    assert!(ok && sig_c2.ok && sig_c2.mode == "daemon-symbol-direct", "sig_c2={sig_c2:?}");

    // Now edit `client`'s SIGNATURE (`was_fallback = true` in `handle_test`!) and run `carnage test`.
    write_and_bump(
        &client_lib,
        "pub fn run() -> u32 {\n    provider::value()\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn smoke() {\n        assert_eq!(super::run(), 9);\n    }\n}\n",
    );
    let (ok, test_wf_refresh) = run_test_json(&ws.root);
    assert!(
        ok && test_wf_refresh.ok && test_wf_refresh.mode == "fallback-full-test",
        "test_wf_refresh={test_wf_refresh:?}"
    );

    // Immediately edit `client` body -> MUST take fast path (NOT `fallback-full`), proving
    // `was_fallback = true` in `handle_test` recaptured `capture-target`!
    write_and_bump(
        &client_lib,
        "pub fn run() -> u32 {\n    provider::value() + 0\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn smoke() {\n        assert_eq!(super::run(), 9);\n    }\n}\n",
    );
    let (ok, fast_after_wf) = run_check_json(&ws.root);
    assert!(
        ok && fast_after_wf.ok
            && (fast_after_wf.mode == "daemon-body-only"
                || fast_after_wf.mode == "daemon-driver-targeted"),
        "expected fast path immediately after was_fallback handle_test recapture, got {fast_after_wf:?}"
    );

    stop_daemon(&ws.root, daemon);
}

#[test]
fn revert_provider_sig_edit_auto_heals_capture_coherence_without_recapture() {
    let ws = TempWs::new("carnage_issue6_revert_auto_heal");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"provider\", \"client\"]\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("provider/src")).unwrap();
    fs::write(
        ws.root.join("provider/Cargo.toml"),
        "[package]\nname = \"provider\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let provider_lib = ws.root.join("provider/src/lib.rs");
    let orig_provider = "pub fn value() -> u8 {\n    1\n}\n";
    fs::write(&provider_lib, orig_provider).unwrap();

    fs::create_dir_all(ws.root.join("client/src")).unwrap();
    fs::write(
        ws.root.join("client/Cargo.toml"),
        "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nprovider = { path = \"../provider\" }\n",
    )
    .unwrap();
    let client_main = ws.root.join("client/src/main.rs");
    fs::write(&client_main, "fn main() {}\n").unwrap();

    let daemon = start_daemon(&ws.root);

    // 1. Baseline passes.
    let (ok, base) = run_check_json(&ws.root);
    assert!(ok && base.ok && base.mode == "daemon-no-change", "base={base:?}");

    // 2. Unused sig edit in `provider` (`u8 -> bool`) -> `daemon-symbol-direct` (capture-target still has `u8`).
    write_and_bump(&provider_lib, "pub fn value() -> bool {\n    true\n}\n");
    let (ok, sig_rep) = run_check_json(&ws.root);
    assert!(
        ok && sig_rep.ok && sig_rep.mode == "daemon-symbol-direct",
        "sig_rep={sig_rep:?}"
    );

    // 3. Revert `provider` back to `u8` -> `daemon-symbol-direct` auto-heals interface hash match!
    write_and_bump(&provider_lib, orig_provider);
    let (ok, rev_rep) = run_check_json(&ws.root);
    assert!(
        ok && rev_rep.ok && rev_rep.mode == "daemon-symbol-direct",
        "revert should stay on daemon-symbol-direct: {rev_rep:?}"
    );

    // 4. Edit `client` body using `u8`: MUST stay on fast path WITHOUT pointless fallback recapture!
    write_and_bump(
        &client_main,
        "fn main() {\n    let _: u8 = provider::value();\n}\n",
    );
    let (oracle_ok, _) = cargo_check_oracle(&ws.root);
    assert!(oracle_ok);
    let (ok, client_fast) = run_check_json(&ws.root);
    assert!(ok && client_fast.ok, "client_fast={client_fast:?}");
    assert!(
        client_fast.mode == "daemon-body-only" || client_fast.mode == "daemon-driver-targeted",
        "expected fast path after revert auto-heal (no pointless fallback-full), got {client_fast:?}"
    );

    // 5. Invalid `bool` expectation in `client` MUST be caught on the fast path with E0308.
    write_and_bump(
        &client_main,
        "fn main() {\n    let _: bool = provider::value();\n}\n",
    );
    let (oracle_ok, _) = cargo_check_oracle(&ws.root);
    assert!(!oracle_ok);
    let (ok, client_err) = run_check_json(&ws.root);
    assert!(!ok && !client_err.ok && client_err.stderr.contains("E0308"), "rep={client_err:?}");
    assert!(
        client_err.mode == "daemon-body-only-error" || client_err.mode == "daemon-driver-error",
        "expected fast error after revert auto-heal, got {client_err:?}"
    );

    stop_daemon(&ws.root, daemon);
}

#[test]
fn write_ahead_invalidation_prevents_false_green_after_failed_daemon_capture_and_revert() {
    let ws = TempWs::new("carnage_issue6_wal_daemon");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"provider\", \"mid\", \"client\"]\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("provider/src")).unwrap();
    fs::write(
        ws.root.join("provider/Cargo.toml"),
        "[package]\nname = \"provider\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let provider_lib = ws.root.join("provider/src/lib.rs");
    let orig_provider = "pub fn value() -> u8 {\n    1\n}\n";
    fs::write(&provider_lib, orig_provider).unwrap();

    fs::create_dir_all(ws.root.join("mid/src")).unwrap();
    fs::write(
        ws.root.join("mid/Cargo.toml"),
        "[package]\nname = \"mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nprovider = { path = \"../provider\" }\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("mid/src/lib.rs"),
        "pub fn use_u8() -> u8 {\n    provider::value()\n}\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("client/src")).unwrap();
    fs::write(
        ws.root.join("client/Cargo.toml"),
        "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nprovider = { path = \"../provider\" }\n",
    )
    .unwrap();
    let client_main = ws.root.join("client/src/main.rs");
    fs::write(
        &client_main,
        "fn main() {\n    let _ = provider::value();\n}\n",
    )
    .unwrap();

    let daemon = start_daemon(&ws.root);

    // 1. Baseline passes.
    let (ok, base) = run_check_json(&ws.root);
    assert!(ok && base.ok && base.mode == "daemon-no-change", "base={base:?}");

    // 2. Edit `provider` to `bool` (breaks `mid`; `client` also references `provider::value`,
    //    so all 3 crates are impacted -> enters `fallback-full`). `capture-target` compiles
    //    `provider` (`bool`) and then fails on `mid`.
    write_and_bump(&provider_lib, "pub fn value() -> bool {\n    true\n}\n");
    let (ok, mid_fail) = run_check_json(&ws.root);
    assert!(
        !ok && !mid_fail.ok && mid_fail.mode == "fallback-full",
        "mid_fail={mid_fail:?}"
    );
    assert!(mid_fail.stderr.contains("E0308"), "stderr={}", mid_fail.stderr);

    // 3. Revert `provider` back to `u8`, edit `client` body to expect `bool` (which matches
    //    the partial `capture-target` artifact written in step 2, NOT the reverted source!).
    //    Write-ahead invalidation MUST fail closed with E0308 (NO FALSE GREEN!).
    write_and_bump(&provider_lib, orig_provider);
    write_and_bump(
        &client_main,
        "fn main() {\n    let _: bool = provider::value();\n}\n",
    );
    let (oracle_ok, oracle_err) = cargo_check_oracle(&ws.root);
    assert!(!oracle_ok && oracle_err.contains("E0308"), "oracle={oracle_err}");
    let (ok, rep) = run_check_json(&ws.root);
    assert_eq!(
        ok, oracle_ok,
        "FALSE GREEN after partial failed capture + revert! rep={rep:?}"
    );
    assert!(!rep.ok && rep.mode == "fallback-full", "rep={rep:?}");
    assert!(rep.stderr.contains("E0308"), "stderr={}", rep.stderr);

    // 4. Repair `client` to `u8`: passes and refreshes capture-target cleanly.
    write_and_bump(
        &client_main,
        "fn main() {\n    let _: u8 = provider::value();\n}\n",
    );
    let (ok, fixed) = run_check_json(&ws.root);
    assert!(ok && fixed.ok && fixed.mode == "fallback-full", "fixed={fixed:?}");

    stop_daemon(&ws.root, daemon);
}

#[test]
fn write_ahead_invalidation_prevents_false_green_no_daemon_scoped_and_failed_capture() {
    let ws = TempWs::new("carnage_issue6_wal_nodaemon");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"provider\", \"mid\", \"client\"]\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("provider/src")).unwrap();
    fs::write(
        ws.root.join("provider/Cargo.toml"),
        "[package]\nname = \"provider\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let provider_lib = ws.root.join("provider/src/lib.rs");
    let orig_provider = "pub fn value() -> u8 {\n    1\n}\n";
    fs::write(&provider_lib, orig_provider).unwrap();

    fs::create_dir_all(ws.root.join("mid/src")).unwrap();
    fs::write(
        ws.root.join("mid/Cargo.toml"),
        "[package]\nname = \"mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nprovider = { path = \"../provider\" }\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("mid/src/lib.rs"),
        "pub fn use_u8() -> u8 {\n    provider::value()\n}\n",
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("client/src")).unwrap();
    fs::write(
        ws.root.join("client/Cargo.toml"),
        "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nprovider = { path = \"../provider\" }\n",
    )
    .unwrap();
    let client_main = ws.root.join("client/src/main.rs");
    fs::write(&client_main, "fn main() {}\n").unwrap();

    let run_no_daemon_pkg = |pkg: &str| -> (bool, CheckReport) {
        let out = Command::new(carnage_bin())
            .args(["check", "--json", "-p", pkg, "-w"])
            .arg(&ws.root)
            .env("CARNAGE_NO_DAEMON", "1")
            .output()
            .expect("CARNAGE_NO_DAEMON=1 carnage check -p");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let rep: CheckReport = serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!("invalid CheckReport JSON: {e}\nstdout={stdout}\nstderr={stderr}")
        });
        (out.status.success(), rep)
    };

    // 1. Cold baseline under CARNAGE_NO_DAEMON=1 populates capture-target & state.json.
    let (ok, base) = run_check_no_daemon_json(&ws.root);
    assert!(ok && base.ok && base.mode == "fallback-full", "base={base:?}");

    // 2. Part A (scoped `-p provider` mutates `capture-target` to `bool`):
    write_and_bump(&provider_lib, "pub fn value() -> bool {\n    true\n}\n");
    let (ok, scoped_rep) = run_no_daemon_pkg("provider");
    assert!(
        ok && scoped_rep.ok && scoped_rep.mode == "fallback-full",
        "scoped_rep={scoped_rep:?}"
    );

    // Revert `provider` to `u8`, edit `client` body to expect `bool` -> MUST fail closed with E0308!
    write_and_bump(&provider_lib, orig_provider);
    write_and_bump(
        &client_main,
        "fn main() {\n    let _: bool = provider::value();\n}\n",
    );
    let (oracle_ok, _) = cargo_check_oracle(&ws.root);
    assert!(!oracle_ok);
    let (ok, bad_a) = run_check_no_daemon_json(&ws.root);
    assert_eq!(
        ok, oracle_ok,
        "FALSE GREEN after CARNAGE_NO_DAEMON=1 -p provider + revert! rep={bad_a:?}"
    );
    assert!(!bad_a.ok && bad_a.mode == "fallback-full", "bad_a={bad_a:?}");
    assert!(bad_a.stderr.contains("E0308"), "stderr={}", bad_a.stderr);

    // 3. Part B (clean baseline, then failing workspace check mutates `provider` to `bool`):
    write_and_bump(
        &client_main,
        "fn main() {\n    let _: u8 = provider::value();\n}\n",
    );
    let (ok, clean) = run_check_no_daemon_json(&ws.root);
    assert!(ok && clean.ok && clean.mode == "fallback-full", "clean={clean:?}");

    write_and_bump(&provider_lib, "pub fn value() -> bool {\n    true\n}\n");
    let (ok, failed_ws) = run_check_no_daemon_json(&ws.root);
    assert!(
        !ok && !failed_ws.ok && failed_ws.mode == "fallback-full",
        "failed_ws={failed_ws:?}"
    );

    write_and_bump(&provider_lib, orig_provider);
    write_and_bump(
        &client_main,
        "fn main() {\n    let _: bool = provider::value();\n}\n",
    );
    let (ok, bad_b) = run_check_no_daemon_json(&ws.root);
    assert!(
        !ok && !bad_b.ok && bad_b.mode == "fallback-full",
        "FALSE GREEN after failed CARNAGE_NO_DAEMON=1 capture + revert! rep={bad_b:?}"
    );
    assert!(bad_b.stderr.contains("E0308"), "stderr={}", bad_b.stderr);
}
