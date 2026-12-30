//! Integration tests for Issue #7: warm `carnage check` and `carnage test`
//! (both standalone and live daemon) must fail closed when `include_bytes!`,
//! `include_str!`, `env!`, or `option_env!` inputs change without any `.rs` edit.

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
        let uniq = format!("carnage-issue7-{prefix}-{}-{seq}", std::process::id());
        let root = std::env::temp_dir().join(uniq);
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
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

fn run_cargo_check(ws: &Path, set_env: &[(&str, &str)], unset_env: &[&str]) -> bool {
    let mut cmd = Command::new("cargo");
    cmd.arg("check")
        .current_dir(ws)
        .env("CARGO_TARGET_DIR", ws.join("cargo-oracle-target"))
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    for k in unset_env {
        cmd.env_remove(k);
    }
    for (k, v) in set_env {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn cargo check").status.success()
}

fn run_carnage_check(
    ws: &Path,
    standalone: bool,
    set_env: &[(&str, &str)],
    unset_env: &[&str],
) -> (bool, CheckReport) {
    let mut cmd = Command::new(carnage_bin());
    cmd.args(["check", "-w", &ws.to_string_lossy(), "--json"])
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    if standalone {
        cmd.env("CARNAGE_NO_DAEMON", "1");
    } else {
        cmd.env_remove("CARNAGE_NO_DAEMON");
    }
    for k in unset_env {
        cmd.env_remove(k);
    }
    for (k, v) in set_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn carnage check");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let report: CheckReport = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid CheckReport JSON: {e}\nstdout={stdout}\nstderr={stderr}")
    });
    (out.status.success(), report)
}

fn run_carnage_test_daemon(
    ws: &Path,
    set_env: &[(&str, &str)],
    unset_env: &[&str],
) -> (bool, TestReport) {
    let mut cmd = Command::new(carnage_bin());
    cmd.args(["test", "-w", &ws.to_string_lossy(), "--json"])
        .env_remove("CARNAGE_NO_DAEMON")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    for k in unset_env {
        cmd.env_remove(k);
    }
    for (k, v) in set_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn carnage test");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let report: TestReport = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid TestReport JSON: {e}\nstdout={stdout}\nstderr={stderr}")
    });
    (out.status.success(), report)
}

fn start_daemon(root: &Path, set_env: &[(&str, &str)], unset_env: &[&str]) -> Child {
    let mut cmd = Command::new(carnage_bin());
    cmd.args(["daemon", "-w"])
        .arg(root)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for k in unset_env {
        cmd.env_remove(k);
    }
    for (k, v) in set_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn carnage daemon");
    for _ in 0..200 {
        let st = Command::new(carnage_bin())
            .args(["status", "-w"])
            .arg(root)
            .output()
            .expect("status");
        if String::from_utf8_lossy(&st.stdout).contains("carnage daemon pid=") {
            return child;
        }
        thread::sleep(Duration::from_millis(50));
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

fn write_include_bytes_fixture(root: &Path) {
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"inc-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.join("data file.bin"), b"AA").unwrap();
    fs::write(
        root.join("src/lib.rs"),
        r#"pub const RAW: &[u8] = include_bytes!("../data file.bin");
const _: () = assert!(RAW.len() == 2 && RAW[0] == b'A');

pub fn first_byte() -> u8 {
    RAW[0]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn byte_is_a() {
        assert_eq!(first_byte(), b'A');
    }
}
"#,
    )
    .unwrap();
}

fn write_env_fixture(root: &Path) {
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"env-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        r#"pub const COLOR: &str = env!("COLOR");
pub const OPT_FLAG: Option<&str> = option_env!("OPT_FLAG");
const _: () = assert!(COLOR.len() == 2);
const _: () = assert!(OPT_FLAG.is_none());

pub fn color_len() -> usize {
    COLOR.len()
}
"#,
    )
    .unwrap();
}

#[test]
fn standalone_check_tracks_include_bytes_valid_invalid_repeat_repaired() {
    let ws = TempWs::new("inc-standalone");
    write_include_bytes_fixture(&ws.root);

    // 1. Valid baseline -> matches cargo check.
    assert!(run_cargo_check(&ws.root, &[], &[]));
    let (ok, base) = run_carnage_check(&ws.root, true, &[], &[]);
    assert!(ok && base.ok, "baseline failed: {base:?}");

    // Warm no-change hit.
    let (ok, warm) = run_carnage_check(&ws.root, true, &[], &[]);
    assert!(ok && warm.ok && warm.mode == "no-change", "got {warm:?}");

    // 2. Invalid edit (same length, different content) -> MUST fail like cargo check.
    fs::write(ws.root.join("data file.bin"), b"BB").unwrap();
    assert!(!run_cargo_check(&ws.root, &[], &[]));
    let (ok, inv1) = run_carnage_check(&ws.root, true, &[], &[]);
    assert!(!ok && !inv1.ok, "invalid include_bytes! must fail: {inv1:?}");
    assert_eq!(inv1.mode, "fallback-full");

    // 3. Unchanged invalid repeat -> MUST still fail, NEVER no-change.
    let (ok, inv2) = run_carnage_check(&ws.root, true, &[], &[]);
    assert!(
        !ok && !inv2.ok,
        "unchanged invalid repeat must still fail: {inv2:?}"
    );
    assert_eq!(inv2.mode, "fallback-full");

    // 4. Repaired -> MUST pass like cargo check, then warm no-change.
    fs::write(ws.root.join("data file.bin"), b"AA").unwrap();
    assert!(run_cargo_check(&ws.root, &[], &[]));
    let (ok, rep) = run_carnage_check(&ws.root, true, &[], &[]);
    assert!(ok && rep.ok, "repaired include_bytes! must pass: {rep:?}");
    let (ok, warm2) = run_carnage_check(&ws.root, true, &[], &[]);
    assert!(ok && warm2.ok && warm2.mode == "no-change", "got {warm2:?}");
}

#[test]
fn daemon_check_and_test_track_include_bytes_valid_invalid_repeat_repaired() {
    let ws = TempWs::new("inc-daemon");
    write_include_bytes_fixture(&ws.root);

    let daemon = start_daemon(&ws.root, &[], &[]);

    // 1. Valid warm daemon check + test.
    assert!(run_cargo_check(&ws.root, &[], &[]));
    let (ok, warm) = run_carnage_check(&ws.root, false, &[], &[]);
    assert!(ok && warm.ok && warm.mode == "daemon-no-change", "got {warm:?}");
    let (ok, test1) = run_carnage_test_daemon(&ws.root, &[], &[]);
    assert!(ok && test1.ok, "baseline daemon test failed: {test1:?}");

    // 2. Invalid edit -> daemon check AND daemon test MUST fail.
    fs::write(ws.root.join("data file.bin"), b"ZZ").unwrap();
    assert!(!run_cargo_check(&ws.root, &[], &[]));
    let (ok, inv1) = run_carnage_check(&ws.root, false, &[], &[]);
    assert!(!ok && !inv1.ok, "daemon invalid include_bytes! must fail: {inv1:?}");
    assert_eq!(inv1.mode, "fallback-full");

    // 3. Unchanged invalid repeat -> daemon check AND daemon test MUST still fail.
    let (ok, inv2) = run_carnage_check(&ws.root, false, &[], &[]);
    assert!(!ok && !inv2.ok, "daemon repeat invalid must still fail: {inv2:?}");
    let (ok, test_inv) = run_carnage_test_daemon(&ws.root, &[], &[]);
    assert!(!ok && !test_inv.ok, "daemon test must fail on invalid include_bytes!: {test_inv:?}");

    // 4. Repaired -> daemon check and test recover.
    fs::write(ws.root.join("data file.bin"), b"AA").unwrap();
    assert!(run_cargo_check(&ws.root, &[], &[]));
    let (ok, rep) = run_carnage_check(&ws.root, false, &[], &[]);
    assert!(ok && rep.ok, "daemon repaired check failed: {rep:?}");
    let (ok, warm2) = run_carnage_check(&ws.root, false, &[], &[]);
    assert!(ok && warm2.ok && warm2.mode == "daemon-no-change", "got {warm2:?}");
    let (ok, test_rep) = run_carnage_test_daemon(&ws.root, &[], &[]);
    assert!(ok && test_rep.ok, "daemon repaired test failed: {test_rep:?}");

    stop_daemon(&ws.root, daemon);
}

#[test]
fn standalone_check_tracks_env_and_option_env_unset_vs_empty() {
    let ws = TempWs::new("env-standalone");
    write_env_fixture(&ws.root);

    // 1. Valid: COLOR=AB, OPT_FLAG unset.
    assert!(run_cargo_check(&ws.root, &[("COLOR", "AB")], &["OPT_FLAG"]));
    let (ok, base) = run_carnage_check(&ws.root, true, &[("COLOR", "AB")], &["OPT_FLAG"]);
    assert!(ok && base.ok, "baseline failed: {base:?}");

    let (ok, warm) = run_carnage_check(&ws.root, true, &[("COLOR", "AB")], &["OPT_FLAG"]);
    assert!(ok && warm.ok && warm.mode == "no-change", "got {warm:?}");

    // 2. Invalid env!: COLOR=BAD.
    assert!(!run_cargo_check(&ws.root, &[("COLOR", "BAD")], &["OPT_FLAG"]));
    let (ok, inv1) = run_carnage_check(&ws.root, true, &[("COLOR", "BAD")], &["OPT_FLAG"]);
    assert!(!ok && !inv1.ok, "COLOR=BAD must fail: {inv1:?}");
    assert_eq!(inv1.mode, "fallback-full");

    // 3. Unchanged invalid repeat: COLOR=BAD.
    let (ok, inv2) = run_carnage_check(&ws.root, true, &[("COLOR", "BAD")], &["OPT_FLAG"]);
    assert!(!ok && !inv2.ok, "repeat COLOR=BAD must still fail: {inv2:?}");

    // 4. option_env! unset vs empty: COLOR=AB, OPT_FLAG="" MUST fail!
    assert!(!run_cargo_check(
        &ws.root,
        &[("COLOR", "AB"), ("OPT_FLAG", "")],
        &[]
    ));
    let (ok, opt_empty) =
        run_carnage_check(&ws.root, true, &[("COLOR", "AB"), ("OPT_FLAG", "")], &[]);
    assert!(
        !ok && !opt_empty.ok,
        "OPT_FLAG=\"\" vs unset must fail: {opt_empty:?}"
    );
    assert_eq!(opt_empty.mode, "fallback-full");

    // 5. Repaired: COLOR=AB, OPT_FLAG unset.
    assert!(run_cargo_check(&ws.root, &[("COLOR", "AB")], &["OPT_FLAG"]));
    let (ok, rep) = run_carnage_check(&ws.root, true, &[("COLOR", "AB")], &["OPT_FLAG"]);
    assert!(ok && rep.ok, "repaired env check must pass: {rep:?}");
}

#[test]
fn daemon_check_tracks_client_env_and_option_env_unset_vs_empty() {
    let ws = TempWs::new("env-daemon");
    write_env_fixture(&ws.root);

    // Start daemon with valid env COLOR=AB and OPT_FLAG unset.
    let daemon = start_daemon(&ws.root, &[("COLOR", "AB")], &["OPT_FLAG"]);

    // 1. Valid client env matches daemon baseline -> daemon-no-change.
    let (ok, warm) = run_carnage_check(&ws.root, false, &[("COLOR", "AB")], &["OPT_FLAG"]);
    assert!(ok && warm.ok && warm.mode == "daemon-no-change", "got {warm:?}");

    // 2. Client sends invalid COLOR=BAD (daemon env still has COLOR=AB!) -> MUST fail.
    assert!(!run_cargo_check(&ws.root, &[("COLOR", "BAD")], &["OPT_FLAG"]));
    let (ok, inv1) = run_carnage_check(&ws.root, false, &[("COLOR", "BAD")], &["OPT_FLAG"]);
    assert!(!ok && !inv1.ok, "daemon client COLOR=BAD must fail: {inv1:?}");
    assert_eq!(inv1.mode, "fallback-full");

    // 3. Unchanged invalid repeat -> MUST still fail.
    let (ok, inv2) = run_carnage_check(&ws.root, false, &[("COLOR", "BAD")], &["OPT_FLAG"]);
    assert!(!ok && !inv2.ok, "daemon repeat COLOR=BAD must still fail: {inv2:?}");

    // 4. Client sends empty OPT_FLAG="" (vs unset) -> MUST fail.
    assert!(!run_cargo_check(
        &ws.root,
        &[("COLOR", "AB"), ("OPT_FLAG", "")],
        &[]
    ));
    let (ok, opt_empty) =
        run_carnage_check(&ws.root, false, &[("COLOR", "AB"), ("OPT_FLAG", "")], &[]);
    assert!(
        !ok && !opt_empty.ok,
        "daemon client OPT_FLAG=\"\" must fail: {opt_empty:?}"
    );
    assert_eq!(opt_empty.mode, "fallback-full");

    // 5. Client sends unset COLOR -> MUST fail.
    assert!(!run_cargo_check(&ws.root, &[], &["COLOR", "OPT_FLAG"]));
    let (ok, unset_color) = run_carnage_check(&ws.root, false, &[], &["COLOR", "OPT_FLAG"]);
    assert!(!ok && !unset_color.ok, "daemon client unset COLOR must fail: {unset_color:?}");

    // 6. Client sends new valid COLOR=CD -> passes, then daemon-no-change!
    assert!(run_cargo_check(&ws.root, &[("COLOR", "CD")], &["OPT_FLAG"]));
    let (ok, rep) = run_carnage_check(&ws.root, false, &[("COLOR", "CD")], &["OPT_FLAG"]);
    assert!(ok && rep.ok, "daemon client COLOR=CD must pass: {rep:?}");
    let (ok, warm2) = run_carnage_check(&ws.root, false, &[("COLOR", "CD")], &["OPT_FLAG"]);
    assert!(ok && warm2.ok && warm2.mode == "daemon-no-change", "got {warm2:?}");

    stop_daemon(&ws.root, daemon);
}

#[test]
fn missing_or_corrupt_dep_info_fails_closed() {
    let ws = TempWs::new("corrupt-d");
    write_include_bytes_fixture(&ws.root);

    // Warm up capture + state.
    let (ok, base) = run_carnage_check(&ws.root, true, &[], &[]);
    assert!(ok && base.ok, "baseline failed: {base:?}");

    // Locate the captured `.d` file and corrupt it, then re-discover state.
    let state = carnage::workspace::WorkspaceState::load_cached(&ws.root).unwrap();
    let cap = state
        .rustc_invocations
        .values()
        .next()
        .expect("captured rustc invocation");
    let dep_path = carnage::build_inputs::dep_info_path_from_rustc_args(&cap.args, &cap.cwd)
        .expect("dep-info path");
    assert!(dep_path.is_file(), "dep-info file must exist: {dep_path:?}");

    // Corrupt `.d` file -> discover MUST set dep_info_error -> warm check MUST fail closed.
    fs::write(&dep_path, "not valid makefile syntax without colon\n").unwrap();
    let corrupt_state = carnage::workspace::WorkspaceState::discover(&ws.root).unwrap();
    assert!(
        corrupt_state.build_inputs.dep_info_error.is_some(),
        "corrupt .d must set dep_info_error"
    );
    corrupt_state.save().unwrap();
    let (ok, rep) = run_carnage_check(&ws.root, true, &[], &[]);
    assert!(ok && rep.ok);
    assert_eq!(
        rep.mode, "fallback-full",
        "corrupt .d must fail closed to fallback-full, got {rep:?}"
    );

    // Delete `.d` file -> discover MUST set dep_info_error -> warm check MUST fail closed.
    fs::remove_file(&dep_path).unwrap();
    let missing_state = carnage::workspace::WorkspaceState::discover(&ws.root).unwrap();
    assert!(
        missing_state.build_inputs.dep_info_error.is_some(),
        "missing .d must set dep_info_error"
    );
    missing_state.save().unwrap();
    let (ok, rep2) = run_carnage_check(&ws.root, true, &[], &[]);
    assert!(ok && rep2.ok);
    assert_eq!(
        rep2.mode, "fallback-full",
        "missing .d must fail closed to fallback-full, got {rep2:?}"
    );
}

fn run_carnage_check_pkg(
    ws: &Path,
    pkg: &str,
    set_env: &[(&str, &str)],
    unset_env: &[&str],
) -> (bool, CheckReport) {
    let mut cmd = Command::new(carnage_bin());
    cmd.args(["check", "-w", &ws.to_string_lossy(), "-p", pkg, "--json"])
        .env_remove("CARNAGE_NO_DAEMON")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    for k in unset_env {
        cmd.env_remove(k);
    }
    for (k, v) in set_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn carnage check -p");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let report: CheckReport = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid CheckReport JSON: {e}\nstdout={stdout}\nstderr={stderr}")
    });
    (out.status.success(), report)
}

#[test]
fn bin_only_crate_with_build_rs_rerun_if_env_changed_tracks_env_in_daemon() {
    let ws = TempWs::new("bin-build-rs-env");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[package]\nname = \"bin-env-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("build.rs"),
        r#"fn main() {
    println!("cargo:rerun-if-env-changed=MY_VAR");
    let val = std::env::var("MY_VAR").unwrap_or_else(|_| "1".into());
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(
        std::path::Path::new(&out).join("gen.rs"),
        format!("const VAL: i32 = {val};\n"),
    )
    .unwrap();
}
"#,
    )
    .unwrap();
    fs::write(
        ws.root.join("src/main.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\nfn main() { let _ = VAL; }\n",
    )
    .unwrap();

    // Start daemon with valid MY_VAR=1.
    let daemon = start_daemon(&ws.root, &[("MY_VAR", "1")], &[]);

    // 1. Warm check with MY_VAR=1 -> daemon-no-change.
    let (ok, warm) = run_carnage_check(&ws.root, false, &[("MY_VAR", "1")], &[]);
    assert!(ok && warm.ok && warm.mode == "daemon-no-change", "got {warm:?}");

    // 2. Client changes MY_VAR="\"broken\"" -> MUST fail closed (NOT daemon-no-change)!
    assert!(!run_cargo_check(&ws.root, &[("MY_VAR", "\"broken\"")], &[]));
    let (ok, inv1) = run_carnage_check(&ws.root, false, &[("MY_VAR", "\"broken\"")], &[]);
    assert!(
        !ok && !inv1.ok,
        "bin-only build.rs MY_VAR change must fail: {inv1:?}"
    );
    assert_eq!(inv1.mode, "fallback-full");

    // 3. Unchanged invalid repeat -> MUST still fail.
    let (ok, inv2) = run_carnage_check(&ws.root, false, &[("MY_VAR", "\"broken\"")], &[]);
    assert!(!ok && !inv2.ok, "repeat invalid MY_VAR must still fail: {inv2:?}");

    // 4. Repaired MY_VAR=2 -> passes, then daemon-no-change.
    assert!(run_cargo_check(&ws.root, &[("MY_VAR", "2")], &[]));
    let (ok, rep) = run_carnage_check(&ws.root, false, &[("MY_VAR", "2")], &[]);
    assert!(ok && rep.ok, "repaired MY_VAR=2 must pass: {rep:?}");
    let (ok, warm2) = run_carnage_check(&ws.root, false, &[("MY_VAR", "2")], &[]);
    assert!(ok && warm2.ok && warm2.mode == "daemon-no-change", "got {warm2:?}");

    stop_daemon(&ws.root, daemon);
}

#[test]
fn scoped_check_p_leaf_ingests_newly_added_include_bytes_dep_info() {
    let ws = TempWs::new("scoped-leaf-inc");
    fs::create_dir_all(ws.root.join("crates/core/src")).unwrap();
    fs::create_dir_all(ws.root.join("crates/leaf/src")).unwrap();
    fs::write(
        ws.root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core\", \"crates/leaf\"]\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("crates/core/Cargo.toml"),
        "[package]\nname = \"core_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(ws.root.join("crates/core/src/lib.rs"), "pub fn id(x: i32) -> i32 { x }\n").unwrap();
    fs::write(
        ws.root.join("crates/leaf/Cargo.toml"),
        "[package]\nname = \"leaf_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_pkg = { path = \"../core\" }\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("crates/leaf/src/lib.rs"),
        "pub fn val() -> i32 { core_pkg::id(1) }\n",
    )
    .unwrap();

    let daemon = start_daemon(&ws.root, &[], &[]);

    // 1. Add data.bin + include_bytes! to leaf crate (has no external rdeps).
    fs::write(ws.root.join("crates/leaf/data.bin"), b"AA").unwrap();
    fs::write(
        ws.root.join("crates/leaf/src/lib.rs"),
        "pub const DATA: &[u8] = include_bytes!(\"../data.bin\");\nconst _: () = assert!(DATA.len() == 2 && DATA[0] == b'A');\npub fn val() -> i32 { core_pkg::id(DATA[0] as i32) }\n",
    )
    .unwrap();

    // 2. Run scoped `carnage check -p leaf_pkg` -> triggers refresh_scoped_after_fallback.
    let (ok, scoped) = run_carnage_check_pkg(&ws.root, "leaf_pkg", &[], &[]);
    assert!(ok && scoped.ok, "scoped check -p leaf_pkg failed: {scoped:?}");

    // 3. Mutate data.bin to invalid content -> MUST fail closed (NOT daemon-no-change)!
    fs::write(ws.root.join("crates/leaf/data.bin"), b"ZZ").unwrap();
    let (ok, inv1) = run_carnage_check(&ws.root, false, &[], &[]);
    assert!(
        !ok && !inv1.ok,
        "mutating data.bin after scoped check -p leaf_pkg must fail: {inv1:?}"
    );
    assert_eq!(inv1.mode, "fallback-full");

    // 4. Unchanged invalid repeat -> MUST still fail.
    let (ok, inv2) = run_carnage_check(&ws.root, false, &[], &[]);
    assert!(!ok && !inv2.ok, "repeat invalid data.bin must still fail: {inv2:?}");

    // 5. Repair data.bin -> passes, then daemon-no-change.
    fs::write(ws.root.join("crates/leaf/data.bin"), b"AA").unwrap();
    let (ok, rep) = run_carnage_check(&ws.root, false, &[], &[]);
    assert!(ok && rep.ok, "repaired data.bin must pass: {rep:?}");
    let (ok, warm) = run_carnage_check(&ws.root, false, &[], &[]);
    assert!(ok && warm.ok && warm.mode == "daemon-no-change", "got {warm:?}");

    stop_daemon(&ws.root, daemon);
}

#[test]
fn body_only_edit_adding_env_tracks_subsequent_env_change_standalone_and_daemon() {
    for standalone in [true, false] {
        let ws = TempWs::new(if standalone {
            "body-env-standalone"
        } else {
            "body-env-daemon"
        });
        fs::write(
            ws.root.join("Cargo.toml"),
            "[package]\nname = \"body-env-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.root.join("src/lib.rs"),
            "pub fn foo_len() -> usize {\n    0\n}\n",
        )
        .unwrap();

        let daemon = if standalone {
            None
        } else {
            // Start daemon WITHOUT FOO or OPT_FOO set in its startup environment.
            Some(start_daemon(&ws.root, &[], &["FOO", "OPT_FOO"]))
        };

        // 1. Baseline check passes.
        let (ok, base) = run_carnage_check(&ws.root, standalone, &[], &["FOO", "OPT_FOO"]);
        assert!(ok && base.ok, "baseline failed (standalone={standalone}): {base:?}");

        // 2. Body-only edit introducing env!("FOO") + option_env!("OPT_FOO").
        fs::write(
            ws.root.join("src/lib.rs"),
            r#"pub fn foo_len() -> usize {
    const VAL: &str = env!("FOO");
    const OPT: Option<&str> = option_env!("OPT_FOO");
    const _: () = assert!(VAL.len() == 2);
    const _: () = assert!(OPT.is_none());
    VAL.len()
}
"#,
        )
        .unwrap();
        let (ok, body) =
            run_carnage_check(&ws.root, standalone, &[("FOO", "AB")], &["OPT_FOO"]);
        assert!(ok && body.ok, "body edit adding env! failed (standalone={standalone}): {body:?}");
        if standalone {
            assert!(
                body.mode == "body-only" || body.mode == "fallback-full",
                "unexpected standalone mode: {body:?}"
            );
        } else {
            assert!(
                body.mode == "daemon-body-only" || body.mode == "daemon-driver-targeted",
                "expected daemon fast path, got {body:?}"
            );
        }

        // 3. Subsequent env change FOO=BAD (no .rs edit!) MUST fail closed.
        assert!(!run_cargo_check(&ws.root, &[("FOO", "BAD")], &["OPT_FOO"]));
        let (ok, inv1) =
            run_carnage_check(&ws.root, standalone, &[("FOO", "BAD")], &["OPT_FOO"]);
        assert!(
            !ok && !inv1.ok,
            "FOO=BAD after body-only env! edit must fail (standalone={standalone}): {inv1:?}"
        );
        assert_eq!(inv1.mode, "fallback-full");

        // 4. Unchanged invalid repeat MUST still fail.
        let (ok, inv2) =
            run_carnage_check(&ws.root, standalone, &[("FOO", "BAD")], &["OPT_FOO"]);
        assert!(
            !ok && !inv2.ok,
            "repeat FOO=BAD must still fail (standalone={standalone}): {inv2:?}"
        );

        // 5. option_env! unset vs empty (OPT_FOO="") MUST fail closed.
        let (ok, opt_empty) = run_carnage_check(
            &ws.root,
            standalone,
            &[("FOO", "AB"), ("OPT_FOO", "")],
            &[],
        );
        assert!(
            !ok && !opt_empty.ok,
            "OPT_FOO=\"\" after body-only option_env! edit must fail (standalone={standalone}): {opt_empty:?}"
        );
        assert_eq!(opt_empty.mode, "fallback-full");

        // 6. Repaired FOO=CD + OPT_FOO unset recovers and returns to no-change.
        let (ok, rep) =
            run_carnage_check(&ws.root, standalone, &[("FOO", "CD")], &["OPT_FOO"]);
        assert!(ok && rep.ok, "repaired env check failed: {rep:?}");
        let (ok, warm) =
            run_carnage_check(&ws.root, standalone, &[("FOO", "CD")], &["OPT_FOO"]);
        let expected_warm = if standalone {
            "no-change"
        } else {
            "daemon-no-change"
        };
        assert!(
            ok && warm.ok && warm.mode == expected_warm,
            "expected {expected_warm}, got {warm:?}"
        );

        if let Some(child) = daemon {
            stop_daemon(&ws.root, child);
        }
    }
}

#[test]
fn body_only_edit_adding_macro_wrapped_include_bytes_and_env_tracks_subsequent_changes() {
    for standalone in [true, false] {
        let ws = TempWs::new(if standalone {
            "body-macro-standalone"
        } else {
            "body-macro-daemon"
        });
        fs::write(
            ws.root.join("Cargo.toml"),
            "[package]\nname = \"body-macro-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.root.join("data.bin"), b"AA").unwrap();
        let baseline_src = r#"macro_rules! load_asset {
    () => {{
        const RAW: &[u8] = include_bytes!("../data.bin");
        const _: () = assert!(RAW.len() == 2 && RAW[0] == b'A');
        RAW[0] as usize
    }};
}

macro_rules! load_tag {
    () => {{
        const TAG: &str = env!("TAG_VAR");
        const _: () = assert!(TAG.len() == 2);
        TAG.len()
    }};
}

pub fn value() -> usize {
    0
}
"#;
        fs::write(ws.root.join("src/lib.rs"), baseline_src).unwrap();

        let daemon = if standalone {
            None
        } else {
            Some(start_daemon(&ws.root, &[], &["TAG_VAR"]))
        };

        // 1. Baseline passes without touching data.bin or TAG_VAR.
        let (ok, base) = run_carnage_check(&ws.root, standalone, &[], &["TAG_VAR"]);
        assert!(ok && base.ok, "baseline failed (standalone={standalone}): {base:?}");

        // 2. Body-only edit invokes macro_rules! wrappers around include_bytes! and env!.
        let edited_src = baseline_src.replace(
            "pub fn value() -> usize {\n    0\n}",
            "pub fn value() -> usize {\n    load_asset!() + load_tag!()\n}",
        );
        fs::write(ws.root.join("src/lib.rs"), edited_src).unwrap();
        let (ok, body) =
            run_carnage_check(&ws.root, standalone, &[("TAG_VAR", "OK")], &[]);
        assert!(
            ok && body.ok,
            "body-only macro wrapper edit failed (standalone={standalone}): {body:?}"
        );
        if standalone {
            assert!(
                body.mode == "body-only" || body.mode == "fallback-full",
                "unexpected standalone mode: {body:?}"
            );
        } else {
            assert!(
                body.mode == "daemon-body-only" || body.mode == "daemon-driver-targeted",
                "expected daemon fast path, got {body:?}"
            );
        }

        // 3. Mutate data.bin (same length, no .rs edit) -> MUST fail closed!
        fs::write(ws.root.join("data.bin"), b"ZZ").unwrap();
        assert!(!run_cargo_check(&ws.root, &[("TAG_VAR", "OK")], &[]));
        let (ok, inv_data1) =
            run_carnage_check(&ws.root, standalone, &[("TAG_VAR", "OK")], &[]);
        assert!(
            !ok && !inv_data1.ok,
            "mutating data.bin after macro body edit must fail (standalone={standalone}): {inv_data1:?}"
        );
        assert_eq!(inv_data1.mode, "fallback-full");
        let (ok, inv_data2) =
            run_carnage_check(&ws.root, standalone, &[("TAG_VAR", "OK")], &[]);
        assert!(!ok && !inv_data2.ok, "repeat invalid data.bin must still fail");

        // Repair data.bin -> passes.
        fs::write(ws.root.join("data.bin"), b"AA").unwrap();
        let (ok, rep_data) =
            run_carnage_check(&ws.root, standalone, &[("TAG_VAR", "OK")], &[]);
        assert!(ok && rep_data.ok, "repaired data.bin failed: {rep_data:?}");

        // 4. Mutate TAG_VAR to invalid value (no .rs edit) -> MUST fail closed!
        assert!(!run_cargo_check(&ws.root, &[("TAG_VAR", "BROKEN")], &[]));
        let (ok, inv_env1) =
            run_carnage_check(&ws.root, standalone, &[("TAG_VAR", "BROKEN")], &[]);
        assert!(
            !ok && !inv_env1.ok,
            "mutating TAG_VAR after macro body edit must fail (standalone={standalone}): {inv_env1:?}"
        );
        assert_eq!(inv_env1.mode, "fallback-full");
        let (ok, inv_env2) =
            run_carnage_check(&ws.root, standalone, &[("TAG_VAR", "BROKEN")], &[]);
        assert!(!ok && !inv_env2.ok, "repeat invalid TAG_VAR must still fail");

        // 5. Repair TAG_VAR -> passes, then no-change / daemon-no-change.
        let (ok, rep_env) =
            run_carnage_check(&ws.root, standalone, &[("TAG_VAR", "GO")], &[]);
        assert!(ok && rep_env.ok, "repaired TAG_VAR failed: {rep_env:?}");
        let (ok, warm) =
            run_carnage_check(&ws.root, standalone, &[("TAG_VAR", "GO")], &[]);
        let expected_warm = if standalone {
            "no-change"
        } else {
            "daemon-no-change"
        };
        assert!(
            ok && warm.ok && warm.mode == expected_warm,
            "expected {expected_warm}, got {warm:?}"
        );

        if let Some(child) = daemon {
            stop_daemon(&ws.root, child);
        }
    }
}

#[test]
fn body_only_edit_adding_direct_include_bytes_tracks_subsequent_data_change() {
    for standalone in [true, false] {
        let ws = TempWs::new(if standalone {
            "body-inc-standalone"
        } else {
            "body-inc-daemon"
        });
        fs::write(
            ws.root.join("Cargo.toml"),
            "[package]\nname = \"body-inc-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.root.join("data.bin"), b"AA").unwrap();
        fs::write(
            ws.root.join("src/lib.rs"),
            "pub fn byte0() -> u8 {\n    0\n}\n",
        )
        .unwrap();

        let daemon = if standalone {
            None
        } else {
            Some(start_daemon(&ws.root, &[], &[]))
        };

        let (ok, base) = run_carnage_check(&ws.root, standalone, &[], &[]);
        assert!(ok && base.ok, "baseline failed: {base:?}");

        // Edit body to directly introduce include_bytes!("../data.bin").
        fs::write(
            ws.root.join("src/lib.rs"),
            r#"pub fn byte0() -> u8 {
    const RAW: &[u8] = include_bytes!("../data.bin");
    const _: () = assert!(RAW.len() == 2 && RAW[0] == b'A');
    RAW[0]
}
"#,
        )
        .unwrap();
        let (ok, added) = run_carnage_check(&ws.root, standalone, &[], &[]);
        assert!(ok && added.ok, "edit adding include_bytes! failed: {added:?}");

        // Mutate data.bin (no .rs edit) -> MUST fail closed!
        fs::write(ws.root.join("data.bin"), b"ZZ").unwrap();
        assert!(!run_cargo_check(&ws.root, &[], &[]));
        let (ok, inv1) = run_carnage_check(&ws.root, standalone, &[], &[]);
        assert!(
            !ok && !inv1.ok,
            "mutating data.bin after adding include_bytes! must fail (standalone={standalone}): {inv1:?}"
        );
        assert_eq!(inv1.mode, "fallback-full");
        let (ok, inv2) = run_carnage_check(&ws.root, standalone, &[], &[]);
        assert!(!ok && !inv2.ok, "repeat invalid data.bin must still fail");

        // Repair data.bin -> passes, then no-change / daemon-no-change.
        fs::write(ws.root.join("data.bin"), b"AA").unwrap();
        let (ok, rep) = run_carnage_check(&ws.root, standalone, &[], &[]);
        assert!(ok && rep.ok, "repaired data.bin failed: {rep:?}");
        let (ok, warm) = run_carnage_check(&ws.root, standalone, &[], &[]);
        let expected_warm = if standalone {
            "no-change"
        } else {
            "daemon-no-change"
        };
        assert!(
            ok && warm.ok && warm.mode == expected_warm,
            "expected {expected_warm}, got {warm:?}"
        );

        if let Some(child) = daemon {
            stop_daemon(&ws.root, child);
        }
    }
}

#[test]
fn daemon_test_fallback_signature_edit_ingests_include_bytes_and_env_dep_info() {
    let ws = TempWs::new("test-fallback-sig-dep");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[package]\nname = \"sig-test-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(ws.root.join("data.bin"), b"AA").unwrap();
    fs::write(
        ws.root.join("src/lib.rs"),
        r#"pub fn f() -> u8 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn f_works() {
        assert_eq!(f(), 1);
    }
}
"#,
    )
    .unwrap();

    let daemon = start_daemon(&ws.root, &[], &["TAG_VAR"]);

    // 1. Baseline `carnage test` passes.
    let (ok, base) = run_carnage_test_daemon(&ws.root, &[], &["TAG_VAR"]);
    assert!(ok && base.ok, "baseline test failed: {base:?}");

    // 2. Signature edit: add `pub fn g() -> u8` using `include_bytes!("../data.bin")` and `env!("TAG_VAR")`.
    fs::write(
        ws.root.join("src/lib.rs"),
        r#"pub fn f() -> u8 {
    1
}

pub fn g() -> u8 {
    const RAW: &[u8] = include_bytes!("../data.bin");
    const TAG: &str = env!("TAG_VAR");
    const _: () = assert!(RAW.len() == 2 && RAW[0] == b'A');
    const _: () = assert!(TAG.len() == 2);
    RAW[0]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn f_works() {
        assert_eq!(f(), 1);
        assert_eq!(g(), b'A');
    }
}
"#,
    )
    .unwrap();

    // `carnage test` runs `fallback-full-test` in `target/` and must ingest target `.d` dep-info!
    let (ok, sig_test) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "OK")], &[]);
    assert!(ok && sig_test.ok, "signature edit test failed: {sig_test:?}");
    assert_eq!(sig_test.mode, "fallback-full-test");

    // 3. Mutate `data.bin` (no `.rs` edit!) -> BOTH `carnage check` AND `carnage test` MUST fail!
    fs::write(ws.root.join("data.bin"), b"ZZ").unwrap();
    let (ok, chk_inv) = run_carnage_check(&ws.root, false, &[("TAG_VAR", "OK")], &[]);
    assert!(
        !ok && !chk_inv.ok,
        "carnage check must fail on mutated data.bin after test fallback: {chk_inv:?}"
    );
    assert_eq!(chk_inv.mode, "fallback-full");
    let (ok, tst_inv) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "OK")], &[]);
    assert!(
        !ok && !tst_inv.ok,
        "carnage test must fail on mutated data.bin after test fallback: {tst_inv:?}"
    );

    // Repair `data.bin` -> recovers.
    fs::write(ws.root.join("data.bin"), b"AA").unwrap();
    let (ok, tst_rep) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "OK")], &[]);
    assert!(ok && tst_rep.ok, "repaired data.bin test failed: {tst_rep:?}");

    // 4. Mutate `TAG_VAR` to invalid value (no `.rs` edit!) -> BOTH `carnage check` AND `carnage test` MUST fail!
    let (ok, chk_env) = run_carnage_check(&ws.root, false, &[("TAG_VAR", "BROKEN")], &[]);
    assert!(
        !ok && !chk_env.ok,
        "carnage check must fail on mutated TAG_VAR after test fallback: {chk_env:?}"
    );
    let (ok, tst_env) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "BROKEN")], &[]);
    assert!(
        !ok && !tst_env.ok,
        "carnage test must fail on mutated TAG_VAR after test fallback: {tst_env:?}"
    );

    // 5. Repair `TAG_VAR` -> passes and returns to `daemon-no-change`.
    let (ok, tst_ok) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "GO")], &[]);
    assert!(ok && tst_ok.ok, "repaired TAG_VAR test failed: {tst_ok:?}");
    let (ok, tst_warm) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "GO")], &[]);
    assert!(
        ok && tst_warm.ok && tst_warm.mode == "daemon-no-change",
        "expected daemon-no-change, got {tst_warm:?}"
    );

    stop_daemon(&ws.root, daemon);
}

#[test]
fn daemon_test_only_edit_ingests_include_bytes_and_env_dep_info() {
    let ws = TempWs::new("test-only-dep");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[package]\nname = \"test-only-dep-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(ws.root.join("data.bin"), b"AA").unwrap();
    fs::write(
        ws.root.join("src/lib.rs"),
        r#"pub fn f() -> u8 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_inputs() {
        assert_eq!(f(), 1);
    }
}
"#,
    )
    .unwrap();

    let daemon = start_daemon(&ws.root, &[], &["TAG_VAR"]);

    // 1. Baseline `carnage test` passes and establishes Verified test baseline.
    let (ok, base) = run_carnage_test_daemon(&ws.root, &[], &["TAG_VAR"]);
    assert!(ok && base.ok, "baseline test failed: {base:?}");

    // 2. Test-only edit inside `#[test]` using `env!("TAG_VAR")` -> MUST hit `daemon-test-only`!
    fs::write(
        ws.root.join("src/lib.rs"),
        r#"pub fn f() -> u8 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_inputs() {
        assert_eq!(f(), 1);
        assert_eq!(env!("TAG_VAR"), "OK");
    }
}
"#,
    )
    .unwrap();
    let (ok, test_env_add) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "OK")], &[]);
    assert!(ok && test_env_add.ok, "test-only env! edit failed: {test_env_add:?}");
    assert_eq!(
        test_env_add.mode, "daemon-test-only",
        "expected daemon-test-only, got {test_env_add:?}"
    );

    // Mutate `TAG_VAR` (no `.rs` edit!) -> `carnage test` MUST fail (NEVER ReuseGreen)!
    let (ok, env_inv1) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "BAD")], &[]);
    assert!(
        !ok && !env_inv1.ok,
        "mutating TAG_VAR after daemon-test-only edit must fail: {env_inv1:?}"
    );
    let (ok, env_inv2) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "BAD")], &[]);
    assert!(
        !ok && !env_inv2.ok,
        "repeat invalid TAG_VAR after daemon-test-only edit must still fail: {env_inv2:?}"
    );

    // Repair `TAG_VAR` -> recovers.
    let (ok, env_rep) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "OK")], &[]);
    assert!(ok && env_rep.ok, "repaired TAG_VAR failed: {env_rep:?}");

    // 3. Test-only edit inside `#[test]` adding direct `include_bytes!("../data.bin")`
    //    (hits fallback-full-test via TestBodyLeakFinder) AND mutating `data.bin` MUST fail!
    fs::write(
        ws.root.join("src/lib.rs"),
        r#"pub fn f() -> u8 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_inputs() {
        assert_eq!(f(), 1);
        assert_eq!(env!("TAG_VAR"), "OK");
        assert_eq!(include_bytes!("../data.bin"), b"AA");
    }
}
"#,
    )
    .unwrap();
    let (ok, direct_inc) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "OK")], &[]);
    assert!(ok && direct_inc.ok, "direct include_bytes! in #[test] failed: {direct_inc:?}");
    fs::write(ws.root.join("data.bin"), b"ZZ").unwrap();
    let (ok, direct_inv) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "OK")], &[]);
    assert!(
        !ok && !direct_inv.ok,
        "mutating data.bin after direct include_bytes! in #[test] must fail: {direct_inv:?}"
    );
    fs::write(ws.root.join("data.bin"), b"AA").unwrap();
    let (ok, direct_rep) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "OK")], &[]);
    assert!(ok && direct_rep.ok, "repaired direct include_bytes! failed: {direct_rep:?}");

    // 4. Test-only edit inside `#[test]` adding macro-wrapped `include_bytes!("../data2.bin")`
    //    -> MUST hit `daemon-test-only` AND catch subsequent `data2.bin` mutation!
    fs::write(ws.root.join("data2.bin"), b"BB").unwrap();
    fs::write(
        ws.root.join("src/lib.rs"),
        r#"macro_rules! load_test_data2 {
    () => {
        include_bytes!("../data2.bin")
    };
}

pub fn f() -> u8 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_inputs() {
        assert_eq!(f(), 1);
        assert_eq!(env!("TAG_VAR"), "OK");
    }
}
"#,
    )
    .unwrap();
    let (ok, mac_base) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "OK")], &[]);
    assert!(ok && mac_base.ok, "macro baseline test failed: {mac_base:?}");

    fs::write(
        ws.root.join("src/lib.rs"),
        r#"macro_rules! load_test_data2 {
    () => {
        include_bytes!("../data2.bin")
    };
}

pub fn f() -> u8 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_inputs() {
        assert_eq!(f(), 1);
        assert_eq!(env!("TAG_VAR"), "OK");
        assert_eq!(load_test_data2!(), b"BB");
    }
}
"#,
    )
    .unwrap();
    let (ok, test_inc_add) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "OK")], &[]);
    assert!(ok && test_inc_add.ok, "test-only macro include_bytes! failed: {test_inc_add:?}");
    assert!(
        test_inc_add.mode == "daemon-test-only" || test_inc_add.mode == "fallback-full-test",
        "unexpected mode: {test_inc_add:?}"
    );

    // Mutate `data2.bin` (no `.rs` edit!) -> `carnage test` MUST fail (NEVER ReuseGreen)!
    fs::write(ws.root.join("data2.bin"), b"ZZ").unwrap();
    let (ok, data_inv1) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "OK")], &[]);
    assert!(
        !ok && !data_inv1.ok,
        "mutating data2.bin after daemon-test-only edit must fail: {data_inv1:?}"
    );
    let (ok, data_inv2) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "OK")], &[]);
    assert!(
        !ok && !data_inv2.ok,
        "repeat invalid data2.bin after daemon-test-only edit must still fail: {data_inv2:?}"
    );

    // Repair `data2.bin` -> passes, then `daemon-no-change`!
    fs::write(ws.root.join("data2.bin"), b"BB").unwrap();
    let (ok, data_rep) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "OK")], &[]);
    assert!(ok && data_rep.ok, "repaired data2.bin test failed: {data_rep:?}");
    let (ok, warm) = run_carnage_test_daemon(&ws.root, &[("TAG_VAR", "OK")], &[]);
    assert!(
        ok && warm.ok && warm.mode == "daemon-no-change",
        "expected daemon-no-change, got {warm:?}"
    );

    stop_daemon(&ws.root, daemon);
}
