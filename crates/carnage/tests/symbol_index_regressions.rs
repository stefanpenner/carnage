//! Permanent regression tests for Issue #8 (`SymbolIndex` glob/module-alias/extern-crate/macro
//! consumer-miss bug class and simultaneous multi-crate edits).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use carnage::check::CheckReport;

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

fn write_three_crate_ws(root: &Path, provider_lib: &str, client_lib: &str, unrelated_lib: &str) {
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/provider\", \"crates/client\", \"crates/unrelated\"]\n",
    )
    .unwrap();
    for (name, deps, lib) in [
        ("provider", "", provider_lib),
        ("client", "provider = { path = \"../provider\" }\n", client_lib),
        ("unrelated", "", unrelated_lib),
    ] {
        fs::create_dir_all(root.join(format!("crates/{name}/src"))).unwrap();
        let dep_sec = if deps.is_empty() {
            String::new()
        } else {
            format!("\n[dependencies]\n{deps}")
        };
        fs::write(
            root.join(format!("crates/{name}/Cargo.toml")),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{dep_sec}"),
        )
        .unwrap();
        fs::write(root.join(format!("crates/{name}/src/lib.rs")), lib).unwrap();
    }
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
    let rep: CheckReport = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid CheckReport JSON: {e}\nstdout={stdout}\nstderr={stderr}")
    });
    (out.status.success(), rep)
}

#[test]
fn issue_8_repro1_glob_ambiguity_caught_and_explicit_import_skips() {
    // Part A: `use local::*; use provider::*;` + adding `pub fn added()` MUST fail with E0659
    // on edit AND on repeat check.
    let ws = TempWs::new("carnage_i8_glob");
    let provider_v1 = "pub fn value() -> i32 { 1 }\n";
    let provider_v2 = "pub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n";
    let client_glob = "mod local { pub fn added() -> i32 { 10 } }\nuse local::*;\nuse provider::*;\npub fn run() -> i32 { value() + added() }\n";
    write_three_crate_ws(&ws.root, provider_v1, client_glob, "pub fn ok() -> i32 { 0 }\n");

    let daemon = start_daemon(&ws.root);
    let (ok, nc) = run_check_json(&ws.root);
    assert!(ok && nc.ok, "initial warm check failed: {nc:?}");

    fs::write(ws.root.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
    for attempt in ["edit", "repeat"] {
        let (ok, rep) = run_check_json(&ws.root);
        assert!(
            !ok && !rep.ok && rep.stderr.contains("E0659"),
            "glob ambiguity E0659 MUST be caught on {attempt}: {rep:?}"
        );
    }
    stop_daemon(&ws.root, daemon);

    // Part B (skip control): explicit `use provider::value;` + `println!` MUST skip `client`.
    let ws_ctrl = TempWs::new("carnage_i8_skip_ctrl");
    let client_explicit = "use provider::value;\npub fn run() -> i32 {\n    let v = value();\n    println!(\"{v}\");\n    v\n}\n";
    write_three_crate_ws(&ws_ctrl.root, provider_v1, client_explicit, "pub fn ok() -> i32 { 0 }\n");

    let daemon_ctrl = start_daemon(&ws_ctrl.root);
    let (ok, nc) = run_check_json(&ws_ctrl.root);
    assert!(ok && nc.ok, "control warm check failed: {nc:?}");

    fs::write(ws_ctrl.root.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
    let (ok, rep) = run_check_json(&ws_ctrl.root);
    assert!(ok && rep.ok, "control added export failed: {rep:?}");
    assert_eq!(
        rep.mode, "daemon-symbol-direct",
        "explicit import client must be skipped via daemon-symbol-direct: {rep:?}"
    );
    assert!(
        rep.skipped_rdeps.iter().any(|c| c == "client"),
        "explicit import client must be in skipped_rdeps: {rep:?}"
    );
    stop_daemon(&ws_ctrl.root, daemon_ctrl);
}

#[test]
fn issue_8_repro2_simultaneous_unused_export_and_client_type_error() {
    let ws = TempWs::new("carnage_i8_simultaneous");
    let provider_v1 = "pub fn value() -> i32 { 1 }\n";
    let client_v1 = "use provider::value;\npub fn run() -> i32 { value() }\n";
    write_three_crate_ws(&ws.root, provider_v1, client_v1, "pub fn ok() -> i32 { 0 }\n");

    let daemon = start_daemon(&ws.root);
    let (ok, nc) = run_check_json(&ws.root);
    assert!(ok && nc.ok, "initial warm check failed: {nc:?}");

    // Simultaneously add `pub fn unused()` to `provider` AND break `client` with E0308.
    fs::write(
        ws.root.join("crates/provider/src/lib.rs"),
        "pub fn value() -> i32 { 1 }\npub fn unused() -> i32 { 99 }\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("crates/client/src/lib.rs"),
        "use provider::value;\npub fn run() -> i32 { let _: i32 = \"broken\"; value() }\n",
    )
    .unwrap();

    for attempt in ["edit", "repeat"] {
        let (ok, rep) = run_check_json(&ws.root);
        assert!(
            !ok && !rep.ok && rep.stderr.contains("E0308"),
            "simultaneous E0308 in client MUST be caught on {attempt}: {rep:?}"
        );
    }
    stop_daemon(&ws.root, daemon);
}

#[test]
fn issue_8_siblings_mod_glob_extern_crate_and_macro_catch_e0659() {
    let cases = [
        (
            "mod_sub_glob",
            "pub mod sub {\n    pub fn existing() -> i32 { 1 }\n}\n",
            "pub mod sub {\n    pub fn existing() -> i32 { 1 }\n    pub fn added() -> i32 { 2 }\n}\n",
            "mod local { pub fn added() -> i32 { 10 } }\nuse local::*;\nuse provider::sub;\nuse sub::*;\npub fn run() -> i32 { existing() + added() }\n",
        ),
        (
            "extern_crate_alias",
            "pub fn value() -> i32 { 1 }\n",
            "pub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n",
            "extern crate provider as p;\nmod local { pub fn added() -> i32 { 10 } }\nuse local::*;\nuse p::*;\npub fn run() -> i32 { value() + added() }\n",
        ),
        (
            "macro_dep_glob",
            "pub fn value() -> i32 { 1 }\n",
            "pub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n",
            "macro_rules! import_dep { ($c:ident) => { use $c::*; }; }\nimport_dep!(provider);\nmod local { pub fn added() -> i32 { 10 } }\nuse local::*;\npub fn run() -> i32 { value() + added() }\n",
        ),
        (
            "shadowed_println_macro",
            "#[macro_export]\nmacro_rules! println { () => { use $crate::*; }; }\npub fn value() -> i32 { 1 }\n",
            "#[macro_export]\nmacro_rules! println { () => { use $crate::*; }; }\npub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n",
            "mod local { pub fn added() -> i32 { 10 } }\nuse local::*;\nuse provider::println;\nprintln!();\npub fn run() -> i32 { value() + added() }\n",
        ),
        (
            "nested_macro_in_println",
            "#[macro_export]\nmacro_rules! bad_helper { () => {{ mod local { pub fn added() -> i32 { 10 } } use local::*; use $crate::*; value() + added() }}; }\npub fn value() -> i32 { 1 }\n",
            "#[macro_export]\nmacro_rules! bad_helper { () => {{ mod local { pub fn added() -> i32 { 10 } } use local::*; use $crate::*; value() + added() }}; }\npub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n",
            "use provider::bad_helper;\npub fn run() { println!(\"{}\", bad_helper!()); }\n",
        ),
    ];

    for (tag, provider_v1, provider_v2, client_lib) in cases {
        let ws = TempWs::new(&format!("carnage_i8_{tag}"));
        write_three_crate_ws(&ws.root, provider_v1, client_lib, "pub fn ok() -> i32 { 0 }\n");

        let daemon = start_daemon(&ws.root);
        let (ok, nc) = run_check_json(&ws.root);
        assert!(ok && nc.ok, "[{tag}] initial warm check failed: {nc:?}");

        fs::write(ws.root.join("crates/provider/src/lib.rs"), provider_v2).unwrap();
        for attempt in ["edit", "repeat"] {
            let (ok, rep) = run_check_json(&ws.root);
            assert!(
                !ok && !rep.ok && rep.stderr.contains("E0659"),
                "[{tag}] E0659 MUST be caught on {attempt}: {rep:?}"
            );
        }
        stop_daemon(&ws.root, daemon);
    }
}

#[test]
fn issue_8_renamed_dep_shadowing_std_catches_e0659() {
    let ws = TempWs::new("carnage_i8_rename_std");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/provider\", \"crates/evil\", \"crates/client\"]\n",
    )
    .unwrap();
    for (name, deps, lib) in [
        ("provider", "", "pub fn value() -> i32 { 1 }\n"),
        (
            "evil",
            "",
            "#[macro_export]\nmacro_rules! println { () => { use provider::*; }; }\n",
        ),
        (
            "client",
            "provider = { path = \"../provider\" }\nstd = { package = \"evil\", path = \"../evil\" }\n",
            "#![no_std]\nmod local { pub fn added() -> i32 { 10 } }\nuse local::*;\n::std::println!();\npub fn run() -> i32 { value() + added() }\n",
        ),
    ] {
        fs::create_dir_all(ws.root.join(format!("crates/{name}/src"))).unwrap();
        let dep_sec = if deps.is_empty() {
            String::new()
        } else {
            format!("\n[dependencies]\n{deps}")
        };
        fs::write(
            ws.root.join(format!("crates/{name}/Cargo.toml")),
            format!(
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{dep_sec}"
            ),
        )
        .unwrap();
        fs::write(ws.root.join(format!("crates/{name}/src/lib.rs")), lib).unwrap();
    }

    let daemon = start_daemon(&ws.root);
    let (ok, nc) = run_check_json(&ws.root);
    assert!(ok && nc.ok, "initial warm check failed: {nc:?}");

    fs::write(
        ws.root.join("crates/provider/src/lib.rs"),
        "pub fn value() -> i32 { 1 }\npub fn added() -> i32 { 2 }\n",
    )
    .unwrap();
    for attempt in ["edit", "repeat"] {
        let (ok, rep) = run_check_json(&ws.root);
        assert!(
            !ok && !rep.ok && rep.stderr.contains("E0659"),
            "renamed `std` dep shadowing `::std::println!()` MUST catch E0659 on {attempt}: {rep:?}"
        );
    }
    stop_daemon(&ws.root, daemon);
}
