//! End-to-end CLI soundness tests verifying that non-source build inputs
//! (`Cargo.toml`, `.cargo/config.toml`, `build.rs`, newly added `tests/*.rs` /
//! `src/bin/*.rs`, and `RUSTFLAGS`) fail closed instead of producing false
//! greens on `carnage check` (attribution: `t3dotgg/lust-lang` §1.1 graph key).

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use carnage::check::CheckReport;
use carnage::workspace::cache_dir;

#[allow(clippy::disallowed_types)]
fn temp_ws(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "carnage-build-inputs-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/lib.rs"),
        "pub fn answer() -> i32 { let unused_var = 1; 42 }\n",
    )
    .unwrap();
    dir
}

fn run_cli_check(ws: &Path, extra_env: &[(&str, &str)]) -> (bool, CheckReport) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_carnage"));
    cmd.args(["check", "-w", &ws.to_string_lossy(), "--json"])
        .env("CARNAGE_NO_DAEMON", "1")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn carnage binary");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let report: CheckReport = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid CheckReport JSON: {e}\nstdout={stdout}\nstderr={stderr}")
    });
    (out.status.success(), report)
}

#[test]
fn cli_check_fails_closed_on_manifest_config_build_rs_new_targets_and_rustflags() {
    let ws = temp_ws("e2e");

    // 1. Cold baseline passes and populates cached state.json.
    let (ok, base) = run_cli_check(&ws, &[]);
    assert!(ok && base.ok, "baseline failed: {}", base.stderr);
    assert_eq!(base.mode, "fallback-full");

    // Sanity check: second run with no edits is a fast no-change hit.
    let (ok, warm) = run_cli_check(&ws, &[]);
    assert!(ok && warm.ok);
    assert_eq!(warm.mode, "no-change");

    // 2. Adding `[lints.rust] unused_variables = "deny"` in Cargo.toml MUST fail.
    let orig_manifest = fs::read_to_string(ws.join("Cargo.toml")).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        format!("{orig_manifest}\n[lints.rust]\nunused_variables = \"deny\"\n"),
    )
    .unwrap();
    let (ok, r_manifest) = run_cli_check(&ws, &[]);
    assert!(
        !ok && !r_manifest.ok,
        "Cargo.toml lint deny must fail: {r_manifest:?}"
    );
    assert_eq!(r_manifest.mode, "fallback-full");

    // Restore Cargo.toml -> recovers green and refreshes cached build_inputs.
    fs::write(ws.join("Cargo.toml"), &orig_manifest).unwrap();
    let (ok, r_recover) = run_cli_check(&ws, &[]);
    assert!(ok && r_recover.ok, "recover failed: {}", r_recover.stderr);

    // 3. Creating `.cargo/config.toml` with `-D warnings` MUST fail (None -> Some).
    fs::create_dir_all(ws.join(".cargo")).unwrap();
    fs::write(
        ws.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-D\", \"warnings\"]\n",
    )
    .unwrap();
    let (ok, r_cfg) = run_cli_check(&ws, &[]);
    assert!(
        !ok && !r_cfg.ok,
        ".cargo/config.toml -D warnings must fail: {r_cfg:?}"
    );
    assert_eq!(r_cfg.mode, "fallback-full");
    fs::remove_file(ws.join(".cargo/config.toml")).unwrap();
    assert!(run_cli_check(&ws, &[]).0);

    // 4. Creating a broken `build.rs` MUST fail.
    fs::write(
        ws.join("build.rs"),
        "fn main() { compile_error!(\"broken build script\"); }\n",
    )
    .unwrap();
    let (ok, r_build) = run_cli_check(&ws, &[]);
    assert!(
        !ok && !r_build.ok,
        "broken build.rs must fail: {r_build:?}"
    );
    assert_eq!(r_build.mode, "fallback-full");
    fs::remove_file(ws.join("build.rs")).unwrap();
    assert!(run_cli_check(&ws, &[]).0);

    // 5a. Creating a new `tests/new_test.rs` without editing any tracked .rs file MUST fail closed.
    fs::create_dir_all(ws.join("tests")).unwrap();
    fs::write(ws.join("tests/new_test.rs"), "#[test]\nfn ok() {}\n").unwrap();
    let (ok, r_new_test) = run_cli_check(&ws, &[]);
    assert!(ok && r_new_test.ok);
    assert_eq!(r_new_test.mode, "fallback-full");
    assert!(
        r_new_test
            .fallback_reason
            .as_deref()
            .is_some_and(|r| r.contains("tests")),
        "expected tests/ fallback reason, got {:?}",
        r_new_test.fallback_reason
    );

    // 5b. Creating a broken `src/bin/new_broken.rs` without editing any tracked .rs file MUST fail.
    fs::create_dir_all(ws.join("src/bin")).unwrap();
    fs::write(
        ws.join("src/bin/new_broken.rs"),
        "fn main() { let x: i32 = \"not_an_int\"; let _ = x; }\n",
    )
    .unwrap();
    let (ok, r_new_bin) = run_cli_check(&ws, &[]);
    assert!(
        !ok && !r_new_bin.ok,
        "new broken src/bin/new_broken.rs must fail: {r_new_bin:?}"
    );
    assert_eq!(r_new_bin.mode, "fallback-full");
    fs::remove_file(ws.join("src/bin/new_broken.rs")).unwrap();
    assert!(run_cli_check(&ws, &[]).0);

    // 6. Changing `RUSTFLAGS="-D warnings"` MUST fail instead of returning no-change.
    let (ok, r_env) = run_cli_check(&ws, &[("RUSTFLAGS", "-D warnings")]);
    assert!(
        !ok && !r_env.ok,
        "RUSTFLAGS=-D warnings must fail: {r_env:?}"
    );
    assert_eq!(r_env.mode, "fallback-full");

    let _ = fs::remove_dir_all(cache_dir(&ws));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
#[allow(clippy::disallowed_types)]
fn cli_check_fails_closed_on_non_member_and_transitive_path_dependencies() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let ws = std::env::temp_dir().join(format!(
        "carnage-non-member-path-dep-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("vendor/helper/src")).unwrap();
    fs::create_dir_all(ws.join("vendor/leaf/src")).unwrap();

    // Explicit `[workspace] exclude` + direct and transitive non-member local path deps + include_str! asset.
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nhelper = { path = \"vendor/helper\" }\n\n[workspace]\nexclude = [\"vendor/helper\", \"vendor/leaf\"]\n",
    )
    .unwrap();
    fs::write(
        ws.join("src/main.rs"),
        "fn main() { println!(\"{} {}\", helper::answer(), helper::banner()); }\n",
    )
    .unwrap();
    fs::write(
        ws.join("vendor/helper/Cargo.toml"),
        "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nleaf = { path = \"../leaf\" }\n",
    )
    .unwrap();
    fs::write(ws.join("vendor/helper/banner.txt"), "ok\n").unwrap();
    fs::write(
        ws.join("vendor/helper/src/lib.rs"),
        "pub fn answer() -> u32 { leaf::val() }\npub fn banner() -> &'static str { include_str!(\"../banner.txt\") }\n",
    )
    .unwrap();
    fs::write(
        ws.join("vendor/leaf/Cargo.toml"),
        "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(ws.join("vendor/leaf/src/lib.rs"), "pub fn val() -> u32 { 42 }\n").unwrap();

    // 1. Cold baseline succeeds and caches state.
    let (ok, base) = run_cli_check(&ws, &[]);
    assert!(ok && base.ok, "baseline failed: {}", base.stderr);
    let (ok, warm) = run_cli_check(&ws, &[]);
    assert!(ok && warm.ok);
    assert_eq!(warm.mode, "no-change");

    // 2. Break direct non-member path dep (issue #100): must fail, and must STILL fail after cargo check fails.
    fs::write(
        ws.join("vendor/helper/src/lib.rs"),
        "pub fn answer() -> u32 { \"not a number\" }\npub fn banner() -> &'static str { include_str!(\"../banner.txt\") }\n",
    )
    .unwrap();
    let (ok1, r1) = run_cli_check(&ws, &[]);
    assert!(!ok1 && !r1.ok, "direct non-member path dep error must fail: {r1:?}");
    let cargo_out = Command::new("cargo")
        .arg("check")
        .current_dir(&ws)
        .output()
        .expect("run cargo check");
    assert!(!cargo_out.status.success());
    let (ok2, r2) = run_cli_check(&ws, &[]);
    assert!(
        !ok2 && !r2.ok,
        "second carnage check after failed cargo check must still fail: {r2:?}"
    );

    // Restore direct path dep -> recovers green.
    fs::write(
        ws.join("vendor/helper/src/lib.rs"),
        "pub fn answer() -> u32 { leaf::val() }\npub fn banner() -> &'static str { include_str!(\"../banner.txt\") }\n",
    )
    .unwrap();
    assert!(run_cli_check(&ws, &[]).0);

    // 3. Break transitive non-member path dep (`vendor/leaf/src/lib.rs`): must fail.
    fs::write(
        ws.join("vendor/leaf/src/lib.rs"),
        "pub fn val() -> u32 { \"broken_leaf\" }\n",
    )
    .unwrap();
    let (ok_leaf, r_leaf) = run_cli_check(&ws, &[]);
    assert!(
        !ok_leaf && !r_leaf.ok,
        "transitive non-member path dep error must fail: {r_leaf:?}"
    );
    fs::write(ws.join("vendor/leaf/src/lib.rs"), "pub fn val() -> u32 { 42 }\n").unwrap();
    assert!(run_cli_check(&ws, &[]).0);

    // 4. Delete `include_str!("../banner.txt")` asset inside non-member path dep: must fail.
    fs::remove_file(ws.join("vendor/helper/banner.txt")).unwrap();
    let (ok_asset, r_asset) = run_cli_check(&ws, &[]);
    assert!(
        !ok_asset && !r_asset.ok,
        "deleted include_str! asset in non-member path dep must fail: {r_asset:?}"
    );

    let _ = fs::remove_dir_all(cache_dir(&ws));
    let _ = fs::remove_dir_all(&ws);
}
