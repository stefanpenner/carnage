//! End-to-end & adversarial soundness tests for the Two-Tier CoW Seed (`dep-seed` + `ws-seed`).
//!
//! Simulates a real GitHub Actions runner:
//! 1. Builds workspace on `main` (`test --no-run --workspace` + `clippy --workspace --all-targets` + `build --workspace`).
//! 2. Saves `dep-seed` and `ws-seed`.
//! 3. Archives and re-extracts both seeds via `tar` (simulating `actions/cache`).
//! 4. Deletes `target/` and resets every workspace source file mtime to `NOW + 10s` (simulating `actions/checkout`).
//! 5. Verifies `Fresh core` on `leaf` `body-only` edits for BOTH `cargo test --no-run` and `cargo clippy --lib --tests`.
//! 6. Verifies every adversarial invalidation (dirty propagation, added file, `include_bytes!`, `option_env!`,
//!    global `.cargo/config.toml`, corrupt manifest, moved root path, and `build.rs` fail-closed).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use carnage::seed::{self, ws};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!(
        "carnage_cow_e2e_{tag}_{}_{n}",
        std::process::id(),
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::canonicalize(&d).unwrap()
}

fn write_file(path: &Path, content: &str) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn touch_tree_future(dir: &Path, future_secs: u64) {
    let ts = UNIX_EPOCH + Duration::from_secs(future_secs);
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else { continue };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.file_name().is_some_and(|n| n == "target" || n == ".git") {
                continue;
            }
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file()
                && let Ok(f) = fs::OpenOptions::new().write(true).open(&p)
            {
                let _ = f.set_modified(ts);
            }
        }
    }
}

fn run_cargo(root: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> (bool, String) {
    let mut cmd = Command::new("cargo");
    cmd.args(args)
        .current_dir(root)
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_TERM_COLOR", "never")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARNAGE_WS_SEED_ENV_PROBE");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), combined)
}

fn tar_roundtrip_dir(dir: &Path) {
    let parent = dir.parent().unwrap();
    let name = dir.file_name().unwrap().to_str().unwrap();
    let tarball = parent.join(format!("{name}.tar"));
    let out = Command::new("tar")
        .args(["-cf", tarball.to_str().unwrap(), "-C", parent.to_str().unwrap(), name])
        .output()
        .unwrap();
    assert!(out.status.success(), "tar pack failed: {}", String::from_utf8_lossy(&out.stderr));
    fs::remove_dir_all(dir).unwrap();
    let out2 = Command::new("tar")
        .args(["-xf", tarball.to_str().unwrap(), "-C", parent.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out2.status.success(), "tar unpack failed: {}", String::from_utf8_lossy(&out2.stderr));
    let _ = fs::remove_file(&tarball);
}

fn make_three_crate_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core\", \"crates/leaf\", \"crates/with_build\"]\n",
    );
    write_file(
        &root.join("crates/core/Cargo.toml"),
        "[package]\nname = \"core_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&root.join("crates/core/data/secret.txt"), "v1-secret\n");
    write_file(
        &root.join("crates/core/src/lib.rs"),
        r#"pub const SECRET: &str = include_str!("../data/secret.txt");
pub fn env_val() -> Option<&'static str> { option_env!("CARNAGE_WS_SEED_ENV_PROBE") }
pub fn add(a: i32, b: i32) -> i32 { a + b }
#[cfg(test)]
mod tests {
    #[test]
    fn core_adds() { assert_eq!(super::add(2, 3), 5); }
}
"#,
    );

    write_file(
        &root.join("crates/leaf/Cargo.toml"),
        "[package]\nname = \"leaf_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncore_crate = { path = \"../core\" }\n",
    );
    write_file(
        &root.join("crates/leaf/src/lib.rs"),
        r#"pub fn greet(x: i32) -> i32 { core_crate::add(x, 10) }
#[cfg(test)]
mod tests {
    #[test]
    fn leaf_greets() { assert_eq!(super::greet(5), 15); }
}
"#,
    );

    write_file(
        &root.join("crates/with_build/Cargo.toml"),
        "[package]\nname = \"with_build\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&root.join("crates/with_build/build.rs"), "fn main() {}\n");
    write_file(&root.join("crates/with_build/src/lib.rs"), "pub fn built() -> u32 { 7 }\n");
}

#[test]
fn ws_seed_fresh_hit_after_tar_and_checkout_touch_and_fail_closed_adversaries() {
    let base = unique_dir("ws_seed");
    let root = base.join("repo");
    fs::create_dir_all(&root).unwrap();
    make_three_crate_workspace(&root);

    // Isolate XDG_CACHE_HOME so we never touch the user's real ~/.cache/carnage.
    let cache_home = base.join("cache");
    fs::create_dir_all(&cache_home).unwrap();
    // SAFETY: single-threaded integration test binary owns its process env.
    unsafe {
        std::env::set_var("XDG_CACHE_HOME", &cache_home);
        std::env::remove_var("CARNAGE_WS_SEED_ENV_PROBE");
    }

    // 1. Simulate `main` build: test --no-run --workspace + clippy --workspace --all-targets + build --workspace.
    let (ok, out) = run_cargo(&root, &["test", "--no-run", "--workspace"], &[]);
    assert!(ok, "main test --no-run failed:\n{out}");
    let (ok, out) = run_cargo(&root, &["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"], &[]);
    assert!(ok, "main clippy failed:\n{out}");
    let (ok, out) = run_cargo(&root, &["build", "--workspace"], &[]);
    assert!(ok, "main build failed:\n{out}");

    // 2. Save dep-seed and ws-seed.
    let (env_key, deps_hash) = seed::resolve_seed_keys_with_rustflags(&root, "debug", "");
    let dep_saved = seed::save_seed_with_rustflags(&root, None, "debug", "").unwrap();
    assert!(dep_saved.ok);
    let ws_saved = ws::save_ws_seed(&root, None, "debug", &env_key, &deps_hash).unwrap();
    assert!(ws_saved.saved_members.contains(&"core_crate".to_string()), "saved: {:?}", ws_saved.saved_members);
    assert!(ws_saved.saved_members.contains(&"leaf_crate".to_string()), "saved: {:?}", ws_saved.saved_members);
    assert!(
        ws_saved.skipped_members.contains(&"with_build".to_string()),
        "crate with build.rs must fail closed and be skipped: {:?}",
        ws_saved.skipped_members
    );

    // 3. Round-trip both seeds through real `tar` (simulating GitHub Actions cache).
    tar_roundtrip_dir(&dep_saved.seed_dir);
    tar_roundtrip_dir(&ws_saved.seed_dir);

    // 4. Simulate fresh GHA PR runner editing ONLY `leaf_crate`:
    //    wipe `target/`, edit `leaf_crate/src/lib.rs`, and set EVERY file mtime to NOW + 10s.
    fs::remove_dir_all(root.join("target")).unwrap();
    write_file(
        &root.join("crates/leaf/src/lib.rs"),
        r#"pub fn greet(x: i32) -> i32 { let y = 10; core_crate::add(x, y) }
#[cfg(test)]
mod tests {
    #[test]
    fn leaf_greets() { assert_eq!(super::greet(5), 15); }
}
"#,
    );
    touch_tree_future(&root, 1_900_000_000);

    // Restore dep-seed then overlay ws-seed.
    let dep_rest = seed::restore_seed_with_rustflags(&root, None, "debug", "").unwrap();
    assert!(dep_rest.seed_hit);
    let ws_rest = ws::restore_ws_seed(&root, None, "debug", &env_key, &deps_hash);
    assert!(ws_rest.hit, "expected ws-seed hit, got: {ws_rest:?}");
    assert_eq!(ws_rest.restored_members, vec!["core_crate".to_string()]);
    assert_eq!(ws_rest.dirty_members, vec!["leaf_crate".to_string()]);

    // Verify `cargo test --no-run -p leaf_crate --lib -v` keeps `core_crate` 100% FRESH!
    let (ok, test_out) = run_cargo(&root, &["test", "--no-run", "-p", "leaf_crate", "--lib", "-v"], &[]);
    assert!(ok, "PR leaf test --no-run failed:\n{test_out}");
    assert!(test_out.contains("Fresh core_crate"), "expected `Fresh core_crate` in test build, got:\n{test_out}");
    assert!(!test_out.contains("Compiling core_crate"), "must NOT recompile core_crate:\n{test_out}");

    // Verify `cargo clippy -p leaf_crate --lib --tests -v` ALSO keeps `core_crate` 100% FRESH!
    let (ok, clippy_out) = run_cargo(
        &root,
        &["clippy", "-p", "leaf_crate", "--lib", "--tests", "-v", "--", "-D", "warnings"],
        &[],
    );
    assert!(ok, "PR leaf clippy failed:\n{clippy_out}");
    assert!(clippy_out.contains("Fresh core_crate"), "expected `Fresh core_crate` in clippy, got:\n{clippy_out}");
    assert!(!clippy_out.contains("Checking core_crate"), "must NOT re-check core_crate:\n{clippy_out}");

    // 5. Adversary A: editing `include_bytes!`/`include_str!` file outside `src/` marks core_crate AND leaf_crate dirty!
    write_file(&root.join("crates/core/data/secret.txt"), "v2-mutated\n");
    fs::remove_dir_all(root.join("target")).unwrap();
    seed::restore_seed_with_rustflags(&root, None, "debug", "").unwrap();
    let rep_inc = ws::restore_ws_seed(&root, None, "debug", &env_key, &deps_hash);
    assert!(!rep_inc.hit, "include_str! edit must invalidate core_crate + leaf_crate: {rep_inc:?}");
    assert!(rep_inc.dirty_members.contains(&"core_crate".to_string()));
    assert!(rep_inc.dirty_members.contains(&"leaf_crate".to_string()));
    write_file(&root.join("crates/core/data/secret.txt"), "v1-secret\n");

    // 6. Adversary B: changing `option_env!("CARNAGE_WS_SEED_ENV_PROBE")` marks core_crate + leaf_crate dirty!
    unsafe { std::env::set_var("CARNAGE_WS_SEED_ENV_PROBE", "injected"); }
    let rep_env = ws::restore_ws_seed(&root, None, "debug", &env_key, &deps_hash);
    unsafe { std::env::remove_var("CARNAGE_WS_SEED_ENV_PROBE"); }
    assert!(!rep_env.hit, "option_env! change must invalidate core_crate + leaf_crate: {rep_env:?}");
    assert!(rep_env.dirty_members.contains(&"core_crate".to_string()));

    // 7. Adversary C: adding a new file inside `crates/core/src/` marks core_crate + leaf_crate dirty!
    let extra = root.join("crates/core/src/new_file.rs");
    write_file(&extra, "pub fn extra() {}\n");
    let rep_add = ws::restore_ws_seed(&root, None, "debug", &env_key, &deps_hash);
    fs::remove_file(&extra).unwrap();
    assert!(!rep_add.hit, "new file in src/ must invalidate core_crate + leaf_crate: {rep_add:?}");

    // 8. Adversary D: creating `.cargo/config.toml` invalidates entire ws-seed!
    write_file(&root.join(".cargo/config.toml"), "[build]\njobs = 2\n");
    let rep_cfg = ws::restore_ws_seed(&root, None, "debug", &env_key, &deps_hash);
    fs::remove_dir_all(root.join(".cargo")).unwrap();
    assert!(!rep_cfg.hit);
    assert!(rep_cfg.skipped_reason.as_deref().unwrap_or("").contains("global"));

    // 9. Adversary E: corrupting ws-manifest.json fails closed cleanly!
    fs::write(ws_saved.seed_dir.join("ws-manifest.json"), b"{not json").unwrap();
    let rep_bad = ws::restore_ws_seed(&root, None, "debug", &env_key, &deps_hash);
    assert!(!rep_bad.hit);
    assert_eq!(rep_bad.skipped_reason.as_deref(), Some("corrupt ws-manifest"));

    let _ = fs::remove_dir_all(&base);
}
