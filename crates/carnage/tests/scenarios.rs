//! Drop-in multi-crate regression scenarios (`fixtures/scenarios/<name>/{base,edit}`).
//!
//! To report or lock a bug, add a folder under `fixtures/scenarios/<name>/` with:
//! - `base/`: a normal Cargo workspace
//! - `edit/`: files to overlay onto `base/`
//!
//! This test runs both plain `cargo` and `carnage` in separate temp workspaces
//! and fails if their `check` or `test` verdicts disagree.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn carnage_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_carnage"))
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        let from = entry.path();
        let to = dst.join(name);
        if from.is_dir() {
            copy_tree(&from, &to);
        } else {
            // Write bytes instead of fs::copy so macOS APFS does not preserve stale fixture mtimes.
            fs::write(&to, fs::read(&from).unwrap()).unwrap();
        }
    }
}

fn run_cmd(dir: &Path, bin: &Path, args: &[&str], env_pairs: &[(&str, &str)]) -> (bool, String) {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir(dir)
        .env("CARGO_TERM_COLOR", "never")
        .env_remove("RUSTFLAGS");
    for (k, v) in env_pairs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn command");
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), combined)
}

fn run_one_scenario(scenario_dir: &Path) {
    let name = scenario_dir.file_name().unwrap().to_string_lossy();
    let base = scenario_dir.join("base");
    let edit = scenario_dir.join("edit");
    assert!(base.is_dir(), "scenario `{name}` missing base/");
    assert!(edit.is_dir(), "scenario `{name}` missing edit/");

    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "carnage_scenario_{name}_{}_{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    let oracle_ws = root.join("oracle-ws");
    let cand_ws = root.join("cand-ws");
    let oracle_target = root.join("oracle-target");
    let cand_target = root.join("cand-target");
    let cand_cache = root.join("cand-cache");
    copy_tree(&base, &oracle_ws);
    copy_tree(&base, &cand_ws);

    let bin = carnage_bin();
    let oracle_env = [
        ("CARGO_TARGET_DIR", oracle_target.to_str().unwrap()),
        ("RUSTC_WRAPPER", ""),
        ("RUSTC_WORKSPACE_WRAPPER", ""),
    ];
    let cand_env = [
        ("CARGO_TARGET_DIR", cand_target.to_str().unwrap()),
        ("CARNAGE_CACHE_DIR", cand_cache.to_str().unwrap()),
    ];

    // Warm clean baseline on both isolated lanes (dev + test profiles).
    let (base_c_ok, base_c_out) =
        run_cmd(&oracle_ws, Path::new("cargo"), &["check", "--workspace"], &oracle_env);
    assert!(base_c_ok, "scenario `{name}` baseline cargo check failed:\n{base_c_out}");
    let (base_ok, base_out) =
        run_cmd(&oracle_ws, Path::new("cargo"), &["test", "--workspace"], &oracle_env);
    assert!(base_ok, "scenario `{name}` baseline cargo test failed:\n{base_out}");
    let (warm_c, warm_co) =
        run_cmd(&cand_ws, &bin, &["check", "-w", cand_ws.to_str().unwrap()], &cand_env);
    assert!(warm_c, "scenario `{name}` baseline carnage check failed:\n{warm_co}");
    let (warm_t, warm_to) =
        run_cmd(&cand_ws, &bin, &["test", "-w", cand_ws.to_str().unwrap()], &cand_env);
    assert!(warm_t, "scenario `{name}` baseline carnage test failed:\n{warm_to}");

    // Apply edit overlay to both workspaces.
    copy_tree(&edit, &oracle_ws);
    copy_tree(&edit, &cand_ws);

    let (cargo_check_ok, cargo_check_out) =
        run_cmd(&oracle_ws, Path::new("cargo"), &["check", "--workspace"], &oracle_env);
    let (carnage_check_ok, carnage_check_out) =
        run_cmd(&cand_ws, &bin, &["check", "-w", cand_ws.to_str().unwrap()], &cand_env);
    assert_eq!(
        carnage_check_ok, cargo_check_ok,
        "scenario `{name}` CHECK DIVERGENCE: cargo={cargo_check_ok}, carnage={carnage_check_ok}\n--- cargo ---\n{cargo_check_out}\n--- carnage ---\n{carnage_check_out}"
    );

    let (cargo_test_ok, cargo_test_out) =
        run_cmd(&oracle_ws, Path::new("cargo"), &["test", "--workspace"], &oracle_env);
    let (carnage_test_ok, carnage_test_out) =
        run_cmd(&cand_ws, &bin, &["test", "-w", cand_ws.to_str().unwrap()], &cand_env);
    assert_eq!(
        carnage_test_ok, cargo_test_ok,
        "scenario `{name}` TEST DIVERGENCE: cargo={cargo_test_ok}, carnage={carnage_test_ok}\n--- cargo ---\n{cargo_test_out}\n--- carnage ---\n{carnage_test_out}"
    );

    let _ = run_cmd(&cand_ws, &bin, &["stop", "-w", cand_ws.to_str().unwrap()], &cand_env);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn all_scenarios_match_cargo() {
    let dir = repo_root().join("fixtures/scenarios");
    let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("read fixtures/scenarios/")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    entries.sort();
    assert!(
        !entries.is_empty(),
        "fixtures/scenarios/ must contain at least one scenario"
    );
    for scenario in entries {
        run_one_scenario(&scenario);
    }
}
