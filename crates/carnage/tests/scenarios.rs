//! Drop-in multi-crate regression scenarios (`fixtures/scenarios/<name>/{base,edit}`).
//!
//! To report or lock a bug, add a folder under `fixtures/scenarios/<name>/` with:
//! - `base/`: a normal Cargo workspace
//! - `edit/`: files to overlay onto `base/`
//! - `expect.json` (optional): strict HotRunner / mode / failure / worker-survival assertions
//!
//! This test runs plain `cargo` and isolated `carnage check` + `carnage test` workspaces
//! and fails if their verdicts disagree or if required HotRunner expectations regress.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Deserialize;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Default, Deserialize)]
struct ScenarioExpect {
    #[serde(default)]
    hot_runner_ready: Option<bool>,
    #[serde(default)]
    test_mode: Option<String>,
    #[serde(default)]
    tests_failed: Option<Vec<String>>,
    #[serde(default)]
    expect_no_fallback: bool,
    #[serde(default)]
    verify_worker_survives: bool,
}

struct CmdOutput {
    ok: bool,
    code: Option<i32>,
    stdout: String,
    stderr: String,
    combined: String,
}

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

fn restore_edited_files(base: &Path, edit: &Path, dst: &Path) {
    for entry in fs::read_dir(edit).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        let edit_path = entry.path();
        let base_path = base.join(&name);
        let dst_path = dst.join(&name);
        if edit_path.is_dir() {
            restore_edited_files(&base_path, &edit_path, &dst_path);
        } else if base_path.is_file() {
            fs::write(&dst_path, fs::read(&base_path).unwrap()).unwrap();
        }
    }
}

fn run_cmd(dir: &Path, bin: &Path, args: &[&str], env_pairs: &[(&str, &str)]) -> CmdOutput {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir(dir)
        .env("CARGO_TERM_COLOR", "never")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    for (k, v) in env_pairs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn command");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let combined = format!("{stdout}\n{stderr}");
    CmdOutput {
        ok: out.status.success(),
        code: out.status.code(),
        stdout,
        stderr,
        combined,
    }
}

fn parse_json_stdout(name: &str, label: &str, out: &CmdOutput) -> serde_json::Value {
    serde_json::from_str(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "scenario `{name}` {label} did not emit valid JSON ({e}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
            out.stdout, out.stderr
        )
    })
}

fn run_one_scenario(scenario_dir: &Path) {
    let name = scenario_dir.file_name().unwrap().to_string_lossy();
    let base = scenario_dir.join("base");
    let edit = scenario_dir.join("edit");
    assert!(base.is_dir(), "scenario `{name}` missing base/");
    assert!(edit.is_dir(), "scenario `{name}` missing edit/");

    let expect_path = scenario_dir.join("expect.json");
    let expect: ScenarioExpect = if expect_path.is_file() {
        let raw = fs::read_to_string(&expect_path).unwrap();
        serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("scenario `{name}` invalid expect.json: {e}"))
    } else {
        ScenarioExpect::default()
    };

    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "carnage_scenario_{name}_{}_{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    let oracle_ws = root.join("oracle-ws");
    let cand_check_ws = root.join("cand-check-ws");
    let cand_test_ws = root.join("cand-test-ws");
    let oracle_target = root.join("oracle-target");
    let cand_check_target = root.join("cand-check-target");
    let cand_check_cache = root.join("cand-check-cache");
    let cand_test_target = root.join("cand-test-target");
    let cand_test_cache = root.join("cand-test-cache");
    copy_tree(&base, &oracle_ws);
    copy_tree(&base, &cand_check_ws);
    copy_tree(&base, &cand_test_ws);

    let bin = carnage_bin();
    let oracle_env = [
        ("CARGO_TARGET_DIR", oracle_target.to_str().unwrap()),
        ("RUSTC_WRAPPER", ""),
        ("RUSTC_WORKSPACE_WRAPPER", ""),
    ];
    let cand_check_env = [
        ("CARGO_TARGET_DIR", cand_check_target.to_str().unwrap()),
        ("CARNAGE_CACHE_DIR", cand_check_cache.to_str().unwrap()),
    ];
    let cand_test_env = [
        ("CARGO_TARGET_DIR", cand_test_target.to_str().unwrap()),
        ("CARNAGE_CACHE_DIR", cand_test_cache.to_str().unwrap()),
        ("CARNAGE_HOT_RUNNER_WAIT_SECS", "120"),
    ];

    // Warm clean baseline on all 3 isolated lanes (cargo oracle, carnage check, carnage test).
    let base_c = run_cmd(
        &oracle_ws,
        Path::new("cargo"),
        &["check", "--workspace"],
        &oracle_env,
    );
    assert!(
        base_c.ok,
        "scenario `{name}` baseline cargo check failed:\n{}",
        base_c.combined
    );
    let base_t = run_cmd(
        &oracle_ws,
        Path::new("cargo"),
        &["test", "--workspace"],
        &oracle_env,
    );
    assert!(
        base_t.ok,
        "scenario `{name}` baseline cargo test failed:\n{}",
        base_t.combined
    );

    let warm_c = run_cmd(
        &cand_check_ws,
        &bin,
        &["check", "-w", cand_check_ws.to_str().unwrap()],
        &cand_check_env,
    );
    assert!(
        warm_c.ok,
        "scenario `{name}` baseline carnage check failed:\n{}",
        warm_c.combined
    );

    let warm_t = run_cmd(
        &cand_test_ws,
        &bin,
        &["test", "--json", "-w", cand_test_ws.to_str().unwrap()],
        &cand_test_env,
    );
    assert!(
        warm_t.ok,
        "scenario `{name}` baseline carnage test failed:\n{}",
        warm_t.combined
    );

    if let Some(want_ready) = expect.hot_runner_ready {
        let status_out = run_cmd(
            &cand_test_ws,
            &bin,
            &["status", "--json", "-w", cand_test_ws.to_str().unwrap()],
            &cand_test_env,
        );
        assert!(
            status_out.ok,
            "scenario `{name}` status failed:\n{}",
            status_out.combined
        );
        let st = parse_json_stdout(&name, "status --json", &status_out);
        assert_eq!(
            st["hot_runner_ready"].as_bool(),
            Some(want_ready),
            "scenario `{name}` hot_runner_ready mismatch (status={st})"
        );
        if want_ready {
            assert!(
                st["hot_runner_error"].is_null(),
                "scenario `{name}` expected no hot_runner_error, got: {}",
                st["hot_runner_error"]
            );
        }
    }

    // Apply edit overlay independently to oracle, check, and test workspaces so
    // `carnage check` never invalidates `HotRunner` before `carnage test` executes.
    copy_tree(&edit, &oracle_ws);
    copy_tree(&edit, &cand_check_ws);
    copy_tree(&edit, &cand_test_ws);

    let cargo_check = run_cmd(
        &oracle_ws,
        Path::new("cargo"),
        &["check", "--workspace"],
        &oracle_env,
    );
    let carnage_check = run_cmd(
        &cand_check_ws,
        &bin,
        &["check", "-w", cand_check_ws.to_str().unwrap()],
        &cand_check_env,
    );
    assert!(
        carnage_check.code.is_some(),
        "scenario `{name}` carnage check terminated by signal:\n{}",
        carnage_check.combined
    );
    assert_eq!(
        carnage_check.ok, cargo_check.ok,
        "scenario `{name}` CHECK DIVERGENCE: cargo={}, carnage={}\n--- cargo ---\n{}\n--- carnage ---\n{}",
        cargo_check.ok, carnage_check.ok, cargo_check.combined, carnage_check.combined
    );

    let cargo_test = run_cmd(
        &oracle_ws,
        Path::new("cargo"),
        &["test", "--workspace"],
        &oracle_env,
    );
    let carnage_test = run_cmd(
        &cand_test_ws,
        &bin,
        &["test", "--json", "-w", cand_test_ws.to_str().unwrap()],
        &cand_test_env,
    );
    assert!(
        carnage_test.code.is_some(),
        "scenario `{name}` carnage test terminated by signal:\n{}",
        carnage_test.combined
    );
    assert_eq!(
        carnage_test.ok, cargo_test.ok,
        "scenario `{name}` TEST DIVERGENCE: cargo={}, carnage={}\n--- cargo ---\n{}\n--- carnage ---\n{}",
        cargo_test.ok, carnage_test.ok, cargo_test.combined, carnage_test.combined
    );

    let report = parse_json_stdout(&name, "edited test --json", &carnage_test);
    assert_eq!(
        report["ok"].as_bool(),
        Some(cargo_test.ok),
        "scenario `{name}` JSON report ok diverged from cargo:\n{report}"
    );
    if !cargo_test.ok {
        assert_ne!(
            report["exit_code"].as_i64(),
            Some(0),
            "scenario `{name}` failing test reported zero exit_code:\n{report}"
        );
    }
    if let Some(want_mode) = expect.test_mode.as_deref() {
        assert_eq!(
            report["mode"].as_str(),
            Some(want_mode),
            "scenario `{name}` expected mode `{want_mode}`, got:\n{report}"
        );
    }
    if expect.expect_no_fallback {
        assert!(
            report["fallback_reason"].is_null(),
            "scenario `{name}` unexpected fallback_reason:\n{report}"
        );
    }
    if let Some(want_failed) = expect.tests_failed.as_ref() {
        let mut got_failed: Vec<String> = report["tests_failed"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let mut expected_sorted = want_failed.clone();
        got_failed.sort();
        expected_sorted.sort();
        assert_eq!(
            got_failed, expected_sorted,
            "scenario `{name}` tests_failed mismatch:\n{report}"
        );
    }

    if expect.verify_worker_survives {
        // Restore only the edited files back to baseline so build inputs like Cargo.toml keep their mtime,
        // and confirm HotRunner still handles the next edit cleanly on daemon-hot-patch.
        restore_edited_files(&base, &edit, &cand_test_ws);
        let recovered = run_cmd(
            &cand_test_ws,
            &bin,
            &["test", "--json", "-w", cand_test_ws.to_str().unwrap()],
            &cand_test_env,
        );
        assert!(
            recovered.ok,
            "scenario `{name}` post-failure recovery test failed:\n{}",
            recovered.combined
        );
        let rec_report = parse_json_stdout(&name, "recovery test --json", &recovered);
        assert_eq!(
            rec_report["mode"].as_str(),
            Some("daemon-hot-patch"),
            "scenario `{name}` worker did not stay on daemon-hot-patch after failure:\n{rec_report}"
        );
        assert!(
            rec_report["fallback_reason"].is_null(),
            "scenario `{name}` unexpected recovery fallback:\n{rec_report}"
        );
    }

    let _ = run_cmd(
        &cand_check_ws,
        &bin,
        &["stop", "-w", cand_check_ws.to_str().unwrap()],
        &cand_check_env,
    );
    let _ = run_cmd(
        &cand_test_ws,
        &bin,
        &["stop", "-w", cand_test_ws.to_str().unwrap()],
        &cand_test_env,
    );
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
