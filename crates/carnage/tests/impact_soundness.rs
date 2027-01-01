//! Adversarial 13-fixture soundness suite + `git-mq` JSON v1 batch tests for `carnage impact`.
//!
//! Every fixture builds a real git + Cargo workspace, injects a real breaking edit, and
//! verifies 0 false greens (either the broken test is explicitly selected, or a fail-closed
//! boundary / crate closure / full-workspace verdict triggers).
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use carnage::ci::scope::{CiScopeMode, classify_ci_diff, classify_ci_diff_for_plan};
use carnage::ci::{CiOptions, build_ci_plan};
use carnage::impact::format::{GitMqChange, GitMqFileChange, GitMqImpactRequest};
use carnage::impact::graph::BoundaryKind;
use carnage::impact::{ImpactMode, compute_git_mq_batch, compute_impact};

static SEQ: AtomicUsize = AtomicUsize::new(0);

struct TempRepo {
    dir: PathBuf,
}

impl TempRepo {
    fn new(name: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "carnage_impact_nemesis_{name}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let repo = Self { dir };
        repo.git(&["init", "-q", "-b", "main"]);
        repo.git(&["config", "user.email", "nemesis@carnage.test"]);
        repo.git(&["config", "user.name", "Nemesis"]);
        repo
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.dir.join(rel);
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn remove(&self, rel: &str) {
        fs::remove_file(self.dir.join(rel)).unwrap();
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(&self.dir)
            .output()
            .expect("git spawn");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn commit(&self, msg: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", msg]);
        self.git(&["rev-parse", "HEAD"])
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn init_two_crate_workspace(repo: &TempRepo, core_lib: &str, app_lib: &str) {
    repo.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/core\", \"crates/app\"]\nresolver = \"2\"\n",
    );
    repo.write(
        "crates/core/Cargo.toml",
        "[package]\nname = \"core_crate\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    repo.write("crates/core/src/lib.rs", core_lib);
    repo.write(
        "crates/app/Cargo.toml",
        "[package]\nname = \"app_crate\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ncore_crate = { path = \"../core\" }\n",
    );
    repo.write("crates/app/src/lib.rs", app_lib);
    let _ = Command::new("cargo")
        .arg("generate-lockfile")
        .current_dir(repo.path())
        .output();
}

#[test]
fn body_only_narrows_to_reachable_test_and_skips_rdep_clippy() {
    let repo = TempRepo::new("body_only");
    init_two_crate_workspace(
        &repo,
        r#"
pub fn compute(x: i32) -> i32 { x + 1 }
pub fn other(x: i32) -> i32 { x * 2 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn test_compute() { assert_eq!(compute(2), 3); }
    #[test] fn test_other() { assert_eq!(other(2), 4); }
}
"#,
        "pub fn use_other() -> i32 { core_crate::other(3) }\n#[test] fn app_t() { assert_eq!(use_other(), 6); }\n",
    );
    let base = repo.commit("base");
    repo.write(
        "crates/core/src/lib.rs",
        r#"
pub fn compute(x: i32) -> i32 { x + 99 }
pub fn other(x: i32) -> i32 { x * 2 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn test_compute() { assert_eq!(compute(2), 3); }
    #[test] fn test_other() { assert_eq!(other(2), 4); }
}
"#,
    );
    let head = repo.commit("edit body");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    assert_eq!(rep.mode, ImpactMode::BodyOnly, "{rep:?}");
    assert!(rep.fast_lane);
    assert!(rep.targets.contains(&"clippy:core_crate:lib".to_string()));
    assert!(!rep.targets.iter().any(|t| t.starts_with("clippy:app_crate")));
    assert!(rep.targets.contains(&"test:core_crate:lib::tests::test_compute".to_string()));
    assert!(!rep.targets.contains(&"test:core_crate:lib::tests::test_other".to_string()));
    assert!(rep.targets.contains(&"doc:core_crate".to_string()));
}

#[test]
fn nemesis_01_drop_trait_caller_fails_closed() {
    let repo = TempRepo::new("drop");
    init_two_crate_workspace(
        &repo,
        "fn cleanup() {}\npub struct Guard;\nimpl Drop for Guard { fn drop(&mut self) { cleanup(); } }\n#[test] fn t() { let _g = Guard; }\n",
        "pub fn a() {}\n",
    );
    let base = repo.commit("base");
    repo.write(
        "crates/core/src/lib.rs",
        "fn cleanup() { panic!(\"boom\"); }\npub struct Guard;\nimpl Drop for Guard { fn drop(&mut self) { cleanup(); } }\n#[test] fn t() { let _g = Guard; }\n",
    );
    let head = repo.commit("break drop");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    assert_eq!(rep.mode, ImpactMode::Full, "{rep:?}");
    assert_eq!(rep.boundary_hit.as_ref().map(|b| b.boundary), Some(BoundaryKind::ImplicitDispatch));
    assert_eq!(rep.targets, vec!["full".to_string()]);
}

#[test]
fn nemesis_02_display_trait_caller_fails_closed() {
    let repo = TempRepo::new("display");
    init_two_crate_workspace(
        &repo,
        "fn fmt_val() -> &'static str { \"ok\" }\npub struct Tag;\nimpl std::fmt::Display for Tag { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(fmt_val()) } }\n#[test] fn t() { assert_eq!(format!(\"{}\", Tag), \"ok\"); }\n",
        "pub fn a() {}\n",
    );
    let base = repo.commit("base");
    repo.write(
        "crates/core/src/lib.rs",
        "fn fmt_val() -> &'static str { \"bad\" }\npub struct Tag;\nimpl std::fmt::Display for Tag { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(fmt_val()) } }\n#[test] fn t() { assert_eq!(format!(\"{}\", Tag), \"ok\"); }\n",
    );
    let head = repo.commit("break display");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    assert_eq!(rep.mode, ImpactMode::Full, "{rep:?}");
    assert_eq!(rep.boundary_hit.as_ref().map(|b| b.boundary), Some(BoundaryKind::ImplicitDispatch));
}

#[test]
fn nemesis_03_dyn_trait_dispatch_fails_closed() {
    let repo = TempRepo::new("dyn_trait");
    init_two_crate_workspace(
        &repo,
        "fn work() -> i32 { 1 }\npub trait Job { fn run(&self) -> i32; }\npub struct Real;\nimpl Job for Real { fn run(&self) -> i32 { work() } }\n#[test] fn t() { let j: &dyn Job = &Real; assert_eq!(j.run(), 1); }\n",
        "pub fn a() {}\n",
    );
    let base = repo.commit("base");
    repo.write(
        "crates/core/src/lib.rs",
        "fn work() -> i32 { 2 }\npub trait Job { fn run(&self) -> i32; }\npub struct Real;\nimpl Job for Real { fn run(&self) -> i32 { work() } }\n#[test] fn t() { let j: &dyn Job = &Real; assert_eq!(j.run(), 1); }\n",
    );
    let head = repo.commit("break dyn");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    assert_eq!(rep.mode, ImpactMode::Full, "{rep:?}");
    assert_eq!(rep.boundary_hit.as_ref().map(|b| b.boundary), Some(BoundaryKind::ImplicitDispatch));
}

#[test]
fn nemesis_04_static_lazylock_init_fails_closed() {
    let repo = TempRepo::new("static_lazy");
    init_two_crate_workspace(
        &repo,
        "use std::sync::LazyLock;\nfn init_val() -> i32 { 7 }\nstatic VAL: LazyLock<i32> = LazyLock::new(init_val);\n#[test] fn t() { assert_eq!(*VAL, 7); }\n",
        "pub fn a() {}\n",
    );
    let base = repo.commit("base");
    repo.write(
        "crates/core/src/lib.rs",
        "use std::sync::LazyLock;\nfn init_val() -> i32 { 8 }\nstatic VAL: LazyLock<i32> = LazyLock::new(init_val);\n#[test] fn t() { assert_eq!(*VAL, 7); }\n",
    );
    let head = repo.commit("break static");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    assert_eq!(rep.mode, ImpactMode::Full, "{rep:?}");
    assert_eq!(rep.boundary_hit.as_ref().map(|b| b.boundary), Some(BoundaryKind::ImplicitEntry));
}

#[test]
fn nemesis_05_custom_macro_fails_closed_or_traces_local_macro() {
    let repo = TempRepo::new("custom_macro");
    init_two_crate_workspace(
        &repo,
        "fn secret() -> i32 { 1 }\nmacro_rules! hidden_call { () => { secret() }; }\n#[test] fn t_macro() { assert_eq!(hidden_call!(), 1); }\n#[test] fn t_other() { assert_eq!(2, 2); }\n",
        "pub fn a() {}\n",
    );
    let base = repo.commit("base");
    repo.write(
        "crates/core/src/lib.rs",
        "fn secret() -> i32 { 9 }\nmacro_rules! hidden_call { () => { secret() }; }\n#[test] fn t_macro() { assert_eq!(hidden_call!(), 1); }\n#[test] fn t_other() { assert_eq!(2, 2); }\n",
    );
    let head = repo.commit("break macro target");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    // Must include `t_macro` (either scoped via macro node or fail-closed to all).
    let catches_t_macro = rep.targets.contains(&"test:core_crate:lib::t_macro".to_string())
        || rep.targets.contains(&"test:core_crate:all".to_string())
        || rep.mode == ImpactMode::Full;
    assert!(catches_t_macro, "false green on local macro: {rep:?}");
}

#[test]
fn nemesis_06_use_as_rename_across_crates_is_caught() {
    let repo = TempRepo::new("use_as");
    init_two_crate_workspace(
        &repo,
        "pub fn real_fn() -> i32 { 1 }\n",
        "use core_crate::real_fn as aliased_fn;\n#[test] fn app_aliased() { assert_eq!(aliased_fn(), 1); }\n#[test] fn app_unrelated() { assert_eq!(2, 2); }\n",
    );
    let base = repo.commit("base");
    repo.write("crates/core/src/lib.rs", "pub fn real_fn() -> i32 { 99 }\n");
    let head = repo.commit("break aliased");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    assert!(
        rep.targets.contains(&"test:app_crate:lib::app_aliased".to_string())
            || rep.targets.contains(&"test:app_crate:all".to_string()),
        "missed aliased cross-crate caller: {rep:?}"
    );
}

#[test]
fn nemesis_07_cli_bin_main_reachability_fails_closed() {
    let repo = TempRepo::new("cli_bin");
    init_two_crate_workspace(
        &repo,
        "pub fn run_cli() -> i32 { 0 }\n",
        "pub fn noop() {}\n",
    );
    repo.write(
        "crates/core/src/main.rs",
        "fn main() { std::process::exit(core_crate::run_cli()); }\n",
    );
    repo.write(
        "crates/core/tests/cli_e2e.rs",
        "#[test] fn spawns_bin() { let st = std::process::Command::new(env!(\"CARGO_BIN_EXE_core_crate\")).status().unwrap(); assert!(st.success()); }\n",
    );
    let base = repo.commit("base");
    repo.write("crates/core/src/lib.rs", "pub fn run_cli() -> i32 { 1 }\n");
    let head = repo.commit("break cli");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    assert_eq!(rep.mode, ImpactMode::Full, "{rep:?}");
    assert_eq!(rep.boundary_hit.as_ref().map(|b| b.boundary), Some(BoundaryKind::ImplicitEntry));
    assert_eq!(rep.targets, vec!["full".to_string()]);
}

#[test]
fn nemesis_08_doctest_always_preserved_on_body_only() {
    let repo = TempRepo::new("doctest");
    init_two_crate_workspace(
        &repo,
        "/// ```\n/// assert_eq!(core_crate::double(2), 4);\n/// ```\npub fn double(x: i32) -> i32 { x * 2 }\n",
        "pub fn a() {}\n",
    );
    let base = repo.commit("base");
    repo.write(
        "crates/core/src/lib.rs",
        "/// ```\n/// assert_eq!(core_crate::double(2), 4);\n/// ```\npub fn double(x: i32) -> i32 { x * 3 }\n",
    );
    let head = repo.commit("break doctest");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    assert!(
        rep.targets.contains(&"doc:core_crate".to_string()) || rep.mode == ImpactMode::Full,
        "doctest skipped: {rep:?}"
    );
}

#[test]
fn nemesis_09_harness_false_test_always_included() {
    let repo = TempRepo::new("harness_false");
    repo.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/core\", \"crates/app\"]\nresolver = \"2\"\n",
    );
    repo.write(
        "crates/core/Cargo.toml",
        "[package]\nname = \"core_crate\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[[test]]\nname = \"custom_harness\"\nharness = false\n",
    );
    repo.write("crates/core/src/lib.rs", "pub fn val() -> i32 { 1 }\n");
    repo.write(
        "crates/core/tests/custom_harness.rs",
        "fn main() { assert_eq!(core_crate::val(), 1); }\n",
    );
    repo.write(
        "crates/app/Cargo.toml",
        "[package]\nname = \"app_crate\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    repo.write("crates/app/src/lib.rs", "pub fn a() {}\n");
    let base = repo.commit("base");
    repo.write("crates/core/src/lib.rs", "pub fn val() -> i32 { 2 }\n");
    let head = repo.commit("break harness");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    assert!(
        rep.targets.contains(&"test:core_crate:custom_harness".to_string())
            || rep.targets.contains(&"test:core_crate:all".to_string()),
        "harness=false test skipped: {rep:?}"
    );
}

#[test]
fn nemesis_10_ffi_no_mangle_export_fails_closed() {
    let repo = TempRepo::new("ffi_export");
    init_two_crate_workspace(
        &repo,
        "fn inner() -> i32 { 1 }\n#[unsafe(no_mangle)]\npub extern \"C\" fn c_entry() -> i32 { inner() }\n",
        "pub fn a() {}\n",
    );
    let base = repo.commit("base");
    repo.write(
        "crates/core/src/lib.rs",
        "fn inner() -> i32 { 2 }\n#[unsafe(no_mangle)]\npub extern \"C\" fn c_entry() -> i32 { inner() }\n",
    );
    let head = repo.commit("break ffi");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    assert_eq!(rep.mode, ImpactMode::Full, "{rep:?}");
    assert_eq!(rep.boundary_hit.as_ref().map(|b| b.boundary), Some(BoundaryKind::ImplicitEntry));
}

#[test]
fn nemesis_11_line_macro_shift_on_whitespace_edit_fails_closed() {
    let repo = TempRepo::new("line_shift");
    init_two_crate_workspace(
        &repo,
        "pub fn f() -> u32 { 1 }\n#[test] fn checks_line() { assert_eq!(line!(), 2); }\n",
        "pub fn a() {}\n",
    );
    let base = repo.commit("base");
    repo.write(
        "crates/core/src/lib.rs",
        "\n\npub fn f() -> u32 { 1 }\n#[test] fn checks_line() { assert_eq!(line!(), 2); }\n",
    );
    let head = repo.commit("shift lines");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    assert_eq!(rep.mode, ImpactMode::Full, "{rep:?}");
    assert_eq!(rep.boundary_hit.as_ref().map(|b| b.boundary), Some(BoundaryKind::NonTestTarget));
}

#[test]
fn nemesis_12_test_calling_another_test_on_test_only_edit() {
    let repo = TempRepo::new("test_calls_test");
    init_two_crate_workspace(
        &repo,
        "#[test] fn test_a() { assert_eq!(1, 1); }\n#[test] fn test_b() { test_a(); }\n#[test] fn test_c() { assert_eq!(2, 2); }\n",
        "pub fn a() {}\n",
    );
    let base = repo.commit("base");
    repo.write(
        "crates/core/src/lib.rs",
        "#[test] fn test_a() { assert_eq!(1, 2); }\n#[test] fn test_b() { test_a(); }\n#[test] fn test_c() { assert_eq!(2, 2); }\n",
    );
    let head = repo.commit("edit test_a");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    assert_eq!(rep.mode, ImpactMode::TestOnly, "{rep:?}");
    assert!(rep.targets.contains(&"test:core_crate:lib::test_a".to_string()));
    assert!(rep.targets.contains(&"test:core_crate:lib::test_b".to_string()));
    assert!(!rep.targets.contains(&"test:core_crate:lib::test_c".to_string()));
}

#[test]
fn nemesis_13_added_and_removed_standalone_vs_path_referenced_test() {
    let repo = TempRepo::new("add_del_test");
    init_two_crate_workspace(&repo, "pub fn x() -> i32 { 1 }\n", "pub fn a() {}\n");
    let base = repo.commit("base");

    // 13a: Adding a standalone unreferenced integration test narrows to `--test solo`.
    repo.write(
        "crates/core/tests/solo.rs",
        "#[test] fn ok() { assert_eq!(core_crate::x(), 1); }\n",
    );
    let h_add = repo.commit("add solo test");
    let rep_add = compute_impact(repo.path(), "pull_request", Some(&base), &h_add, false);
    assert_eq!(rep_add.mode, ImpactMode::TestOnly, "{rep_add:?}");
    assert!(rep_add.targets.contains(&"test:core_crate:solo".to_string()));
    assert!(rep_add.targets.contains(&"clippy:core_crate:test:solo".to_string()));

    // 13b: Deleting an unreferenced standalone integration test skips build/tests.
    repo.remove("crates/core/tests/solo.rs");
    let h_del = repo.commit("remove solo test");
    let rep_del = compute_impact(repo.path(), "pull_request", Some(&h_add), &h_del, false);
    assert_eq!(rep_del.mode, ImpactMode::NoChange, "{rep_del:?}");
    assert!(rep_del.targets.is_empty());

    // 13c: Deleting a test referenced via `#[path = ...]` fails closed!
    repo.write("crates/core/tests/shared.rs", "pub fn shared_ok() -> bool { true }\n");
    repo.write(
        "crates/core/tests/consumer.rs",
        "#[path = \"shared.rs\"] mod shared;\n#[test] fn uses_shared() { assert!(shared::shared_ok()); }\n",
    );
    let h_with_ref = repo.commit("add shared + consumer");
    repo.remove("crates/core/tests/shared.rs");
    let h_del_ref = repo.commit("delete referenced shared.rs");
    let rep_ref = compute_impact(repo.path(), "pull_request", Some(&h_with_ref), &h_del_ref, false);
    assert_ne!(rep_ref.mode, ImpactMode::NoChange, "deleted referenced file must not skip: {rep_ref:?}");
}

#[test]
fn git_mq_batch_protocol_supports_with_and_without_head_sha() {
    let repo = TempRepo::new("git_mq_batch");
    init_two_crate_workspace(
        &repo,
        "pub fn compute(x: i32) -> i32 { x + 1 }\n#[test] fn t_compute() { assert_eq!(compute(1), 2); }\n",
        "pub fn app_fn() -> i32 { 5 }\n#[test] fn t_app() { assert_eq!(app_fn(), 5); }\n",
    );
    let base = repo.commit("base");
    repo.write(
        "crates/core/src/lib.rs",
        "pub fn compute(x: i32) -> i32 { x + 2 }\n#[test] fn t_compute() { assert_eq!(compute(1), 2); }\n",
    );
    let head = repo.commit("body edit in core");

    let req = GitMqImpactRequest {
        schema_version: 1,
        base_sha: base,
        changes: vec![
            GitMqChange {
                id: "with_head".into(),
                paths: vec!["crates/core/src/lib.rs".into()],
                file_changes: vec![GitMqFileChange {
                    status: "M".into(),
                    path: "crates/core/src/lib.rs".into(),
                }],
                head_sha: Some(head),
            },
            GitMqChange {
                id: "without_head".into(),
                paths: vec!["crates/app/src/lib.rs".into()],
                file_changes: vec![GitMqFileChange {
                    status: "M".into(),
                    path: "crates/app/src/lib.rs".into(),
                }],
                head_sha: None,
            },
        ],
    };
    let resp = compute_git_mq_batch(repo.path(), &req);
    assert_eq!(resp.schema_version, 1);

    let with_head = resp.results.get("with_head").expect("with_head result");
    assert_eq!(with_head.mode, "scoped");
    assert!(with_head.fast_lane, "BodyOnly commit with head_sha must get fast_lane");
    assert!(with_head.verify.contains(&"test:core_crate:lib::t_compute".to_string()));

    let without_head = resp.results.get("without_head").expect("without_head result");
    assert_eq!(without_head.mode, "scoped");
    assert!(!without_head.fast_lane, "without head_sha must fail closed (no false NoChange)");
    assert!(without_head.verify.contains(&"test:app_crate:all".to_string()));
}

#[test]
fn git_mq_end_to_end_targets_file_and_summary_json_attribution() {
    let repo = TempRepo::new("git_mq_e2e");
    init_two_crate_workspace(
        &repo,
        "pub fn compute(x: i32) -> i32 { x + 1 }\n#[test] fn t_compute() { assert_eq!(compute(1), 2); }\n#[test] fn t_other() { assert_eq!(1, 1); }\n",
        "pub fn app_fn() -> i32 { 5 }\n#[test] fn t_app() { assert_eq!(app_fn(), 5); }\n",
    );
    let base = repo.commit("base");
    // Deliberately break `compute` so `t_compute` fails!
    repo.write(
        "crates/core/src/lib.rs",
        "pub fn compute(x: i32) -> i32 { x + 99 }\n#[test] fn t_compute() { assert_eq!(compute(1), 2); }\n#[test] fn t_other() { assert_eq!(1, 1); }\n",
    );
    let head = repo.commit("break compute");

    let bin = PathBuf::from(env!("CARGO_BIN_EXE_carnage"));
    let req_json = serde_json::json!({
        "schema_version": 1,
        "base_sha": base,
        "changes": [{
            "id": "pr1",
            "paths": ["crates/core/src/lib.rs"],
            "file_changes": [{"status": "M", "path": "crates/core/src/lib.rs"}],
            "head_sha": head
        }]
    })
    .to_string();

    let mut impact_child = Command::new(&bin)
        .args(["impact", "-w", ".", "--format=git-mq"])
        .current_dir(repo.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn carnage impact");
    use std::io::Write as _;
    impact_child.stdin.take().unwrap().write_all(req_json.as_bytes()).unwrap();
    let impact_out = impact_child.wait_with_output().unwrap();
    assert!(
        impact_out.status.success(),
        "carnage impact --format=git-mq failed: {}",
        String::from_utf8_lossy(&impact_out.stderr)
    );
    let resp: serde_json::Value = serde_json::from_slice(&impact_out.stdout).unwrap();
    let verify: Vec<String> = resp["results"]["pr1"]["verify"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(verify.contains(&"test:core_crate:lib::t_compute".to_string()), "{verify:?}");

    // Feed `verify` into `carnage ci run` via git-mq's MQ_VERIFY_TARGETS_FILE + MQ_SUMMARY_JSON!
    let targets_file = repo.path().join(".mq_targets.txt");
    let summary_file = repo.path().join(".mq_summary.json");
    fs::write(&targets_file, verify.join("\n")).unwrap();
    let ci_out = Command::new(&bin)
        .args(["ci", "run", "-w", ".", "--skip-ratchet"])
        .current_dir(repo.path())
        .env("MQ_VERIFY_MODE", "scoped")
        .env("MQ_VERIFY_TARGETS_FILE", &targets_file)
        .env("MQ_SUMMARY_JSON", &summary_file)
        .output()
        .expect("spawn carnage ci run");
    assert!(!ci_out.status.success(), "broken t_compute must fail carnage ci run");

    let summary: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&summary_file).unwrap()).unwrap();
    let failed: Vec<&str> = summary["failed_targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        failed.contains(&"test:core_crate:lib::t_compute"),
        "MQ_SUMMARY_JSON must attribute exact failed target: {summary}"
    );
}

#[test]
fn regression_all_members_closure_emits_full_with_boundary_witness() {
    let repo = TempRepo::new("all_members_full");
    init_two_crate_workspace(
        &repo,
        "fn cleanup() {}\npub struct Guard;\nimpl Drop for Guard { fn drop(&mut self) { cleanup(); } }\n#[test] fn t() { let _g = Guard; }\n",
        "pub fn a() {}\n",
    );
    let base = repo.commit("base");
    repo.write(
        "crates/core/src/lib.rs",
        "fn cleanup() { panic!(\"boom\"); }\npub struct Guard;\nimpl Drop for Guard { fn drop(&mut self) { cleanup(); } }\n#[test] fn t() { let _g = Guard; }\n",
    );
    let head = repo.commit("break drop");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    // All 2 workspace members are in closure -> MUST emit `full` (`--workspace`) so Cargo hits CoW Seed!
    assert_eq!(rep.mode, ImpactMode::Full, "{rep:?}");
    assert_eq!(rep.targets, vec!["full".to_string()]);
    assert_eq!(rep.boundary_hit.as_ref().map(|b| b.boundary), Some(BoundaryKind::ImplicitDispatch));
}

#[test]
fn regression_benches_dir_with_divan_macro_does_not_block_body_only() {
    let repo = TempRepo::new("benches_divan");
    init_two_crate_workspace(
        &repo,
        "pub fn base_fn() -> i32 { 1 }\n",
        "pub fn leaf_fn(x: i32) -> i32 { x + 1 }\n#[test] fn t_leaf() { assert_eq!(leaf_fn(1), 2); }\n#[test] fn t_other() { assert_eq!(1, 1); }\n",
    );
    repo.write(
        "crates/app/benches/perf.rs",
        "#[divan::bench]\nfn bench_leaf() { let _ = app_crate::leaf_fn(10); }\n",
    );
    let base = repo.commit("base with bench");
    repo.write(
        "crates/app/src/lib.rs",
        "pub fn leaf_fn(x: i32) -> i32 { x + 2 }\n#[test] fn t_leaf() { assert_eq!(leaf_fn(1), 2); }\n#[test] fn t_other() { assert_eq!(1, 1); }\n",
    );
    let head = repo.commit("body edit in leaf");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &head, false);
    assert_eq!(rep.mode, ImpactMode::BodyOnly, "benches/ must not trigger Boundary 1: {rep:?}");
    assert!(rep.targets.contains(&"test:app_crate:lib::t_leaf".to_string()));
    assert!(!rep.targets.contains(&"test:app_crate:lib::t_other".to_string()));
}

#[test]
fn regression_bin_path_attr_does_not_block_unrelated_lib_test_only_but_guards_referenced_file() {
    let repo = TempRepo::new("bin_path_attr");
    init_two_crate_workspace(
        &repo,
        "mod shared_mod;\n#[test] fn lib_t1() { assert_eq!(1, 1); }\n#[test] fn lib_t2() { assert_eq!(2, 2); }\n",
        "pub fn a() {}\n",
    );
    repo.write("crates/core/src/shared_mod.rs", "pub fn val() -> i32 { 1 }\n");
    repo.write(
        "crates/core/src/bin/tool.rs",
        "#[path = \"../shared_mod.rs\"]\nmod shared_mod;\nfn main() { let _ = shared_mod::val(); }\n",
    );
    let base = repo.commit("base with bin #[path]");

    // 1. Editing an unrelated #[test] in lib.rs MUST stay TestOnly (not blocked by bin/tool.rs's #[path]).
    repo.write(
        "crates/core/src/lib.rs",
        "mod shared_mod;\n#[test] fn lib_t1() { assert_eq!(1 + 0, 1); }\n#[test] fn lib_t2() { assert_eq!(2, 2); }\n",
    );
    let h_test = repo.commit("edit lib_t1 only");
    let rep_t = compute_impact(repo.path(), "pull_request", Some(&base), &h_test, false);
    assert_eq!(rep_t.mode, ImpactMode::TestOnly, "unrelated bin #[path] must not block TestOnly: {rep_t:?}");
    assert!(rep_t.targets.contains(&"test:core_crate:lib::lib_t1".to_string()));
    assert!(!rep_t.targets.contains(&"test:core_crate:lib::lib_t2".to_string()));

    // 2. Editing `shared_mod.rs` (referenced by bin/tool.rs via #[path]) MUST fail closed!
    repo.git(&["reset", "--hard", &base]);
    repo.write("crates/core/src/shared_mod.rs", "pub fn val() -> i32 { 99 }\n");
    let h_ref = repo.commit("edit #[path]-referenced shared_mod.rs");
    let rep_ref = compute_impact(repo.path(), "pull_request", Some(&base), &h_ref, false);
    assert_ne!(rep_ref.mode, ImpactMode::BodyOnly, "referenced #[path] file must fail closed: {rep_ref:?}");
}

#[test]
fn nemesis_14_ratchet_only_fast_path_and_all_adversarial_escape_hatches() {
    let repo = TempRepo::new("ratchet_soundness");
    init_two_crate_workspace(
        &repo,
        "pub fn compute(x: i32) -> i32 { x + 1 }\n#[test] fn t_compute() { assert_eq!(compute(1), 2); }\n",
        "pub fn leaf(x: i32) -> i32 { core_crate::compute(x) }\n#[test] fn t_leaf() { assert_eq!(leaf(1), 2); }\n",
    );
    // Initialize a real .carnage/ratchet.txt baseline (unset CI so --init is writable on GHA runners).
    let init_out = Command::new(env!("CARGO_BIN_EXE_carnage"))
        .args(["ratchet", "-w", repo.path().to_str().unwrap(), "--init"])
        .env_remove("CI")
        .env_remove("GITHUB_ACTIONS")
        .output()
        .unwrap();
    assert!(init_out.status.success(), "ratchet --init failed: {}", String::from_utf8_lossy(&init_out.stderr));
    let baseline = fs::read_to_string(repo.path().join(".carnage/ratchet.txt")).unwrap();
    let base = repo.commit("base with ratchet.txt");

    // 1. Editing ONLY .carnage/ratchet.txt (benign comment) -> RatchetOnly + skip_caches + passes `carnage ci run` without Cargo!
    repo.write(".carnage/ratchet.txt", &format!("{baseline}# harmless comment\n"));
    let h_ratchet = repo.commit("edit ratchet.txt only");
    let rep = compute_impact(repo.path(), "pull_request", Some(&base), &h_ratchet, false);
    assert_eq!(rep.mode, ImpactMode::RatchetOnly, "{rep:?}");
    assert!(rep.fast_lane);
    assert_eq!(rep.targets, vec!["ratchet".to_string()]);
    assert!(matches!(
        classify_ci_diff_for_plan(repo.path(), "pull_request", Some(&base), &h_ratchet, false),
        CiScopeMode::RatchetOnly { .. }
    ));
    assert!(matches!(
        classify_ci_diff(repo.path(), "pull_request", Some(&base), &h_ratchet, false),
        CiScopeMode::RatchetOnly { .. }
    ));
    let ci_plan = build_ci_plan(&CiOptions {
        workspace_dir: repo.path().to_path_buf(),
        event: "pull_request".into(),
        base_sha: Some(base.clone()),
        head_sha: h_ratchet.clone(),
        ..CiOptions::default()
    })
    .unwrap();
    assert!(!ci_plan.skip, "ratchet-only must still run verify step");
    assert!(ci_plan.skip_caches, "ratchet-only must skip Cargo caches");

    // Shared git-mq JSON v1 batch + MQ_VERIFY_TARGETS_FILE / MQ_SUMMARY_JSON attribution.
    let mq_req = GitMqImpactRequest {
        schema_version: 1,
        base_sha: base.clone(),
        changes: vec![GitMqChange {
            id: "pr-ratchet".into(),
            head_sha: Some(h_ratchet.clone()),
            paths: Vec::new(),
            file_changes: vec![GitMqFileChange { status: "M".into(), path: ".carnage/ratchet.txt".into() }],
        }],
    };
    let mq_resp = compute_git_mq_batch(repo.path(), &mq_req);
    let item = &mq_resp.results["pr-ratchet"];
    assert_eq!(item.mode, "scoped");
    assert!(item.fast_lane);
    assert_eq!(item.verify, vec!["ratchet".to_string()]);

    let targets_file = repo.path().join(".git/mq_ratchet_targets.txt");
    let summary_file = repo.path().join(".git/mq_ratchet_summary.json");
    fs::write(&targets_file, "ratchet\n").unwrap();
    let ci_ok = Command::new(env!("CARGO_BIN_EXE_carnage"))
        .args(["ci", "run", "-w", repo.path().to_str().unwrap()])
        .env("MQ_VERIFY_TARGETS_FILE", &targets_file)
        .env("MQ_SUMMARY_JSON", &summary_file)
        .env_remove("GITHUB_ACTIONS")
        .env_remove("GITHUB_EVENT_NAME")
        .env_remove("CARNAGE_CI_BASE_SHA")
        .env_remove("CARNAGE_CI_FORCE_FULL")
        .env_remove("CARNAGE_CI_SAVE_SEED")
        .env_remove("CARNAGE_CI_SAVE_WS_SEED")
        .env_remove("CARNAGE_CI_SKIP_RATCHET")
        .output()
        .unwrap();
    assert!(ci_ok.status.success(), "ratchet-only ci run failed: {}", String::from_utf8_lossy(&ci_ok.stderr));
    let summary_ok: serde_json::Value = serde_json::from_str(&fs::read_to_string(&summary_file).unwrap()).unwrap();
    assert_eq!(summary_ok["passed_targets"], serde_json::json!(["ratchet"]));
    assert!(!repo.path().join("target").exists(), "ratchet-only run must not invoke Cargo or create target/");

    // 2. Adversary: --skip-ratchet on an explicit ratchet target MUST FAIL CLOSED (never silently green).
    let ci_skip = Command::new(env!("CARGO_BIN_EXE_carnage"))
        .args(["ci", "run", "-w", repo.path().to_str().unwrap(), "--skip-ratchet"])
        .env("MQ_VERIFY_TARGETS_FILE", &targets_file)
        .env("MQ_SUMMARY_JSON", &summary_file)
        .env_remove("GITHUB_ACTIONS")
        .env_remove("GITHUB_EVENT_NAME")
        .env_remove("CARNAGE_CI_BASE_SHA")
        .env_remove("CARNAGE_CI_FORCE_FULL")
        .output()
        .unwrap();
    assert!(!ci_skip.status.success(), "--skip-ratchet must fail closed when ratchet target is required");
    let summary_skip: serde_json::Value = serde_json::from_str(&fs::read_to_string(&summary_file).unwrap()).unwrap();
    assert_eq!(summary_skip["failed_targets"], serde_json::json!(["ratchet"]));

    // 3. Adversary: ratchet regression (adding a lock violated by code) MUST fail `carnage ci run` and attribute `ratchet`.
    repo.git(&["reset", "--hard", &base]);
    repo.write("crates/core/src/lib.rs", "pub fn compute(x: i32) -> i32 { Some(x).unwrap() }\n#[test] fn t_compute() { assert_eq!(compute(1), 1); }\n");
    let base_panic = repo.commit("base with unwrap");
    repo.write(".carnage/ratchet.txt", "# lock panic=0\n");
    let h_bad_ratchet = repo.commit("violated ratchet lock");
    let rep_bad = compute_impact(repo.path(), "pull_request", Some(&base_panic), &h_bad_ratchet, false);
    assert_eq!(rep_bad.mode, ImpactMode::RatchetOnly);
    let ci_bad = Command::new(env!("CARGO_BIN_EXE_carnage"))
        .args(["ci", "run", "-w", repo.path().to_str().unwrap(), "--event", "pull_request", "--base", &base_panic])
        .env("MQ_SUMMARY_JSON", &summary_file)
        .env_remove("GITHUB_ACTIONS")
        .env_remove("GITHUB_EVENT_NAME")
        .env_remove("CARNAGE_CI_BASE_SHA")
        .env_remove("CARNAGE_CI_FORCE_FULL")
        .env_remove("CARNAGE_CI_SAVE_SEED")
        .env_remove("CARNAGE_CI_SAVE_WS_SEED")
        .env_remove("MQ_VERIFY_TARGETS_FILE")
        .env_remove("CARNAGE_CI_SKIP_RATCHET")
        .output()
        .unwrap();
    assert!(!ci_bad.status.success(), "violated ratchet lock MUST fail CI");
    let summary_bad: serde_json::Value = serde_json::from_str(&fs::read_to_string(&summary_file).unwrap()).unwrap();
    assert_eq!(summary_bad["failed_targets"], serde_json::json!(["ratchet"]));

    // 4. Mixed PR: .carnage/ratchet.txt + body-only Rust edit stays BodyOnly and adds `ratchet` target!
    repo.git(&["reset", "--hard", &base]);
    repo.write(".carnage/ratchet.txt", &format!("{baseline}# updated\n"));
    repo.write("crates/app/src/lib.rs", "pub fn leaf(x: i32) -> i32 { let y = x; core_crate::compute(y) }\n#[test] fn t_leaf() { assert_eq!(leaf(1), 2); }\n");
    let h_mixed = repo.commit("mixed ratchet + body-only");
    let rep_mixed = compute_impact(repo.path(), "pull_request", Some(&base), &h_mixed, false);
    assert_eq!(rep_mixed.mode, ImpactMode::BodyOnly, "{rep_mixed:?}");
    assert!(rep_mixed.targets.contains(&"ratchet".to_string()), "{rep_mixed:?}");
    assert!(rep_mixed.targets.contains(&"test:app_crate:lib::t_leaf".to_string()), "{rep_mixed:?}");

    // 5. Adversary: deleting .carnage/ratchet.txt MUST fail closed to Full!
    repo.git(&["reset", "--hard", &base]);
    fs::remove_file(repo.path().join(".carnage/ratchet.txt")).unwrap();
    let h_del = repo.commit("delete ratchet.txt");
    let rep_del = compute_impact(repo.path(), "pull_request", Some(&base), &h_del, false);
    assert_eq!(rep_del.mode, ImpactMode::Full, "deleting ratchet.txt must fail closed: {rep_del:?}");
    assert!(matches!(
        classify_ci_diff_for_plan(repo.path(), "pull_request", Some(&base), &h_del, false),
        CiScopeMode::Full { .. }
    ));

    // 6. Adversary: symlinked .carnage/ratchet.txt MUST fail closed to Full!
    #[cfg(unix)]
    {
        repo.git(&["reset", "--hard", &base]);
        fs::remove_file(repo.path().join(".carnage/ratchet.txt")).unwrap();
        std::os::unix::fs::symlink("../README.md", repo.path().join(".carnage/ratchet.txt")).unwrap();
        let h_sym = repo.commit("symlink ratchet.txt");
        let rep_sym = compute_impact(repo.path(), "pull_request", Some(&base), &h_sym, false);
        assert_eq!(rep_sym.mode, ImpactMode::Full, "symlinked ratchet.txt must fail closed: {rep_sym:?}");
    }

    // 7. Adversary: crate including .carnage/ratchet.txt via include_str! MUST fail closed to Full!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/core/src/lib.rs",
        "pub const R: &str = include_str!(\"../../../.carnage/ratchet.txt\");\npub fn compute(x: i32) -> i32 { x + 1 }\n",
    );
    let base_inc = repo.commit("include_str ratchet.txt");
    repo.write(".carnage/ratchet.txt", &format!("{baseline}# mutated\n"));
    let h_inc = repo.commit("edit included ratchet.txt");
    let rep_inc = compute_impact(repo.path(), "pull_request", Some(&base_inc), &h_inc, false);
    assert_eq!(rep_inc.mode, ImpactMode::Full, "include_str! on ratchet.txt must fail closed: {rep_inc:?}");
    assert!(matches!(
        classify_ci_diff_for_plan(repo.path(), "pull_request", Some(&base_inc), &h_inc, false),
        CiScopeMode::Full { .. }
    ));

    // 8. Adversary: build.rs referencing ratchet.txt MUST fail closed to Full!
    repo.git(&["reset", "--hard", &base]);
    repo.write("crates/core/build.rs", "fn main() { println!(\"cargo:rerun-if-changed=../../.carnage/ratchet.txt\"); }\n");
    let base_build_rs = repo.commit("build.rs watches ratchet.txt");
    repo.write(".carnage/ratchet.txt", &format!("{baseline}# mutated\n"));
    let h_build_rs = repo.commit("edit build.rs-watched ratchet.txt");
    let rep_build_rs = compute_impact(repo.path(), "pull_request", Some(&base_build_rs), &h_build_rs, false);
    assert_eq!(rep_build_rs.mode, ImpactMode::Full, "build.rs watching ratchet.txt must fail closed: {rep_build_rs:?}");
}

#[test]
fn nemesis_15_cfg_test_path_mount_allows_unrelated_edits_and_fails_closed_on_every_adversary() {
    let repo = TempRepo::new("cfg_test_path_mount");
    init_two_crate_workspace(
        &repo,
        "pub mod other;\npub fn called_by_mounted(x: i32) -> i32 { x + 1 }\n#[cfg(test)]\n#[path = \"extra_tests.rs\"]\nmod tests;\n",
        "pub fn app_fn() -> i32 { 1 }\n",
    );
    repo.write(
        "crates/core/src/other.rs",
        "pub fn unrelated(x: i32) -> i32 { x * 2 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    pub fn shared_test_helper() { assert_eq!(1, 1); }\n    #[test]\n    fn t_other() { assert_eq!(super::unrelated(2), 4); }\n}\n",
    );
    repo.write(
        "crates/core/src/extra_tests.rs",
        "#[test]\nfn t_mounted() { assert_eq!(super::called_by_mounted(1), 2); super::other::tests::shared_test_helper(); }\n",
    );
    let base = repo.commit("base with cfg(test) #[path]");

    // 1. Positive: unrelated TestOnly edit in other.rs MUST stay TestOnly!
    repo.write(
        "crates/core/src/other.rs",
        "pub fn unrelated(x: i32) -> i32 { x * 2 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    pub fn shared_test_helper() { assert_eq!(1, 1); }\n    #[test]\n    fn t_other() { assert_eq!(super::unrelated(2), 2 + 2); }\n}\n",
    );
    let h_test = repo.commit("unrelated test-only");
    let rep_t = compute_impact(repo.path(), "pull_request", Some(&base), &h_test, false);
    assert_eq!(rep_t.mode, ImpactMode::TestOnly, "unrelated cfg(test) #[path] must not block TestOnly: {rep_t:?}");
    assert!(rep_t.targets.contains(&"test:core_crate:lib::other::tests::t_other".to_string()));

    // 2. Positive: unrelated BodyOnly edit in other.rs MUST stay BodyOnly!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/core/src/other.rs",
        "pub fn unrelated(x: i32) -> i32 { let y = x; y * 2 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    pub fn shared_test_helper() { assert_eq!(1, 1); }\n    #[test]\n    fn t_other() { assert_eq!(super::unrelated(2), 4); }\n}\n",
    );
    let h_body = repo.commit("unrelated body-only");
    let rep_b = compute_impact(repo.path(), "pull_request", Some(&base), &h_body, false);
    assert_eq!(rep_b.mode, ImpactMode::BodyOnly, "unrelated cfg(test) #[path] must not block BodyOnly: {rep_b:?}");
    assert!(rep_b.targets.contains(&"test:core_crate:lib::other::tests::t_other".to_string()));

    // 3. Adversary A: BodyOnly edit to `called_by_mounted` (reached by `extra_tests.rs`!) MUST fail closed!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/core/src/lib.rs",
        "pub mod other;\npub fn called_by_mounted(x: i32) -> i32 { x + 99 }\n#[cfg(test)]\n#[path = \"extra_tests.rs\"]\nmod tests;\n",
    );
    let h_called = repo.commit("edit fn called by #[path] file");
    let rep_c = compute_impact(repo.path(), "pull_request", Some(&base), &h_called, false);
    assert_eq!(rep_c.mode, ImpactMode::Full, "fn reachable from #[path] test file MUST fail closed: {rep_c:?}");
    assert_eq!(rep_c.boundary_hit.as_ref().map(|b| b.boundary), Some(BoundaryKind::HiddenSyntax));

    // 4. Adversary B: TestOnly edit to `shared_test_helper` (called by `extra_tests.rs`!) MUST fail closed!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/core/src/other.rs",
        "pub fn unrelated(x: i32) -> i32 { x * 2 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    pub fn shared_test_helper() { panic!(\"broken\"); }\n    #[test]\n    fn t_other() { assert_eq!(super::unrelated(2), 4); }\n}\n",
    );
    let h_helper = repo.commit("break shared test helper called by #[path] file");
    let rep_h = compute_impact(repo.path(), "pull_request", Some(&base), &h_helper, false);
    assert_eq!(rep_h.mode, ImpactMode::Full, "test helper called by #[path] file MUST fail closed: {rep_h:?}");

    // 5. Adversary C: Direct edit to `extra_tests.rs` MUST fail closed!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/core/src/extra_tests.rs",
        "#[test]\nfn t_mounted() { panic!(\"broken mounted test\"); }\n",
    );
    let h_direct = repo.commit("direct edit to extra_tests.rs");
    let rep_d = compute_impact(repo.path(), "pull_request", Some(&base), &h_direct, false);
    assert_eq!(rep_d.mode, ImpactMode::Full, "direct edit to #[path]-mounted file MUST fail closed: {rep_d:?}");

    // 6. Adversary D: non-cfg(test) `#[path = "extra_tests.rs"] mod prod;` MUST fail closed even on unrelated edits!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/core/src/lib.rs",
        "pub mod other;\npub fn called_by_mounted(x: i32) -> i32 { x + 1 }\n#[path = \"extra_tests.rs\"]\nmod prod;\n",
    );
    let base_prod = repo.commit("non-cfg(test) #[path]");
    repo.write(
        "crates/core/src/other.rs",
        "pub fn unrelated(x: i32) -> i32 { x * 2 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    pub fn shared_test_helper() { assert_eq!(1, 1); }\n    #[test]\n    fn t_other() { assert_eq!(super::unrelated(2), 2 + 2); }\n}\n",
    );
    let h_prod = repo.commit("unrelated edit under non-cfg(test) #[path]");
    let rep_p = compute_impact(repo.path(), "pull_request", Some(&base_prod), &h_prod, false);
    assert_eq!(rep_p.mode, ImpactMode::Full, "non-cfg(test) #[path] MUST stay crate-level Boundary 1: {rep_p:?}");

    // 7. Adversary E: inline `mod inner { #[cfg(test)] #[path = "extra_tests.rs"] mod tests; }` MUST fail closed!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/core/src/lib.rs",
        "pub mod other;\npub fn called_by_mounted(x: i32) -> i32 { x + 1 }\nmod inner { #[cfg(test)] #[path = \"../extra_tests.rs\"] mod tests; }\n",
    );
    let base_inline = repo.commit("inline mod #[path]");
    repo.write(
        "crates/core/src/other.rs",
        "pub fn unrelated(x: i32) -> i32 { x * 2 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    pub fn shared_test_helper() { assert_eq!(1, 1); }\n    #[test]\n    fn t_other() { assert_eq!(super::unrelated(2), 2 + 2); }\n}\n",
    );
    let h_inline = repo.commit("unrelated edit under inline mod #[path]");
    let rep_in = compute_impact(repo.path(), "pull_request", Some(&base_inline), &h_inline, false);
    assert_eq!(rep_in.mode, ImpactMode::Full, "inline-mod #[path] MUST stay crate-level Boundary 1: {rep_in:?}");

    // 8. Adversary F: `#[cfg(test)] #[path = "../outside.rs"] mod tests;` pointing outside `src/` MUST fail closed!
    repo.git(&["reset", "--hard", &base]);
    repo.write("crates/core/outside.rs", "#[test] fn t_out() { assert_eq!(1, 1); }\n");
    repo.write(
        "crates/core/src/lib.rs",
        "pub mod other;\npub fn called_by_mounted(x: i32) -> i32 { x + 1 }\n#[cfg(test)]\n#[path = \"../outside.rs\"]\nmod tests;\n",
    );
    let base_out = repo.commit("outside-src #[path]");
    repo.write(
        "crates/core/src/other.rs",
        "pub fn unrelated(x: i32) -> i32 { x * 2 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    pub fn shared_test_helper() { assert_eq!(1, 1); }\n    #[test]\n    fn t_other() { assert_eq!(super::unrelated(2), 2 + 2); }\n}\n",
    );
    let h_out = repo.commit("unrelated edit under outside-src #[path]");
    let rep_out = compute_impact(repo.path(), "pull_request", Some(&base_out), &h_out, false);
    assert_eq!(rep_out.mode, ImpactMode::Full, "outside-src #[path] MUST fail closed: {rep_out:?}");
}

#[test]
fn nemesis_16_ratchet_only_no_deps_offline_and_registry_cache_key() {
    let repo = TempRepo::new("n16_ratchet_offline_nodeps");
    repo.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/app\"]\nresolver = \"2\"\n",
    );
    // Declare a nonexistent crates.io dependency + Cargo.lock so ANY non-`--no-deps`
    // `cargo metadata` call fails hard under an empty CARGO_HOME + CARGO_NET_OFFLINE=true.
    repo.write(
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nnonexistent_nemesis_dep_xyz = \"99.0.0\"\n",
    );
    repo.write(
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"nonexistent_nemesis_dep_xyz\",\n]\n\n[[package]]\nname = \"nonexistent_nemesis_dep_xyz\"\nversion = \"99.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    );
    repo.write("crates/app/src/lib.rs", "pub fn ok() -> i32 { 1 }\n");
    repo.write("README.md", "# Demo\n");
    repo.write(".carnage/ratchet.txt", "# carnage ratchet allowlist\n");
    let base = repo.commit("init offline repo with external lock dep");

    // Empty CARGO_HOME + CARGO_NET_OFFLINE=true guarantees zero network access and fails any
    // accidental `cargo metadata` without `--no-deps`.
    let empty_cargo_home = repo.path().join(".empty_cargo_home");
    fs::create_dir_all(&empty_cargo_home).unwrap();
    let carnage_bin = env!("CARGO_BIN_EXE_carnage");
    let isolated_cmd = || {
        let mut cmd = Command::new(carnage_bin);
        cmd.env("CARGO_HOME", &empty_cargo_home)
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CI")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("GITHUB_EVENT_NAME")
            .env_remove("CARNAGE_CI_BASE_SHA")
            .env_remove("CARNAGE_CI_FORCE_FULL")
            .env_remove("CARNAGE_CI_FULL");
        cmd
    };

    // 1. Ratchet-only edit -> `carnage impact`, `carnage impact --format=git-mq`, and
    //    `carnage ci plan` ALL succeed offline without resolving external crates.
    repo.write(
        ".carnage/ratchet.txt",
        "# carnage ratchet allowlist\n# offline check\n",
    );
    let h_ratchet = repo.commit("edit ratchet baseline");

    let out_impact = isolated_cmd()
        .args(["impact", "-w"])
        .arg(repo.path())
        .args(["--base", &base, "--head", &h_ratchet, "--json"])
        .output()
        .expect("spawn carnage impact");
    assert!(
        out_impact.status.success(),
        "ratchet-only impact must succeed offline with empty CARGO_HOME: {}",
        String::from_utf8_lossy(&out_impact.stderr)
    );
    let impact_val: serde_json::Value =
        serde_json::from_slice(&out_impact.stdout).expect("parse impact json");
    assert_eq!(impact_val["mode"], "ratchet-only", "{impact_val}");
    assert_eq!(impact_val["fast_lane"], true, "{impact_val}");
    assert_eq!(impact_val["targets"], serde_json::json!(["ratchet"]), "{impact_val}");

    // 2. git-mq batch with ratchet-only + docs-only commits succeeds offline via `--no-deps`.
    let mq_req = serde_json::json!({
        "schema_version": 1,
        "base_sha": base,
        "changes": [
            {
                "id": "r1",
                "head_sha": h_ratchet,
                "paths": [".carnage/ratchet.txt"],
                "file_changes": [{"status": "M", "path": ".carnage/ratchet.txt"}]
            },
            {
                "id": "d1",
                "paths": ["README.md"],
                "file_changes": [{"status": "M", "path": "README.md"}]
            }
        ]
    });
    let mut mq_child = isolated_cmd()
        .args(["impact", "-w"])
        .arg(repo.path())
        .arg("--format=git-mq")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn carnage impact --format=git-mq");
    {
        use std::io::Write as _;
        let stdin = mq_child.stdin.as_mut().unwrap();
        stdin.write_all(mq_req.to_string().as_bytes()).unwrap();
    }
    let mq_out = mq_child.wait_with_output().expect("wait git-mq");
    assert!(
        mq_out.status.success(),
        "git-mq non-code batch must succeed offline: {}",
        String::from_utf8_lossy(&mq_out.stderr)
    );
    let mq_val: serde_json::Value =
        serde_json::from_slice(&mq_out.stdout).expect("parse git-mq json");
    assert_eq!(mq_val["results"]["r1"]["mode"], "scoped", "{mq_val}");
    assert_eq!(mq_val["results"]["r1"]["fast_lane"], true, "{mq_val}");
    assert_eq!(mq_val["results"]["r1"]["verify"], serde_json::json!(["ratchet"]), "{mq_val}");
    assert_eq!(mq_val["results"]["d1"]["mode"], "scoped", "{mq_val}");
    assert_eq!(mq_val["results"]["d1"]["fast_lane"], true, "{mq_val}");
    assert_eq!(mq_val["results"]["d1"]["verify"], serde_json::json!([]), "{mq_val}");

    // 3. `carnage ci plan --json` on ratchet-only sets `skip=false`, `skip_caches=true`
    //    (skipping CoW seeds) AND populates `deps_hash` (16 hex chars) so `action.yml`
    //    restores only `registry_cache` for sound TCB/proc-macro ratchet checks.
    let out_plan = isolated_cmd()
        .env("GITHUB_EVENT_NAME", "pull_request")
        .env("CARNAGE_CI_BASE_SHA", &base)
        .args(["ci", "plan", "-w"])
        .arg(repo.path())
        .args(["--head", &h_ratchet, "--json"])
        .output()
        .expect("spawn carnage ci plan");
    assert!(
        out_plan.status.success(),
        "ci plan ratchet-only must succeed offline: {}",
        String::from_utf8_lossy(&out_plan.stderr)
    );
    let plan_val: serde_json::Value =
        serde_json::from_slice(&out_plan.stdout).expect("parse plan json");
    assert_eq!(plan_val["mode"]["kind"], "ratchet-only", "{plan_val}");
    assert_eq!(plan_val["skip"], false, "{plan_val}");
    assert_eq!(plan_val["skip_caches"], true, "{plan_val}");
    assert_eq!(plan_val["cache_key"], "", "{plan_val}");
    assert_eq!(plan_val["ws_cache_key"], "", "{plan_val}");
    let deps_hash = plan_val["deps_hash"].as_str().unwrap_or("");
    assert_eq!(deps_hash.len(), 16, "ratchet-only must populate 16-char deps_hash: {plan_val}");
    assert!(deps_hash.chars().all(|c| c.is_ascii_hexdigit()), "{deps_hash}");

    // 4. `carnage ci plan --json` on docs-only keeps `skip=true` and `deps_hash=""`
    //    (skipping ALL caches including registry_cache).
    repo.git(&["reset", "--hard", &base]);
    repo.write("README.md", "# Demo updated\n");
    let h_docs = repo.commit("edit docs only");
    let out_docs = isolated_cmd()
        .env("GITHUB_EVENT_NAME", "pull_request")
        .env("CARNAGE_CI_BASE_SHA", &base)
        .args(["ci", "plan", "-w"])
        .arg(repo.path())
        .args(["--head", &h_docs, "--json"])
        .output()
        .expect("spawn carnage ci plan docs");
    assert!(out_docs.status.success());
    let docs_val: serde_json::Value = serde_json::from_slice(&out_docs.stdout).unwrap();
    assert_eq!(docs_val["mode"]["kind"], "docs-only", "{docs_val}");
    assert_eq!(docs_val["skip"], true, "{docs_val}");
    assert_eq!(docs_val["skip_caches"], true, "{docs_val}");
    assert_eq!(docs_val["deps_hash"], "", "{docs_val}");
}

#[test]
fn nemesis_17_executor_exact_filter_mismatch_fails_closed_to_full_binary() {
    let repo = TempRepo::new("n17_exact_filter_false_green");
    repo.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/app\"]\nresolver = \"2\"\n",
    );
    repo.write(
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "crates/app/src/lib.rs",
        r#"pub fn ok() -> i32 { 1 }
#[cfg(test)]
mod tests {
    #[test]
    fn passing_test() { assert_eq!(super::ok(), 1); }
    #[test]
    #[ignore]
    fn ignored_test() { panic!("ignored should not run"); }
    #[test]
    fn real_test_that_fails() { panic!("real failure caught on fallback"); }
}
"#,
    );
    let _base = repo.commit("init app with failing test");
    let carnage_bin = env!("CARGO_BIN_EXE_carnage");

    let run_with_targets = |label: &str, targets: &str| {
        let tf = repo.path().join(format!(".mq_targets_{label}.txt"));
        fs::write(&tf, targets).unwrap();
        let sum = repo.path().join(format!(".mq_summary_{label}.json"));
        let out = Command::new(carnage_bin)
            .args(["ci", "run", "-w"])
            .arg(repo.path())
            .args(["--skip-clippy", "--skip-ratchet"])
            .env("MQ_VERIFY_TARGETS_FILE", &tf)
            .env("MQ_SUMMARY_JSON", &sum)
            .env_remove("CI")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("GITHUB_EVENT_NAME")
            .env_remove("CARNAGE_CI_BASE_SHA")
            .env_remove("CARNAGE_CI_FORCE_FULL")
            .env_remove("CARNAGE_CI_FULL")
            .output()
            .expect("spawn carnage ci run");
        let _ = fs::remove_file(&tf);
        let _ = fs::remove_file(&sum);
        out
    };

    // 1. Adversarial drifted `--exact` filter that matches 0 tests MUST NOT return false green!
    //    It MUST fall back to running the full binary and fail on `real_test_that_fails`.
    let bad = run_with_targets("drifted", "test:app:lib::tests::nonexistent_drifted_filter\n");
    assert!(
        !bad.status.success(),
        "drifted --exact filter matching 0 tests MUST fail closed to full binary!\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&bad.stdout),
        String::from_utf8_lossy(&bad.stderr)
    );

    // 2. Valid existing `--exact` filter runs ONLY that test and passes (skips `real_test_that_fails`).
    let good = run_with_targets("valid", "test:app:lib::tests::passing_test\n");
    assert!(
        good.status.success(),
        "valid --exact filter should pass cleanly!\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&good.stdout),
        String::from_utf8_lossy(&good.stderr)
    );

    // 3. Valid `#[ignore]` `--exact` filter is listed in `--list`, runs `0 passed; 1 ignored`, and passes cleanly.
    let ign = run_with_targets("ignored", "test:app:lib::tests::ignored_test\n");
    assert!(
        ign.status.success(),
        "listed #[ignore] --exact filter should pass without false fallback!\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ign.stdout),
        String::from_utf8_lossy(&ign.stderr)
    );
}

#[test]
fn nemesis_18_include_str_self_read_nonlocal_macro_impl_and_cargo_bin_exe() {
    // Case A: `include_str!("lib.rs")` self-read inside the edited file itself MUST fail closed!
    let repo_a = TempRepo::new("n18a_include_str_self");
    repo_a.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/core\"]\nresolver = \"2\"\n",
    );
    repo_a.write(
        "crates/core/Cargo.toml",
        "[package]\nname = \"core_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo_a.write(
        "crates/core/src/lib.rs",
        "pub fn leaf() -> u8 { 1 }\n#[test]\nfn snapshot() { assert!(include_str!(\"lib.rs\").contains(\"leaf() -> u8 { 1 }\")); }\n",
    );
    let base_a = repo_a.commit("init include_str self-read");
    repo_a.write(
        "crates/core/src/lib.rs",
        "pub fn leaf() -> u8 { 2 }\n#[test]\nfn snapshot() { assert!(include_str!(\"lib.rs\").contains(\"leaf() -> u8 { 1 }\")); }\n",
    );
    let head_a = repo_a.commit("body edit breaks include_str self-read");
    let rep_a = compute_impact(repo_a.path(), "pull_request", Some(&base_a), &head_a, false);
    assert_eq!(
        rep_a.mode,
        ImpactMode::Full,
        "include_str!(\"lib.rs\") self-read MUST fail closed on BodyOnly edit: {rep_a:?}"
    );

    // Case B: Nonlocal `impl` injected via local `macro_rules!` inside an edited function body MUST fail closed!
    let repo_b = TempRepo::new("n18b_nonlocal_macro_impl");
    repo_b.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/core\"]\nresolver = \"2\"\n",
    );
    repo_b.write(
        "crates/core/Cargo.toml",
        "[package]\nname = \"core_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo_b.write(
        "crates/core/src/lib.rs",
        r#"pub struct S;
pub trait Value { fn value(&self) -> u8; }
impl Value for S { fn value(&self) -> u8 { 1 } }
macro_rules! install {
    () => {{
        impl S { pub fn value(&self) -> u8 { 2 } }
    }};
}
pub fn unrelated() {}
#[test]
fn check() { assert_eq!(S.value(), 1); }
"#,
    );
    let base_b = repo_b.commit("init nonlocal macro impl");
    repo_b.write(
        "crates/core/src/lib.rs",
        r#"pub struct S;
pub trait Value { fn value(&self) -> u8; }
impl Value for S { fn value(&self) -> u8 { 1 } }
macro_rules! install {
    () => {{
        impl S { pub fn value(&self) -> u8 { 2 } }
    }};
}
pub fn unrelated() { install!(); }
#[test]
fn check() { assert_eq!(S.value(), 1); }
"#,
    );
    let head_b = repo_b.commit("invoke install! in unrelated body");
    let rep_b = compute_impact(repo_b.path(), "pull_request", Some(&base_b), &head_b, false);
    assert_eq!(
        rep_b.mode,
        ImpactMode::Full,
        "nonlocal impl via macro_rules! in edited body MUST fail closed: {rep_b:?}"
    );

    // Case C: `env!("CARGO_BIN_EXE_<bin>")` invisible process dependency MUST NOT be skipped!
    let repo_c = TempRepo::new("n18c_cargo_bin_exe");
    repo_c.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/core\", \"crates/cli\"]\nresolver = \"2\"\n",
    );
    repo_c.write(
        "crates/core/Cargo.toml",
        "[package]\nname = \"core_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo_c.write(
        "crates/core/src/lib.rs",
        "pub fn greeting() -> &'static str { \"hello\" }\n#[test]\nfn unit_core() { assert_eq!(greeting(), \"hello\"); }\n",
    );
    repo_c.write(
        "crates/cli/Cargo.toml",
        "[package]\nname = \"cli_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"mycli\"\npath = \"src/main.rs\"\n\n[dependencies]\ncore_crate = { path = \"../core\" }\n",
    );
    repo_c.write(
        "crates/cli/src/main.rs",
        "fn main() { println!(\"{}\", core_crate::greeting()); }\n",
    );
    repo_c.write(
        "crates/cli/tests/cli_e2e.rs",
        r#"use std::process::Command;
#[test]
fn runs_mycli() {
    let out = Command::new(env!("CARGO_BIN_EXE_mycli")).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("hello"));
}
"#,
    );
    let base_c = repo_c.commit("init CARGO_BIN_EXE repo");
    repo_c.write(
        "crates/core/src/lib.rs",
        "pub fn greeting() -> &'static str { \"goodbye\" }\n#[test]\nfn unit_core() { assert_eq!(greeting(), \"hello\"); }\n",
    );
    let head_c = repo_c.commit("break greeting used by mycli binary");
    let rep_c = compute_impact(repo_c.path(), "pull_request", Some(&base_c), &head_c, false);
    let runs_cli_e2e = rep_c.mode == ImpactMode::Full
        || rep_c.targets.iter().any(|t| t == "full" || t == "test:cli_crate" || t.starts_with("test:cli_crate:cli_e2e"));
    assert!(
        runs_cli_e2e,
        "editing crate linked into `mycli` MUST run `cli_e2e` using CARGO_BIN_EXE_mycli! got: {rep_c:?}"
    );

    // Case D: Same-name harmless macro in another module MUST NOT allowlist dangerous `install!`,
    // and `$m!("lib.rs")` indirect `include_str!` macro MUST fail closed!
    repo_b.git(&["reset", "--hard", &base_b]);
    repo_b.write(
        "crates/core/src/harmless.rs",
        "#[allow(unused_macros)]\nmacro_rules! install { () => {}; }\nmacro_rules! read_via { ($m:ident) => { $m!(\"lib.rs\") }; }\n",
    );
    repo_b.write(
        "crates/core/src/lib.rs",
        r#"mod harmless;
pub struct S;
pub trait Value { fn value(&self) -> u8; }
impl Value for S { fn value(&self) -> u8 { 1 } }
macro_rules! install {
    () => {{
        impl S { pub fn value(&self) -> u8 { 2 } }
    }};
}
pub fn unrelated() {}
#[test]
fn check() { assert_eq!(S.value(), 1); }
"#,
    );
    let base_d = repo_b.commit("add harmless duplicate install! macro");
    repo_b.write(
        "crates/core/src/lib.rs",
        r#"mod harmless;
pub struct S;
pub trait Value { fn value(&self) -> u8; }
impl Value for S { fn value(&self) -> u8 { 1 } }
macro_rules! install {
    () => {{
        impl S { pub fn value(&self) -> u8 { 2 } }
    }};
}
pub fn unrelated() { install!(); }
#[test]
fn check() { assert_eq!(S.value(), 1); }
"#,
    );
    let head_d = repo_b.commit("invoke dangerous install! while harmless duplicate exists");
    let rep_d = compute_impact(repo_b.path(), "pull_request", Some(&base_d), &head_d, false);
    assert_eq!(
        rep_d.mode,
        ImpactMode::Full,
        "harmless duplicate `install!` in another module MUST NOT allowlist dangerous `install!`: {rep_d:?}"
    );

    // Case E: `env!(concat!("CARGO_", "BIN_EXE_mycli"))` dynamic concat MUST fail closed!
    repo_c.git(&["reset", "--hard", &base_c]);
    repo_c.write(
        "crates/cli/tests/cli_e2e.rs",
        r#"use std::process::Command;
#[test]
fn runs_mycli() {
    let out = Command::new(env!(concat!("CARGO_", "BIN_EXE_mycli"))).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("hello"));
}
"#,
    );
    let base_e = repo_c.commit("switch cli_e2e to concat CARGO_BIN_EXE");
    repo_c.write(
        "crates/core/src/lib.rs",
        "pub fn greeting() -> &'static str { \"bye\" }\n#[test]\nfn unit_core() { assert_eq!(greeting(), \"hello\"); }\n",
    );
    let head_e = repo_c.commit("edit greeting under concat CARGO_BIN_EXE");
    let rep_e = compute_impact(repo_c.path(), "pull_request", Some(&base_e), &head_e, false);
    let runs_e = rep_e.mode == ImpactMode::Full
        || rep_e.targets.iter().any(|t| t == "full" || t == "test:cli_crate" || t.starts_with("test:cli_crate:cli_e2e"));
    assert!(runs_e, "concat CARGO_BIN_EXE MUST NOT skip cli_e2e: {rep_e:?}");

    // Case F: Nested submodule `src/foo/main.rs` MUST keep `foo::main::check` (not `foo::check`)!
    let repo_f = TempRepo::new("n18f_nested_main_mod");
    repo_f.write("Cargo.toml", "[workspace]\nmembers = [\"crates/app\"]\nresolver = \"2\"\n");
    repo_f.write("crates/app/Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    repo_f.write("crates/app/src/lib.rs", "pub mod foo;\n");
    repo_f.write("crates/app/src/foo/mod.rs", "pub mod main;\n");
    repo_f.write("crates/app/src/foo/main.rs", "#[test]\nfn check() { assert_eq!(1, 1); }\n");
    let base_f = repo_f.commit("init nested foo/main.rs");
    repo_f.write("crates/app/src/foo/main.rs", "#[test]\nfn check() { assert_eq!(2, 2); }\n");
    let head_f = repo_f.commit("edit nested foo/main.rs test");
    let rep_f = compute_impact(repo_f.path(), "pull_request", Some(&base_f), &head_f, false);
    assert_eq!(rep_f.mode, ImpactMode::TestOnly, "{rep_f:?}");
    assert!(
        rep_f.targets.contains(&"test:app:lib::foo::main::check".to_string()),
        "nested src/foo/main.rs MUST emit `foo::main::check`, got: {:?}",
        rep_f.targets
    );

    // Case G: `macro_rules! make { () => { fn generated() -> u8 { helper() } } }` MUST fail closed!
    repo_b.git(&["reset", "--hard", &base_b]);
    repo_b.write(
        "crates/core/src/lib.rs",
        "pub fn helper() -> u8 { 1 }\nmacro_rules! make { () => { fn generated() -> u8 { helper() } }; }\nmake!();\n#[test]\nfn t() { assert_eq!(generated(), 1); }\n",
    );
    let base_g = repo_b.commit("init fn-generating macro");
    repo_b.write(
        "crates/core/src/lib.rs",
        "pub fn helper() -> u8 { 2 }\nmacro_rules! make { () => { fn generated() -> u8 { helper() } }; }\nmake!();\n#[test]\nfn t() { assert_eq!(generated(), 1); }\n",
    );
    let head_g = repo_b.commit("edit helper called by macro-generated fn");
    let rep_g = compute_impact(repo_b.path(), "pull_request", Some(&base_g), &head_g, false);
    assert_eq!(
        rep_g.mode,
        ImpactMode::Full,
        "fn-generating macro_rules! MUST fail closed: {rep_g:?}"
    );

    // Case H: `tests/common/mod.rs` spawning `CARGO_BIN_EXE_mycli` (plus whitespace `env ! (concat!(...))`)
    // MUST schedule `test:cli_crate:all` / `full`, never just `test:cli_crate:lib`!
    repo_c.git(&["reset", "--hard", &base_c]);
    repo_c.write(
        "crates/cli/tests/common/mod.rs",
        "use std::process::Command;\npub fn run_cli() -> String { let o = Command::new(env ! (\"CARGO_BIN_EXE_mycli\")).output().unwrap(); String::from_utf8_lossy(&o.stdout).into_owned() }\n",
    );
    repo_c.write(
        "crates/cli/tests/cli_e2e.rs",
        "mod common;\n#[test]\nfn runs_mycli() { assert!(common::run_cli().contains(\"hello\")); }\n",
    );
    let base_h = repo_c.commit("move CARGO_BIN_EXE to tests/common/mod.rs");
    repo_c.write(
        "crates/core/src/lib.rs",
        "pub fn greeting() -> &'static str { \"changed\" }\n#[test]\nfn unit_core() { assert_eq!(greeting(), \"hello\"); }\n",
    );
    let head_h = repo_c.commit("edit greeting with common/mod.rs consumer");
    let rep_h = compute_impact(repo_c.path(), "pull_request", Some(&base_h), &head_h, false);
    let covers_e2e = rep_h.mode == ImpactMode::Full
        || rep_h.targets.iter().any(|t| t == "full" || t == "test:cli_crate:all" || t.starts_with("test:cli_crate:cli_e2e"));
    assert!(covers_e2e, "tests/common/mod.rs CARGO_BIN_EXE consumer MUST cover cli_e2e: {rep_h:?}");
}
