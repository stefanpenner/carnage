//! Seeded differential fuzzer comparing `carnage` (`scope`, `check`, `test`, `ci`, `impact`)
//! directly against real `cargo` across every edit class.
//!
//! Core soundness invariant (zero false passes):
//!   For every workspace mutation M, if real `cargo` fails, `carnage` MUST fail.
//!   And `scope` / `ci` / `impact` must NEVER narrow away a failing crate or fail-open on
//!   interface, generic, `const`, `#[inline]`, macro, manifest, or syntax edits.
//!
//! Tune depth locally or in scheduled CI with:
//!   CARNAGE_FUZZ_SEED=<u64> CARNAGE_FUZZ_CASES=<usize> cargo test --test differential_fuzz

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use carnage::ci::{CiScopeMode, classify_ci_diff};
use carnage::impact::{ImpactMode, compute_impact};
use carnage::scope::{
    DiffEntryMeta, GateDecision, ScopeVerdict, WorkspaceScopeInput, classify_source_pair,
    evaluate_workspace_scope, join_gate_decisions,
};

static NEXT_WS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn carnage_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_carnage"))
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn run_cmd(dir: &Path, bin: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(bin)
        .args(args)
        .current_dir(dir)
        .env("CARGO_TERM_COLOR", "never")
        .env_remove("RUSTFLAGS")
        .output()
        .expect("spawn command");
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), combined)
}

const BASE_CORE_A: &str = r#"pub fn compute(x: i64) -> i64 {
    x.wrapping_mul(2)
}

pub fn unused_helper(x: i64) -> i64 {
    x.wrapping_add(1)
}

pub fn generic_id<T>(x: T) -> T {
    x
}

#[inline]
pub fn inlined_add(x: i64) -> i64 {
    x.wrapping_add(3)
}

pub const fn const_val() -> i64 {
    7
}

#[macro_export]
macro_rules! double_it {
    ($v:expr) => {
        ($v) + ($v)
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_works() {
        assert_eq!(compute(5), 10);
    }

    #[test]
    fn const_works() {
        assert_eq!(const_val(), 7);
    }
}
"#;

const BASE_MID_B: &str = r#"pub fn pipeline(x: i64) -> i64 {
    let a = core_a::compute(x);
    let b = core_a::generic_id(a);
    let c = core_a::inlined_add(b);
    let d = core_a::double_it!(c);
    d.wrapping_add(core_a::const_val())
}

#[cfg(test)]
mod tests {
    #[test]
    fn pipeline_works() {
        assert_eq!(super::pipeline(5), 33);
    }
}
"#;

const BASE_APP_C: &str = r#"pub fn run_app(x: i64) -> i64 {
    mid_b::pipeline(x).wrapping_add(1)
}

#[cfg(test)]
mod tests {
    #[test]
    fn app_works() {
        assert_eq!(super::run_app(5), 34);
    }
}
"#;

const BASE_LEAF_D: &str = r#"pub fn leaf_val(x: i64) -> i64 {
    x.wrapping_add(10)
}

#[cfg(test)]
mod tests {
    #[test]
    fn leaf_works() {
        assert_eq!(super::leaf_val(2), 12);
    }
}
"#;

const BASE_CORE_A_TOML: &str = r#"[package]
name = "core_a"
version = "0.1.0"
edition = "2021"
"#;

fn create_fuzz_workspace() -> (PathBuf, String) {
    let id = NEXT_WS.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "carnage_diff_fuzz_{}_{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    for sub in [
        "crates/core_a/src",
        "crates/mid_b/src",
        "crates/app_c/src",
        "crates/leaf_d/src",
    ] {
        fs::create_dir_all(dir.join(sub)).unwrap();
    }
    fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_a\", \"crates/mid_b\", \"crates/app_c\", \"crates/leaf_d\"]\n",
    )
    .unwrap();
    fs::write(dir.join("crates/core_a/Cargo.toml"), BASE_CORE_A_TOML).unwrap();
    fs::write(dir.join("crates/core_a/src/lib.rs"), BASE_CORE_A).unwrap();
    fs::write(
        dir.join("crates/mid_b/Cargo.toml"),
        "[package]\nname = \"mid_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncore_a = { path = \"../core_a\" }\n",
    )
    .unwrap();
    fs::write(dir.join("crates/mid_b/src/lib.rs"), BASE_MID_B).unwrap();
    fs::write(
        dir.join("crates/app_c/Cargo.toml"),
        "[package]\nname = \"app_c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nmid_b = { path = \"../mid_b\" }\n",
    )
    .unwrap();
    fs::write(dir.join("crates/app_c/src/lib.rs"), BASE_APP_C).unwrap();
    fs::write(
        dir.join("crates/leaf_d/Cargo.toml"),
        "[package]\nname = \"leaf_d\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(dir.join("crates/leaf_d/src/lib.rs"), BASE_LEAF_D).unwrap();
    fs::write(dir.join("README.md"), "# Fuzz Workspace\n").unwrap();
    fs::write(dir.join(".gitignore"), "/target\n").unwrap();
    let _ = Command::new("cargo")
        .arg("generate-lockfile")
        .current_dir(&dir)
        .output();

    git(&dir, &["init", "-q"]);
    git(&dir, &["config", "user.email", "fuzz@carnage.test"]);
    git(&dir, &["config", "user.name", "Carnage Fuzzer"]);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "baseline"]);
    let base_sha = git(&dir, &["rev-parse", "HEAD"]);
    (dir, base_sha)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditClass {
    BodyValid,
    BodyLogicBug,
    BodyTypeError,
    BodyBorrowError,
    TestOnlyPass,
    TestOnlyFail,
    TestOnlyCompileError,
    UnusedPubSig,
    UsedPubSigBreak,
    GenericBreak,
    InlineBreak,
    ConstBreak,
    MacroBreak,
    SyntaxError,
    DocsOnly,
    ManifestBreak,
    NewFileBreak,
    MultiCrateMixedFail,
}

const ALL_CLASSES: &[EditClass] = &[
    EditClass::BodyValid,
    EditClass::BodyLogicBug,
    EditClass::BodyTypeError,
    EditClass::BodyBorrowError,
    EditClass::TestOnlyPass,
    EditClass::TestOnlyFail,
    EditClass::TestOnlyCompileError,
    EditClass::UnusedPubSig,
    EditClass::UsedPubSigBreak,
    EditClass::GenericBreak,
    EditClass::InlineBreak,
    EditClass::ConstBreak,
    EditClass::MacroBreak,
    EditClass::SyntaxError,
    EditClass::DocsOnly,
    EditClass::ManifestBreak,
    EditClass::NewFileBreak,
    EditClass::MultiCrateMixedFail,
];

fn apply_mutation(ws: &Path, class: EditClass, rng: &mut SplitMix64) {
    let k = (rng.next_u64() % 50) as i64 + 1;
    let core_path = ws.join("crates/core_a/src/lib.rs");
    let leaf_path = ws.join("crates/leaf_d/src/lib.rs");
    match class {
        EditClass::BodyValid => {
            let edited = BASE_CORE_A.replace(
                "x.wrapping_mul(2)",
                &format!("let _pad = {k}_i64; x.wrapping_add(x)"),
            );
            fs::write(core_path, edited).unwrap();
        }
        EditClass::BodyLogicBug => {
            let edited = BASE_CORE_A.replace(
                "x.wrapping_mul(2)",
                &format!("x.wrapping_mul(2).wrapping_add({k})"),
            );
            fs::write(core_path, edited).unwrap();
        }
        EditClass::BodyTypeError => {
            let edited = BASE_CORE_A.replace("x.wrapping_mul(2)", "\"not_an_i64\"");
            fs::write(core_path, edited).unwrap();
        }
        EditClass::BodyBorrowError => {
            let edited = BASE_CORE_A.replace(
                "x.wrapping_mul(2)",
                "let s = String::from(\"a\"); let _a = s; let _b = s; x",
            );
            fs::write(core_path, edited).unwrap();
        }
        EditClass::TestOnlyPass => {
            let edited = BASE_CORE_A.replace(
                "assert_eq!(compute(5), 10);",
                &format!("let _n = {k}; assert_eq!(compute(5), 10);"),
            );
            fs::write(core_path, edited).unwrap();
        }
        EditClass::TestOnlyFail => {
            let edited = BASE_CORE_A.replace(
                "assert_eq!(compute(5), 10);",
                &format!("assert_eq!(compute(5), {});", 10 + k),
            );
            fs::write(core_path, edited).unwrap();
        }
        EditClass::TestOnlyCompileError => {
            let edited = BASE_CORE_A.replace(
                "assert_eq!(compute(5), 10);",
                "let _: i64 = \"bad_test_type\";",
            );
            fs::write(core_path, edited).unwrap();
        }
        EditClass::UnusedPubSig => {
            let edited = BASE_CORE_A.replace(
                "pub fn unused_helper(x: i64) -> i64 {\n    x.wrapping_add(1)\n}",
                &format!("pub fn unused_helper(x: i32) -> i32 {{\n    x.wrapping_add({})\n}}", k as i32),
            );
            fs::write(core_path, edited).unwrap();
        }
        EditClass::UsedPubSigBreak => {
            let edited = BASE_CORE_A
                .replace("pub fn compute(x: i64) -> i64 {", "pub fn compute(x: &str) -> i64 {")
                .replace("x.wrapping_mul(2)", "x.len() as i64")
                .replace("assert_eq!(compute(5), 10);", "assert_eq!(compute(\"hello\"), 5);");
            fs::write(core_path, edited).unwrap();
        }
        EditClass::GenericBreak => {
            let edited = BASE_CORE_A.replace(
                "pub fn generic_id<T>(x: T) -> T {\n    x\n}",
                "pub fn generic_id<T>(x: T) -> T {\n    x + x\n}",
            );
            fs::write(core_path, edited).unwrap();
        }
        EditClass::InlineBreak => {
            let edited = BASE_CORE_A.replace("x.wrapping_add(3)", "x.wrapping_add(300)");
            fs::write(core_path, edited).unwrap();
        }
        EditClass::ConstBreak => {
            let edited = BASE_CORE_A.replace(
                "pub const fn const_val() -> i64 {\n    7\n}",
                &format!("pub const fn const_val() -> i64 {{\n    {}\n}}", 7 + k),
            );
            fs::write(core_path, edited).unwrap();
        }
        EditClass::MacroBreak => {
            let edited = BASE_CORE_A.replace("($v) + ($v)", "($v) + ($v) + 99");
            fs::write(core_path, edited).unwrap();
        }
        EditClass::SyntaxError => {
            let edited = format!("{BASE_CORE_A}\npub fn broken( {{");
            fs::write(core_path, edited).unwrap();
        }
        EditClass::DocsOnly => {
            fs::write(ws.join("README.md"), format!("# Fuzz Workspace rev {k}\n")).unwrap();
        }
        EditClass::ManifestBreak => {
            fs::write(
                ws.join("crates/core_a/Cargo.toml"),
                format!("{BASE_CORE_A_TOML}\nnot_valid_toml = [\n"),
            )
            .unwrap();
        }
        EditClass::NewFileBreak => {
            fs::write(
                ws.join("crates/core_a/src/extra.rs"),
                "pub fn bad() -> i64 { \"nope\" }\n",
            )
            .unwrap();
            fs::write(core_path, format!("mod extra;\n{BASE_CORE_A}")).unwrap();
        }
        EditClass::MultiCrateMixedFail => {
            let edited_core = BASE_CORE_A.replace("x.wrapping_mul(2)", "x.wrapping_add(x)");
            let edited_leaf = BASE_LEAF_D.replace("assert_eq!(super::leaf_val(2), 12);", "assert_eq!(super::leaf_val(2), 999);");
            fs::write(core_path, edited_core).unwrap();
            fs::write(leaf_path, edited_leaf).unwrap();
        }
    }
}

fn reset_workspace(ws: &Path, base_sha: &str) {
    git(ws, &["reset", "--hard", "-q", base_sha]);
    git(ws, &["clean", "-fdq"]);
}

/// Fast, in-memory differential & algebraic fuzzer for the pure `scope` oracle across 200+ cases.
#[test]
fn pure_scope_oracle_differential_fuzz() {
    let seed = std::env::var("CARNAGE_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0x5EED_CA4A_6E00_0001);
    let mut rng = SplitMix64::new(seed);

    let members = BTreeSet::from(["core_a".to_string(), "mid_b".to_string(), "app_c".to_string(), "leaf_d".to_string()]);
    let rdeps = std::collections::BTreeMap::from([
        ("core_a".to_string(), BTreeSet::from(["mid_b".to_string()])),
        ("mid_b".to_string(), BTreeSet::from(["app_c".to_string()])),
    ]);

    for case in 0..200 {
        // Reflexivity: identical source is always NoChange.
        assert_eq!(classify_source_pair(BASE_CORE_A, BASE_CORE_A), GateDecision::NoChange);

        let k = (rng.next_u64() % 10_000) as i64 + 1;
        let kind = rng.gen_range(8);
        let (mutated, expect_narrow_forbidden) = match kind {
            0 => (
                BASE_CORE_A.replace("x.wrapping_mul(2)", &format!("x.wrapping_add({k})")),
                false, // concrete body edit
            ),
            1 => (
                BASE_CORE_A.replace("assert_eq!(compute(5), 10);", &format!("assert_eq!(compute(5), {k});")),
                false, // test-only edit
            ),
            2 => (
                BASE_CORE_A.replace("pub fn compute(x: i64) -> i64", "pub fn compute(x: i32) -> i32"),
                true, // signature edit
            ),
            3 => (
                BASE_CORE_A.replace("pub fn generic_id<T>(x: T) -> T {\n    x\n}", "pub fn generic_id<T>(x: T) -> T {\n    let _ = 1; x\n}"),
                true, // generic body edit
            ),
            4 => (
                BASE_CORE_A.replace("x.wrapping_add(3)", &format!("x.wrapping_add({k})")),
                true, // #[inline] body edit
            ),
            5 => (
                BASE_CORE_A.replace("pub const fn const_val() -> i64 {\n    7\n}", &format!("pub const fn const_val() -> i64 {{\n    {k}\n}}")),
                true, // const fn body edit
            ),
            6 => (
                BASE_CORE_A.replace("($v) + ($v)", &format!("($v) + {k}")),
                true, // macro_rules! edit
            ),
            _ => (
                format!("{BASE_CORE_A}\nfn unclosed( {{"),
                true, // syntax error
            ),
        };

        let decision = classify_source_pair(BASE_CORE_A, &mutated);
        if expect_narrow_forbidden {
            assert!(
                matches!(decision, GateDecision::Fallback { .. }),
                "seed={seed} case={case} kind={kind} failed open with {decision:?}"
            );
        }

        // Lattice dominance: Fallback always dominates NoChange / BodyOnly / TestOnly.
        let joined = join_gate_decisions(&[
            GateDecision::NoChange,
            decision.clone(),
            GateDecision::Fallback { reason: "force".into() },
        ]);
        assert!(matches!(joined, GateDecision::Fallback { .. }));

        // Workspace oracle monotonicity: any hazard flag forces Full.
        let entry = DiffEntryMeta {
            status: "M".into(),
            path: "crates/core_a/src/lib.rs".into(),
            is_doc: false,
            is_symlink: false,
            is_build_script: false,
            owner: Some("core_a".into()),
            is_proc_macro: false,
            is_build_rdep: false,
        };
        let verdict = evaluate_workspace_scope(&WorkspaceScopeInput {
            members: members.clone(),
            rdeps: rdeps.clone(),
            entries: vec![entry],
            allow_add_delete: false,
            doc_referenced: false,
            cross_crate_source_shared: false,
            has_skipped_feature_unification: false,
            modified_sources: vec![("crates/core_a/src/lib.rs".into(), BASE_CORE_A.into(), mutated)],
        });
        if expect_narrow_forbidden {
            assert!(
                matches!(verdict, ScopeVerdict::ScopedCrates { ref packages, .. } if packages == &["app_c", "core_a", "mid_b"]),
                "seed={seed} case={case} kind={kind} must widen to full rdep closure, got {verdict:?}"
            );
        }
    }
}

/// End-to-end differential fuzzer comparing `carnage check`, `carnage test`, `carnage impact`,
/// and `ci::classify_ci_diff` against real `cargo check` and `cargo test` across every edit class.
#[test]
fn differential_fuzzer_matches_cargo_across_all_edit_classes() {
    let seed = std::env::var("CARNAGE_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0x5EED_CA4A_6E00_0001);
    let cases = std::env::var("CARNAGE_FUZZ_CASES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(ALL_CLASSES.len());
    let mut rng = SplitMix64::new(seed);

    let (ws, base_sha) = create_fuzz_workspace();
    let bin = carnage_bin();

    // Warm baseline capture so carnage exercises its fast path on eligible edits.
    let (warm_ok, warm_out) = run_cmd(&ws, &bin, &["check", "-w", ws.to_str().unwrap()]);
    assert!(warm_ok, "baseline carnage check failed:\n{warm_out}");
    let (warm_test_ok, warm_test_out) = run_cmd(&ws, &bin, &["test", "-w", ws.to_str().unwrap()]);
    assert!(warm_test_ok, "baseline carnage test failed:\n{warm_test_out}");

    for idx in 0..cases {
        let class = ALL_CLASSES
            .get(idx)
            .copied()
            .unwrap_or_else(|| ALL_CLASSES[rng.gen_range(ALL_CLASSES.len())]);

        reset_workspace(&ws, &base_sha);
        // Re-sync carnage clean state before applying mutation.
        let (sync_ok, sync_out) = run_cmd(&ws, &bin, &["check", "-w", ws.to_str().unwrap()]);
        assert!(sync_ok, "pre-mutation sync check failed ({class:?}):\n{sync_out}");

        apply_mutation(&ws, class, &mut rng);

        // 1. Differential oracle for `check`: cargo check --workspace vs carnage check
        let (cargo_check_ok, cargo_check_out) =
            run_cmd(&ws, Path::new("cargo"), &["check", "--workspace"]);
        let (carnage_check_ok, carnage_check_out) =
            run_cmd(&ws, &bin, &["check", "-w", ws.to_str().unwrap()]);
        assert_eq!(
            carnage_check_ok, cargo_check_ok,
            "CHECK DIVERGENCE (seed={seed}, idx={idx}, class={class:?}):\ncargo_ok={cargo_check_ok}, carnage_ok={carnage_check_ok}\n--- cargo ---\n{cargo_check_out}\n--- carnage ---\n{carnage_check_out}"
        );

        // 2. Differential oracle for `test`: cargo test --workspace vs carnage test
        let (cargo_test_ok, cargo_test_out) =
            run_cmd(&ws, Path::new("cargo"), &["test", "--workspace"]);
        let (carnage_test_ok, carnage_test_out) =
            run_cmd(&ws, &bin, &["test", "-w", ws.to_str().unwrap()]);
        assert_eq!(
            carnage_test_ok, cargo_test_ok,
            "TEST DIVERGENCE (seed={seed}, idx={idx}, class={class:?}):\ncargo_ok={cargo_test_ok}, carnage_ok={carnage_test_ok}\n--- cargo ---\n{cargo_test_out}\n--- carnage ---\n{carnage_test_out}"
        );

        // 3. Differential oracle for `ci::classify_ci_diff` & `impact::compute_impact`
        git(&ws, &["add", "-A"]);
        git(&ws, &["commit", "-q", "-m", &format!("fuzz-{idx}-{class:?}")]);
        let head_sha = git(&ws, &["rev-parse", "HEAD"]);

        let ci_mode = classify_ci_diff(&ws, "pull_request", Some(&base_sha), &head_sha, false);
        let impact = compute_impact(&ws, "pull_request", Some(&base_sha), &head_sha, false);

        if !cargo_test_ok {
            assert!(
                !matches!(ci_mode, CiScopeMode::DocsOnly { .. }),
                "CI SOUNDNESS FAILURE (class={class:?}): DocsOnly on failing commit!"
            );
            assert!(
                !matches!(impact.mode, ImpactMode::DocsOnly | ImpactMode::NoChange),
                "IMPACT SOUNDNESS FAILURE (class={class:?}): {:?} on failing commit!",
                impact.mode
            );
        }

        if matches!(
            class,
            EditClass::UsedPubSigBreak
                | EditClass::GenericBreak
                | EditClass::InlineBreak
                | EditClass::ConstBreak
                | EditClass::MacroBreak
                | EditClass::SyntaxError
                | EditClass::ManifestBreak
                | EditClass::NewFileBreak
        ) {
            assert!(
                !matches!(impact.mode, ImpactMode::BodyOnly | ImpactMode::TestOnly | ImpactMode::NoChange | ImpactMode::DocsOnly),
                "IMPACT FAIL-OPEN (class={class:?}): expected ScopedCrates or Full, got {:?}",
                impact.mode
            );
        }

        if class == EditClass::DocsOnly {
            assert!(
                matches!(ci_mode, CiScopeMode::DocsOnly { .. }),
                "expected DocsOnly ci_mode, got {ci_mode:?}"
            );
            assert_eq!(impact.mode, ImpactMode::DocsOnly);
        }
    }

    // Stop any auto-started daemon for the temp workspace before cleanup.
    let _ = run_cmd(&ws, &bin, &["stop", "-w", ws.to_str().unwrap()]);
    let _ = fs::remove_dir_all(&ws);
}
