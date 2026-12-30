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

fn run_cmd_env(dir: &Path, bin: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> (bool, String) {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir(dir)
        .env("CARGO_TERM_COLOR", "never")
        .env_remove("RUSTFLAGS");
    for (k, v) in extra_env {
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

const PR_CLASSES: &[EditClass] = &[
    EditClass::BodyValid,
    EditClass::BodyTypeError,
    EditClass::TestOnlyFail,
    EditClass::MultiCrateMixedFail,
];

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

fn independent_reachability(
    seeds: &BTreeSet<String>,
    rdeps: &std::collections::BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut reached = seeds.clone();
    loop {
        let mut added = false;
        let current: Vec<String> = reached.iter().cloned().collect();
        for node in current {
            if let Some(nexts) = rdeps.get(&node) {
                for next in nexts {
                    if reached.insert(next.clone()) {
                        added = true;
                    }
                }
            }
        }
        if !added {
            break;
        }
    }
    reached
}

/// Fast, in-memory differential & algebraic fuzzer for the pure `scope` oracle across 200+ cases
/// with randomized DAGs and workspace hazard flags.
#[test]
fn pure_scope_oracle_differential_fuzz() {
    let seed = std::env::var("CARNAGE_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0x5EED_CA4A_6E00_0001);
    let mut rng = SplitMix64::new(seed);

    for case in 0..200 {
        // Reflexivity: identical source is always NoChange.
        assert_eq!(classify_source_pair(BASE_CORE_A, BASE_CORE_A), GateDecision::NoChange);

        let n_crates = 3 + rng.gen_range(8);
        let names: Vec<String> = (0..n_crates).map(|i| format!("pkg_{i}")).collect();
        let members: BTreeSet<String> = names.iter().cloned().collect();
        let mut rdeps: std::collections::BTreeMap<String, BTreeSet<String>> =
            std::collections::BTreeMap::new();
        for i in 0..n_crates {
            for j in (i + 1)..n_crates {
                if rng.gen_range(3) == 0 {
                    rdeps.entry(names[i].clone()).or_default().insert(names[j].clone());
                }
            }
        }
        let edited_idx = rng.gen_range(n_crates);
        let edited_pkg = names[edited_idx].clone();
        let edited_path = format!("crates/{edited_pkg}/src/lib.rs");
        let expected_closure =
            independent_reachability(&BTreeSet::from([edited_pkg.clone()]), &rdeps);

        let k = (rng.next_u64() % 10_000) as i64 + 1;
        let kind = rng.gen_range(8);
        let (mutated, expect_narrow_forbidden) = match kind {
            0 => (
                BASE_CORE_A.replace("x.wrapping_mul(2)", &format!("x.wrapping_add({k})")),
                false,
            ),
            1 => (
                BASE_CORE_A.replace(
                    "assert_eq!(compute(5), 10);",
                    &format!("assert_eq!(compute(5), {k});"),
                ),
                false,
            ),
            2 => (
                BASE_CORE_A.replace(
                    "pub fn compute(x: i64) -> i64",
                    "pub fn compute(x: i32) -> i32",
                ),
                true,
            ),
            3 => (
                BASE_CORE_A.replace(
                    "pub fn generic_id<T>(x: T) -> T {\n    x\n}",
                    "pub fn generic_id<T>(x: T) -> T {\n    let _ = 1; x\n}",
                ),
                true,
            ),
            4 => (
                BASE_CORE_A.replace("x.wrapping_add(3)", &format!("x.wrapping_add({k})")),
                true,
            ),
            5 => (
                BASE_CORE_A.replace(
                    "pub const fn const_val() -> i64 {\n    7\n}",
                    &format!("pub const fn const_val() -> i64 {{\n    {k}\n}}"),
                ),
                true,
            ),
            6 => (
                BASE_CORE_A.replace("($v) + ($v)", &format!("($v) + {k}")),
                true,
            ),
            _ => (format!("{BASE_CORE_A}\nfn unclosed( {{"), true),
        };

        let decision = classify_source_pair(BASE_CORE_A, &mutated);
        if expect_narrow_forbidden {
            assert!(
                matches!(decision, GateDecision::Fallback { .. }),
                "seed={seed} case={case} kind={kind} failed open with {decision:?}"
            );
        }

        let joined = join_gate_decisions(&[
            GateDecision::NoChange,
            decision.clone(),
            GateDecision::Fallback {
                reason: "force".into(),
            },
        ]);
        assert!(matches!(joined, GateDecision::Fallback { .. }));

        let hazard_kind = rng.gen_range(8);
        let is_symlink = hazard_kind == 1;
        let is_build_script = hazard_kind == 2;
        let is_proc_macro = hazard_kind == 3;
        let is_build_rdep = hazard_kind == 4;
        let cross_crate_source_shared = hazard_kind == 5;
        let has_skipped_feature_unification = hazard_kind == 6;
        let any_hazard = (1..=6).contains(&hazard_kind);

        let entry = DiffEntryMeta {
            status: "M".into(),
            path: edited_path.clone(),
            is_doc: false,
            is_symlink,
            is_build_script,
            owner: Some(edited_pkg.clone()),
            is_proc_macro,
            is_build_rdep,
        };
        let verdict = evaluate_workspace_scope(&WorkspaceScopeInput {
            members: members.clone(),
            rdeps: rdeps.clone(),
            entries: vec![entry],
            allow_add_delete: false,
            doc_referenced: false,
            cross_crate_source_shared,
            has_skipped_feature_unification,
            modified_sources: vec![(edited_path, BASE_CORE_A.into(), mutated)],
        });
        if any_hazard {
            assert!(
                matches!(verdict, ScopeVerdict::Full { .. }),
                "seed={seed} case={case} hazard={hazard_kind} must fail closed to Full, got {verdict:?}"
            );
        } else if expect_narrow_forbidden {
            if expected_closure.len() >= members.len() {
                assert!(matches!(verdict, ScopeVerdict::Full { .. }));
            } else {
                let expected_vec: Vec<String> = expected_closure.into_iter().collect();
                assert!(
                    matches!(verdict, ScopeVerdict::ScopedCrates { ref packages, .. } if packages == &expected_vec),
                    "seed={seed} case={case} expected closure {expected_vec:?}, got {verdict:?}"
                );
            }
        }
    }
}

/// End-to-end differential fuzzer comparing isolated `carnage check`, `carnage test`, `carnage impact`,
/// and `ci::classify_ci_diff` against independent `cargo check` and `cargo test` in separate target dirs.
#[test]
fn differential_fuzzer_matches_cargo_across_all_edit_classes() {
    let seed = std::env::var("CARNAGE_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0x5EED_CA4A_6E00_0001);
    let tier = std::env::var("CARNAGE_FUZZ_TIER").unwrap_or_else(|_| "merge".into());
    let schedule: &[EditClass] = if tier == "pr" { PR_CLASSES } else { ALL_CLASSES };
    let default_cases = match tier.as_str() {
        "pr" => PR_CLASSES.len(),
        "nightly" => 500,
        _ => ALL_CLASSES.len(),
    };
    let cases = std::env::var("CARNAGE_FUZZ_CASES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(default_cases);
    assert!(
        cases >= schedule.len(),
        "CARNAGE_FUZZ_CASES={cases} is below tier `{tier}` minimum ({})",
        schedule.len()
    );
    let mut rng = SplitMix64::new(seed);

    // Strictly separate writable workspaces, target dirs, and carnage cache dir.
    let (oracle_ws, oracle_base) = create_fuzz_workspace();
    let (cand_ws, cand_base) = create_fuzz_workspace();
    let scratch_root = std::env::temp_dir().join(format!(
        "carnage_diff_fuzz_artifacts_{}_{}",
        std::process::id(),
        NEXT_WS.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&scratch_root);
    let oracle_target = scratch_root.join("oracle-target");
    let cand_target = scratch_root.join("cand-target");
    let cand_cache = scratch_root.join("cand-carnage-cache");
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

    // Warm both independent baselines.
    let (warm_oracle_ok, warm_oracle_out) =
        run_cmd_env(&oracle_ws, Path::new("cargo"), &["test", "--workspace"], &oracle_env);
    assert!(warm_oracle_ok, "baseline oracle cargo test failed:\n{warm_oracle_out}");
    let (warm_ok, warm_out) =
        run_cmd_env(&cand_ws, &bin, &["check", "-w", cand_ws.to_str().unwrap()], &cand_env);
    assert!(warm_ok, "baseline carnage check failed:\n{warm_out}");
    let (warm_test_ok, warm_test_out) =
        run_cmd_env(&cand_ws, &bin, &["test", "-w", cand_ws.to_str().unwrap()], &cand_env);
    assert!(warm_test_ok, "baseline carnage test failed:\n{warm_test_out}");

    for idx in 0..cases {
        let class = schedule
            .get(idx)
            .copied()
            .unwrap_or_else(|| ALL_CLASSES[rng.gen_range(ALL_CLASSES.len())]);

        reset_workspace(&oracle_ws, &oracle_base);
        reset_workspace(&cand_ws, &cand_base);
        let (sync_ok, sync_out) =
            run_cmd_env(&cand_ws, &bin, &["check", "-w", cand_ws.to_str().unwrap()], &cand_env);
        assert!(sync_ok, "pre-mutation sync check failed ({class:?}):\n{sync_out}");

        // Apply identical seeded mutation to both independent workspaces.
        let mut rng_oracle = rng.clone();
        apply_mutation(&oracle_ws, class, &mut rng_oracle);
        apply_mutation(&cand_ws, class, &mut rng);

        // 1. Differential oracle for `check`: independent cargo vs candidate carnage
        let (cargo_check_ok, cargo_check_out) =
            run_cmd_env(&oracle_ws, Path::new("cargo"), &["check", "--workspace"], &oracle_env);
        let (carnage_check_ok, carnage_check_out) =
            run_cmd_env(&cand_ws, &bin, &["check", "-w", cand_ws.to_str().unwrap()], &cand_env);
        assert_eq!(
            carnage_check_ok, cargo_check_ok,
            "CHECK DIVERGENCE (seed={seed}, idx={idx}, class={class:?}):\ncargo_ok={cargo_check_ok}, carnage_ok={carnage_check_ok}\n--- cargo ---\n{cargo_check_out}\n--- carnage ---\n{carnage_check_out}"
        );

        // 2. Differential oracle for `test`: independent cargo vs candidate carnage
        let (cargo_test_ok, cargo_test_out) =
            run_cmd_env(&oracle_ws, Path::new("cargo"), &["test", "--workspace"], &oracle_env);
        let (carnage_test_ok, carnage_test_out) =
            run_cmd_env(&cand_ws, &bin, &["test", "-w", cand_ws.to_str().unwrap()], &cand_env);
        assert_eq!(
            carnage_test_ok, cargo_test_ok,
            "TEST DIVERGENCE (seed={seed}, idx={idx}, class={class:?}):\ncargo_ok={cargo_test_ok}, carnage_ok={carnage_test_ok}\n--- cargo ---\n{cargo_test_out}\n--- carnage ---\n{carnage_test_out}"
        );

        // 3. Differential oracle for `ci::classify_ci_diff` & `impact::compute_impact`
        git(&cand_ws, &["add", "-A"]);
        git(&cand_ws, &["commit", "-q", "-m", &format!("fuzz-{idx}-{class:?}")]);
        let head_sha = git(&cand_ws, &["rev-parse", "HEAD"]);

        let ci_mode = classify_ci_diff(&cand_ws, "pull_request", Some(&cand_base), &head_sha, false);
        let impact = compute_impact(&cand_ws, "pull_request", Some(&cand_base), &head_sha, false);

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
                !matches!(
                    impact.mode,
                    ImpactMode::BodyOnly
                        | ImpactMode::TestOnly
                        | ImpactMode::NoChange
                        | ImpactMode::DocsOnly
                ),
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

    let _ = run_cmd_env(&cand_ws, &bin, &["stop", "-w", cand_ws.to_str().unwrap()], &cand_env);
    let _ = fs::remove_dir_all(&oracle_ws);
    let _ = fs::remove_dir_all(&cand_ws);
    let _ = fs::remove_dir_all(&scratch_root);
}
