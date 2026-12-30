//! Regression & soundness tests for Issue #12:
//! Trait-dispatch (`+`/Add, Display, Deref, Drop), cross-crate macros in non-test helpers,
//! fail-closed fallback scope widening (`edited_crates ∪ transitive_rdeps`), and
//! preserving fast-path call-graph scoping for direct `pub fn` edits.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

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
        if let Some(status) = child.try_wait().expect("try_wait daemon") {
            panic!("carnage daemon exited early with {status}");
        }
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

fn run_test_json(root: &Path) -> (bool, TestReport) {
    let out = Command::new(carnage_bin())
        .args(["test", "--json", "-w"])
        .arg(root)
        .output()
        .expect("carnage test");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let rep: TestReport = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid TestReport JSON: {e}\nstdout={stdout}\nstderr={stderr}")
    });
    (out.status.success(), rep)
}

fn run_cargo_test_ok(root: &Path) -> bool {
    Command::new("cargo")
        .args(["test", "--workspace"])
        .current_dir(root)
        .output()
        .expect("cargo test")
        .status
        .success()
}

fn write_two_crate_workspace(root: &Path, provider_lib: &str, client_main: &str) {
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"provider\", \"client\"]\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("provider/src")).unwrap();
    fs::write(
        root.join("provider/Cargo.toml"),
        "[package]\nname = \"provider\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.join("provider/src/lib.rs"), provider_lib).unwrap();

    fs::create_dir_all(root.join("client/src")).unwrap();
    fs::write(
        root.join("client/Cargo.toml"),
        "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nprovider = { path = \"../provider\" }\n",
    )
    .unwrap();
    fs::write(root.join("client/src/main.rs"), client_main).unwrap();
}

/// Issue #12 exact repro: cross-crate `Add::add` written as `+`.
/// Verifies valid -> broken -> unchanged broken repeat -> repaired -> unchanged repaired,
/// with exact parity against `cargo test --workspace`.
#[test]
fn cross_crate_add_operator_repro_valid_broken_repeat_repaired() {
    let ws = TempWs::new("carnage_issue12_add_op");
    let provider_valid = r#"pub struct Score(pub u32);

fn combine(x: u32, y: u32) -> u32 {
    x + y
}

impl std::ops::Add for Score {
    type Output = Score;
    fn add(self, rhs: Score) -> Score {
        Score(combine(self.0, rhs.0))
    }
}
"#;
    let client_main = r#"fn answer() -> u32 {
    (provider::Score(41) + provider::Score(1)).0
}

fn main() {
    println!("{}", answer());
}

#[test]
fn via_add() {
    assert_eq!(answer(), 42);
}

#[test]
fn unrelated() {
    assert_eq!(1 + 1, 2);
}
"#;
    write_two_crate_workspace(&ws.root, provider_valid, client_main);
    let daemon = start_daemon(&ws.root);

    // 1. Baseline passes and matches `cargo test`.
    let (ok, base) = run_test_json(&ws.root);
    assert!(ok && base.ok, "baseline test failed: {base:?}");
    assert_eq!(ok, run_cargo_test_ok(&ws.root));

    // 2. Break `combine`: `x + y` -> `x - y`. MUST FAIL (no false green!).
    let provider_path = ws.root.join("provider/src/lib.rs");
    let provider_broken = provider_valid.replace("x + y", "x - y");
    fs::write(&provider_path, &provider_broken).unwrap();

    let (ok_broken, rep_broken) = run_test_json(&ws.root);
    let cargo_broken = run_cargo_test_ok(&ws.root);
    assert!(!cargo_broken, "cargo test sanity check must fail");
    assert!(
        !ok_broken && !rep_broken.ok,
        "broken Add::add helper MUST fail carnage test (false green!): {rep_broken:?}"
    );
    assert!(
        rep_broken.tests_failed.iter().any(|t| t.contains("via_add")),
        "expected via_add in tests_failed: {rep_broken:?}"
    );
    assert_eq!(ok_broken, cargo_broken);

    // 3. Repeat unchanged broken run: MUST STILL FAIL (never poisoned `daemon-no-change`!).
    let (ok_repeat, rep_repeat) = run_test_json(&ws.root);
    assert!(
        !ok_repeat && !rep_repeat.ok,
        "repeat on unchanged broken Add::add MUST still fail (poisoned cache!): {rep_repeat:?}"
    );
    assert_ne!(
        rep_repeat.mode, "daemon-no-change",
        "broken workspace must never report daemon-no-change: {rep_repeat:?}"
    );
    assert_eq!(ok_repeat, run_cargo_test_ok(&ws.root));

    // 4. Repair `provider/src/lib.rs` and verify pass + subsequent no-change.
    fs::write(&provider_path, provider_valid).unwrap();
    let (ok_fixed, rep_fixed) = run_test_json(&ws.root);
    let cargo_fixed = run_cargo_test_ok(&ws.root);
    assert!(cargo_fixed, "cargo test sanity check must pass after repair");
    assert!(
        ok_fixed && rep_fixed.ok,
        "repaired Add::add must pass: {rep_fixed:?}"
    );
    assert_eq!(ok_fixed, cargo_fixed);

    let (ok_nc, rep_nc) = run_test_json(&ws.root);
    assert!(
        ok_nc && rep_nc.ok && rep_nc.mode == "daemon-no-change",
        "unchanged repaired workspace should hit daemon-no-change: {rep_nc:?}"
    );

    stop_daemon(&ws.root, daemon);
}

/// Cross-crate exported macros invoked from non-test helper functions (`answer_*`)
/// wrapping both `+` (trait dispatch) and direct `pub fn` calls MUST fail closed.
#[test]
fn cross_crate_exported_macro_in_helper_fn_fails_closed() {
    let ws = TempWs::new("carnage_issue12_macro_helper");
    let provider_valid = r#"pub struct Score(pub u32);

fn combine(x: u32, y: u32) -> u32 {
    x + y
}

impl std::ops::Add for Score {
    type Output = Score;
    fn add(self, rhs: Score) -> Score {
        Score(combine(self.0, rhs.0))
    }
}

pub fn secret_val() -> u32 {
    42
}

#[macro_export]
macro_rules! add_scores {
    ($a:expr, $b:expr) => {
        ($a + $b).0
    };
}

#[macro_export]
macro_rules! read_secret {
    () => {
        $crate::secret_val()
    };
}
"#;
    let client_main = r#"fn answer_add() -> u32 {
    provider::add_scores!(provider::Score(41), provider::Score(1))
}

fn answer_secret() -> u32 {
    provider::read_secret!()
}

fn main() {
    println!("{} {}", answer_add(), answer_secret());
}

#[test]
fn via_macro_add() {
    assert_eq!(answer_add(), 42);
}

#[test]
fn via_macro_secret() {
    assert_eq!(answer_secret(), 42);
}

#[test]
fn unrelated() {
    assert_eq!(1 + 1, 2);
}
"#;
    write_two_crate_workspace(&ws.root, provider_valid, client_main);
    let daemon = start_daemon(&ws.root);

    let (ok, base) = run_test_json(&ws.root);
    assert!(ok && base.ok, "baseline failed: {base:?}");

    let provider_path = ws.root.join("provider/src/lib.rs");

    // Case A: break `combine` reached via exported macro wrapping `+` in non-test `answer_add()`.
    fs::write(&provider_path, provider_valid.replace("x + y", "x - y")).unwrap();
    let (ok_a1, rep_a1) = run_test_json(&ws.root);
    assert!(!ok_a1 && !rep_a1.ok, "macro-wrapped + MUST fail: {rep_a1:?}");
    assert_eq!(ok_a1, run_cargo_test_ok(&ws.root));
    let (ok_a2, rep_a2) = run_test_json(&ws.root);
    assert!(!ok_a2 && !rep_a2.ok, "repeat macro-wrapped + MUST fail: {rep_a2:?}");

    fs::write(&provider_path, provider_valid).unwrap();
    let (ok_a_fix, rep_a_fix) = run_test_json(&ws.root);
    assert!(ok_a_fix && rep_a_fix.ok, "repair A failed: {rep_a_fix:?}");

    // Case B: break `secret_val` reached ONLY via exported macro in non-test `answer_secret()`.
    fs::write(&provider_path, provider_valid.replace("    42\n", "    0\n")).unwrap();
    let (ok_b1, rep_b1) = run_test_json(&ws.root);
    assert!(
        !ok_b1 && !rep_b1.ok,
        "exported macro hiding direct pub fn in helper fn MUST fail: {rep_b1:?}"
    );
    assert_eq!(ok_b1, run_cargo_test_ok(&ws.root));
    let (ok_b2, rep_b2) = run_test_json(&ws.root);
    assert!(
        !ok_b2 && !rep_b2.ok,
        "repeat on broken macro-hidden pub fn MUST still fail: {rep_b2:?}"
    );

    fs::write(&provider_path, provider_valid).unwrap();
    let (ok_b_fix, rep_b_fix) = run_test_json(&ws.root);
    assert!(ok_b_fix && rep_b_fix.ok, "repair B failed: {rep_b_fix:?}");

    stop_daemon(&ws.root, daemon);
}

/// Single-crate siblings: `Add` (`+`), `Display` (`format!`), `Deref` (`*`), and `Drop` (scope exit).
/// All four implicit trait-dispatch paths must catch regressions with exact `cargo test` parity.
#[test]
fn single_crate_add_display_deref_drop_siblings_fail_loudly() {
    let ws = TempWs::new("carnage_issue12_single_siblings");
    fs::create_dir_all(ws.root.join("src")).unwrap();
    fs::write(
        ws.root.join("Cargo.toml"),
        "[package]\nname = \"siblings\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let valid_lib = r#"use std::cell::Cell;
use std::fmt;
use std::ops::{Add, Deref};

pub struct Score(pub u32);
pub struct Wrap(pub u32);
pub struct Guard<'a>(pub &'a Cell<bool>);

fn add_inner(x: u32, y: u32) -> u32 {
    x + y
}

fn fmt_inner(x: u32) -> u32 {
    x + 1
}

fn deref_inner(_w: &Wrap) -> &u32 {
    &_w.0
}

fn drop_inner(flag: &Cell<bool>) {
    flag.set(true);
}

impl Add for Score {
    type Output = Score;
    fn add(self, rhs: Score) -> Score {
        Score(add_inner(self.0, rhs.0))
    }
}

impl fmt::Display for Score {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", fmt_inner(self.0))
    }
}

impl Deref for Wrap {
    type Target = u32;
    fn deref(&self) -> &u32 {
        deref_inner(self)
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        drop_inner(self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn via_add() {
        assert_eq!((Score(41) + Score(1)).0, 42);
    }

    #[test]
    fn via_display() {
        assert_eq!(format!("{}", Score(41)), "42");
    }

    #[test]
    fn via_deref() {
        let w = Wrap(42);
        assert_eq!(*w, 42);
    }

    #[test]
    fn via_drop() {
        let flag = Cell::new(false);
        {
            let _g = Guard(&flag);
        }
        assert!(flag.get());
    }

    #[test]
    fn direct_smoke_passes_even_when_trait_callers_break() {
        // Direct callers exist for each helper so `plan.impacted_tests` is NON-EMPTY,
        // proving single-crate scoped selection MUST still widen when a trait impl reaches it.
        assert_eq!(add_inner(5, 0), 5);
        assert!(fmt_inner(1) > 0);
        let z = Wrap(0);
        assert_eq!(*deref_inner(&z), 0);
        let dummy = Cell::new(false);
        drop_inner(&dummy);
    }

    #[test]
    fn unrelated() {
        assert_eq!(2 + 2, 4);
    }
}
"#;
    let lib_path = ws.root.join("src/lib.rs");
    fs::write(&lib_path, valid_lib).unwrap();
    let daemon = start_daemon(&ws.root);

    let (ok, base) = run_test_json(&ws.root);
    assert!(ok && base.ok, "baseline failed: {base:?}");

    let mutations = [
        ("Add", "x + y", "x - y", "via_add"),
        ("Display", "x + 1", "x + 99", "via_display"),
        ("Deref", "&_w.0", "&0", "via_deref"),
        ("Drop", "flag.set(true);", "flag.set(false);", "via_drop"),
    ];

    for (label, from, to, expected_test) in mutations {
        fs::write(&lib_path, valid_lib.replace(from, to)).unwrap();
        let (ok1, rep1) = run_test_json(&ws.root);
        let cargo_ok = run_cargo_test_ok(&ws.root);
        assert!(!cargo_ok, "{label}: cargo test must fail");
        assert!(
            !ok1 && !rep1.ok,
            "{label}: broken trait-dispatch helper MUST fail carnage test: {rep1:?}"
        );
        assert!(
            rep1.tests_failed.iter().any(|t| t.contains(expected_test)),
            "{label}: expected {expected_test} in tests_failed: {rep1:?}"
        );
        assert_eq!(ok1, cargo_ok);

        let (ok2, rep2) = run_test_json(&ws.root);
        assert!(
            !ok2 && !rep2.ok && rep2.mode != "daemon-no-change",
            "{label}: unchanged broken repeat MUST still fail: {rep2:?}"
        );

        fs::write(&lib_path, valid_lib).unwrap();
        let (ok_fix, rep_fix) = run_test_json(&ws.root);
        assert!(
            ok_fix && rep_fix.ok,
            "{label}: repaired code must pass: {rep_fix:?}"
        );
        assert_eq!(ok_fix, run_cargo_test_ok(&ws.root));
    }

    stop_daemon(&ws.root, daemon);
}

/// Fast-path control: editing a direct `pub fn` (NOT reachable by any trait impl) MUST STILL
/// scope to the calling test (`via_direct`) and skip `unrelated`, even when the same crate also
/// contains an unrelated trait impl.
#[test]
fn direct_pub_fn_fast_path_scoping_still_skips_unrelated() {
    let ws = TempWs::new("carnage_issue12_direct_control");
    let provider_valid = r#"pub struct Score(pub u32);

fn combine(x: u32, y: u32) -> u32 {
    x + y
}

impl std::ops::Add for Score {
    type Output = Score;
    fn add(self, rhs: Score) -> Score {
        Score(combine(self.0, rhs.0))
    }
}

pub fn direct_add(x: u32, y: u32) -> u32 {
    x + y
}
"#;
    let client_main = r#"fn answer() -> u32 {
    provider::direct_add(41, 1)
}

fn main() {
    println!("{}", answer());
}

#[test]
fn via_direct() {
    assert_eq!(answer(), 42);
}

#[test]
fn unrelated() {
    assert_eq!(1 + 1, 2);
}
"#;
    write_two_crate_workspace(&ws.root, provider_valid, client_main);
    let daemon = start_daemon(&ws.root);

    let (ok, base) = run_test_json(&ws.root);
    assert!(ok && base.ok, "baseline failed: {base:?}");

    let provider_path = ws.root.join("provider/src/lib.rs");

    // 1. Valid edit to `direct_add` MUST stay on scoped fast path and skip `unrelated`.
    let provider_valid_edit = provider_valid.replace(
        "pub fn direct_add(x: u32, y: u32) -> u32 {\n    x + y\n}",
        "pub fn direct_add(x: u32, y: u32) -> u32 {\n    let _ = 1;\n    x + y\n}",
    );
    fs::write(&provider_path, &provider_valid_edit).unwrap();
    let (ok_v, rep_v) = run_test_json(&ws.root);
    assert!(ok_v && rep_v.ok, "valid direct_add edit failed: {rep_v:?}");
    assert!(
        rep_v.mode == "daemon-callgraph-scoped" || rep_v.mode == "daemon-hot-patch",
        "expected scoped fast path for direct pub fn, got: {rep_v:?}"
    );
    assert!(
        rep_v.tests_run.iter().any(|t| t.contains("via_direct")),
        "via_direct must run: {rep_v:?}"
    );
    assert!(
        !rep_v.tests_run.iter().any(|t| t.contains("unrelated")),
        "unrelated must be skipped on direct pub fn fast path: {rep_v:?}"
    );
    assert!(
        rep_v.tests_skipped.iter().any(|t| t.contains("unrelated")),
        "unrelated must appear in tests_skipped: {rep_v:?}"
    );

    // 2. Breaking edit to `direct_add` MUST fail `via_direct` while still skipping `unrelated`.
    let provider_broken = provider_valid.replace(
        "pub fn direct_add(x: u32, y: u32) -> u32 {\n    x + y\n}",
        "pub fn direct_add(x: u32, y: u32) -> u32 {\n    x - y\n}",
    );
    fs::write(&provider_path, &provider_broken).unwrap();
    let (ok_b, rep_b) = run_test_json(&ws.root);
    assert!(!ok_b && !rep_b.ok, "broken direct_add must fail: {rep_b:?}");
    assert!(
        rep_b.mode == "daemon-callgraph-scoped" || rep_b.mode == "daemon-hot-patch",
        "expected scoped fast path on broken direct_add: {rep_b:?}"
    );
    assert!(
        !rep_b.tests_run.iter().any(|t| t.contains("unrelated")),
        "unrelated must still be skipped: {rep_b:?}"
    );
    assert_eq!(ok_b, run_cargo_test_ok(&ws.root));

    // 3. Repair `direct_add` -> passes on scoped fast path.
    fs::write(&provider_path, provider_valid).unwrap();
    let (ok_r, rep_r) = run_test_json(&ws.root);
    assert!(ok_r && rep_r.ok, "repaired direct_add must pass: {rep_r:?}");
    assert_eq!(ok_r, run_cargo_test_ok(&ws.root));

    stop_daemon(&ws.root, daemon);
}

/// Gap 1 regression: `static` fn-pointer table, `const` fn-pointer, and `LazyLock` table
/// dispatch MUST wire into the call graph so breaking the referenced fn fails the table caller
/// even when a direct smoke test stays passing, while still skipping `unrelated`.
#[test]
fn static_const_fn_pointer_table_catches_regression_and_skips_unrelated() {
    let ws = TempWs::new("carnage_issue12_static_table");
    let provider_valid = r#"use std::sync::LazyLock;

pub fn compute_static(x: u32) -> u32 {
    x + 1
}

pub fn compute_const(x: u32) -> u32 {
    x + 2
}

pub fn compute_lazy(x: u32) -> u32 {
    x + 3
}

pub static TABLE: [fn(u32) -> u32; 1] = [compute_static];
pub const FN_PTR: fn(u32) -> u32 = compute_const;
pub static LAZY: LazyLock<fn(u32) -> u32> = LazyLock::new(|| compute_lazy);
"#;
    let client_main = r#"fn main() {
    println!(
        "{} {} {}",
        provider::TABLE[0](41),
        (provider::FN_PTR)(40),
        (*provider::LAZY)(39)
    );
}

#[test]
fn via_table() {
    assert_eq!(provider::TABLE[0](41), 42);
}

#[test]
fn via_const() {
    assert_eq!((provider::FN_PTR)(40), 42);
}

#[test]
fn via_lazy() {
    assert_eq!((*provider::LAZY)(39), 42);
}

#[test]
fn direct_smoke() {
    assert!(provider::compute_static(10) > 0);
    assert!(provider::compute_const(10) > 0);
    assert!(provider::compute_lazy(10) > 0);
}

#[test]
fn unrelated() {
    assert_eq!(1 + 1, 2);
}
"#;
    write_two_crate_workspace(&ws.root, provider_valid, client_main);
    let daemon = start_daemon(&ws.root);

    let (ok, base) = run_test_json(&ws.root);
    assert!(ok && base.ok, "baseline failed: {base:?}");

    let provider_path = ws.root.join("provider/src/lib.rs");
    let mutations = [
        ("static TABLE", "x + 1", "x + 9", "via_table"),
        ("const FN_PTR", "x + 2", "x + 9", "via_const"),
        ("LazyLock", "x + 3", "x + 9", "via_lazy"),
    ];

    for (label, from, to, expected_test) in mutations {
        fs::write(&provider_path, provider_valid.replace(from, to)).unwrap();
        let (ok1, rep1) = run_test_json(&ws.root);
        let cargo_ok = run_cargo_test_ok(&ws.root);
        assert!(!cargo_ok, "{label}: cargo test must fail");
        assert!(
            !ok1 && !rep1.ok,
            "{label}: broken table callee MUST fail carnage test: {rep1:?}"
        );
        assert!(
            rep1.tests_failed.iter().any(|t| t.contains(expected_test)),
            "{label}: expected {expected_test} in tests_failed: {rep1:?}"
        );
        assert!(
            !rep1.tests_run.iter().any(|t| t.contains("unrelated")),
            "{label}: unrelated test should stay skipped on precise static/const edge: {rep1:?}"
        );
        assert_eq!(ok1, cargo_ok);

        let (ok2, rep2) = run_test_json(&ws.root);
        assert!(
            !ok2 && !rep2.ok && rep2.mode != "daemon-no-change",
            "{label}: unchanged broken repeat MUST still fail: {rep2:?}"
        );

        fs::write(&provider_path, provider_valid).unwrap();
        let (ok_fix, rep_fix) = run_test_json(&ws.root);
        assert!(ok_fix && rep_fix.ok, "{label}: repair failed: {rep_fix:?}");
        assert_eq!(ok_fix, run_cargo_test_ok(&ws.root));
    }

    stop_daemon(&ws.root, daemon);
}

/// Gap 2 regression: custom `#[derive(...)]` / proc-macro attributes can synthesize calls to
/// plain user functions without naming them in source; `MacroAuditCtx::visit_attribute` MUST
/// mark the crate unresolved and fail closed even when a direct smoke test stays passing.
#[test]
fn custom_proc_macro_derive_attribute_fails_closed() {
    let ws = TempWs::new("carnage_issue12_proc_macro_derive");
    fs::write(
        ws.root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"my_derive\", \"app\"]\n",
    )
    .unwrap();
    fs::create_dir_all(ws.root.join("my_derive/src")).unwrap();
    fs::write(
        ws.root.join("my_derive/Cargo.toml"),
        "[package]\nname = \"my_derive\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n",
    )
    .unwrap();
    fs::write(
        ws.root.join("my_derive/src/lib.rs"),
        r#"extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro_derive(CallDefault)]
pub fn derive_call_default(_input: TokenStream) -> TokenStream {
    "impl Config { pub fn load() -> u32 { my_default() } }"
        .parse()
        .unwrap()
}
"#,
    )
    .unwrap();

    fs::create_dir_all(ws.root.join("app/src")).unwrap();
    fs::write(
        ws.root.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmy_derive = { path = \"../my_derive\" }\n",
    )
    .unwrap();
    let app_valid = r#"use my_derive::CallDefault;

pub fn my_default() -> u32 {
    42
}

#[derive(CallDefault)]
pub struct Config;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn via_derive() {
        assert_eq!(Config::load(), 42);
    }

    #[test]
    fn direct_smoke() {
        assert!(my_default() > 0);
    }

    #[test]
    fn unrelated() {
        assert_eq!(1 + 1, 2);
    }
}
"#;
    let app_path = ws.root.join("app/src/lib.rs");
    fs::write(&app_path, app_valid).unwrap();

    let daemon = start_daemon(&ws.root);

    let (ok, base) = run_test_json(&ws.root);
    assert!(ok && base.ok, "baseline failed: {base:?}");
    assert_eq!(ok, run_cargo_test_ok(&ws.root));

    // Break `my_default`: `42` -> `1`. `direct_smoke` still passes, `via_derive` fails!
    fs::write(&app_path, app_valid.replace("    42\n", "    1\n")).unwrap();
    let (ok1, rep1) = run_test_json(&ws.root);
    let cargo_ok = run_cargo_test_ok(&ws.root);
    assert!(!cargo_ok, "cargo test must fail on broken derive target");
    assert!(
        !ok1 && !rep1.ok,
        "custom #[derive] hidden callee MUST fail carnage test (false green!): {rep1:?}"
    );
    assert!(
        rep1.tests_failed.iter().any(|t| t.contains("via_derive")),
        "expected via_derive in tests_failed: {rep1:?}"
    );
    assert_eq!(ok1, cargo_ok);

    let (ok2, rep2) = run_test_json(&ws.root);
    assert!(
        !ok2 && !rep2.ok && rep2.mode != "daemon-no-change",
        "unchanged broken repeat MUST still fail: {rep2:?}"
    );

    fs::write(&app_path, app_valid).unwrap();
    let (ok_fix, rep_fix) = run_test_json(&ws.root);
    assert!(ok_fix && rep_fix.ok, "repair failed: {rep_fix:?}");
    assert_eq!(ok_fix, run_cargo_test_ok(&ws.root));

    stop_daemon(&ws.root, daemon);
}

/// Gap 3 regression: function-local `impl std::ops::Add for GlobalScore` inside an uncalled
/// `fn setup()` is globally active; breaking `combine` MUST fail `via_local_impl_add` even when
/// `setup` is never called and a direct smoke test stays passing.
#[test]
fn fn_local_trait_impl_for_global_type_fails_closed() {
    let ws = TempWs::new("carnage_issue12_fn_local_impl");
    let provider_valid = r#"pub struct GlobalScore(pub u32);

pub fn combine(x: u32, y: u32) -> u32 {
    x + y
}

#[allow(non_local_definitions)]
pub fn setup() {
    impl std::ops::Add for GlobalScore {
        type Output = GlobalScore;
        fn add(self, rhs: GlobalScore) -> GlobalScore {
            GlobalScore(combine(self.0, rhs.0))
        }
    }
}
"#;
    let client_main = r#"fn main() {
    println!("{}", (provider::GlobalScore(41) + provider::GlobalScore(1)).0);
}

#[test]
fn via_local_impl_add() {
    assert_eq!((provider::GlobalScore(41) + provider::GlobalScore(1)).0, 42);
}

#[test]
fn direct_smoke() {
    assert_eq!(provider::combine(5, 0), 5);
}

#[test]
fn unrelated() {
    assert_eq!(1 + 1, 2);
}
"#;
    write_two_crate_workspace(&ws.root, provider_valid, client_main);
    let daemon = start_daemon(&ws.root);

    let (ok, base) = run_test_json(&ws.root);
    assert!(ok && base.ok, "baseline failed: {base:?}");
    assert_eq!(ok, run_cargo_test_ok(&ws.root));

    let provider_path = ws.root.join("provider/src/lib.rs");
    fs::write(&provider_path, provider_valid.replace("x + y", "x - y")).unwrap();
    let (ok1, rep1) = run_test_json(&ws.root);
    let cargo_ok = run_cargo_test_ok(&ws.root);
    assert!(!cargo_ok, "cargo test must fail on broken fn-local impl");
    assert!(
        !ok1 && !rep1.ok,
        "broken fn-local Add impl MUST fail carnage test (false green!): {rep1:?}"
    );
    assert!(
        rep1.tests_failed
            .iter()
            .any(|t| t.contains("via_local_impl_add")),
        "expected via_local_impl_add in tests_failed: {rep1:?}"
    );
    assert_eq!(ok1, cargo_ok);

    let (ok2, rep2) = run_test_json(&ws.root);
    assert!(
        !ok2 && !rep2.ok && rep2.mode != "daemon-no-change",
        "unchanged broken repeat MUST still fail: {rep2:?}"
    );

    fs::write(&provider_path, provider_valid).unwrap();
    let (ok_fix, rep_fix) = run_test_json(&ws.root);
    assert!(ok_fix && rep_fix.ok, "repair failed: {rep_fix:?}");
    assert_eq!(ok_fix, run_cargo_test_ok(&ws.root));

    stop_daemon(&ws.root, daemon);
}

/// Finding 4 E2E regression: `#[export_name = "ffi_entry"] extern "C" fn` calling `target()`
/// invoked only through `extern "C" { fn ffi_entry() -> u32; }` MUST catch regressions in
/// `target()` even when a direct smoke test stays passing.
#[test]
fn export_name_ffi_callee_fails_closed() {
    let ws = TempWs::new("carnage_issue12_export_name_ffi");
    fs::create_dir_all(ws.root.join("src")).unwrap();
    fs::write(
        ws.root.join("Cargo.toml"),
        "[package]\nname = \"ffi_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let valid_lib = r#"pub fn target() -> u32 {
    42
}

#[export_name = "carnage_test_ffi_entry"]
pub extern "C" fn hidden_entry() -> u32 {
    target()
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" {
        fn carnage_test_ffi_entry() -> u32;
    }

    #[test]
    fn via_ffi() {
        let got = unsafe { carnage_test_ffi_entry() };
        assert_eq!(got, 42);
    }

    #[test]
    fn direct_smoke() {
        assert!(target() > 0);
    }

    #[test]
    fn unrelated() {
        assert_eq!(1 + 1, 2);
    }
}
"#;
    let lib_path = ws.root.join("src/lib.rs");
    fs::write(&lib_path, valid_lib).unwrap();
    let daemon = start_daemon(&ws.root);

    let (ok, base) = run_test_json(&ws.root);
    assert!(ok && base.ok, "baseline failed: {base:?}");
    assert_eq!(ok, run_cargo_test_ok(&ws.root));

    // Break `target`: `42` -> `1`. `direct_smoke` stays passing, `via_ffi` fails!
    fs::write(&lib_path, valid_lib.replace("    42\n", "    1\n")).unwrap();
    let (ok1, rep1) = run_test_json(&ws.root);
    let cargo_ok = run_cargo_test_ok(&ws.root);
    assert!(!cargo_ok, "cargo test must fail on broken FFI target");
    assert!(
        !ok1 && !rep1.ok,
        "broken #[export_name] FFI target MUST fail carnage test (false green!): {rep1:?}"
    );
    assert!(
        rep1.tests_failed.iter().any(|t| t.contains("via_ffi")),
        "expected via_ffi in tests_failed: {rep1:?}"
    );
    assert_eq!(ok1, cargo_ok);

    let (ok2, rep2) = run_test_json(&ws.root);
    assert!(
        !ok2 && !rep2.ok && rep2.mode != "daemon-no-change",
        "unchanged broken repeat MUST still fail: {rep2:?}"
    );

    fs::write(&lib_path, valid_lib).unwrap();
    let (ok_fix, rep_fix) = run_test_json(&ws.root);
    assert!(ok_fix && rep_fix.ok, "repair failed: {rep_fix:?}");
    assert_eq!(ok_fix, run_cargo_test_ok(&ws.root));

    stop_daemon(&ws.root, daemon);
}
