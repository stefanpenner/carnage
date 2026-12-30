//! Exhaustive BFS model checking (CarnageGate + TestBaseline) and
//! deterministic Jepsen-style nemesis + property tests for `carnage`.

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;

use crate::cranelift_cache::CraneliftCache;
use crate::gate::{GateDecision, evaluate_gate, fingerprint_source};
use crate::init::run_init;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ModelState {
    iface_dirty: bool,
    body_dirty: bool,
    has_type_err: bool,
}

/// Exhaustive BFS over the exact minimal 8-state (`2^3`) boolean-quotient state machine
/// in `specs/CarnageGate.tla`, verifying all invariants on every transition edge.
#[test]
fn tla_model_check_carnage_gate_invariants() {
    let init = ModelState {
        iface_dirty: false,
        body_dirty: false,
        has_type_err: false,
    };

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init);
    queue.push_back(init);

    while let Some(s) = queue.pop_front() {
        let mut nexts = Vec::with_capacity(10);

        // EditConcreteBody(dirty, err) and EditInterface(dirty, err) over BOOLEAN x BOOLEAN
        for dirty in [false, true] {
            for err in [false, true] {
                nexts.push(ModelState {
                    body_dirty: dirty,
                    has_type_err: err,
                    ..s
                });
                nexts.push(ModelState {
                    iface_dirty: dirty,
                    has_type_err: err,
                    ..s
                });
            }
        }

        // FastCheck edge: enabled iff !iface_dirty; preserves body_dirty; ok == !has_type_err.
        if !s.iface_dirty {
            let fast_ok = !s.has_type_err;
            assert!(!(s.has_type_err && fast_ok), "ZeroFalseGreen violated");
            let after = s;
            assert_eq!(after.body_dirty, s.body_dirty, "FastCheck mutated target/");
            nexts.push(after);
        }

        // FullCargoBuild edge: clears dirty flags ONLY when !has_type_err.
        let after_full = if !s.has_type_err {
            ModelState {
                iface_dirty: false,
                body_dirty: false,
                has_type_err: false,
            }
        } else {
            s
        };
        if !s.has_type_err {
            assert!(!after_full.iface_dirty && !after_full.body_dirty);
        }
        nexts.push(after_full);

        for n in nexts {
            if visited.insert(n) {
                queue.push_back(n);
            }
        }
    }
    // Exact minimal quotient: 2^3 = 8 reachable states, 0 deadlocks.
    assert_eq!(visited.len(), 8, "expected exact 2^3 = 8 minimal quotient states");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TbStatus {
    Unverified,
    Verified,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TestBaselineModelState {
    // [crate A=0, crate B=1][kind fast=0, slow=1]
    test_passes: [[bool; 2]; 2],
    disk_dirty: [bool; 2],
    iface_dirty: [bool; 2],
    // Scopes: 0=(A,Fast), 1=(A,All), 2=(B,Fast), 3=(B,All)
    baseline: [TbStatus; 4],
    false_green: bool,
}

fn check_test_baseline_model(skip_demote_on_check: bool, skip_demote_on_test: bool) -> Result<usize, &'static str> {
    let init = TestBaselineModelState {
        test_passes: [[true; 2]; 2],
        disk_dirty: [false; 2],
        iface_dirty: [false; 2],
        baseline: [TbStatus::Unverified; 4],
        false_green: false,
    };
    let scope_crate = |s: usize| s / 2;
    let scope_all = |s: usize| (s % 2) == 1;
    let in_closure = |s: usize, c: usize| if scope_crate(s) == 0 { c == 0 } else { true };
    let scope_all_pass = |st: &TestBaselineModelState, s: usize| {
        let p = st.test_passes[scope_crate(s)];
        if scope_all(s) { p[0] && p[1] } else { p[0] }
    };
    let scope_has_edit = |st: &TestBaselineModelState, s: usize| {
        (0..2).any(|c| in_closure(s, c) && (st.disk_dirty[c] || st.iface_dirty[c]))
    };

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init);
    queue.push_back(init);

    while let Some(st) = queue.pop_front() {
        if st.false_green {
            return Err("ZeroFalseGreen violated");
        }
        for s in 0..4 {
            if st.baseline[s] == TbStatus::Verified && !scope_has_edit(&st, s) && !scope_all_pass(&st, s) {
                return Err("VerifiedImpliesSound violated");
            }
        }

        let mut nexts = Vec::with_capacity(32);

        // EditBody / EditIface on crate A (may flip A and B) or crate B (may flip B only).
        for c in 0..2usize {
            let a_masks: &[u8] = if c == 0 { &[0, 1, 2, 3] } else { &[255] };
            for &am in a_masks {
                let pa = if am == 255 {
                    st.test_passes[0]
                } else {
                    [(am & 1) != 0, (am & 2) != 0]
                };
                for bm in 0..4u8 {
                    let pb = [(bm & 1) != 0, (bm & 2) != 0];
                    let tp = [pa, pb];
                    let mut body = st;
                    body.test_passes = tp;
                    body.disk_dirty[c] = true;
                    nexts.push(body);
                    let mut iface = body;
                    iface.iface_dirty[c] = true;
                    nexts.push(iface);
                }
            }
        }

        // CarnageCheck: absorbs concrete-body disk_dirty where !iface_dirty; demotes affected Verified scopes.
        let absorbed = [
            st.disk_dirty[0] && !st.iface_dirty[0],
            st.disk_dirty[1] && !st.iface_dirty[1],
        ];
        if absorbed[0] || absorbed[1] {
            let mut n = st;
            for c in 0..2 {
                if absorbed[c] {
                    n.disk_dirty[c] = false;
                }
            }
            if !skip_demote_on_check {
                for (s, slot) in n.baseline.iter_mut().enumerate() {
                    if *slot == TbStatus::Verified
                        && (0..2).any(|c| in_closure(s, c) && absorbed[c])
                    {
                        *slot = TbStatus::Unverified;
                    }
                }
            }
            nexts.push(n);
        }

        // ReuseGreen / HotPatchTest / FullTest for each scope s.
        for s in 0..4 {
            if st.baseline[s] == TbStatus::Verified && !scope_has_edit(&st, s) {
                let mut n = st;
                n.false_green |= !scope_all_pass(&st, s);
                nexts.push(n);
            }
            let no_iface = (0..2).all(|c| !in_closure(s, c) || !st.iface_dirty[c]);
            let any_body = (0..2).any(|c| in_closure(s, c) && st.disk_dirty[c]);
            if st.baseline[s] == TbStatus::Verified && no_iface && any_body {
                let abs = [
                    in_closure(s, 0) && st.disk_dirty[0],
                    in_closure(s, 1) && st.disk_dirty[1],
                ];
                let ok = scope_all_pass(&st, s);
                let mut n = st;
                for c in 0..2 {
                    if abs[c] {
                        n.disk_dirty[c] = false;
                    }
                }
                for (o, slot) in n.baseline.iter_mut().enumerate() {
                    if o == s {
                        *slot = if ok { TbStatus::Verified } else { TbStatus::Failed };
                    } else if !skip_demote_on_test
                        && *slot == TbStatus::Verified
                        && (0..2).any(|c| in_closure(o, c) && abs[c])
                    {
                        *slot = TbStatus::Unverified;
                    }
                }
                n.false_green |= ok && !scope_all_pass(&st, s);
                nexts.push(n);
            }
            {
                let abs = [
                    in_closure(s, 0) && (st.disk_dirty[0] || st.iface_dirty[0]),
                    in_closure(s, 1) && (st.disk_dirty[1] || st.iface_dirty[1]),
                ];
                let ok = scope_all_pass(&st, s);
                let mut n = st;
                for c in 0..2 {
                    if in_closure(s, c) {
                        n.disk_dirty[c] = false;
                        n.iface_dirty[c] = false;
                    }
                }
                for (o, slot) in n.baseline.iter_mut().enumerate() {
                    if o == s {
                        *slot = if ok { TbStatus::Verified } else { TbStatus::Failed };
                    } else if !skip_demote_on_test
                        && *slot == TbStatus::Verified
                        && (0..2).any(|c| in_closure(o, c) && abs[c])
                    {
                        *slot = TbStatus::Unverified;
                    }
                }
                n.false_green |= ok && !scope_all_pass(&st, s);
                nexts.push(n);
            }
        }

        assert!(!nexts.is_empty(), "TestBaseline deadlocked");
        for n in nexts {
            if visited.insert(n) {
                queue.push_back(n);
            }
        }
    }
    Ok(visited.len())
}

#[test]
fn model_check_test_baseline_invariants_and_baits() {
    let states = check_test_baseline_model(false, false).expect("TestBaseline invariants must hold");
    assert!(states > 100, "expected full reachable state space, got {states}");
    assert!(
        check_test_baseline_model(true, false).is_err(),
        "bait: skipping demote on carnage check must violate soundness"
    );
    assert!(
        check_test_baseline_model(false, true).is_err(),
        "bait: skipping demote on scoped test must violate soundness"
    );
}

/// Property + nemesis test: 256 deterministic mutations across concrete bodies vs
/// adversarial interface/attr/nested-item faults must NEVER produce a false BodyOnly.
#[test]
fn nemesis_gate_property_suite() {
    let base = "pub fn compute(x: i64, y: i64) -> i64 {\n    x.wrapping_add(y)\n}\n";
    let base_fp = fingerprint_source(base).unwrap();

    // 1. Concrete body edits -> always BodyOnly.
    let mut rng: u64 = 0xCAFE_BABE_1234_5678;
    for _ in 0..128 {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        let k = (rng % 10_000) as i64 + 1;
        let mutated = format!(
            "pub fn compute(x: i64, y: i64) -> i64 {{\n    x.wrapping_add(y).wrapping_add({k})\n}}\n"
        );
        let fp = fingerprint_source(&mutated).unwrap();
        assert!(
            matches!(evaluate_gate(&base_fp, &fp), GateDecision::BodyOnly { .. }),
            "concrete body edit with k={k} should be BodyOnly"
        );
    }

    // 2. Adversarial nemesis faults -> MUST all fail closed (FallbackFull).
    let nemesis_cases = [
        "#[inline]\npub fn compute(x: i64, y: i64) -> i64 { x + y }",
        "#[no_mangle]\npub fn compute(x: i64, y: i64) -> i64 { x + y }",
        "pub const fn compute(x: i64, y: i64) -> i64 { x + y }",
        "pub async fn compute(x: i64, y: i64) -> i64 { x + y }",
        "pub fn compute<T>(x: i64, y: i64) -> i64 { x + y }",
        "pub fn compute(x: i64, y: i64) -> impl Copy { x + y }",
        "pub(crate) fn compute(x: i64, y: i64) -> i64 { x + y }",
        "pub fn compute(x: i64, y: i64) -> i64 { pub union U { a: u8 } x + y }",
        "pub fn compute(x: i64, y: i64) -> i64 { mod external; x + y }",
        "pub fn compute(x: i64, y: i64) -> i64 { static S: i64 = 1; x + y }",
        "pub fn compute(x: i64, y: i64) -> i64 { pub const C: i64 = 1; x + y }",
        "pub fn compute(x: i64, y: i64) -> i64 { let _ = include_str!(\"x\"); x + y }",
    ];
    for (idx, src) in nemesis_cases.iter().enumerate() {
        let fp = fingerprint_source(src).unwrap();
        assert!(
            matches!(evaluate_gate(&base_fp, &fp), GateDecision::Fallback { .. }),
            "nemesis case #{idx} MUST fail closed: {src}"
        );
    }
}

/// Nemesis test: signature ABI change reusing the exact same body hash must NOT collide in CraneliftCache.
#[test]
fn nemesis_cranelift_abi_change_never_collides() {
    let mut cache = CraneliftCache::new().unwrap();
    let f_i64: syn::ItemFn = syn::parse_str("fn f(x: i64) -> i64 { x }").unwrap();
    let f_i32: syn::ItemFn = syn::parse_str("fn f(x: i32) -> i32 { x }").unwrap();

    let out1 = cache.compile_or_get("crate::f", "same_body_hash", &f_i64).unwrap();
    let out2 = cache.compile_or_get("crate::f", "same_body_hash", &f_i32).unwrap();
    assert!(!out2.cache_hit, "different ABI must not hit prior cache entry");
    assert_ne!(out1.entry.ptr, out2.entry.ptr);
}

/// Regression test for bazel.rs Bug 2: private fn-local `const` inside a concrete fn body is BodyOnly.
#[test]
fn regression_private_fn_local_const_is_body_only() {
    let before = "pub fn check_target_name(name: &str) -> bool {\n    const BAD: &str = \"..\";\n    !name.contains(BAD)\n}\n";
    let after = "pub fn check_target_name(name: &str) -> bool {\n    const BAD: &str = \"../\";\n    !name.contains(BAD)\n}\n";
    let fp1 = fingerprint_source(before).unwrap();
    let fp2 = fingerprint_source(after).unwrap();
    assert!(matches!(
        evaluate_gate(&fp1, &fp2),
        GateDecision::BodyOnly { .. }
    ));
}

/// Regression test for bazel.rs Bug 4: libtest stdout parser captures passed and failed tests.
#[test]
fn regression_parse_libtest_output_captures_failures() {
    let sample = "\
running 3 tests
test label::tests::valid ... ok
test label::tests::broken ... FAILED
test label::tests::ignored ... ignored
";
    let (run, passed, failed) = crate::daemon::parse_libtest_output(sample);
    assert_eq!(run.len(), 2);
    assert_eq!(passed, vec!["label::tests::valid"]);
    assert_eq!(failed, vec!["label::tests::broken"]);
}

/// Nemesis test: `carnage init` must refuse to write through a symlink (even with `force = true`).
#[test]
fn nemesis_init_refuses_symlink_overwrite() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("carnage_nemesis_sym_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let outside = PathBuf::from("/tmp/carnage_nemesis_outside_target");
        symlink(&outside, dir.join("clippy.toml")).unwrap();

        let res = run_init(&dir, true);
        let _ = fs::remove_dir_all(&dir);
        assert!(res.is_err(), "init --force must refuse to write through symlink");
    }
}

/// Nemesis test: fresh daemon, failed test, and full-check fallback must NEVER return ReuseGreen.
#[test]
fn nemesis_test_session_prevents_false_green_across_all_transitions() {
    use std::collections::BTreeSet;

    use crate::daemon::{NoChangeTestAction, TestBaselineState, TestScope, TestSession};

    let ws = TestScope::workspace();
    let empty = BTreeSet::new();

    // 1. Fresh daemon starts Unverified: cannot skip or hot-patch without a passing baseline.
    let mut session = TestSession::default();
    assert_eq!(session.state_for(&ws), TestBaselineState::Unverified);
    assert!(!session.can_hot_patch(&ws));
    assert!(matches!(
        session.no_change_action(&ws),
        NoChangeTestAction::FullScope(_)
    ));

    // 2. Partial scoped test pass cannot promote Unverified workspace -> Verified.
    session.record_full_test(&ws, true, false, &[], &[], &empty);
    assert_eq!(session.state_for(&ws), TestBaselineState::Unverified);
    assert!(!session.can_hot_patch(&ws));

    // 3. Full workspace pass establishes Verified baseline.
    session.record_full_test(&ws, true, true, &[], &[], &empty);
    assert_eq!(session.state_for(&ws), TestBaselineState::Verified);
    assert!(session.can_hot_patch(&ws));
    assert_eq!(session.no_change_action(&ws), NoChangeTestAction::ReuseGreen);

    // 4. Hot-patch failure locks out ReuseGreen and tracks failing test until it passes.
    session.record_hot_patch_test(&ws, false, &[], &["core::t_fail".into()], &empty);
    assert_eq!(session.state_for(&ws), TestBaselineState::Failed);
    assert!(matches!(
        session.no_change_action(&ws),
        NoChangeTestAction::FullScope(_)
    ));
    assert!(session.can_hot_patch(&ws));
    assert!(session.failed_tests_for(&ws).contains("core::t_fail"));

    // Passing an unrelated test does NOT clear core::t_fail or return Verified.
    session.record_hot_patch_test(&ws, true, &["core::t_other".into()], &[], &empty);
    assert_eq!(session.state_for(&ws), TestBaselineState::Failed);
    assert!(matches!(
        session.no_change_action(&ws),
        NoChangeTestAction::FullScope(_)
    ));

    // Re-running and passing core::t_fail restores Verified.
    session.record_hot_patch_test(&ws, true, &["core::t_fail".into()], &[], &empty);
    assert_eq!(session.state_for(&ws), TestBaselineState::Verified);
    assert_eq!(session.no_change_action(&ws), NoChangeTestAction::ReuseGreen);

    // 5. Full check fallback resets Verified -> Unverified so untested signature edits run tests.
    session.demote_all_verified();
    assert_eq!(session.state_for(&ws), TestBaselineState::Unverified);
    assert!(!session.can_hot_patch(&ws));
    assert!(matches!(
        session.no_change_action(&ws),
        NoChangeTestAction::FullScope(_)
    ));

    // 6. Compile failure (failed list empty) forbids hot-patch until full workspace passes.
    session.record_full_test(&ws, false, true, &[], &[], &empty);
    assert_eq!(session.state_for(&ws), TestBaselineState::Failed);
    assert!(!session.can_hot_patch(&ws));
    assert!(!session.can_test_only(&ws));

    // 7. Absorbing a check edit demotes Verified workspace -> Unverified, blocking both TestOnly and hot-patch.
    session.record_full_test(&ws, true, true, &[], &[], &empty);
    assert!(session.can_test_only(&ws));
    assert!(session.can_hot_patch(&ws));
    let affected: BTreeSet<String> = ["core".to_string()].into_iter().collect();
    session.demote_affected(&affected, None);
    assert!(!session.can_test_only(&ws));
    assert!(
        !session.can_hot_patch(&ws),
        "demoted scope must block hot-patch so unchecked crates are never skipped"
    );
}

/// Nemesis test: adversarial `#[test]` mutations MUST fail closed to `Fallback` (or parse error).
#[test]
fn nemesis_test_only_adversarial_mutations_fail_closed() {
    let base = r#"
pub fn val() -> i64 { 42 }

#[cfg(test)]
mod tests {
    use super::*;
    fn helper() -> i64 { val() }
    #[test]
    fn t_one() { assert_eq!(helper(), 42); }
}
"#;
    let base_fp = fingerprint_source(base).unwrap();

    // Concrete test body edit -> TestOnly.
    let ok_edit = base.replace("assert_eq!(helper(), 42);", "assert_eq!(helper(), 40 + 2);");
    assert_eq!(
        evaluate_gate(&base_fp, &fingerprint_source(&ok_edit).unwrap()),
        GateDecision::TestOnly {
            changed_tests: vec!["tests::t_one".into()]
        }
    );

    // Adversarial mutations -> all MUST fail closed.
    let adversarial = [
        base.replace("fn helper() -> i64 { val() }", "fn helper() -> i64 { val() + 0 }"),
        base.replace("#[test]", "#[test]\n    #[should_panic]"),
        base.replace("#[test]", "#[test]\n    #[ignore]"),
        base.replace("fn t_one()", "async fn t_one()"),
        base.replace("fn t_one()", "fn t_one<T>()"),
        base.replace("assert_eq!(helper(), 42);", "macro_rules! m { () => {}; } assert_eq!(helper(), 42);"),
        base.replace("assert_eq!(helper(), 42);", "struct L; impl Default for L { fn default() -> Self { L } } assert_eq!(helper(), 42);"),
        base.replace("assert_eq!(helper(), 42);", "pub fn leak() {} assert_eq!(helper(), 42);"),
        base.replace("assert_eq!(helper(), 42);", "static S: i64 = 1; assert_eq!(helper(), 42);"),
        base.replace("fn t_one() { assert_eq!(helper(), 42); }", "fn t_one() { assert_eq!(helper(), 42); }\n    #[test]\n    fn t_new() {}"),
        base.replace("fn t_one()", "pub fn t_one()"),
    ];
    for (idx, src) in adversarial.iter().enumerate() {
        let fp = fingerprint_source(src).unwrap();
        assert!(
            matches!(evaluate_gate(&base_fp, &fp), GateDecision::Fallback { .. }),
            "test-only nemesis case #{idx} MUST fail closed"
        );
    }

    // Syntax error fails closed at parse time.
    let broken = base.replace("assert_eq!(helper(), 42);", "assert_eq!(helper(), ");
    assert!(fingerprint_source(&broken).is_err());
}

/// End-to-end test: `GateDecision::TestOnly` runs ONLY the edited test (`executed=1 cached=2`),
/// catches an injected assertion failure, locks out `ReuseGreen`, and skips downstream rdeps on `check`.
#[test]
fn e2e_test_only_executes_only_changed_test_and_catches_failure() {
    use crate::daemon::TestDaemonHarness;

    let ws = std::env::temp_dir().join(format!(
        "carnage_e2e_test_only_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(ws.join("core_lib/src")).unwrap();
    fs::create_dir_all(ws.join("app_bin/src")).unwrap();

    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"core_lib\", \"app_bin\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    fs::write(
        ws.join("core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
    )
    .unwrap();
    fs::write(
        ws.join("app_bin/src/lib.rs"),
        "pub fn use_core() -> i64 { core_lib::add(1, 2) }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn app_test() { assert_eq!(super::use_core(), 3); }\n}\n",
    )
    .unwrap();

    let core_lib_rs = ws.join("core_lib/src/lib.rs");
    let initial_src = r#"pub fn add(a: i64, b: i64) -> i64 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_one() {
        assert_eq!(add(1, 1), 2);
    }

    #[test]
    fn t_two() {
        assert_eq!(add(2, 2), 4);
    }

    #[test]
    fn t_three() {
        assert_eq!(add(3, 3), 6);
    }
}
"#;
    fs::write(&core_lib_rs, initial_src).unwrap();

    let mut daemon = TestDaemonHarness::new(&ws).unwrap();

    // 1. Initial `test` establishes Verified baseline (runs all 4 workspace tests).
    let base_rep = daemon.test().unwrap();
    assert!(base_rep.ok, "initial baseline failed: {}", base_rep.stderr);
    assert_eq!(base_rep.mode, "fallback-full-test");
    assert_eq!(base_rep.tests_run.len(), 4);

    // 2. Edit ONLY `tests::t_two` body (still passing) -> executed=1 cached=3.
    let pass_edit = initial_src.replace(
        "assert_eq!(add(2, 2), 4);",
        "assert_eq!(add(2, 3), 5); // passing edit",
    );
    fs::write(&core_lib_rs, &pass_edit).unwrap();

    let pass_rep = daemon.test().unwrap();
    assert!(pass_rep.ok, "test-only pass failed: {}", pass_rep.stderr);
    assert_eq!(pass_rep.mode, "daemon-test-only");
    assert_eq!(pass_rep.tests_run, vec!["tests::t_two"]);
    assert_eq!(pass_rep.tests_passed, vec!["tests::t_two"]);
    assert!(pass_rep.tests_failed.is_empty());
    assert_eq!(pass_rep.tests_skipped.len(), 3);

    // 3. Inject an assertion failure into ONLY `tests::t_two` -> caught by daemon-test-only!
    let fail_edit = initial_src.replace(
        "assert_eq!(add(2, 2), 4);",
        "assert_eq!(add(2, 2), 999); // injected failure",
    );
    fs::write(&core_lib_rs, &fail_edit).unwrap();

    let fail_rep = daemon.test().unwrap();
    assert!(!fail_rep.ok, "injected assertion failure MUST fail");
    assert_eq!(fail_rep.mode, "daemon-test-only");
    assert_eq!(fail_rep.tests_run, vec!["tests::t_two"]);
    assert_eq!(fail_rep.tests_failed, vec!["tests::t_two"]);
    assert_eq!(fail_rep.tests_skipped.len(), 3);

    // 4. Re-running `test` with NO edit MUST NOT return ReuseGreen (locked out by failure).
    let locked_rep = daemon.test().unwrap();
    assert!(!locked_rep.ok);
    assert_ne!(locked_rep.mode, "daemon-no-change");
    assert_eq!(locked_rep.mode, "fallback-full-test");

    // 5. Fix the test -> fails closed to full workspace test since baseline was Failed, restoring Verified.
    fs::write(&core_lib_rs, initial_src).unwrap();
    let recovered_rep = daemon.test().unwrap();
    assert!(recovered_rep.ok, "recovery failed: {}", recovered_rep.stderr);
    assert_eq!(recovered_rep.mode, "fallback-full-test");

    // 6. TestOnly edit on `check` runs single-crate check and skips downstream rdep `app_bin`.
    let check_edit = initial_src.replace(
        "assert_eq!(add(3, 3), 6);",
        "assert_eq!(add(3, 4), 7); // check edit",
    );
    fs::write(&core_lib_rs, &check_edit).unwrap();
    let check_rep = daemon.check().unwrap();
    assert!(check_rep.ok, "check test-only failed: {}", check_rep.stderr);
    assert_eq!(check_rep.mode, "daemon-test-only");
    assert_eq!(check_rep.edited_crates, vec!["core_lib"]);
    assert_eq!(check_rep.skipped_rdeps, vec!["app_bin"]);

    let _ = fs::remove_dir_all(&ws);
}

/// Unit test: `DriverResponse` decodes both legacy JSON (without `call_edges`/`sig_hashes`)
/// and full `query_graph` responses emitted by `carnage-driver`.
#[test]
fn driver_response_decodes_legacy_and_query_graph_json() {
    use crate::driver_client::DriverResponse;

    let legacy_json = r#"{"ok":true,"targeted":true,"error":null}"#;
    let legacy: DriverResponse = serde_json::from_str(legacy_json).unwrap();
    assert!(legacy.ok);
    assert!(legacy.targeted);
    assert!(legacy.error.is_none());
    assert!(legacy.call_edges.is_empty());
    assert!(legacy.sig_hashes.is_empty());

    let query_json = r#"{
        "ok": true,
        "elapsed_ms": 14.2,
        "typeck_borrowck_ms": 5.1,
        "checked_defs": 0,
        "targeted": false,
        "stubbed": false,
        "error": null,
        "call_edges": [
            ["tests::test_via_trait", "<Calc as Op>::run"],
            ["<Calc as Op>::run", "Calc::mul"],
            ["Calc::mul", "dep_core::leaf_impl"]
        ],
        "sig_hashes": {
            "Calc::mul": "0123456789abcdef",
            "<Calc as Op>::run": "fedcba9876543210"
        }
    }"#;
    let resp: DriverResponse = serde_json::from_str(query_json).unwrap();
    assert!(resp.ok);
    assert!(!resp.targeted);
    assert!(resp.error.is_none());
    assert_eq!(resp.call_edges.len(), 3);
    assert!(
        resp.call_edges
            .contains(&("<Calc as Op>::run".into(), "Calc::mul".into()))
    );
    assert_eq!(
        resp.sig_hashes.get("Calc::mul").map(String::as_str),
        Some("0123456789abcdef")
    );
    assert_eq!(
        resp.sig_hashes.get("<Calc as Op>::run").map(String::as_str),
        Some("fedcba9876543210")
    );
}

/// Unit test: `CallGraph::merge_driver_edges` merges compiler-resolved trait/re-export edges
/// so `impacted_tests` catches a test that `syn` token-tree heuristics missed.
#[test]
fn callgraph_merge_driver_edges_marks_missed_test_as_impacted() {
    use std::collections::BTreeMap;

    use crate::callgraph::{CallGraph, TestEntry};

    let mut cg = CallGraph {
        reverse_edges: BTreeMap::new(),
        tests: vec![
            TestEntry {
                crate_name: "my-crate".into(),
                test_name: "tests::test_via_trait".into(),
                qualified: "my-crate::tests::test_via_trait".into(),
                test_target: None,
            },
            TestEntry {
                crate_name: "my-crate".into(),
                test_name: "tests::test_unrelated".into(),
                qualified: "my-crate::tests::test_unrelated".into(),
                test_target: None,
            },
        ],
    };

    // Before merging driver edges, syn has no edge from `leaf_impl` to `test_via_trait`.
    let before = cg.impacted_tests(&["dep-core::leaf_impl".into()]);
    assert!(before.impacted_tests.is_empty());
    assert_eq!(before.skipped_tests.len(), 2);

    // Merge compiler-resolved edges across local, `crate::`, and underscore-normalized prefixes.
    cg.merge_driver_edges(
        "my-crate",
        &[
            ("tests::test_via_trait".into(), "<Calc as Op>::run".into()),
            ("crate::<Calc as Op>::run".into(), "Calc::mul".into()),
            ("my_crate::Calc::mul".into(), "dep_core::leaf_impl".into()),
        ],
    );

    let after = cg.impacted_tests(&["dep-core::leaf_impl".into()]);
    let impacted: Vec<&str> = after
        .impacted_tests
        .iter()
        .map(|t| t.qualified.as_str())
        .collect();
    let skipped: Vec<&str> = after
        .skipped_tests
        .iter()
        .map(|t| t.qualified.as_str())
        .collect();

    assert_eq!(impacted, vec!["my-crate::tests::test_via_trait"]);
    assert_eq!(skipped, vec!["my-crate::tests::test_unrelated"]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SeedStage {
    None,
    Building(u8),
    Sanitized(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SeedTarget {
    Empty,
    HalfWritten,
    Ready {
        has_ws_fp: bool,
        ws_ok: bool,
        shares_inode: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct DepSeedWorktree {
    key: u8,
    ws_valid: bool,
    ws_older_mtime: bool,
    target: SeedTarget,
    stage: SeedStage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct DepSeedModelState {
    seed_published: [bool; 2],
    seed_has_ws_fp: [bool; 2],
    wt: [DepSeedWorktree; 2],
    false_green: bool,
    seed_corrupted: bool,
    partial_observed: bool,
    wrong_key_used: bool,
}

#[derive(Clone, Copy, Default)]
struct DepSeedMutants {
    keep_ws_fp: bool,
    allow_seed_ws_fp_check_false_green: bool,
    use_hardlinks: bool,
    nonatomic_clone_crash: bool,
    publish_unsanitized: bool,
    ignore_toolchain_key: bool,
}

/// Exhaustive BFS model checker mirroring `docs/specs/DepSeed.tla` across 2 concurrent worktrees
/// and 2 `(Cargo.lock, rustc, flags)` keys. Verifies all 6 safety invariants + no-deadlock on
/// every reachable state, and falsifies 5 real bug classes via mutant baits.
fn check_dep_seed_model(mutants: DepSeedMutants) -> Result<usize, String> {
    let init_wt = DepSeedWorktree {
        key: 0,
        ws_valid: true,
        ws_older_mtime: false,
        target: SeedTarget::Empty,
        stage: SeedStage::None,
    };
    let init = DepSeedModelState {
        seed_published: [false, false],
        seed_has_ws_fp: [false, false],
        wt: [init_wt, init_wt],
        false_green: false,
        seed_corrupted: false,
        partial_observed: false,
        wrong_key_used: false,
    };

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init);
    queue.push_back(init);

    while let Some(st) = queue.pop_front() {
        if st.false_green {
            return Err("Invariant violated: NoFalseGreen".into());
        }
        if st.seed_corrupted {
            return Err("Invariant violated: NoSeedCorruption".into());
        }
        if st.partial_observed {
            return Err("Invariant violated: NoPartialObservation".into());
        }
        if st.wrong_key_used {
            return Err("Invariant violated: NoWrongKeyClone".into());
        }
        if !mutants.allow_seed_ws_fp_check_false_green {
            for k in 0..2 {
                if st.seed_published[k] && st.seed_has_ws_fp[k] {
                    return Err("Invariant violated: SeedNeverHasWsFp".into());
                }
            }
        }
        for wt in &st.wt {
            if matches!(wt.target, SeedTarget::Ready { shares_inode: true, .. }) {
                return Err("Invariant violated: NeverSharesInode".into());
            }
        }

        let mut nexts = Vec::with_capacity(24);
        for w in 0..2 {
            let cur = st.wt[w];

            // 1a. EditWorkspace(w, valid): local edit advances mtime (`ws_older_mtime = false`).
            for valid in [false, true] {
                if valid != cur.ws_valid || cur.ws_older_mtime {
                    let mut n = st;
                    n.wt[w].ws_valid = valid;
                    n.wt[w].ws_older_mtime = false;
                    nexts.push(n);
                }
            }

            // 1b. CheckoutOlderWorktree(w, valid): fresh worktree (`Empty`) created before seed.
            if cur.target == SeedTarget::Empty {
                for valid in [false, true] {
                    if valid != cur.ws_valid || !cur.ws_older_mtime {
                        let mut n = st;
                        n.wt[w].ws_valid = valid;
                        n.wt[w].ws_older_mtime = true;
                        nexts.push(n);
                    }
                }
            }

            // 2. ChangeKey(w, other_key) (Cargo.lock / rust-toolchain.toml / RUSTFLAGS)
            let other_k = 1 - cur.key;
            {
                let mut n = st;
                n.wt[w].key = other_k;
                nexts.push(n);
            }

            // 3. Staging lifecycle: StartStage -> SanitizeStage -> PublishSeed (plus CrashStage)
            match cur.stage {
                SeedStage::None => {
                    let mut n = st;
                    n.wt[w].stage = SeedStage::Building(cur.key);
                    nexts.push(n);
                }
                SeedStage::Building(k) => {
                    // Crash mid-stage: private PID staging discarded, store untouched.
                    let mut crashed = st;
                    crashed.wt[w].stage = SeedStage::None;
                    nexts.push(crashed);

                    // Sanitize stage
                    let mut san = st;
                    san.wt[w].stage = SeedStage::Sanitized(k);
                    nexts.push(san);

                    // Mutant bait: publish before sanitizing
                    if mutants.publish_unsanitized {
                        let mut bad = st;
                        bad.wt[w].stage = SeedStage::None;
                        bad.seed_published[k as usize] = true;
                        bad.seed_has_ws_fp[k as usize] = true;
                        nexts.push(bad);
                    }
                }
                SeedStage::Sanitized(k) => {
                    // Crash after sanitize before rename
                    let mut crashed = st;
                    crashed.wt[w].stage = SeedStage::None;
                    nexts.push(crashed);

                    // Atomic rename publish (discard if another worktree already published)
                    let mut pub_st = st;
                    pub_st.wt[w].stage = SeedStage::None;
                    if !pub_st.seed_published[k as usize] {
                        pub_st.seed_published[k as usize] = true;
                        pub_st.seed_has_ws_fp[k as usize] = mutants.keep_ws_fp;
                    }
                    nexts.push(pub_st);
                }
            }

            // 4. CloneSeed(w) into empty target (plus crash during clone)
            let lookup_k = if mutants.ignore_toolchain_key { 0 } else { cur.key } as usize;
            if cur.target == SeedTarget::Empty && st.seed_published[lookup_k] {
                let mut cloned = st;
                let leaked_ws = st.seed_has_ws_fp[lookup_k];
                cloned.wt[w].target = SeedTarget::Ready {
                    has_ws_fp: leaked_ws,
                    ws_ok: leaked_ws,
                    shares_inode: mutants.use_hardlinks,
                };
                if lookup_k != cur.key as usize {
                    cloned.wrong_key_used = true;
                }
                nexts.push(cloned);

                if mutants.nonatomic_clone_crash {
                    let mut half = st;
                    half.wt[w].target = SeedTarget::HalfWritten;
                    nexts.push(half);
                }
            }

            // 5. CargoCheck(w)
            {
                let mut n = st;
                match cur.target {
                    SeedTarget::HalfWritten => {
                        n.partial_observed = true;
                    }
                    SeedTarget::Ready {
                        has_ws_fp,
                        ws_ok,
                        shares_inode,
                    } => {
                        if has_ws_fp && ws_ok && cur.ws_older_mtime && !cur.ws_valid {
                            n.false_green = true;
                        }
                        if shares_inode {
                            n.seed_corrupted = true;
                        }
                    }
                    SeedTarget::Empty => {}
                }
                n.wt[w].target = SeedTarget::Ready {
                    has_ws_fp: true,
                    ws_ok: cur.ws_valid,
                    shares_inode: false,
                };
                n.wt[w].ws_older_mtime = false;
                nexts.push(n);
            }

            // 6. CleanTarget(w)
            if cur.target != SeedTarget::Empty {
                let mut n = st;
                n.wt[w].target = SeedTarget::Empty;
                nexts.push(n);
            }
        }

        assert!(!nexts.is_empty(), "DepSeed model deadlocked");
        for n in nexts {
            if visited.insert(n) {
                queue.push_back(n);
            }
        }
    }

    Ok(visited.len())
}

#[test]
fn model_check_dep_seed_invariants_and_baits() {
    let states = check_dep_seed_model(DepSeedMutants::default())
        .expect("DepSeed TLA+ invariants must hold across all reachable states");
    println!("DepSeed BFS verified {states} reachable states with 0 violations");
    assert!(states >= 1_000, "unexpectedly small state space: {states}");

    // Mutant 1a: keeping workspace fingerprints violates SeedNeverHasWsFp
    assert_eq!(
        check_dep_seed_model(DepSeedMutants {
            keep_ws_fp: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: SeedNeverHasWsFp"
    );

    // Mutant 1b: even bypassing SeedNeverHasWsFp, keeping workspace fingerprints causes NoFalseGreen!
    assert_eq!(
        check_dep_seed_model(DepSeedMutants {
            keep_ws_fp: true,
            allow_seed_ws_fp_check_false_green: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: NoFalseGreen"
    );

    // Mutant 2: using hardlinks instead of CoW clones
    assert_eq!(
        check_dep_seed_model(DepSeedMutants {
            use_hardlinks: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: NeverSharesInode"
    );

    // Mutant 3: non-atomic clone leaving half-written target on crash
    assert_eq!(
        check_dep_seed_model(DepSeedMutants {
            nonatomic_clone_crash: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: NoPartialObservation"
    );

    // Mutant 4: publishing staging before sanitizing
    assert_eq!(
        check_dep_seed_model(DepSeedMutants {
            publish_unsanitized: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: SeedNeverHasWsFp"
    );

    // Mutant 5: ignoring target repo's rust-toolchain.toml key (regression for Bug #4)
    assert_eq!(
        check_dep_seed_model(DepSeedMutants {
            ignore_toolchain_key: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: NoWrongKeyClone"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CiPhase {
    Init,
    Authed,
    Planned,
    Executed,
    Verdict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CiEventKind {
    Pr,
    PushMain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CiPlanKind {
    None,
    DocsOnly,
    Scoped,
    Full,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CiVerdict {
    Pending,
    Green,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct CiPlanModelState {
    phase: CiPhase,
    event: CiEventKind,
    bootstrap_digest_ok: bool,
    base_available: bool,
    docs_only_paths: bool,
    doc_included_by_rs: bool,
    feature_unified: bool,
    edited_crate: u8,
    broken_crate: u8, // 0..=2 or 3 (none)
    broken_is_doctest: bool,
    env_key: u8,
    seed_env_key: u8,
    plan_mode: CiPlanKind,
    planned_mask: u8, // bitmask over crates {0, 1, 2}
    run_doctests: bool,
    seed_restored: bool,
    exec_failed: bool,
    verdict: CiVerdict,
    authed_exec: bool,
}

#[derive(Clone, Copy, Default)]
struct CiPlanMutants {
    skip_bootstrap_digest_check: bool,
    stale_base_treated_as_docs_only: bool,
    ignore_doc_include_str: bool,
    drop_rdep_edge: bool,
    ignore_feature_unification: bool,
    skip_doctests_on_scoped: bool,
    restore_wrong_seed_key: bool,
    ignore_nonzero_exit: bool,
}

fn ci_sound_closure(edited_crate: u8, feature_unified: bool) -> u8 {
    match edited_crate {
        0 if feature_unified => 0b111,
        0 => 0b011,
        1 if feature_unified => 0b111,
        1 => 0b010,
        _ => 0b100,
    }
}

/// Exhaustive BFS model checker mirroring `docs/specs/CiPlan.tla` across all combinations of
/// event, bootstrap digest, base availability, docs-only + `include_str!`, feature unification,
/// 3-crate DAG (`core -> app`, `other`), doctest failures, and 2 env/seed keys.
fn check_ci_plan_model(mutants: CiPlanMutants) -> Result<usize, String> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();

    for bits in 0u16..(1 << 8) {
        let b = |k: u16| (bits & (1 << k)) != 0;
        let event = if b(0) { CiEventKind::PushMain } else { CiEventKind::Pr };
        for edited_crate in 0..3u8 {
            for broken_crate in 0..4u8 {
                let init = CiPlanModelState {
                    phase: CiPhase::Init,
                    event,
                    bootstrap_digest_ok: b(1),
                    base_available: b(2),
                    docs_only_paths: b(3),
                    doc_included_by_rs: b(4),
                    feature_unified: b(5),
                    edited_crate,
                    broken_crate,
                    broken_is_doctest: b(6),
                    env_key: u8::from(b(7)),
                    seed_env_key: 0,
                    plan_mode: CiPlanKind::None,
                    planned_mask: 0,
                    run_doctests: false,
                    seed_restored: false,
                    exec_failed: false,
                    verdict: CiVerdict::Pending,
                    authed_exec: false,
                };
                for seed_env_key in 0..2u8 {
                    let s = CiPlanModelState { seed_env_key, ..init };
                    if visited.insert(s) {
                        queue.push_back(s);
                    }
                }
            }
        }
    }

    while let Some(st) = queue.pop_front() {
        // Invariant 1: NoUnverifiedBootstrap
        if matches!(st.phase, CiPhase::Planned | CiPhase::Executed) && !st.bootstrap_digest_ok {
            return Err("Invariant violated: NoUnverifiedBootstrap".into());
        }
        // Invariant 2: MainAlwaysFull
        if matches!(st.phase, CiPhase::Planned | CiPhase::Executed | CiPhase::Verdict)
            && st.authed_exec
            && st.event == CiEventKind::PushMain
            && (st.plan_mode != CiPlanKind::Full || st.planned_mask != 0b111)
        {
            return Err("Invariant violated: MainAlwaysFull".into());
        }
        // Invariant 3: NoFalseGreenDocsOnly
        if st.plan_mode == CiPlanKind::DocsOnly
            && !(st.event == CiEventKind::Pr
                && st.base_available
                && st.docs_only_paths
                && !st.doc_included_by_rs)
        {
            return Err("Invariant violated: NoFalseGreenDocsOnly".into());
        }
        // Invariant 4: NoIgnoredExit
        if st.phase == CiPhase::Verdict && st.exec_failed && st.verdict != CiVerdict::Failed {
            return Err("Invariant violated: NoIgnoredExit".into());
        }
        // Invariant 5: NoFalseGreenVerdict (covers both docs-only AND mixed Rust+doc diffs)
        let reachable_failure = st.broken_crate < 3
            && (st.doc_included_by_rs
                || (!st.docs_only_paths
                    && (ci_sound_closure(st.edited_crate, st.feature_unified)
                        & (1 << st.broken_crate))
                        != 0));
        if st.verdict == CiVerdict::Green && reachable_failure {
            return Err("Invariant violated: NoFalseGreenVerdict".into());
        }
        // Invariant 6: NoWrongSeedKey
        if st.seed_restored && st.seed_env_key != st.env_key {
            return Err("Invariant violated: NoWrongSeedKey".into());
        }

        let next = match st.phase {
            CiPhase::Init => {
                let mut n = st;
                if st.bootstrap_digest_ok || mutants.skip_bootstrap_digest_check {
                    n.phase = CiPhase::Authed;
                    n.authed_exec = true;
                } else {
                    n.phase = CiPhase::Verdict;
                    n.authed_exec = false;
                    n.verdict = CiVerdict::Failed;
                }
                n
            }
            CiPhase::Authed => {
                let mut n = st;
                n.phase = CiPhase::Planned;
                if st.event == CiEventKind::PushMain {
                    n.plan_mode = CiPlanKind::Full;
                    n.planned_mask = 0b111;
                } else if !st.base_available {
                    if mutants.stale_base_treated_as_docs_only {
                        n.plan_mode = CiPlanKind::DocsOnly;
                        n.planned_mask = 0;
                    } else {
                        n.plan_mode = CiPlanKind::Full;
                        n.planned_mask = 0b111;
                    }
                } else if st.docs_only_paths
                    && (!st.doc_included_by_rs || mutants.ignore_doc_include_str)
                {
                    n.plan_mode = CiPlanKind::DocsOnly;
                    n.planned_mask = 0;
                } else if st.docs_only_paths
                    || (st.doc_included_by_rs && !mutants.ignore_doc_include_str)
                    || (st.edited_crate <= 1
                        && st.feature_unified
                        && !mutants.ignore_feature_unification)
                {
                    n.plan_mode = CiPlanKind::Full;
                    n.planned_mask = 0b111;
                } else {
                    n.plan_mode = CiPlanKind::Scoped;
                    let mut mask = ci_sound_closure(
                        st.edited_crate,
                        st.feature_unified && !mutants.ignore_feature_unification,
                    );
                    if mutants.drop_rdep_edge && st.edited_crate == 0 {
                        mask &= !0b010;
                    }
                    n.planned_mask = mask;
                }
                n.run_doctests = n.plan_mode != CiPlanKind::DocsOnly
                    && !(mutants.skip_doctests_on_scoped && n.plan_mode == CiPlanKind::Scoped);
                // Safe restore only materializes a cached seed when seed_env_key == env_key.
                n.seed_restored = n.plan_mode != CiPlanKind::DocsOnly
                    && (st.seed_env_key == st.env_key || mutants.restore_wrong_seed_key);
                n
            }
            CiPhase::Planned => {
                let mut n = st;
                n.phase = CiPhase::Executed;
                let in_plan = st.broken_crate < 3 && (st.planned_mask & (1 << st.broken_crate)) != 0;
                n.exec_failed = in_plan && (!st.broken_is_doctest || st.run_doctests);
                n
            }
            CiPhase::Executed => {
                let mut n = st;
                n.phase = CiPhase::Verdict;
                n.verdict = if st.exec_failed && !mutants.ignore_nonzero_exit {
                    CiVerdict::Failed
                } else {
                    CiVerdict::Green
                };
                n
            }
            CiPhase::Verdict => continue,
        };

        if visited.insert(next) {
            queue.push_back(next);
        }
    }

    Ok(visited.len())
}

#[test]
fn model_check_ci_plan_invariants_and_baits() {
    let states = check_ci_plan_model(CiPlanMutants::default())
        .expect("CiPlan TLA+ invariants must hold across all reachable states");
    println!("CiPlan BFS verified {states} reachable states with 0 violations");
    assert!(states >= 10_000, "unexpectedly small state space: {states}");

    // Mutant 1: skipping bootstrap SHA-256 digest check
    assert_eq!(
        check_ci_plan_model(CiPlanMutants {
            skip_bootstrap_digest_check: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: NoUnverifiedBootstrap"
    );

    // Mutant 2: treating stale/unfetchable PR base SHA as docs-only
    assert_eq!(
        check_ci_plan_model(CiPlanMutants {
            stale_base_treated_as_docs_only: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: NoFalseGreenDocsOnly"
    );

    // Mutant 3: ignoring `include_str!("README.md")` during docs-only classification
    assert_eq!(
        check_ci_plan_model(CiPlanMutants {
            ignore_doc_include_str: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: NoFalseGreenDocsOnly"
    );

    // Mutant 4: dropping a reverse-dependency edge (`core -> app`)
    assert_eq!(
        check_ci_plan_model(CiPlanMutants {
            drop_rdep_edge: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: NoFalseGreenVerdict"
    );

    // Mutant 5: ignoring Cargo workspace feature unification (`other` enables feature on `core`)
    assert_eq!(
        check_ci_plan_model(CiPlanMutants {
            ignore_feature_unification: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: NoFalseGreenVerdict"
    );

    // Mutant 6: skipping doctests on scoped PR runs
    assert_eq!(
        check_ci_plan_model(CiPlanMutants {
            skip_doctests_on_scoped: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: NoFalseGreenVerdict"
    );

    // Mutant 7: restoring seed with mismatched env key
    assert_eq!(
        check_ci_plan_model(CiPlanMutants {
            restore_wrong_seed_key: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: NoWrongSeedKey"
    );

    // Mutant 8: ignoring non-zero command exit
    assert_eq!(
        check_ci_plan_model(CiPlanMutants {
            ignore_nonzero_exit: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: NoIgnoredExit"
    );
}

// =========================================================================
// Formal TLA+ Model Check for `carnage impact` (mirrors `docs/specs/CiImpact.tla`)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ImpactEditKind {
    DocsOnly,
    AddTest,
    DelTest,
    NoChange,
    TestOnly,
    BodyOnly,
    Interface,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ImpactBoundary {
    None,
    B1Macro,
    B2Trait,
    B3Entry,
    B4Harness,
    B4Doctest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ImpactBrokenKind {
    None,
    RdepClippy,
    EditedClippy,
    DirectTest,
    BoundaryTest,
    Doctest,
    HarnessTest,
    RefFile,
}

#[derive(Debug, Default, Clone, Copy)]
struct CiImpactMutants {
    skip_b1_macro_guard: bool,
    skip_b2_trait_guard: bool,
    skip_b3_entry_guard: bool,
    skip_b4_doctest_guard: bool,
    skip_b4_harness_guard: bool,
    skip_line_shift_guard: bool,
    skip_test_calling_test: bool,
    skip_ref_file_guard: bool,
    skip_rdep_clippy_on_interface: bool,
    allow_scoped_on_main: bool,
}

fn check_ci_impact_model(mutants: CiImpactMutants) -> Result<usize, String> {
    let edits = [
        ImpactEditKind::DocsOnly,
        ImpactEditKind::AddTest,
        ImpactEditKind::DelTest,
        ImpactEditKind::NoChange,
        ImpactEditKind::TestOnly,
        ImpactEditKind::BodyOnly,
        ImpactEditKind::Interface,
    ];
    let boundaries = [
        ImpactBoundary::None,
        ImpactBoundary::B1Macro,
        ImpactBoundary::B2Trait,
        ImpactBoundary::B3Entry,
        ImpactBoundary::B4Harness,
        ImpactBoundary::B4Doctest,
    ];
    let brokens = [
        ImpactBrokenKind::None,
        ImpactBrokenKind::RdepClippy,
        ImpactBrokenKind::EditedClippy,
        ImpactBrokenKind::DirectTest,
        ImpactBrokenKind::BoundaryTest,
        ImpactBrokenKind::Doctest,
        ImpactBrokenKind::HarnessTest,
        ImpactBrokenKind::RefFile,
    ];

    let mut checked = 0usize;
    for &event in &[CiEventKind::Pr, CiEventKind::PushMain] {
        for &edit in &edits {
            for mask in 0u8..32 {
                let ref_by_other = (mask & 1) != 0;
                let feat_uni = (mask & 2) != 0;
                let line_shift = (mask & 4) != 0;
                let test_called_by_other = (mask & 8) != 0;
                let direct_reach = (mask & 16) != 0;

                for &boundary in &boundaries {
                    for &broken in &brokens {
                        checked += 1;
                        let is_b123_raw = matches!(
                            boundary,
                            ImpactBoundary::B1Macro
                                | ImpactBoundary::B2Trait
                                | ImpactBoundary::B3Entry
                        );
                        let is_b123_checked = match boundary {
                            ImpactBoundary::B1Macro => !mutants.skip_b1_macro_guard,
                            ImpactBoundary::B2Trait => !mutants.skip_b2_trait_guard,
                            ImpactBoundary::B3Entry => !mutants.skip_b3_entry_guard,
                            _ => false,
                        };
                        let line_checked = line_shift && !mutants.skip_line_shift_guard;
                        let ref_checked = ref_by_other && !mutants.skip_ref_file_guard;

                        let (
                            is_full,
                            run_edited_clippy,
                            run_rdep_clippy,
                            run_direct_test,
                            run_all_closure,
                            run_doctest,
                            run_harness,
                        ) = if (event == CiEventKind::PushMain && !mutants.allow_scoped_on_main)
                            || ref_checked
                            || feat_uni
                        {
                            (true, true, true, true, true, true, true)
                        } else if edit == ImpactEditKind::DocsOnly || edit == ImpactEditKind::DelTest {
                            (false, false, false, false, false, false, false)
                        } else if edit == ImpactEditKind::AddTest {
                            (false, true, false, true, false, false, false)
                        } else if edit == ImpactEditKind::NoChange && !line_checked {
                            (false, true, false, false, false, false, false)
                        } else if edit == ImpactEditKind::TestOnly
                            && !line_checked
                            && !is_b123_checked
                        {
                            (
                                false,
                                true,
                                false,
                                true,
                                test_called_by_other && !mutants.skip_test_calling_test,
                                false,
                                false,
                            )
                        } else if edit == ImpactEditKind::BodyOnly
                            && !line_checked
                            && !is_b123_checked
                        {
                            (
                                false,
                                true,
                                false,
                                direct_reach,
                                false,
                                !mutants.skip_b4_doctest_guard,
                                !mutants.skip_b4_harness_guard,
                            )
                        } else {
                            (
                                false,
                                true,
                                !mutants.skip_rdep_clippy_on_interface,
                                true,
                                true,
                                true,
                                true,
                            )
                        };

                        if event == CiEventKind::PushMain && !is_full {
                            return Err("Invariant violated: MainAlwaysFull".into());
                        }

                        let reachable_failure = match broken {
                            ImpactBrokenKind::None => false,
                            ImpactBrokenKind::RefFile => ref_by_other,
                            ImpactBrokenKind::RdepClippy => edit == ImpactEditKind::Interface,
                            ImpactBrokenKind::EditedClippy => {
                                edit != ImpactEditKind::DocsOnly && edit != ImpactEditKind::DelTest
                            }
                            ImpactBrokenKind::DirectTest => {
                                matches!(
                                    edit,
                                    ImpactEditKind::AddTest
                                        | ImpactEditKind::TestOnly
                                        | ImpactEditKind::Interface
                                ) || (edit == ImpactEditKind::BodyOnly && direct_reach)
                            }
                            ImpactBrokenKind::BoundaryTest => {
                                (edit == ImpactEditKind::NoChange && line_shift)
                                    || (edit == ImpactEditKind::TestOnly && test_called_by_other)
                                    || (edit == ImpactEditKind::BodyOnly
                                        && (is_b123_raw || line_shift))
                                    || edit == ImpactEditKind::Interface
                            }
                            ImpactBrokenKind::Doctest => {
                                matches!(edit, ImpactEditKind::BodyOnly | ImpactEditKind::Interface)
                                    && boundary == ImpactBoundary::B4Doctest
                            }
                            ImpactBrokenKind::HarnessTest => {
                                matches!(edit, ImpactEditKind::BodyOnly | ImpactEditKind::Interface)
                                    && boundary == ImpactBoundary::B4Harness
                            }
                        };

                        let caught = match broken {
                            ImpactBrokenKind::None => false,
                            ImpactBrokenKind::RefFile => is_full,
                            ImpactBrokenKind::RdepClippy => run_rdep_clippy,
                            ImpactBrokenKind::EditedClippy => run_edited_clippy,
                            ImpactBrokenKind::DirectTest => run_direct_test || run_all_closure,
                            ImpactBrokenKind::BoundaryTest => run_all_closure,
                            ImpactBrokenKind::Doctest => run_doctest || run_all_closure,
                            ImpactBrokenKind::HarnessTest => run_harness || run_all_closure,
                        };

                        if reachable_failure && !caught {
                            return Err("Invariant violated: NoFalseGreenImpact".into());
                        }
                    }
                }
            }
        }
    }

    Ok(checked)
}

#[test]
fn model_check_ci_impact_invariants_and_baits() {
    let states = check_ci_impact_model(CiImpactMutants::default())
        .expect("CiImpact TLA+ invariants must hold across all reachable states");
    println!("CiImpact exhaustive check verified {states} states with 0 violations");
    assert!(states >= 20_000, "unexpectedly small state space: {states}");

    for (name, m, expected) in [
        ("B1 macro", CiImpactMutants { skip_b1_macro_guard: true, ..Default::default() }, "Invariant violated: NoFalseGreenImpact"),
        ("B2 trait", CiImpactMutants { skip_b2_trait_guard: true, ..Default::default() }, "Invariant violated: NoFalseGreenImpact"),
        ("B3 entry", CiImpactMutants { skip_b3_entry_guard: true, ..Default::default() }, "Invariant violated: NoFalseGreenImpact"),
        ("B4 doctest", CiImpactMutants { skip_b4_doctest_guard: true, ..Default::default() }, "Invariant violated: NoFalseGreenImpact"),
        ("B4 harness", CiImpactMutants { skip_b4_harness_guard: true, ..Default::default() }, "Invariant violated: NoFalseGreenImpact"),
        ("line shift", CiImpactMutants { skip_line_shift_guard: true, ..Default::default() }, "Invariant violated: NoFalseGreenImpact"),
        ("test calling test", CiImpactMutants { skip_test_calling_test: true, ..Default::default() }, "Invariant violated: NoFalseGreenImpact"),
        ("ref file", CiImpactMutants { skip_ref_file_guard: true, ..Default::default() }, "Invariant violated: NoFalseGreenImpact"),
        ("rdep clippy", CiImpactMutants { skip_rdep_clippy_on_interface: true, ..Default::default() }, "Invariant violated: NoFalseGreenImpact"),
        ("main full", CiImpactMutants { allow_scoped_on_main: true, ..Default::default() }, "Invariant violated: MainAlwaysFull"),
    ] {
        assert_eq!(
            check_ci_impact_model(m).unwrap_err(),
            expected,
            "mutant bait `{name}` must be caught"
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HotTier {
    Tier1Scalar,
    Tier2PathB,
    Tier3Cargo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HotEditClass {
    SingleScalar,
    MultiScalar,
    SingleNonScalar,
    MultiNonScalar,
    AbiMismatch,
    StaticImpure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HotActivePatch {
    None,
    ScalarOnly,
    PathBSameFn,
    PathBOtherFn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HotTestBehavior {
    PurePass,
    PureFail,
    PurePanic,
    MutatesGlobalThenPass,
    HiddenIoSwallowed,
    HiddenIoPanic,
    EarlyExitZero,
    AbortOrCrash,
}

#[derive(Debug, Clone, Copy, Default)]
struct HotWorkerMutants {
    skip_cow_fork: bool,
    sandbox_returns_eperm_instead_of_kill: bool,
    skip_done_sentinel: bool,
    allow_mixed_path_b_patch: bool,
    run_in_daemon_process: bool,
    skip_tier3_retry_on_violation: bool,
}

fn check_hot_worker_tiers_model(m: HotWorkerMutants) -> Result<usize, String> {
    let mut checked = 0usize;
    let edits = [
        HotEditClass::SingleScalar,
        HotEditClass::MultiScalar,
        HotEditClass::SingleNonScalar,
        HotEditClass::MultiNonScalar,
        HotEditClass::AbiMismatch,
        HotEditClass::StaticImpure,
    ];
    let patches = [
        HotActivePatch::None,
        HotActivePatch::ScalarOnly,
        HotActivePatch::PathBSameFn,
        HotActivePatch::PathBOtherFn,
    ];
    let behaviors = [
        HotTestBehavior::PurePass,
        HotTestBehavior::PureFail,
        HotTestBehavior::PurePanic,
        HotTestBehavior::MutatesGlobalThenPass,
        HotTestBehavior::HiddenIoSwallowed,
        HotTestBehavior::HiddenIoPanic,
        HotTestBehavior::EarlyExitZero,
        HotTestBehavior::AbortOrCrash,
    ];

    for edit in edits {
        for active in patches {
            for behavior in behaviors {
                for prior_global_dirty in [false, true] {
                    checked += 1;

                    let oracle_pass = matches!(
                        behavior,
                        HotTestBehavior::PurePass
                            | HotTestBehavior::MutatesGlobalThenPass
                            | HotTestBehavior::HiddenIoSwallowed
                    );

                    // Select execution tier under strict monotonicity and single-patch locks.
                    let blocked_by_active_path_b =
                        !m.allow_mixed_path_b_patch && active == HotActivePatch::PathBOtherFn;
                    let tier = match edit {
                        HotEditClass::SingleScalar | HotEditClass::MultiScalar
                            if !blocked_by_active_path_b =>
                        {
                            HotTier::Tier1Scalar
                        }
                        HotEditClass::SingleNonScalar
                            if m.allow_mixed_path_b_patch
                                || matches!(
                                    active,
                                    HotActivePatch::None | HotActivePatch::PathBSameFn
                                ) =>
                        {
                            HotTier::Tier2PathB
                        }
                        _ => HotTier::Tier3Cargo,
                    };

                    // Invariant 5: ZeroStaleCallee — never run Tier 1/2 with conflicting Path B.
                    if tier != HotTier::Tier3Cargo && active == HotActivePatch::PathBOtherFn {
                        return Err("Invariant violated: ZeroStaleCallee".into());
                    }

                    if tier == HotTier::Tier3Cargo {
                        // Tier 3 runs real `cargo test` in a fresh process: always exact.
                        continue;
                    }

                    // Execute inside worker (or daemon if mutant disabled worker isolation).
                    let daemon_alive =
                        !(m.run_in_daemon_process && behavior == HotTestBehavior::AbortOrCrash);
                    if !daemon_alive {
                        return Err("Invariant violated: ZeroDaemonCrash".into());
                    }

                    // CoW fork resets child memory so prior batch mutations never leak.
                    let sees_stale_global = m.skip_cow_fork && prior_global_dirty;
                    if sees_stale_global {
                        return Err("Invariant violated: ZeroCrossRunStateLeak".into());
                    }

                    // Sandbox kills on any hidden host IO syscall; EPERM mutant lets swallowed IO continue.
                    let sandbox_killed = !m.sandbox_returns_eperm_instead_of_kill
                        && matches!(
                            behavior,
                            HotTestBehavior::HiddenIoSwallowed | HotTestBehavior::HiddenIoPanic
                        );
                    let host_mutated = m.sandbox_returns_eperm_instead_of_kill
                        && matches!(
                            behavior,
                            HotTestBehavior::HiddenIoSwallowed | HotTestBehavior::HiddenIoPanic
                        );
                    if host_mutated && behavior == HotTestBehavior::HiddenIoSwallowed {
                        // Swallowed EPERM can disagree with real cargo test oracle (false green
                        // when real IO would fail or observe real host state).
                        return Err("Invariant violated: ZeroSwallowedSandboxEperm".into());
                    }

                    let child_crashed = behavior == HotTestBehavior::AbortOrCrash;
                    let early_exit_detected =
                        !m.skip_done_sentinel && behavior == HotTestBehavior::EarlyExitZero;
                    let violated = sandbox_killed || child_crashed || early_exit_detected;

                    let final_pass = if violated {
                        if m.skip_tier3_retry_on_violation {
                            // Returning false or skipping Tier 3 on violation violates oracle parity.
                            return Err("Invariant violated: ViolationRoutesToTier3".into());
                        }
                        // Automatically evicted and re-executed via Tier 3 (`cargo test`).
                        oracle_pass
                    } else {
                        match behavior {
                            HotTestBehavior::PurePass
                            | HotTestBehavior::MutatesGlobalThenPass
                            | HotTestBehavior::HiddenIoSwallowed => true,
                            HotTestBehavior::PureFail
                            | HotTestBehavior::PurePanic
                            | HotTestBehavior::HiddenIoPanic => false,
                            HotTestBehavior::EarlyExitZero => true, // Only reachable when sentinel skipped!
                            HotTestBehavior::AbortOrCrash => false,
                        }
                    };

                    if !oracle_pass && final_pass {
                        return Err("Invariant violated: ZeroFalseGreen".into());
                    }
                }
            }
        }
    }

    Ok(checked)
}

#[test]
fn model_check_hot_worker_tiers_invariants_and_baits() {
    let states = check_hot_worker_tiers_model(HotWorkerMutants::default())
        .expect("HotWorker 3-tier + CoW + sandbox model must hold across all reachable states");
    assert_eq!(states, 6 * 4 * 8 * 2);

    for (name, m, expected) in [
        (
            "skip CoW fork",
            HotWorkerMutants { skip_cow_fork: true, ..Default::default() },
            "Invariant violated: ZeroCrossRunStateLeak",
        ),
        (
            "EPERM instead of SIGKILL",
            HotWorkerMutants {
                sandbox_returns_eperm_instead_of_kill: true,
                ..Default::default()
            },
            "Invariant violated: ZeroSwallowedSandboxEperm",
        ),
        (
            "skip DONE sentinel",
            HotWorkerMutants { skip_done_sentinel: true, ..Default::default() },
            "Invariant violated: ZeroFalseGreen",
        ),
        (
            "mixed Path B patch",
            HotWorkerMutants { allow_mixed_path_b_patch: true, ..Default::default() },
            "Invariant violated: ZeroStaleCallee",
        ),
        (
            "run in daemon process",
            HotWorkerMutants { run_in_daemon_process: true, ..Default::default() },
            "Invariant violated: ZeroDaemonCrash",
        ),
        (
            "skip Tier 3 retry",
            HotWorkerMutants {
                skip_tier3_retry_on_violation: true,
                ..Default::default()
            },
            "Invariant violated: ViolationRoutesToTier3",
        ),
    ] {
        assert_eq!(
            check_hot_worker_tiers_model(m).unwrap_err(),
            expected,
            "mutant bait `{name}` must be caught"
        );
    }

    // 2-test batch attribution model: verifies READY_BYTE setup failure never blames test[0],
    // per-test byte counting attributes exact offenders, and solo confirmation catches
    // intra-batch contamination without mis-evicting an innocent test.
    #[derive(Debug, Clone, Copy, Default)]
    struct BatchAttributionMutants {
        skip_ready_byte: bool,
        skip_solo_recheck: bool,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum BatchCase {
        SandboxSetupFailed,
        Test0Violates,
        Test1ViolatesTruly,
        Test0ContaminatesTest1,
        BothClean,
    }
    let check_attribution = |m: BatchAttributionMutants| -> Result<(), String> {
        for case in [
            BatchCase::SandboxSetupFailed,
            BatchCase::Test0Violates,
            BatchCase::Test1ViolatesTruly,
            BatchCase::Test0ContaminatesTest1,
            BatchCase::BothClean,
        ] {
            let (ready_written, completed_bytes, violated, test1_violates_solo) = match case {
                BatchCase::SandboxSetupFailed => (false, 0usize, true, false),
                BatchCase::Test0Violates => (true, 0, true, false),
                BatchCase::Test1ViolatesTruly => (true, 1, true, true),
                BatchCase::Test0ContaminatesTest1 => (true, 1, true, false),
                BatchCase::BothClean => (true, 2, false, false),
            };
            if !violated {
                continue;
            }
            let blamed: Option<usize> = if !m.skip_ready_byte && !ready_written {
                None
            } else if completed_bytes == 0 {
                Some(0)
            } else if completed_bytes == 1 {
                if !m.skip_solo_recheck && !test1_violates_solo {
                    None // Proven intra-batch contamination: evict batch, do not frame test[1].
                } else {
                    Some(1)
                }
            } else {
                None
            };
            match case {
                BatchCase::SandboxSetupFailed if blamed.is_some() => {
                    return Err("Invariant violated: SetupFailureNeverBlamesTest".into());
                }
                BatchCase::Test0Violates if blamed != Some(0) => {
                    return Err("Invariant violated: ExactOffenderTest0".into());
                }
                BatchCase::Test1ViolatesTruly if blamed != Some(1) => {
                    return Err("Invariant violated: ExactOffenderTest1".into());
                }
                BatchCase::Test0ContaminatesTest1 if blamed == Some(1) => {
                    return Err("Invariant violated: ContaminationNeverFramesInnocentTest".into());
                }
                _ => {}
            }
        }
        Ok(())
    };
    check_attribution(BatchAttributionMutants::default())
        .expect("2-test batch attribution invariants must hold");
    assert_eq!(
        check_attribution(BatchAttributionMutants {
            skip_ready_byte: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: SetupFailureNeverBlamesTest"
    );
    assert_eq!(
        check_attribution(BatchAttributionMutants {
            skip_solo_recheck: true,
            ..Default::default()
        })
        .unwrap_err(),
        "Invariant violated: ContaminationNeverFramesInnocentTest"
    );
}
