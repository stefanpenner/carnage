//! Soundness tests for Issue #9: minimal, unbypassable span-sensitive token gate.
//!
//! Covers:
//! - Original #9 repros: `line!()`, `column!()`, `macro_rules!` wrapper, fn-body `line!()`,
//!   `Location::caller()`, `#[track_caller] const fn`, `ConstParam::default`, `AssocConst`,
//!   proc-macro attrs / custom derives, `#[macro_use] mod` & `use m::*;` shadowing,
//!   plain Rust comment/whitespace `NoChange`, and byte-identical 0 ms `NoChange` control.
//! - All 4 newly found bypasses:
//!   1. Runtime `#[track_caller] fn` called inside concrete `fn` / `#[test]` + comment shift.
//!   2. `Pat::Const` (`match x { const { caller_line() } => ... }`) in concrete fn and const fn.
//!   3. `Meta::NameValue` containing `!` (`#[doc = concat!("line ", line!())]`).
//!   4. `extern crate evil as core; ::core::assert_eq!()` bypassing leading-`::` allowlist.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use carnage::check::CheckReport;
use carnage::gate::{GateDecision, evaluate_gate, fingerprint_source};
use carnage::workspace::cache_dir;

#[allow(clippy::disallowed_types)]
fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "carnage-span-gate-{label}-{}-{nanos}",
        std::process::id()
    ))
}

fn temp_ws(label: &str, lib_rs: &str) -> PathBuf {
    let dir = unique_temp_dir(label);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"span_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(dir.join("src/lib.rs"), lib_rs).unwrap();
    dir
}

fn run_cli_check(ws: &Path) -> (bool, CheckReport) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_carnage"));
    cmd.args(["check", "-w", &ws.to_string_lossy(), "--json"])
        .env("CARNAGE_NO_DAEMON", "1")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    let out = cmd.output().expect("spawn carnage binary");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let report: CheckReport = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid CheckReport JSON: {e}\nstdout={stdout}\nstderr={stderr}")
    });
    (out.status.success(), report)
}

fn assert_cycle(label: &str, valid: &str, broken: &str, expect_body_only_error: bool) {
    let ws = temp_ws(label, valid);

    // 1. Cold baseline passes.
    let (ok, base) = run_cli_check(&ws);
    assert!(ok && base.ok, "{label}: baseline failed: {}", base.stderr);

    // 2. Byte-identical green repeat hits fast-path no-change.
    let (ok, warm) = run_cli_check(&ws);
    assert!(ok && warm.ok, "{label}: warm failed: {warm:?}");
    assert_eq!(warm.mode, "no-change", "{label}: expected no-change control");

    // 3. Broken edit MUST fail (no false green).
    fs::write(ws.join("src/lib.rs"), broken).unwrap();
    let (ok, broke1) = run_cli_check(&ws);
    assert!(
        !ok && !broke1.ok,
        "{label}: broken edit falsely passed: {broke1:?}"
    );
    if expect_body_only_error {
        assert_eq!(
            broke1.mode, "body-only-error",
            "{label}: expected body-only-error, got {broke1:?}"
        );
    } else {
        assert_eq!(
            broke1.mode, "fallback-full",
            "{label}: expected fallback-full, got {broke1:?}"
        );
    }

    // 4. Unchanged broken repeat MUST ALSO fail (stamps/hashes never advanced on failure).
    let (ok, broke2) = run_cli_check(&ws);
    assert!(
        !ok && !broke2.ok,
        "{label}: unchanged broken repeat falsely passed: {broke2:?}"
    );

    // 5. Repaired source passes again, and subsequent unchanged repeat hits no-change.
    fs::write(ws.join("src/lib.rs"), valid).unwrap();
    let (ok, fixed) = run_cli_check(&ws);
    assert!(ok && fixed.ok, "{label}: repaired failed: {}", fixed.stderr);

    let (ok, warm2) = run_cli_check(&ws);
    assert!(ok && warm2.ok, "{label}: post-repair warm failed: {warm2:?}");
    assert_eq!(
        warm2.mode, "no-change",
        "{label}: expected post-repair no-change"
    );

    let _ = fs::remove_dir_all(cache_dir(&ws));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn gate_unit_repros_original_issue_9_and_plain_controls() {
    // Byte-identical control stays NoChange even with line!(), #[track_caller], and proc macros.
    let rich = concat!(
        "#[my_proc_attr]\n",
        "#[track_caller]\n",
        "const fn loc() -> usize { core::panic::Location::caller().line() as usize }\n",
        "const _: [(); 4] = [(); line!() as usize];\n",
    );
    let fp_rich_1 = fingerprint_source(rich).unwrap();
    let fp_rich_2 = fingerprint_source(rich).unwrap();
    assert_eq!(fp_rich_1.source_hash, fp_rich_2.source_hash);
    assert_eq!(evaluate_gate(&fp_rich_1, &fp_rich_2), GateDecision::NoChange);

    // Plain Rust without macros, derives, calls, or operator desugars stays NoChange on comment/whitespace edits.
    let plain_v1 = concat!(
        "pub struct Point { pub x: i64, pub y: i64 }\n",
        "const LIMIT: usize = 42;\n",
        "#[allow(dead_code)]\n",
        "pub fn id(x: i64) -> i64 {\n",
        "    let _ = LIMIT;\n",
        "    x\n",
        "}\n",
    );
    let plain_v2 = concat!(
        "// top comment\n\n",
        "pub struct Point {   pub x: i64,   pub y: i64 }\n",
        "// const comment\n",
        "const LIMIT: usize =   42;\n",
        "#[allow(dead_code)]\n",
        "pub fn id(x: i64) -> i64 {\n",
        "    // inner comment\n",
        "    let _ =   LIMIT;\n",
        "    x\n",
        "}\n",
    );
    assert_eq!(
        evaluate_gate(
            &fingerprint_source(plain_v1).unwrap(),
            &fingerprint_source(plain_v2).unwrap(),
        ),
        GateDecision::NoChange
    );

    // Module-level line!(), column!(), macro_rules! wrapper, proc-macro attr, custom derive,
    // Location::caller(), ConstParam::default, AssocConst -> Fallback.
    let fallback_pairs: &[(&str, &str, &str)] = &[
        (
            "line-const",
            "const _: [(); 1] = [(); line!() as usize];\n",
            "// comment\nconst _: [(); 1] = [(); line!() as usize];\n",
        ),
        (
            "column-const",
            "const _: [(); 26] = [(); column!() as usize];\n",
            "const _: [(); 26] = [();   column!() as usize];\n",
        ),
        (
            "macro-rules-wrapper",
            "macro_rules! cur_line { () => { line!() as usize }; }\nconst _: [(); 2] = [(); cur_line!()];\n",
            "macro_rules! cur_line { () => { line!() as usize }; }\n// comment\nconst _: [(); 2] = [(); cur_line!()];\n",
        ),
        (
            "proc-macro-attr",
            "#[my_proc_attr]\npub fn f() -> i32 { 1 }\n",
            "// comment\n#[my_proc_attr]\npub fn f() -> i32 { 1 }\n",
        ),
        (
            "custom-derive-field-shift",
            "#[derive(MyCustomDerive)]\npub struct S { pub a: i32 }\n",
            "#[derive(MyCustomDerive)]\npub struct S {\n    // shift field\n    pub a: i32\n}\n",
        ),
        (
            "const-location-caller",
            "const _: [(); 1] = [(); core::panic::Location::caller().line() as usize];\n",
            "// comment\nconst _: [(); 1] = [(); core::panic::Location::caller().line() as usize];\n",
        ),
        (
            "const-param-default",
            "#[track_caller]\nconst fn caller_line() -> usize { core::panic::Location::caller().line() as usize }\npub struct S<const N: usize = { caller_line() }>;\n",
            "#[track_caller]\nconst fn caller_line() -> usize { core::panic::Location::caller().line() as usize }\n// shift\npub struct S<const N: usize = { caller_line() }>;\n",
        ),
        (
            "assoc-const",
            "pub trait T { const K: usize; }\npub fn f<X: T<K = { caller_line() }>>() {}\n",
            "pub trait T { const K: usize; }\n// shift\npub fn f<X: T<K = { caller_line() }>>() {}\n",
        ),
    ];
    for (label, v1, v2) in fallback_pairs {
        let dec = evaluate_gate(
            &fingerprint_source(v1).unwrap(),
            &fingerprint_source(v2).unwrap(),
        );
        assert!(
            matches!(dec, GateDecision::Fallback { .. }),
            "{label}: expected Fallback, got {dec:?}"
        );
    }

    // Fn-body line!(), nested column!(), and Location::caller() -> BodyOnly.
    let body_v1 = "pub fn f() -> usize {\n    let _: [(); 2] = [(); line!() as usize];\n    0\n}\n";
    let body_v2 = "pub fn f() -> usize {\n    // shift\n    let _: [(); 2] = [(); line!() as usize];\n    0\n}\n";
    assert_eq!(
        evaluate_gate(
            &fingerprint_source(body_v1).unwrap(),
            &fingerprint_source(body_v2).unwrap(),
        ),
        GateDecision::BodyOnly {
            changed_fns: vec!["f".into()]
        }
    );

    let nested_v1 = "pub fn f() {\n    assert_eq!(1, column!());\n}\n";
    let nested_v2 = "pub fn f() {\n    assert_eq!(1,   column!());\n}\n";
    assert_eq!(
        evaluate_gate(
            &fingerprint_source(nested_v1).unwrap(),
            &fingerprint_source(nested_v2).unwrap(),
        ),
        GateDecision::BodyOnly {
            changed_fns: vec!["f".into()]
        }
    );
}

#[test]
fn gate_closes_all_four_adversarial_bypasses() {
    // Bypass 1: Runtime `#[track_caller]` fn called inside concrete `fn f()` + comment shift.
    let tc_v1 = concat!(
        "#[track_caller]\n",
        "fn my_loc() -> u32 {\n",
        "    core::panic::Location::caller().line()\n",
        "}\n",
        "pub fn f() -> u32 {\n",
        "    my_loc()\n",
        "}\n",
    );
    let tc_inside = concat!(
        "#[track_caller]\n",
        "fn my_loc() -> u32 {\n",
        "    core::panic::Location::caller().line()\n",
        "}\n",
        "pub fn f() -> u32 {\n",
        "    // shift inside f\n",
        "    my_loc()\n",
        "}\n",
    );
    let tc_top = format!("// shift whole file\n{tc_v1}");
    assert_eq!(
        evaluate_gate(
            &fingerprint_source(tc_v1).unwrap(),
            &fingerprint_source(tc_v1).unwrap(),
        ),
        GateDecision::NoChange,
        "byte-identical runtime #[track_caller] stays NoChange"
    );
    assert_eq!(
        evaluate_gate(
            &fingerprint_source(tc_v1).unwrap(),
            &fingerprint_source(tc_inside).unwrap(),
        ),
        GateDecision::BodyOnly {
            changed_fns: vec!["f".into()]
        },
        "Bypass 1a: comment shift inside concrete fn calling #[track_caller] must recheck f"
    );
    assert!(
        matches!(
            evaluate_gate(
                &fingerprint_source(tc_v1).unwrap(),
                &fingerprint_source(&tc_top).unwrap(),
            ),
            GateDecision::Fallback { .. }
        ),
        "Bypass 1b: top-of-file comment shift moving #[track_caller] fn must fail closed"
    );

    // Bypass 1c: Runtime `#[track_caller]` called inside isolated `#[test]` + comment shift.
    let tc_test_v1 = "#[test]\nfn t() {\n    assert_eq!(my_loc(), 3);\n}\n";
    let tc_test_v2 = "#[test]\nfn t() {\n    // shift\n    assert_eq!(my_loc(), 3);\n}\n";
    assert_eq!(
        evaluate_gate(
            &fingerprint_source(tc_test_v1).unwrap(),
            &fingerprint_source(tc_test_v2).unwrap(),
        ),
        GateDecision::TestOnly {
            changed_tests: vec!["t".into()]
        }
    );

    // Bypass 2: `Pat::Const` (`match x { const { caller_line() } => ... }`).
    let pat_fn_v1 = concat!(
        "#[track_caller]\n",
        "const fn caller_line() -> usize { core::panic::Location::caller().line() as usize }\n",
        "pub fn f(x: usize) -> bool {\n",
        "    match x { const { caller_line() } => true, _ => false }\n",
        "}\n",
    );
    let pat_fn_v2 = concat!(
        "#[track_caller]\n",
        "const fn caller_line() -> usize { core::panic::Location::caller().line() as usize }\n",
        "pub fn f(x: usize) -> bool {\n",
        "    // shift Pat::Const\n",
        "    match x { const { caller_line() } => true, _ => false }\n",
        "}\n",
    );
    assert_eq!(
        evaluate_gate(
            &fingerprint_source(pat_fn_v1).unwrap(),
            &fingerprint_source(pat_fn_v2).unwrap(),
        ),
        GateDecision::BodyOnly {
            changed_fns: vec!["f".into()]
        },
        "Bypass 2a: Pat::Const shift inside concrete fn must invalidate body hash"
    );

    let pat_const_v1 = concat!(
        "#[track_caller]\n",
        "const fn caller_line() -> usize { core::panic::Location::caller().line() as usize }\n",
        "pub const fn g(x: usize) -> bool {\n",
        "    match x { const { caller_line() } => true, _ => false }\n",
        "}\n",
    );
    let pat_const_v2 = concat!(
        "#[track_caller]\n",
        "const fn caller_line() -> usize { core::panic::Location::caller().line() as usize }\n",
        "pub const fn g(x: usize) -> bool {\n",
        "    // shift Pat::Const\n",
        "    match x { const { caller_line() } => true, _ => false }\n",
        "}\n",
    );
    assert!(
        matches!(
            evaluate_gate(
                &fingerprint_source(pat_const_v1).unwrap(),
                &fingerprint_source(pat_const_v2).unwrap(),
            ),
            GateDecision::Fallback { .. }
        ),
        "Bypass 2b: Pat::Const shift inside const fn must fail closed"
    );

    // Bypass 3: `Meta::NameValue` containing `!` (`#[doc = concat!("line ", line!())]`).
    let nv_struct_v1 = "#[doc = concat!(\"line \", line!())]\npub struct S;\n";
    let nv_struct_v2 = "// shift\n#[doc = concat!(\"line \", line!())]\npub struct S;\n";
    assert!(
        matches!(
            evaluate_gate(
                &fingerprint_source(nv_struct_v1).unwrap(),
                &fingerprint_source(nv_struct_v2).unwrap(),
            ),
            GateDecision::Fallback { .. }
        ),
        "Bypass 3a: Meta::NameValue with `!` on struct must fail closed"
    );

    let nv_fn_v1 = "#[doc = concat!(\"line \", line!())]\npub fn f() -> i32 { 1 }\n";
    let nv_fn_v2 = "// shift\n#[doc = concat!(\"line \", line!())]\npub fn f() -> i32 { 1 }\n";
    assert!(
        matches!(
            evaluate_gate(
                &fingerprint_source(nv_fn_v1).unwrap(),
                &fingerprint_source(nv_fn_v2).unwrap(),
            ),
            GateDecision::Fallback { .. }
        ),
        "Bypass 3b: Meta::NameValue with `!` on fn must fail closed"
    );

    // Bypass 4: `extern crate evil as core; ::core::assert_eq!()` bypassing leading-`::`.
    let evil_v1 = "extern crate evil as core;\nconst _: [(); 2] = [(); ::core::assert_eq!()];\n";
    let evil_v2 =
        "extern crate evil as core;\n// shift\nconst _: [(); 2] = [(); ::core::assert_eq!()];\n";
    assert!(
        matches!(
            evaluate_gate(
                &fingerprint_source(evil_v1).unwrap(),
                &fingerprint_source(evil_v2).unwrap(),
            ),
            GateDecision::Fallback { .. }
        ),
        "Bypass 4: `extern crate evil as core; ::core::assert_eq!()` must fail closed"
    );
}

#[test]
fn gate_closes_verifier_s0_multiline_shifts_operator_desugars_and_derive_shadow() {
    // S0 #1a: Multi-line edit in `fn a()` shifting `#[test] fn t() { line!() }` (in #[cfg(test)] and top-level).
    let shift_test_v1 = concat!(
        "pub fn a() -> i32 {\n",
        "    1\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    #[test]\n",
        "    fn t() {\n",
        "        let _: [(); 8] = [(); line!() as usize];\n",
        "    }\n",
        "}\n",
    );
    let shift_test_v2 = shift_test_v1.replace("    1\n", "    let _ = 0;\n    1\n");
    assert!(
        matches!(
            evaluate_gate(
                &fingerprint_source(shift_test_v1).unwrap(),
                &fingerprint_source(&shift_test_v2).unwrap(),
            ),
            GateDecision::Fallback { .. }
        ),
        "S0 #1a: multi-line edit above #[cfg(test)] line!() must not return BodyOnly([a])"
    );

    // S0 #1b: Multi-line edit in `fn a()` shifting sibling concrete `fn b() { tc(); }`.
    let shift_sib_v1 = concat!(
        "pub fn a() -> i32 {\n",
        "    1\n",
        "}\n",
        "pub fn b() -> u32 {\n",
        "    tc()\n",
        "}\n",
    );
    let shift_sib_v2 = shift_sib_v1.replace("    1\n", "    let _ = 0;\n    1\n");
    assert_eq!(
        evaluate_gate(
            &fingerprint_source(shift_sib_v1).unwrap(),
            &fingerprint_source(&shift_sib_v2).unwrap(),
        ),
        GateDecision::BodyOnly {
            changed_fns: vec!["a".into(), "b".into()]
        },
        "S0 #1b: multi-line edit above sibling fn calling tc() must include both a and b"
    );

    // S0 #1c: Multi-line edit in `fn a()` shifting `#[inline] pub fn c() { tc(); }`.
    let shift_inline_v1 = concat!(
        "pub fn a() -> i32 {\n",
        "    1\n",
        "}\n",
        "#[inline]\n",
        "pub fn c() -> u32 {\n",
        "    tc()\n",
        "}\n",
    );
    let shift_inline_v2 = shift_inline_v1.replace("    1\n", "    let _ = 0;\n    1\n");
    assert!(
        matches!(
            evaluate_gate(
                &fingerprint_source(shift_inline_v1).unwrap(),
                &fingerprint_source(&shift_inline_v2).unwrap(),
            ),
            GateDecision::Fallback { .. }
        ),
        "S0 #1c: multi-line edit above #[inline] fn calling tc() must fail closed"
    );

    // S0 #2: All 6 `#[track_caller]` operator and control-flow desugars + comment shift.
    let desugar_fns: &[(&str, &str)] = &[
        ("index", "pub fn f(s: &[u8]) -> u8 {\n    s[0]\n}\n"),
        ("unary-deref", "pub fn f(s: &S) -> u32 {\n    *s\n}\n"),
        ("unary-neg", "pub fn f(s: S) -> u32 {\n    -s\n}\n"),
        ("unary-not", "pub fn f(s: S) -> u32 {\n    !s\n}\n"),
        ("binary-add", "pub fn f(a: S, b: S) -> u32 {\n    a + b\n}\n"),
        ("try-op", "pub fn f(x: Result<(), E>) -> Result<(), E> {\n    x?;\n    Ok(())\n}\n"),
        ("for-loop", "pub fn f(xs: S) {\n    for _ in xs {}\n}\n"),
    ];
    for (label, v1) in desugar_fns {
        let v2 = v1.replacen("{\n", "{\n    // shift\n", 1);
        assert_eq!(
            evaluate_gate(
                &fingerprint_source(v1).unwrap(),
                &fingerprint_source(&v2).unwrap(),
            ),
            GateDecision::BodyOnly {
                changed_fns: vec!["f".into()]
            },
            "S0 #2 ({label}): comment shift above desugar must not return NoChange"
        );
    }
    let await_v1 = "pub async fn f(x: F) -> u32 {\n    x.await\n}\n";
    let await_v2 = "pub async fn f(x: F) -> u32 {\n    // shift\n    x.await\n}\n";
    assert!(
        matches!(
            evaluate_gate(
                &fingerprint_source(await_v1).unwrap(),
                &fingerprint_source(await_v2).unwrap(),
            ),
            GateDecision::Fallback { .. }
        ),
        "S0 #2 (await): comment shift above x.await must fail closed"
    );

    // S0 #3: Shadowed `#[derive(Debug)]` (`use mac::Line as Debug; #[derive(Debug)] struct S;`).
    let drv_v1 = "use mac::Line as Debug;\n#[derive(Debug)]\nstruct S;\n";
    let drv_v2 = "use mac::Line as Debug;\n// shift\n#[derive(Debug)]\nstruct S;\n";
    assert!(
        matches!(
            evaluate_gate(
                &fingerprint_source(drv_v1).unwrap(),
                &fingerprint_source(drv_v2).unwrap(),
            ),
            GateDecision::Fallback { .. }
        ),
        "S0 #3: shadowed #[derive(Debug)] + comment shift must fail closed"
    );

    // S0 #4: Multi-line edit in `fn calc()` above `#[cfg(test)]` calling `assert_eq!(caller_line(), 8)`
    // or parent-file `#[macro_use]`-shadowed `assert_eq!()` (in a submodule with zero local imports).
    let assert_caller_v1 = concat!(
        "pub fn calc(x: i64) -> i64 {\n",
        "    x * 2 + 1\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    use super::*;\n",
        "    #[test]\n",
        "    fn t() { assert_eq!(caller_line(), 8); }\n",
        "}\n",
    );
    let assert_caller_v2 = assert_caller_v1.replace("x * 2 + 1", "let _ = 1;\n    x * 2 + 1");
    assert!(
        matches!(
            evaluate_gate(
                &fingerprint_source(assert_caller_v1).unwrap(),
                &fingerprint_source(&assert_caller_v2).unwrap(),
            ),
            GateDecision::Fallback { .. }
        ),
        "S0 #4a: multi-line edit above #[cfg(test)] assert_eq!(caller_line(), 8) must fail closed"
    );

    // Parent `lib.rs` defines `#[macro_use] mod evil;`, so `sub.rs` has ZERO `use`/`macro_rules!`.
    let parent_shadow_sub_v1 = concat!(
        "pub fn calc(x: i64) -> i64 {\n",
        "    x + 1\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    #[test]\n",
        "    fn t() { assert_eq!(); }\n",
        "}\n",
    );
    let parent_shadow_sub_v2 = parent_shadow_sub_v1.replace("x + 1", "let _ = 0;\n    x + 1");
    assert!(
        matches!(
            evaluate_gate(
                &fingerprint_source(parent_shadow_sub_v1).unwrap(),
                &fingerprint_source(&parent_shadow_sub_v2).unwrap(),
            ),
            GateDecision::Fallback { .. }
        ),
        "S0 #4b: multi-line edit above parent-shadowed assert_eq!() in sub.rs must fail closed"
    );
}

#[test]
fn cli_check_catches_line_column_macro_wrapper_and_fn_body_shifts() {
    // 1. Module-level `line!()` shifted by comment.
    assert_cycle(
        "line-const",
        "const _: [(); 1] = [(); line!() as usize];\n",
        "// comment\nconst _: [(); 1] = [(); line!() as usize];\n",
        false,
    );

    // 2. Module-level `column!()` shifted by two spaces.
    assert_cycle(
        "column-const",
        "const _: [(); 26] = [(); column!() as usize];\n",
        "const _: [(); 26] = [();   column!() as usize];\n",
        false,
    );

    // 3. `macro_rules!` wrapper around `line!()` shifted by comment.
    assert_cycle(
        "macro-rules-line",
        "macro_rules! cur_line { () => { line!() as usize }; }\nconst _: [(); 2] = [(); cur_line!()];\n",
        "macro_rules! cur_line { () => { line!() as usize }; }\n// comment\nconst _: [(); 2] = [(); cur_line!()];\n",
        false,
    );

    // 4. Concrete fn body `line!()` shifted by comment (body-only fast path catches E0308).
    assert_cycle(
        "fn-body-line",
        "pub fn check_line() -> usize {\n    let _: [(); 2] = [(); line!() as usize];\n    0\n}\n",
        "pub fn check_line() -> usize {\n    // comment\n    let _: [(); 2] = [(); line!() as usize];\n    0\n}\n",
        true,
    );

    // 5. Non-macro `const` `core::panic::Location::caller().line()` shifted by comment.
    assert_cycle(
        "const-location-caller",
        "const _: [(); 1] = [(); core::panic::Location::caller().line() as usize];\n",
        "// comment\nconst _: [(); 1] = [(); core::panic::Location::caller().line() as usize];\n",
        false,
    );

    // 6. Custom `#[track_caller] const fn` shifted by comment.
    assert_cycle(
        "custom-track-caller-const-fn",
        "#[track_caller]\nconst fn caller_line() -> usize { core::panic::Location::caller().line() as usize }\nconst _: [(); 3] = [(); caller_line()];\n",
        "#[track_caller]\nconst fn caller_line() -> usize { core::panic::Location::caller().line() as usize }\n// comment\nconst _: [(); 3] = [(); caller_line()];\n",
        false,
    );

    // 7. Fn-body `core::panic::Location::caller().line()` in array len shifted by comment.
    assert_cycle(
        "fn-body-location-caller",
        "pub fn check_caller() {\n    let _: [(); 2] = [(); core::panic::Location::caller().line() as usize];\n}\n",
        "pub fn check_caller() {\n    // comment\n    let _: [(); 2] = [(); core::panic::Location::caller().line() as usize];\n}\n",
        true,
    );

    // 8. `ConstParam::default` calling `#[track_caller] const fn` shifted by comment.
    assert_cycle(
        "const-param-default-caller",
        "#[track_caller]\nconst fn caller_line() -> usize { core::panic::Location::caller().line() as usize }\npub struct S<const N: usize = { caller_line() }>;\nconst _: S = S::<3>;\n",
        "#[track_caller]\nconst fn caller_line() -> usize { core::panic::Location::caller().line() as usize }\n// shift\npub struct S<const N: usize = { caller_line() }>;\nconst _: S = S::<3>;\n",
        false,
    );

    // 9. Inline `const { caller_line() }` expression inside a concrete fn body.
    assert_cycle(
        "expr-const-caller",
        "#[track_caller]\nconst fn caller_line() -> usize { core::panic::Location::caller().line() as usize }\npub fn check_const_block() {\n    let _: [(); 4] = [(); const { caller_line() }];\n}\n",
        "#[track_caller]\nconst fn caller_line() -> usize { core::panic::Location::caller().line() as usize }\npub fn check_const_block() {\n    // shift\n    let _: [(); 4] = [(); const { caller_line() }];\n}\n",
        true,
    );
}

#[test]
fn cli_check_catches_macro_use_glob_use_and_extern_crate_evil_as_core() {
    // 1. `#[macro_use] mod m;` shadowing `assert_eq!` with `line!()`.
    let ws1 = temp_ws(
        "macro-use-shadow",
        "#[macro_use]\nmod m;\nconst _: [(); 3] = [(); assert_eq!()];\n",
    );
    fs::write(
        ws1.join("src/m.rs"),
        "macro_rules! assert_eq { () => { line!() as usize }; }\n",
    )
    .unwrap();
    let (ok, base) = run_cli_check(&ws1);
    assert!(ok && base.ok, "macro_use baseline failed: {}", base.stderr);
    let (ok, warm) = run_cli_check(&ws1);
    assert!(ok && warm.ok && warm.mode == "no-change");

    fs::write(
        ws1.join("src/lib.rs"),
        "// comment\n#[macro_use]\nmod m;\nconst _: [(); 3] = [(); assert_eq!()];\n",
    )
    .unwrap();
    let (ok, b1) = run_cli_check(&ws1);
    assert!(!ok && !b1.ok, "macro_use shift falsely passed: {b1:?}");
    let (ok, b2) = run_cli_check(&ws1);
    assert!(!ok && !b2.ok, "macro_use repeat falsely passed: {b2:?}");
    let _ = fs::remove_dir_all(cache_dir(&ws1));
    let _ = fs::remove_dir_all(&ws1);

    // 2. `use m::*;` glob shadowing `vec!` (in `#![no_std]`) with `line!()`.
    let ws2 = temp_ws(
        "glob-use-shadow",
        "#![no_std]\nmod m;\nuse m::*;\nconst _: [(); 4] = [(); vec!()];\n",
    );
    fs::write(
        ws2.join("src/m.rs"),
        "macro_rules! vec { () => { line!() as usize }; }\npub(crate) use vec;\n",
    )
    .unwrap();
    let (ok, base) = run_cli_check(&ws2);
    assert!(ok && base.ok, "glob baseline failed: {}", base.stderr);
    let (ok, warm) = run_cli_check(&ws2);
    assert!(ok && warm.ok && warm.mode == "no-change");

    fs::write(
        ws2.join("src/lib.rs"),
        "#![no_std]\n// comment\nmod m;\nuse m::*;\nconst _: [(); 4] = [(); vec!()];\n",
    )
    .unwrap();
    let (ok, b1) = run_cli_check(&ws2);
    assert!(!ok && !b1.ok, "glob shift falsely passed: {b1:?}");
    let (ok, b2) = run_cli_check(&ws2);
    assert!(!ok && !b2.ok, "glob repeat falsely passed: {b2:?}");
    let _ = fs::remove_dir_all(cache_dir(&ws2));
    let _ = fs::remove_dir_all(&ws2);

    // 3. Bypass 4 E2E: `extern crate evil as core; ::core::assert_eq!()`.
    let ws3 = unique_temp_dir("evil-core");
    fs::create_dir_all(ws3.join("evil/src")).unwrap();
    fs::create_dir_all(ws3.join("src")).unwrap();
    fs::write(
        ws3.join("evil/Cargo.toml"),
        "[package]\nname = \"evil\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws3.join("evil/src/lib.rs"),
        "#[macro_export]\nmacro_rules! assert_eq { () => { line!() as usize }; }\n",
    )
    .unwrap();
    fs::write(
        ws3.join("Cargo.toml"),
        "[package]\nname = \"evil_consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nevil = { path = \"evil\" }\n",
    )
    .unwrap();
    fs::write(
        ws3.join("src/lib.rs"),
        "extern crate evil as core;\nconst _: [(); 2] = [(); ::core::assert_eq!()];\n",
    )
    .unwrap();
    let (ok, base) = run_cli_check(&ws3);
    assert!(ok && base.ok, "evil_core baseline failed: {}", base.stderr);
    let (ok, warm) = run_cli_check(&ws3);
    assert!(ok && warm.ok && warm.mode == "no-change");

    fs::write(
        ws3.join("src/lib.rs"),
        "extern crate evil as core;\n// shift\nconst _: [(); 2] = [(); ::core::assert_eq!()];\n",
    )
    .unwrap();
    let (ok, b1) = run_cli_check(&ws3);
    assert!(!ok && !b1.ok, "evil_core shift falsely passed: {b1:?}");
    let (ok, b2) = run_cli_check(&ws3);
    assert!(!ok && !b2.ok, "evil_core repeat falsely passed: {b2:?}");
    let _ = fs::remove_dir_all(cache_dir(&ws3));
    let _ = fs::remove_dir_all(&ws3);
}
