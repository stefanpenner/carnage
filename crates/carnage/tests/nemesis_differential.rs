//! Deterministic SplitMix64 differential fuzzer and nemesis test suite comparing
//! `CraneliftCache`, `HotRunner`, and `carnage test` against real `rustc` and `cargo test`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use carnage::cranelift_cache::CraneliftCache;
use carnage::hot_runner::{BatchOutcome, HotRunner, TestRunResult};
use carnage::rules_tiered::{
    CrateMeta, EffectiveToggles, TieredOptions, WorkspaceTiers, audit_tiered_file,
    parse_workspace_tiers,
};
use carnage::test_purity::{TestImpurity, test_impurity};
use carnage::workspace::WorkspaceState;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn pick(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gen_i64_expr(rng: &mut SplitMix64, depth: usize, vars: &[&str]) -> String {
    if depth == 0 {
        return match rng.pick(4) {
            0 | 1 => vars[rng.pick(vars.len())].to_string(),
            2 => format!("{}i64", (rng.next_u64() as i64) % 257),
            _ => {
                let consts = ["0i64", "1i64", "-1i64", "7i64", "-9i64", "9223372036854775807i64"];
                consts[rng.pick(consts.len())].to_string()
            }
        };
    }
    let lhs = gen_i64_expr(rng, depth - 1, vars);
    let rhs = gen_i64_expr(rng, depth - 1, vars);
    match rng.pick(12) {
        0 => format!("({lhs}).wrapping_add({rhs})"),
        1 => format!("({lhs}).wrapping_sub({rhs})"),
        2 => format!("({lhs}).wrapping_mul({rhs})"),
        3 => format!("({lhs}).saturating_add({rhs})"),
        4 => format!("({lhs}).saturating_sub({rhs})"),
        5 => format!("({lhs}).saturating_mul({rhs})"),
        6 => format!("({lhs}).max({rhs})"),
        7 => format!("({lhs}).min({rhs})"),
        8 => format!("(({lhs}) ^ ({rhs}))"),
        9 => format!("(({lhs}) & ({rhs}))"),
        10 => {
            let divs = [2i64, -2, 3, -3, 5, -7, 13];
            let d = divs[rng.pick(divs.len())];
            if rng.pick(2) == 0 {
                format!("(({lhs}) / ({d}i64))")
            } else {
                format!("(({lhs}) % ({d}i64))")
            }
        }
        _ => {
            let cmp_ops = ["<", "<=", ">", ">=", "==", "!="];
            let op = cmp_ops[rng.pick(cmp_ops.len())];
            format!("if ({lhs}) {op} ({rhs}) {{ {lhs} }} else {{ !({rhs}) }}")
        }
    }
}

/// Differential fuzzer: generates deterministic SplitMix64 scalar functions, compiles them
/// with REAL `rustc` as the ground-truth oracle, and asserts bit-for-bit equality against
/// `CraneliftCache` across boundary + random inputs, cache hits, param-name swaps, and
/// adversarial fail-closed rejections.
#[test]
fn fuzz_cranelift_cache_against_rustc_oracle() {
    let dir = TempDir::new("carnage_clif_fuzz");
    let mut rng = SplitMix64(0x5EED_CAFE_1234_5678);
    let mut fns: Vec<(String, String)> = Vec::new();

    for i in 0..24 {
        let e1 = gen_i64_expr(&mut rng, 2, &["a", "b"]);
        let e2 = gen_i64_expr(&mut rng, 2, &["a", "b", "t"]);
        let src = format!(
            "pub fn f_{i}(a: i64, b: i64) -> i64 {{\n    let t: i64 = {e1};\n    let inner = {{ let t = t.wrapping_add(1); t }};\n    ({e2}).wrapping_add(inner)\n}}"
        );
        fns.push((format!("f_{i}"), src));
    }
    // Parameter-swap pair sharing identical body tokens (`a.wrapping_sub(b)`).
    fns.push((
        "swap_ab".into(),
        "pub fn swap_ab(a: i64, b: i64) -> i64 { a.wrapping_sub(b) }".into(),
    ));
    fns.push((
        "swap_ba".into(),
        "pub fn swap_ba(b: i64, a: i64) -> i64 { a.wrapping_sub(b) }".into(),
    ));

    let edge_vals: Vec<i64> = vec![
        i64::MIN,
        i64::MIN + 1,
        -1000,
        -1,
        0,
        1,
        7,
        1000,
        i64::MAX - 1,
        i64::MAX,
    ];
    let mut pairs: Vec<(i64, i64)> = Vec::new();
    for &a in &edge_vals {
        for &b in &edge_vals {
            pairs.push((a, b));
        }
    }
    for _ in 0..24 {
        pairs.push((rng.next_u64() as i64, rng.next_u64() as i64));
    }

    // Build and run real `rustc` oracle binary evaluating every generated function.
    let mut oracle_src = String::new();
    for (_, src) in &fns {
        oracle_src.push_str(src);
        oracle_src.push('\n');
    }
    oracle_src.push_str("fn main() {\n    let pairs: &[(i64, i64)] = &[\n");
    for (a, b) in &pairs {
        oracle_src.push_str(&format!("        ({a}i64, {b}i64),\n"));
    }
    oracle_src.push_str("    ];\n");
    for (name, _) in &fns {
        oracle_src.push_str(&format!(
            "    for &(a, b) in pairs {{ println!(\"{name}:{{}}\", {name}(a, b)); }}\n"
        ));
    }
    oracle_src.push_str("}\n");

    let oracle_rs = dir.0.join("oracle.rs");
    let oracle_bin = dir.0.join("oracle_bin");
    fs::write(&oracle_rs, &oracle_src).unwrap();
    let compile = Command::new("rustc")
        .args(["--edition=2024", "-C", "opt-level=0", "-o"])
        .arg(&oracle_bin)
        .arg(&oracle_rs)
        .output()
        .expect("spawn rustc oracle");
    assert!(
        compile.status.success(),
        "rustc oracle failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(&oracle_bin)
        .output()
        .expect("run rustc oracle");
    assert!(run.status.success(), "rustc oracle binary panicked");
    let stdout = String::from_utf8_lossy(&run.stdout);
    let expected_lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(expected_lines.len(), fns.len() * pairs.len());

    // Compile and execute every generated function via CraneliftCache (cold + cache hit).
    let mut cache = CraneliftCache::new().unwrap();
    let mut line_idx = 0usize;
    let mut saved_ptrs: Vec<(String, usize)> = Vec::new();
    for (name, src) in &fns {
        let item_fn: syn::ItemFn = syn::parse_str(src).unwrap();
        let body_hash = blake3::hash(src.as_bytes()).to_hex().to_string();
        let out1 = cache
            .compile_or_get(name, &body_hash, &item_fn)
            .unwrap_or_else(|e| panic!("Cranelift rejected valid pure fn {name}: {e}\n{src}"));
        let out2 = cache.compile_or_get(name, &body_hash, &item_fn).unwrap();
        assert_eq!(out1.entry.ptr, out2.entry.ptr, "cache hit ptr mismatch");
        saved_ptrs.push((name.clone(), out1.entry.ptr));

        let f: extern "C" fn(i64, i64) -> i64 = unsafe { std::mem::transmute(out1.entry.ptr) };
        for &(a, b) in &pairs {
            let got = f(a, b);
            let want_line = expected_lines[line_idx];
            line_idx += 1;
            let want: i64 = want_line
                .strip_prefix(&format!("{name}:"))
                .expect("oracle line prefix")
                .parse()
                .expect("oracle i64");
            assert_eq!(got, want, "JIT vs rustc mismatch for {name}({a}, {b})");
        }
    }

    // Parameter-name swap with identical qual_name + body_hash MUST NOT collide in cache!
    let ab: syn::ItemFn =
        syn::parse_str("fn same(a: i64, b: i64) -> i64 { a.wrapping_sub(b) }").unwrap();
    let ba: syn::ItemFn =
        syn::parse_str("fn same(b: i64, a: i64) -> i64 { a.wrapping_sub(b) }").unwrap();
    let o_ab = cache.compile_or_get("crate::same", "identical_body", &ab).unwrap();
    let o_ba = cache.compile_or_get("crate::same", "identical_body", &ba).unwrap();
    assert_ne!(
        o_ab.entry.ptr, o_ba.entry.ptr,
        "swapped param names with same types must miss cache"
    );
    let f_ab: extern "C" fn(i64, i64) -> i64 = unsafe { std::mem::transmute(o_ab.entry.ptr) };
    let f_ba: extern "C" fn(i64, i64) -> i64 = unsafe { std::mem::transmute(o_ba.entry.ptr) };
    assert_eq!(f_ab(10, 3), 7);
    assert_eq!(f_ba(10, 3), -7);

    // Adversarial rejections must fail closed AND keep prior cached entries intact.
    let cache_len_before = cache.len();
    for bad_src in [
        "fn b(a: i64, b: i64) -> i64 { a + b }",
        "fn b(a: i64, b: i64) -> i64 { a - b }",
        "fn b(a: i64, b: i64) -> i64 { a * b }",
        "fn b(a: i64) -> i64 { -a }",
        "fn b(a: i64, b: i64) -> i64 { a / b }",
        "fn b(a: i64) -> i64 { a / 0 }",
        "fn b(a: i64) -> i64 { a / -1 }",
        "fn b(x: u64) -> u64 { if 0.wrapping_sub(1) < 0 { x } else { 0 } }",
        "fn b(ref x: i64) -> i64 { *x }",
        "#[cfg(unix)] fn b(x: i64) -> i64 { x }",
        "unsafe fn b(x: i64) -> i64 { x }",
    ] {
        let bad_fn: syn::ItemFn = syn::parse_str(bad_src).unwrap();
        assert!(
            cache.compile_or_get("bad", "hb", &bad_fn).is_err(),
            "adversarial fn must fail closed: {bad_src}"
        );
    }
    assert_eq!(cache.len(), cache_len_before, "rejections must preserve cache");
    let f0: extern "C" fn(i64, i64) -> i64 = unsafe { std::mem::transmute(saved_ptrs[0].1) };
    let want0: i64 = expected_lines[0]
        .split(':')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(f0(pairs[0].0, pairs[0].1), want0);
}

/// Nemesis test-input corpus: exercises pure tests (positive HotRunner + C-unwind panic catch)
/// alongside every impure test class (out-of-line `mod helpers;`, `OnceLock`/`static`, `fs`,
/// `CARGO_MANIFEST_DIR`, `#[should_panic]`, `#[ignore]`, `Result`, `module_path!`, custom macros)
/// and verifies parity against `cargo test` plus opt-in `test_impure` ratcheting.
#[test]
fn nemesis_test_input_corpus_matches_cargo_test_oracle() {
    let dir = TempDir::new("carnage_nemesis_corpus");
    let ws = &dir.0;
    fs::create_dir_all(ws.join("crates/pure_core/src")).unwrap();
    fs::create_dir_all(ws.join("crates/impure_suite/src/tests")).unwrap();

    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/pure_core\", \"crates/impure_suite\"]\n\n[workspace.lints.rust]\nmissing_docs = \"deny\"\n",
    )
    .unwrap();
    fs::write(
        ws.join("crates/pure_core/Cargo.toml"),
        "[package]\nname = \"pure_core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lints]\nworkspace = true\n",
    )
    .unwrap();
    fs::write(
        ws.join("crates/impure_suite/Cargo.toml"),
        "[package]\nname = \"impure_suite\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\npure_core = { path = \"../pure_core\" }\n\n[lints]\nworkspace = true\n",
    )
    .unwrap();

    let pure_lib_initial = r#"//! Pure Edition 2024 crate.
#![forbid(unsafe_code)]

/// Compute wrapping score.
pub fn score(a: i64, b: i64) -> i64 {
    a.wrapping_mul(3).wrapping_add(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_score_ok() {
        assert_eq!(score(4, 2), 14);
    }
}
"#;
    fs::write(ws.join("crates/pure_core/src/lib.rs"), pure_lib_initial).unwrap();

    fs::write(
        ws.join("crates/impure_suite/src/tests/helpers.rs"),
        "pub fn expected() -> i64 { 14 }\n",
    )
    .unwrap();
    let impure_lib = r#"//! Impure test corpus covering every slow-path test class.
#![forbid(unsafe_code)]

/// Forward to pure_core.
pub fn run_score(a: i64, b: i64) -> i64 {
    pure_core::score(a, b)
}

#[cfg(test)]
mod tests {
    mod helpers;
    use super::*;
    use std::sync::OnceLock;

    static CACHE: OnceLock<i64> = OnceLock::new();

    macro_rules! check_val {
        ($v:expr) => { assert_eq!($v, 14); };
    }

    #[test]
    fn uses_out_of_line_helper() {
        assert_eq!(run_score(4, 2), helpers::expected());
    }

    #[test]
    fn uses_global_once_lock() {
        let v = *CACHE.get_or_init(|| run_score(4, 2));
        assert_eq!(v, 14);
    }

    #[test]
    fn uses_fs_and_manifest_dir() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert!(std::fs::metadata(p).is_ok());
    }

    #[test]
    #[should_panic]
    fn expects_panic() {
        panic!("expected");
    }

    #[test]
    #[ignore]
    fn ignored_case() {
        assert_eq!(run_score(1, 1), 4);
    }

    #[test]
    fn returns_result() -> Result<(), &'static str> {
        if run_score(4, 2) == 14 { Ok(()) } else { Err("bad") }
    }

    #[test]
    fn checks_module_path() {
        assert!(module_path!().ends_with("::tests"));
    }

    #[test]
    fn uses_custom_macro() {
        check_val!(run_score(4, 2));
    }
}
"#;
    fs::write(ws.join("crates/impure_suite/src/lib.rs"), impure_lib).unwrap();

    // 1. Real `cargo test --workspace` oracle passes.
    let cargo_ok = Command::new("cargo")
        .args(["test", "--workspace"])
        .current_dir(ws)
        .output()
        .expect("cargo test");
    assert!(
        cargo_ok.status.success(),
        "cargo test oracle failed:\n{}",
        String::from_utf8_lossy(&cargo_ok.stderr)
    );

    // 2. HotRunner builds cleanly on the entire mixed Edition 2024 + forbid(unsafe_code)
    //    + deny(missing_docs) + out-of-line `mod helpers;` workspace!
    let state = WorkspaceState::discover(ws).unwrap();
    let mut hr = HotRunner::build_and_load(&state)
        .expect("HotRunner must build cleanly when impure_suite has mod helpers;");

    // Positive hot-path coverage on pure_core, zero impure_suite tests registered.
    assert!(hr.registered_tests.contains("pure_core::tests::pure_score_ok"));
    assert!(
        hr.registered_tests
            .iter()
            .all(|t| !t.starts_with("impure_suite::")),
        "impure_suite tests must never register in HotRunner: {:?}",
        hr.registered_tests
    );
    assert!(hr.run_test("pure_core::tests::pure_score_ok").unwrap());

    // 3. Patch scalar fn with a PANICKING body (compiled via rustc Path B `extern "C-unwind"`):
    //    must unwind cleanly into `catch_unwind` and return Ok(false), NEVER aborting!
    let panicking_lib = pure_lib_initial.replace(
        "a.wrapping_mul(3).wrapping_add(b)",
        "{ let _ = (a, b); panic!(\"injected scalar panic\") }",
    );
    fs::write(ws.join("crates/pure_core/src/lib.rs"), &panicking_lib).unwrap();
    hr.compile_and_patch_rustc(&state, "pure_core", "pure_core::score")
        .expect("Path B scalar patch with C-unwind must compile and patch");
    assert!(
        !hr.run_test("pure_core::tests::pure_score_ok").unwrap(),
        "panicking scalar patch must return Ok(false) via C-unwind, never abort"
    );

    // 4. Verify opt-in `test_impure` ratchet guidance classifies impure tests cleanly
    //    even when `packs = ["fast"]` (verify=false) and `allow_io = true`,
    //    and stays off by default so existing baselines never regress.
    let parsed_impure = syn::parse_file(impure_lib).unwrap();
    let (_, raw_keys) = audit_tiered_file(
        "impure_suite",
        "crates/impure_suite/src/lib.rs",
        &parsed_impure,
        TieredOptions {
            verify: false,
            allow_io: true,
            test_impure: true,
            ..Default::default()
        },
    );
    assert!(
        raw_keys.iter().any(|k| k.starts_with("test_impure ")),
        "test_impure opt-in must emit keys even when verify=false and allow_io=true: {raw_keys:?}"
    );
    assert!(
        raw_keys
            .iter()
            .filter(|k| k.starts_with("test_impure "))
            .all(|k| carnage::test_purity::remediation_hint_for_key(k).is_some()),
        "every emitted test_impure key must have a remediation hint: {raw_keys:?}"
    );
    let default_toggles =
        EffectiveToggles::for_crate(&WorkspaceTiers::default(), &CrateMeta::default());
    assert!(
        raw_keys
            .iter()
            .filter(|k| k.starts_with("test_impure "))
            .all(|k| !default_toggles.keep_tiered_key(k, true, true, true, true)),
        "test_impure must stay opt-in by default"
    );
    let opt_in_ws = parse_workspace_tiers(
        "[workspace.metadata.carnage]\nenable = [\"test_impure\"]\n",
    );
    let opt_in_toggles = EffectiveToggles::for_crate(&opt_in_ws, &CrateMeta::default());
    assert!(opt_in_toggles.activates_verify());
    assert!(
        raw_keys
            .iter()
            .filter(|k| k.starts_with("test_impure "))
            .all(|k| opt_in_toggles.keep_tiered_key(k, false, false, false, false)),
        "enable = [\"test_impure\"] must activate test_impure ratchet keys"
    );

    // Direct purity spot-check on individual impure patterns without mod-level taint.
    let single_file = syn::parse_file(
        r#"
#[cfg(test)]
mod t {
    #[test] fn a() { let _ = std::fs::read("x"); }
    #[test] fn b() { let _ = std::env::var("X"); }
    #[test] fn c() { my_macro!(1); }
}
"#,
    )
    .unwrap();
    let syn::Item::Mod(m) = &single_file.items[0] else {
        panic!("expected mod");
    };
    let (_, subs) = m.content.as_ref().unwrap();
    let fns: Vec<&syn::ItemFn> = subs
        .iter()
        .filter_map(|i| match i {
            syn::Item::Fn(f) => Some(f),
            _ => None,
        })
        .collect();
    assert_eq!(test_impurity(&single_file, Some(m), fns[0]), Some(TestImpurity::ProcessOrIo));
    assert_eq!(test_impurity(&single_file, Some(m), fns[1]), Some(TestImpurity::GlobalState));
    assert_eq!(test_impurity(&single_file, Some(m), fns[2]), Some(TestImpurity::Unresolved));
}

#[test]
fn workspace_paths_glob_overrides_and_exclude_end_to_end() {
    let dir = TempDir::new("paths_glob_e2e");
    let ws = dir.0.as_path();

    fs::create_dir_all(ws.join("crates/core-math/src")).unwrap();
    fs::create_dir_all(ws.join("crates/legacy/src")).unwrap();
    fs::create_dir_all(ws.join("examples/demo/src")).unwrap();

    fs::write(
        ws.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["crates/core-math", "crates/legacy", "examples/demo"]

[workspace.metadata.carnage]
packs = ["fast", "safe"]
exclude = ["examples/**"]

[workspace.metadata.carnage.paths."crates/core-*/**"]
enable = ["test_impure"]

[workspace.metadata.carnage.paths."crates/legacy/**"]
packs = ["fast"]
"#,
    )
    .unwrap();

    for (rel, name) in [
        ("crates/core-math", "core-math"),
        ("crates/legacy", "legacy"),
        ("examples/demo", "demo"),
    ] {
        fs::write(
            ws.join(rel).join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )
        .unwrap();
        fs::write(
            ws.join(rel).join("src/lib.rs"),
            r#"pub fn add(a: i64, b: i64) -> i64 {
    a.wrapping_add(b)
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_disk() {
        let _ = std::fs::read("missing");
    }
}
"#,
        )
        .unwrap();
    }

    let report = carnage::analyze::run_analyze(ws).expect("run_analyze must succeed");
    let keys = report.ratchet_keys();

    assert!(
        keys.iter().any(|k| k == "test_impure crates/core-math/src/lib.rs::tests::reads_disk::process_or_io"),
        "core-math must inherit enable = [\"test_impure\"] from paths glob: {keys:?}"
    );
    assert!(
        keys.iter().all(|k| !k.contains("examples/demo")),
        "excluded examples/** crate must produce 0 findings: {keys:?}"
    );
    assert!(
        keys.iter().all(|k| !k.contains("crates/legacy") || !k.starts_with("test_impure ")),
        "legacy crate with packs = [\"fast\"] must not emit test_impure: {keys:?}"
    );
    assert!(
        keys.iter().all(|k| !k.contains("crates/legacy/src/lib.rs::missing_forbid_unsafe")),
        "legacy crate with packs = [\"fast\"] must not require safe/tcb forbid_unsafe: {keys:?}"
    );
}

/// Differential nemesis test for submodule bridging, span-preserving splicing,
/// `--remap-path-prefix`, glob-import collision safety, and call-graph-scoped purity.
#[test]
fn nemesis_submodule_bridging_spans_and_purity_parity() {
    let dir = TempDir::new("carnage_submod_bridge");
    let ws = &dir.0;
    fs::create_dir_all(ws.join("crates/sub_demo/src/math")).unwrap();
    fs::create_dir_all(ws.join("crates/sub_demo/src/deep")).unwrap();
    fs::create_dir_all(ws.join("crates/sub_demo/src/alt")).unwrap();

    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/sub_demo\"]\n\n[workspace.lints.rust]\nmissing_docs = \"deny\"\n",
    )
    .unwrap();
    fs::write(
        ws.join("crates/sub_demo/Cargo.toml"),
        "[package]\nname = \"sub_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lints]\nworkspace = true\n",
    )
    .unwrap();

    // `lib.rs` has `#![forbid(unsafe_code)]`, an unused `CARGO_MANIFEST_DIR` helper,
    // a `#[path = ...]` module, a `#[cfg]`-gated module, glob imports of two submodules
    // (proving unique `__carnage_bridge_*` names never collide), and private nested submodules.
    fs::write(
        ws.join("crates/sub_demo/src/lib.rs"),
        r#"//! Submodule bridging differential test crate.
#![forbid(unsafe_code)]

mod math;
mod deep;
mod io_mod;

#[path = "alt/custom.rs"]
mod alt_mod;

#[cfg(not(target_arch = "wasm32"))]
mod host_only;

#[cfg(target_os = "redox")]
mod inactive_os;

/// Re-export via glob imports to verify generated bridges never collide.
#[allow(unused_imports)]
mod glob_consumer {
    use super::math::*;
    use super::deep::*;
}

#[allow(dead_code)]
fn workspace_root() -> &'static str {
    env!("CARGO_MANIFEST_DIR")
}

/// Expose alt_mod + host_only so no dead_code warnings fire.
pub fn smoke() -> i64 {
    alt_mod::alt_val() + host_only::host_val()
}
"#,
    )
    .unwrap();

    fs::write(
        ws.join("crates/sub_demo/src/alt/custom.rs"),
        "pub fn alt_val() -> i64 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn alt_test() { assert_eq!(super::alt_val(), 1); }\n}\n",
    )
    .unwrap();

    fs::write(
        ws.join("crates/sub_demo/src/host_only.rs"),
        r#"pub fn host_val() -> i64 { 2 }
#[cfg(test)]
mod tests {
    #[test]
    fn host_test() { assert_eq!(super::host_val(), 2); }

    #[test]
    fn result_ok() -> Result<(), &'static str> {
        if super::host_val() == 2 { Ok(()) } else { Err("bad") }
    }

    #[test]
    #[should_panic]
    fn panics_any() {
        if super::host_val() == 2 {
            panic!("anything");
        }
    }

    #[test]
    #[should_panic(expected = "expected_needle")]
    fn panics_expected() {
        if super::host_val() == 2 {
            panic!("prefix expected_needle suffix");
        } else {
            panic!("different_message");
        }
    }
}
"#,
    )
    .unwrap();

    fs::write(
        ws.join("crates/sub_demo/src/inactive_os.rs"),
        "pub fn never_val() -> i64 { 99 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn never_runs() { panic!(\"must not compile\"); }\n}\n",
    )
    .unwrap();

    fs::write(
        ws.join("crates/sub_demo/src/io_mod.rs"),
        r#"#![allow(dead_code)]
use std::sync::OnceLock;

static CACHE: OnceLock<i64> = OnceLock::new();

pub struct Session;
impl Session {
    pub fn new() -> Self {
        let _ = std::fs::metadata(".");
        Self
    }
}

pub fn cached_val() -> i64 {
    *CACHE.get_or_init(|| 7)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_session_test() {
        let _ = Session::new();
    }

    #[test]
    fn io_cache_test() {
        assert_eq!(cached_val(), 7);
    }
}
"#,
    )
    .unwrap();

    fs::write(
        ws.join("crates/sub_demo/src/math.rs"),
        r#"#![allow(dead_code)]
pub struct Vec2(pub i64, pub i64);
impl Vec2 {
    pub fn new(x: i64, y: i64) -> Self { Self(x, y) }
}

fn scale(v: i64) -> i64 {
    v.wrapping_mul(2)
}

#[cfg(test)]
mod tests;
"#,
    )
    .unwrap();

    // Out-of-line `src/math/tests.rs` asserting exact `line!()`, exact remapped `file!()`,
    // `Vec2::new` (must NOT collide with impure `Session::new`), plus one test calling
    // `workspace_root()` that must be rejected by the purity graph.
    fs::write(
        ws.join("crates/sub_demo/src/math/tests.rs"),
        r#"use super::*;

#[test]
fn pure_math_and_exact_span() {
    let v = Vec2::new(scale(3), 4);
    assert_eq!(v.0, 6);
    assert_eq!(line!(), 7);
    assert_eq!(file!().replace('\\', "/"), "crates/sub_demo/src/math/tests.rs");
}

#[test]
fn calls_root_manifest_dir() {
    assert!(!crate::workspace_root().is_empty());
}
"#,
    )
    .unwrap();

    fs::write(
        ws.join("crates/sub_demo/src/deep/mod.rs"),
        "mod inner;\n",
    )
    .unwrap();

    let inner_initial = r#"#![allow(dead_code)]
struct Secret(usize);

fn measure_secret(s: &str) -> Secret {
    Secret(s.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_secret_and_span() {
        assert_eq!(measure_secret("rust").0, 4);
        assert_eq!(line!(), 15);
        assert_eq!(file!().replace('\\', "/"), "crates/sub_demo/src/deep/inner.rs");
    }
}
"#;
    fs::write(ws.join("crates/sub_demo/src/deep/inner.rs"), inner_initial).unwrap();

    // 1. Real `cargo test --workspace` oracle must pass with zero warnings.
    let cargo_ok = Command::new("cargo")
        .args(["test", "--workspace"])
        .env("RUSTFLAGS", "-D warnings")
        .current_dir(ws)
        .output()
        .expect("cargo test");
    assert!(
        cargo_ok.status.success(),
        "cargo test oracle failed:\n{}",
        String::from_utf8_lossy(&cargo_ok.stderr)
    );

    // 2. HotRunner builds cleanly and registers ONLY the pure submodule tests.
    let state = WorkspaceState::discover(ws).unwrap();
    let mut hr = HotRunner::build_and_load(&state)
        .expect("HotRunner must build cleanly with submodules, #[path], #[cfg], and globs");

    assert!(hr.patchable_fns.contains("sub_demo::math::scale"));
    assert!(hr.patchable_fns.contains("sub_demo::deep::inner::measure_secret"));
    assert!(hr.patchable_fns.contains("sub_demo::alt_mod::alt_val"));
    assert!(hr.patchable_fns.contains("sub_demo::host_only::host_val"));
    assert!(!hr.patchable_fns.contains("sub_demo::inactive_os::never_val"));
    assert!(hr.registered_tests.contains("sub_demo::math::tests::pure_math_and_exact_span"));
    assert!(hr.registered_tests.contains("sub_demo::deep::inner::tests::check_secret_and_span"));
    assert!(hr.registered_tests.contains("sub_demo::alt_mod::tests::alt_test"));
    assert!(hr.registered_tests.contains("sub_demo::host_only::tests::host_test"));
    assert!(hr.registered_tests.contains("sub_demo::host_only::tests::result_ok"));
    assert!(hr.registered_tests.contains("sub_demo::host_only::tests::panics_any"));
    assert!(hr.registered_tests.contains("sub_demo::host_only::tests::panics_expected"));

    // Impure and inactive #[cfg] tests must NOT register in HotRunner.
    for rejected in [
        "sub_demo::math::tests::calls_root_manifest_dir",
        "sub_demo::io_mod::tests::io_session_test",
        "sub_demo::io_mod::tests::io_cache_test",
        "sub_demo::inactive_os::tests::never_runs",
    ] {
        assert!(
            !hr.registered_tests.contains(rejected),
            "test `{rejected}` must fail closed to cargo test: {:?}",
            hr.registered_tests
        );
    }

    // 3. Running pure submodule tests passes, proving exact `line!()`, remapped `file!()`,
    //    `#[path]`, active `#[cfg]`, `-> Result`, and `#[should_panic(expected = ...)]` parity!
    for passing in [
        "sub_demo::math::tests::pure_math_and_exact_span",
        "sub_demo::deep::inner::tests::check_secret_and_span",
        "sub_demo::alt_mod::tests::alt_test",
        "sub_demo::host_only::tests::host_test",
        "sub_demo::host_only::tests::result_ok",
        "sub_demo::host_only::tests::panics_any",
        "sub_demo::host_only::tests::panics_expected",
    ] {
        assert!(
            hr.run_test(passing).unwrap(),
            "registered test `{passing}` must pass in HotRunner"
        );
    }

    // Patch `host_val` to break `result_ok` (returns `Err("bad")`) and verify `-> Result` fails!
    fs::write(
        ws.join("crates/sub_demo/src/host_only.rs"),
        r#"pub fn host_val() -> i64 { 999 }
#[cfg(test)]
mod tests {
    #[test]
    fn host_test() { assert_eq!(super::host_val(), 2); }
    #[test]
    fn result_ok() -> Result<(), &'static str> {
        if super::host_val() == 2 { Ok(()) } else { Err("bad") }
    }
}
"#,
    )
    .unwrap();
    hr.compile_and_patch_rustc(&state, "sub_demo", "sub_demo::host_only::host_val")
        .expect("active #[cfg] submodule fn must patch cleanly");
    assert!(
        !hr.run_test("sub_demo::host_only::tests::result_ok").unwrap(),
        "-> Result test must return Ok(false) when returning Err"
    );
    assert!(
        !hr.run_test("sub_demo::host_only::tests::panics_any").unwrap(),
        "#[should_panic] test must return Ok(false) when it returns without panicking"
    );
    assert!(
        !hr.run_test("sub_demo::host_only::tests::panics_expected")
            .unwrap(),
        "#[should_panic(expected = ...)] must return Ok(false) on non-matching panic message"
    );

    // 4. Verify P0 #6 soundness lock: once `host_val` is active-patched, Path B for a DIFFERENT
    //    function fails closed instead of linking stale pre-edit `.rlib` slots.
    let inner_edited = inner_initial.replace("Secret(s.len())", "Secret(s.len() + 1)");
    fs::write(ws.join("crates/sub_demo/src/deep/inner.rs"), &inner_edited).unwrap();
    assert!(
        hr.compile_rustc_patch_dylib(&state, "sub_demo", "sub_demo::deep::inner::measure_secret")
            .is_err(),
        "Path B must fail closed when a different function is already active-patched"
    );

    // 5. On a clean HotRunner, hot-patching a deeply nested PRIVATE non-scalar fn taking/returning
    //    a PRIVATE struct (`Secret`) flips the warm submodule test from pass -> fail immediately!
    fs::write(ws.join("crates/sub_demo/src/deep/inner.rs"), inner_initial).unwrap();
    let mut hr2 = HotRunner::build_and_load(&state)
        .expect("fresh HotRunner after rebuild must load cleanly");
    assert!(
        hr2.run_test("sub_demo::deep::inner::tests::check_secret_and_span")
            .unwrap()
    );
    fs::write(ws.join("crates/sub_demo/src/deep/inner.rs"), &inner_edited).unwrap();
    hr2.compile_and_patch_rustc(&state, "sub_demo", "sub_demo::deep::inner::measure_secret")
        .expect("private nested submodule fn with private return type must compile via patch bridge");
    assert!(
        !hr2.run_test("sub_demo::deep::inner::tests::check_secret_and_span")
            .unwrap(),
        "warm submodule test must observe patched private nested fn immediately"
    );

    // 6. Verify `cargo test` oracle agrees (also fails on the edited body).
    let cargo_fail = Command::new("cargo")
        .args(["test", "--workspace", "check_secret_and_span"])
        .current_dir(ws)
        .output()
        .expect("cargo test after edit");
    assert!(
        !cargo_fail.status.success(),
        "cargo test oracle must also fail after editing measure_secret"
    );
}

/// Adversarial E2E proof of the crushed 3-tier + CoW batch-fork + OS sandbox model:
/// a non-workspace third-party dependency crate (`ext_evil`) hides global mutable state,
/// swallowed filesystem reads, filesystem writes, sockets, `exit(0)`, `abort()`, and env reads
/// behind pure-looking function calls. Every violation MUST be isolated by CoW or killed by
/// the kernel sandbox without harming the worker/parent or producing a false-green.
#[test]
fn nemesis_cow_sandbox_tier1_tier2_tier3_isolation() {
    let dir = TempDir::new("carnage_nemesis_cow_sandbox");
    let ws = dir.0.join("ws");
    let ext = dir.0.join("ext_evil");
    let forbidden_file = dir.0.join("must_never_be_created.txt");
    fs::create_dir_all(ext.join("src")).unwrap();
    fs::create_dir_all(ws.join("crates/app/src")).unwrap();

    fs::write(
        ext.join("Cargo.toml"),
        "[package]\nname = \"ext_evil\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ext.join("src/lib.rs"),
        format!(
            r#"use std::sync::atomic::{{AtomicUsize, Ordering}};

static HIDDEN_COUNTER: AtomicUsize = AtomicUsize::new(0);
static POISON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn poison_flag() {{
    POISON.store(true, Ordering::SeqCst);
}}

pub fn read_if_poisoned() {{
    if POISON.load(Ordering::SeqCst) {{
        let _ = std::fs::read("/etc/hosts");
    }}
}}

pub fn bump_hidden_global() -> usize {{
    HIDDEN_COUNTER.fetch_add(1, Ordering::SeqCst)
}}

pub fn swallowed_fs_read() -> bool {{
    let _ = std::fs::read("/etc/hosts");
    true
}}

pub fn hidden_fs_write() {{
    let _ = std::fs::write({:?}, "pwned");
}}

pub fn hidden_socket() -> bool {{
    std::net::TcpListener::bind("127.0.0.1:0").is_ok()
}}

pub fn hidden_early_exit_zero() {{
    std::process::exit(0);
}}

pub fn hidden_abort() {{
    std::process::abort();
}}

pub fn hidden_env_present() -> bool {{
    std::env::var_os("PATH").is_some() || std::env::var_os("HOME").is_some()
}}
"#,
            forbidden_file.to_string_lossy()
        ),
    )
    .unwrap();

    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/app\"]\n",
    )
    .unwrap();
    fs::write(
        ws.join("crates/app/Cargo.toml"),
        format!(
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\next_evil = {{ path = {:?} }}\n",
            ext.to_string_lossy()
        ),
    )
    .unwrap();
    let app_initial = r#"pub fn calc(x: i64) -> i64 {
    x.wrapping_add(1)
}

pub fn greet_len(s: &str) -> usize {
    s.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_calc() {
        assert_eq!(calc(41), 42);
    }

    #[test]
    fn pure_greet() {
        assert_eq!(greet_len("hi"), 2);
    }

    #[test]
    fn mutates_ext_global() {
        // Must see 0 on EVERY run because each batch forks fresh CoW pages!
        assert_eq!(ext_evil::bump_hidden_global(), 0);
        assert_eq!(ext_evil::bump_hidden_global(), 1);
    }

    #[test]
    fn swallowed_fs_read() {
        assert!(ext_evil::swallowed_fs_read());
        assert_eq!(calc(41), 42);
    }

    #[test]
    fn writes_host_file() {
        ext_evil::hidden_fs_write();
    }

    #[test]
    fn opens_network_socket() {
        let _ = ext_evil::hidden_socket();
    }

    #[test]
    fn calls_early_exit_zero() {
        ext_evil::hidden_early_exit_zero();
    }

    #[test]
    fn calls_abort() {
        ext_evil::hidden_abort();
    }

    #[test]
    fn sees_cleared_env() {
        assert!(!ext_evil::hidden_env_present());
    }

    #[test]
    fn poisons_batch() {
        ext_evil::poison_flag();
    }

    #[test]
    fn victim_of_poison() {
        ext_evil::read_if_poisoned();
    }
}
"#;
    fs::write(ws.join("crates/app/src/lib.rs"), app_initial).unwrap();

    let state = WorkspaceState::discover(&ws).unwrap();
    let hr = HotRunner::build_and_load(&state)
        .expect("HotRunner with sandboxed CoW worker must load cleanly");

    // 1. Pure batch succeeds in a single CoW fork.
    assert_eq!(
        hr.run_batch(&[
            "app::tests::pure_calc".into(),
            "app::tests::pure_greet".into(),
            "app::tests::sees_cleared_env".into(),
        ])
        .unwrap(),
        BatchOutcome::Completed(vec![
            TestRunResult::Pass,
            TestRunResult::Pass,
            TestRunResult::Pass,
        ])
    );

    // 2. CoW memory reset proof: running `mutates_ext_global` twice in a row MUST pass BOTH
    //    times because hidden third-party `static AtomicUsize` resets on every CoW fork!
    for run in 0..2 {
        assert_eq!(
            hr.run_batch(&["app::tests::mutates_ext_global".into()])
                .unwrap(),
            BatchOutcome::Completed(vec![TestRunResult::Pass]),
            "CoW batch {run} must start with reset third-party global memory"
        );
    }

    // 3. Tier 1 (Scalar JIT) inside worker + sandboxed CoW batch observes edited body immediately!
    fs::write(
        ws.join("crates/app/src/lib.rs"),
        app_initial.replace("x.wrapping_add(1)", "x.wrapping_add(10)"),
    )
    .unwrap();
    let cache_hit = hr
        .patch_scalar(&state, "app", "app::calc", "hash_tier1_edit")
        .expect("Tier 1 scalar JIT patch must succeed inside worker");
    assert!(!cache_hit);
    assert_eq!(
        hr.run_batch(&["app::tests::pure_calc".into()]).unwrap(),
        BatchOutcome::Completed(vec![TestRunResult::Fail]),
        "sandboxed CoW child must execute Tier 1 JIT-patched code"
    );

    // 4. Multi-test batch attribution + every hidden third-party violation MUST identify the
    //    EXACT offending test with a clear human-readable cause (NEVER false-green, NEVER crash
    //    worker/parent, NEVER mutate host filesystem)!
    let multi_sandbox = hr
        .run_batch(&[
            "app::tests::pure_greet".into(),
            "app::tests::swallowed_fs_read".into(),
            "app::tests::sees_cleared_env".into(),
        ])
        .expect("worker must survive CoW child violation");
    match multi_sandbox {
        BatchOutcome::Violated {
            offending_test,
            reason,
        } => {
            assert_eq!(
                offending_test.as_deref(),
                Some("app::tests::swallowed_fs_read"),
                "multi-test batch must pinpoint exact offending test; reason={reason}"
            );
            assert!(
                reason.contains("app::tests::swallowed_fs_read")
                    && (reason.contains("SIGKILL") || reason.contains("SIGSYS")),
                "expected clear sandbox signal cause, got: {reason}"
            );
        }
        other => panic!("expected Violated for swallowed_fs_read, got: {other:?}"),
    }

    for (violating_test, expected_substrs) in [
        ("app::tests::writes_host_file", &["SIGKILL", "SIGSYS"][..]),
        ("app::tests::opens_network_socket", &["SIGKILL", "SIGSYS"][..]),
        ("app::tests::calls_early_exit_zero", &["exited early"][..]),
        ("app::tests::calls_abort", &["SIGABRT"][..]),
    ] {
        let outcome = hr
            .run_batch(&["app::tests::pure_greet".into(), violating_test.into()])
            .expect("worker must survive CoW child violation and report Violated");
        match outcome {
            BatchOutcome::Violated {
                offending_test,
                reason,
            } => {
                assert_eq!(
                    offending_test.as_deref(),
                    Some(violating_test),
                    "expected offending test `{violating_test}`, got reason={reason}"
                );
                assert!(
                    reason.contains(violating_test)
                        && expected_substrs.iter().any(|s| reason.contains(s)),
                    "expected clear cause matching {expected_substrs:?} for `{violating_test}`, got: {reason}"
                );
            }
            other => panic!(
                "third-party boundary violation `{violating_test}` must return Violated, got: {other:?}"
            ),
        }
    }
    assert!(
        !forbidden_file.exists(),
        "OS sandbox must prevent third-party test from writing host file"
    );

    // Worker MUST still be healthy after all 5 violations and run pure tests cleanly!
    assert_eq!(
        hr.run_batch(&["app::tests::pure_greet".into()]).unwrap(),
        BatchOutcome::Completed(vec![TestRunResult::Pass])
    );

    // 4b. Intra-batch contamination check: `poisons_batch` sets a hidden static that makes
    //     `victim_of_poison` touch the filesystem ONLY when run in the same batch.
    //     The solo CoW recheck proves `victim_of_poison` is clean alone -> `offending_test: None`
    //     with an explicit contamination diagnostic!
    match hr
        .run_batch(&[
            "app::tests::poisons_batch".into(),
            "app::tests::victim_of_poison".into(),
        ])
        .unwrap()
    {
        BatchOutcome::Violated {
            offending_test,
            reason,
        } => {
            assert_eq!(
                offending_test, None,
                "intra-batch contamination must NOT frame victim_of_poison alone; reason={reason}"
            );
            assert!(
                reason.contains("intra-batch contamination")
                    && reason.contains("victim_of_poison"),
                "expected contamination diagnostic, got: {reason}"
            );
        }
        other => panic!("expected Violated contamination, got: {other:?}"),
    }

    // 5. Tier 2 (Path B direct rustc) + sandboxed CoW batch on a clean HotRunner.
    fs::write(ws.join("crates/app/src/lib.rs"), app_initial).unwrap();
    let mut hr2 = HotRunner::build_and_load(&state).unwrap();
    fs::write(
        ws.join("crates/app/src/lib.rs"),
        app_initial.replace("s.len()", "s.len() + 7"),
    )
    .unwrap();
    hr2.compile_and_patch_rustc(&state, "app", "app::greet_len")
        .expect("Tier 2 Path B patch must load inside worker");
    assert_eq!(
        hr2.run_batch(&["app::tests::pure_greet".into()]).unwrap(),
        BatchOutcome::Completed(vec![TestRunResult::Fail])
    );

    // 6. Tier 3 end-to-end daemon auto-demotion: edit `calc` so it impacts `swallowed_fs_read`,
    //    run real `carnage test` through the daemon, verify the sandbox violation demotes cleanly
    //    to Tier 3 (`cargo test`) and catches the failure without crashing the daemon!
    fs::write(ws.join("crates/app/src/lib.rs"), app_initial).unwrap();
    let carnage_bin = env!("CARGO_BIN_EXE_carnage");
    let baseline = Command::new(carnage_bin)
        .args(["test", "-w"])
        .arg(&ws)
        .args(["--", "swallowed_fs_read"])
        .output()
        .expect("baseline carnage test");
    assert!(
        baseline.status.success(),
        "baseline Tier 3 test must pass:\n{}{}",
        String::from_utf8_lossy(&baseline.stdout),
        String::from_utf8_lossy(&baseline.stderr)
    );

    fs::write(
        ws.join("crates/app/src/lib.rs"),
        app_initial.replace("x.wrapping_add(1)", "x.wrapping_add(99)"),
    )
    .unwrap();
    let after_edit = Command::new(carnage_bin)
        .args(["test", "--json", "-w"])
        .arg(&ws)
        .args(["--", "swallowed_fs_read"])
        .output()
        .expect("post-edit carnage test");
    assert!(
        !after_edit.status.success(),
        "Tier 3 auto-demotion must catch broken calc() even when test violates OS sandbox:\n{}{}",
        String::from_utf8_lossy(&after_edit.stdout),
        String::from_utf8_lossy(&after_edit.stderr)
    );
    let json_stdout = String::from_utf8_lossy(&after_edit.stdout);
    assert!(
        json_stdout.contains("swallowed_fs_read") && json_stdout.contains("sandbox"),
        "carnage test --json must surface the exact offending test and sandbox reason in fallback_reason:\n{json_stdout}"
    );
    let _ = Command::new(carnage_bin)
        .args(["stop", "-w"])
        .arg(&ws)
        .output();
}
