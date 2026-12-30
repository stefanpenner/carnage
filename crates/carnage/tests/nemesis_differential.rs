//! Deterministic SplitMix64 differential fuzzer and nemesis test suite comparing
//! `CraneliftCache`, `HotRunner`, and `carnage test` against real `rustc` and `cargo test`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use carnage::cranelift_cache::CraneliftCache;
use carnage::hot_runner::HotRunner;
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
    let panic_ptr = hr
        .compile_rustc_patch(&state, "pure_core", "pure_core::score")
        .expect("Path B scalar patch with C-unwind must compile");
    hr.patch("pure_core::score", panic_ptr).unwrap();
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
