use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use carnage::header::{
    compute_tree_interface_svh_hex, run_header_wrapper, strip_concrete_bodies_turbine,
};

struct Xorshift64(u64);

impl Xorshift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

fn resolve_rustc() -> String {
    let raw = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    if Path::new(&raw).exists() {
        return raw;
    }
    if let Ok(out) = Command::new("rustup").args(["which", "rustc"]).output()
        && out.status.success()
    {
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !p.is_empty() {
            return p;
        }
    }
    raw
}

/// Runs real `rustc` with `RUSTC_BOOTSTRAP=1 -Z verbose-internals -Z unpretty=hir-tree`
/// and extracts every `DefIndex` for trailing items (`AfterDerive`, its `#[derive]` impls,
/// `MacroAfter`, `macro_after_fn`, and `after_fn`).
fn extract_trailing_def_indices(src: &str, tag: &str) -> Result<BTreeMap<String, u32>, String> {
    let dir = std::env::temp_dir().join(format!(
        "carnage_turbine_defid_{}_{}",
        std::process::id(),
        tag
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir: {e}"))?;
    let lib_rs = dir.join("lib.rs");
    fs::write(&lib_rs, src).map_err(|e| format!("write lib.rs: {e}"))?;

    let out = Command::new(resolve_rustc())
        .env("RUSTC_BOOTSTRAP", "1")
        .args([
            "--edition=2024",
            "--crate-type=lib",
            "--crate-name=turbine_fuzz",
            "-Z",
            "verbose-internals",
            "-Z",
            "unpretty=hir-tree",
        ])
        .arg(&lib_rs)
        .output()
        .map_err(|e| format!("spawn rustc: {e}"))?;
    let _ = fs::remove_dir_all(&dir);

    if !out.status.success() {
        return Err(format!(
            "rustc failed ({}):\n{}\n--- SOURCE ---\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr),
            src
        ));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut defs = BTreeMap::new();
    // Match `DefId(0:<idx> ~ turbine_fuzz[<hash>]::<path>)`
    let mut rest = stdout.as_ref();
    while let Some(pos) = rest.find("DefId(0:") {
        let after = &rest[pos + "DefId(0:".len()..];
        let Some(end) = after.find(')') else {
            break;
        };
        let entry = &after[..end];
        if let Some((idx_str, rhs)) = entry.split_once(" ~ turbine_fuzz[")
            && let Some((_, path)) = rhs.split_once("]::")
            && let Ok(idx) = idx_str.trim().parse::<u32>()
            && (path.starts_with("AfterDerive")
                || path.starts_with("MacroAfter")
                || path == "macro_after_fn"
                || path == "after_fn"
                || path.starts_with("{impl#"))
            && !path.contains("::'_")
            && !path.contains("::{closure#")
            && !path.contains("::{constant#")
        {
            defs.entry(path.to_string()).or_insert(idx);
        }
        rest = &after[end + 1..];
    }
    if !defs.contains_key("AfterDerive")
        || !defs.contains_key("MacroAfter")
        || !defs.contains_key("after_fn")
    {
        return Err(format!("missing sentinel DefIds in parsed output: {defs:?}"));
    }
    Ok(defs)
}

/// Runs real `rustc` with `RUSTC_BOOTSTRAP=1 -Z unpretty=expanded,hygiene` and extracts
/// every `crate0::{{expnN}}` expansion kind in order. Any deleted macro or active attr
/// shifts subsequent `LocalExpnId` indices and breaks downstream `SyntaxContext` decoding
/// (`rustc_metadata::rmeta::decoder::decode_expn_id`).
fn extract_local_expn_kinds(src: &str, tag: &str) -> Result<Vec<(u32, String)>, String> {
    let dir = std::env::temp_dir().join(format!(
        "carnage_turbine_expnid_{}_{}",
        std::process::id(),
        tag
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir: {e}"))?;
    let lib_rs = dir.join("lib.rs");
    fs::write(&lib_rs, src).map_err(|e| format!("write lib.rs: {e}"))?;

    let out = Command::new(resolve_rustc())
        .env("RUSTC_BOOTSTRAP", "1")
        .args([
            "--edition=2024",
            "--crate-type=lib",
            "--crate-name=turbine_fuzz",
            "-Z",
            "unpretty=expanded,hygiene",
        ])
        .arg(&lib_rs)
        .output()
        .map_err(|e| format!("spawn rustc: {e}"))?;
    let _ = fs::remove_dir_all(&dir);

    if !out.status.success() {
        return Err(format!(
            "rustc expanded,hygiene failed ({}):\n{}\n--- SOURCE ---\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr),
            src
        ));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut expns = Vec::new();
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("crate0::{{expn")
            && let Some((id_str, tail)) = rest.split_once("}}:")
            && let Ok(id) = id_str.parse::<u32>()
            && let Some((_, kind)) = tail.split_once("kind: ")
        {
            expns.push((id, kind.trim().to_string()));
        }
    }
    if expns.is_empty() {
        return Err("missing crate0::{{expn*}} entries in expanded,hygiene output".to_string());
    }
    Ok(expns)
}

const SNIPPETS: &[&str] = &[
    // 0: plain arithmetic + control flow
    "let a = x.wrapping_add(1); if a > 2 { let _ = a * 3; }",
    // 1: 1 closure
    "let _ = v.iter().map(|n| n.wrapping_add(1)).count();",
    // 2: move closure
    "let _ = move |n: u64| n ^ x;",
    // 3: nested closure (+2 closures)
    "let _ = || { let _ = || 1u64; };",
    // 4: closure returning array (+1 closure, +2 anon_consts)
    "let _ = || -> [u8; 4] { [0u8; 4] };",
    // 5: array repeat (+1 anon_const)
    "let _ = [0u8; 8];",
    // 6: array type + literal (+1 anon_const)
    "let _: [u8; 4] = [1, 2, 3, 4];",
    // 7: inferred-len array type (+1 anon_const)
    "let _: [u8; _] = [1, 2, 3];",
    // 8: const generic literal turbofish (+1 anon_const)
    "let _ = id::<4>();",
    // 9: const generic block expr turbofish (+1 anon_const)
    "let _ = id::<{ 2 + 2 }>();",
    // 10: bare-ident const generic (Phase-2 only, +0 Phase-1)
    "let _ = id::<MY_N>();",
    // 11: struct const generic type + repeat (+2 anon_consts)
    "let _: Arr<4> = Arr([0u8; 4]);",
    // 12: zero-DefId std macros (format!, vec!, matches!)
    "let _ = (format!(\"{x}\"), vec![1u8, 2, 3], vec![0u8; 4], matches!(x, 0..=10));",
    // 13: zero-DefId assert macros with comparisons & casts
    "assert!(x < 100 || x >= 100); assert_eq!(x as u64, x);",
    // 14: adversarial closure inside std macro (must fail closed)
    "assert!(v.iter().any(|n| *n > 0) || true);",
    // 15: adversarial turbofish const generic inside std macro (must fail closed)
    "assert_eq!(id::<4>(), 4);",
    // 16: adversarial array repeat inside vec! (must fail closed)
    "let _ = vec![[0u8; 4]];",
    // 17: adversarial HRTB for<'a> fn ptr (must fail closed)
    "let _: Option<for<'a> fn(&'a u64) -> &'a u64> = None;",
    // 18: adversarial Edition 2024 async closure (allocates 2 DefIds, must fail closed)
    "let _ = async || {};",
    // 19: adversarial #[cfg] inside body (must fail closed)
    "#[cfg(not(target_arch = \"wasm32\"))] let _ = x;",
    // 20: adversarial inner item (must fail closed)
    "const LOCAL_K: u64 = 7; let _ = LOCAL_K;",
    // 21: dyn Fn reference (+0 Phase-1 DefId, +0 LocalExpnId)
    "let _: Option<&dyn Fn(&u64)> = None;",
    // 22: adversarial #[doc = concat!(...)] inside body (+1 LocalExpnId, must fail closed)
    "#[doc = concat!(\"a\", \"b\")] let _ = x;",
];

fn build_fuzz_crate(
    fn1_stmts: &[usize],
    fn2_stmts: &[usize],
    trait_stmts: &[usize],
    shadow_format: bool,
) -> String {
    let join = |idxs: &[usize]| -> String {
        idxs.iter()
            .map(|&i| SNIPPETS[i % SNIPPETS.len()])
            .collect::<Vec<_>>()
            .join("\n    ")
    };
    let shadow_block = if shadow_format {
        "macro_rules! format { ($($tt:tt)*) => { String::new() }; }\n"
    } else {
        ""
    };
    format!(
        r#"#![allow(unused)]
{shadow_block}
pub const MY_N: usize = 4;
pub fn id<const N: usize>() -> usize {{ N }}
pub struct Arr<const N: usize>(pub [u8; N]);
pub struct Foo(pub u64);

macro_rules! emit_after {{
    () => {{
        pub struct MacroAfter(pub u64);
        pub fn macro_after_fn() -> u64 {{ 1 }}
    }};
}}

pub fn target_one(x: u64, v: &[u64]) -> u64 {{
    {body1}
    x
}}

impl core::fmt::Display for Foo {{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {{
        let x = self.0;
        let v: &[u64] = &[x];
        {tbody}
        write!(f, "{{}}", self.0)
    }}
}}

pub fn target_two(x: u64, v: &[u64]) -> u64 {{
    {body2}
    x + 1
}}

#[derive(Clone, Copy, Debug)]
pub struct AfterDerive(pub u64);

emit_after!();

pub fn after_fn(a: AfterDerive) -> u64 {{
    a.0
}}
"#,
        body1 = join(fn1_stmts),
        tbody = join(trait_stmts),
        body2 = join(fn2_stmts),
    )
}

fn fuzz_cases() -> usize {
    if std::env::var("CARNAGE_FUZZ_TIER").ok().as_deref() == Some("merge") {
        48
    } else {
        16
    }
}

/// Mechanical DefIndex soundness oracle: for any randomized combination of closures,
/// array repeats, const generics, std macros, shadowed macros, HRTBs, Edition 2024
/// `async || {}`, trait impls, `#[cfg]`, and inner items, `strip_concrete_bodies_turbine`
/// must produce valid Rust whose trailing `DefIndex` values (`AfterDerive`, `#[derive]`
/// impls, `MacroAfter`, `macro_after_fn`, `after_fn`) match unstripped `rustc` 1-to-1.
#[test]
fn turbine_strip_preserves_exact_rustc_def_indices() {
    let seed = std::env::var("CARNAGE_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0xCAFE_BABE_1337_0001);
    let mut rng = Xorshift64::new(seed);
    let cases = fuzz_cases();

    for case_idx in 0..cases {
        let n1 = rng.gen_range(5);
        let n2 = rng.gen_range(5);
        let nt = rng.gen_range(3);
        let fn1: Vec<usize> = (0..n1).map(|_| rng.gen_range(SNIPPETS.len())).collect();
        let fn2: Vec<usize> = (0..n2).map(|_| rng.gen_range(SNIPPETS.len())).collect();
        let tr: Vec<usize> = (0..nt).map(|_| rng.gen_range(SNIPPETS.len())).collect();
        let shadow_format = rng.gen_bool();

        let orig = build_fuzz_crate(&fn1, &fn2, &tr, shadow_format);
        let stripped = strip_concrete_bodies_turbine(&orig)
            .expect("valid fuzz crate must parse cleanly in strip_concrete_bodies_turbine");

        let orig_defs = extract_trailing_def_indices(&orig, &format!("c{case_idx}_orig"))
            .expect("original fuzz crate must compile");
        let stripped_defs =
            extract_trailing_def_indices(&stripped, &format!("c{case_idx}_stripped"))
                .expect("stripped fuzz crate must compile");

        assert_eq!(
            orig_defs,
            stripped_defs,
            "DefIndex drift on seed={seed} case={case_idx} (fn1={fn1:?} fn2={fn2:?} tr={tr:?} shadow={shadow_format})!\n--- ORIG ---\n{orig}\n--- STRIPPED ---\n{stripped}"
        );

        let orig_expns = extract_local_expn_kinds(&orig, &format!("c{case_idx}_orig"))
            .expect("original fuzz crate must expand hygiene");
        let stripped_expns = extract_local_expn_kinds(&stripped, &format!("c{case_idx}_stripped"))
            .expect("stripped fuzz crate must expand hygiene");
        assert_eq!(
            orig_expns,
            stripped_expns,
            "LocalExpnId drift on seed={seed} case={case_idx} (fn1={fn1:?} fn2={fn2:?} tr={tr:?} shadow={shadow_format})!\n--- ORIG ---\n{orig}\n--- STRIPPED ---\n{stripped}"
        );
    }
}

#[test]
fn turbine_deterministic_all_adversarial_snippets_preserve_def_and_expn_indices() {
    // Exhaustively check every single snippet individually so even with small fuzz case
    // counts, 100% of the adversarial palette is verified for BOTH DefIndex AND LocalExpnId
    // parity on every PR.
    for (idx, snippet) in SNIPPETS.iter().enumerate() {
        let orig = build_fuzz_crate(&[idx], &[idx], &[idx], false);
        let stripped = strip_concrete_bodies_turbine(&orig).unwrap();
        let orig_defs = extract_trailing_def_indices(&orig, &format!("s{idx}_orig")).unwrap();
        let stripped_defs =
            extract_trailing_def_indices(&stripped, &format!("s{idx}_stripped")).unwrap();
        assert_eq!(
            orig_defs, stripped_defs,
            "DefIndex drift on snippet {idx}: `{snippet}`\n--- STRIPPED ---\n{stripped}"
        );
        let orig_expns = extract_local_expn_kinds(&orig, &format!("s{idx}_orig")).unwrap();
        let stripped_expns =
            extract_local_expn_kinds(&stripped, &format!("s{idx}_stripped")).unwrap();
        assert_eq!(
            orig_expns, stripped_expns,
            "LocalExpnId drift on snippet {idx}: `{snippet}`\n--- STRIPPED ---\n{stripped}"
        );
    }
}

#[test]
fn turbine_oracle_is_non_vacuous_and_catches_missing_closure_and_macro_expn_shifts() {
    let orig = build_fuzz_crate(&[1], &[], &[], false);
    let stripped = strip_concrete_bodies_turbine(&orig).unwrap();
    let orig_defs = extract_trailing_def_indices(&orig, "nonvac_orig").unwrap();
    let stripped_defs = extract_trailing_def_indices(&stripped, "nonvac_stripped").unwrap();
    assert_eq!(orig_defs, stripped_defs);

    // Deliberately drop the closure stub -> must shift AfterDerive and MacroAfter by -1.
    let corrupted = stripped.replacen("let _ = | | { } ;", "", 1);
    assert_ne!(corrupted, stripped, "test must actually remove a closure stub");
    let corrupted_defs = extract_trailing_def_indices(&corrupted, "nonvac_corrupted").unwrap();
    assert_ne!(
        orig_defs, corrupted_defs,
        "oracle must detect missing closure DefId shift"
    );
    assert_eq!(
        corrupted_defs["AfterDerive"] + 1,
        orig_defs["AfterDerive"],
        "dropping 1 closure must shift AfterDerive DefIndex by -1"
    );

    // Non-vacuous LocalExpnId oracle check: stripping a single `matches!` macro must be caught.
    let macro_orig = build_fuzz_crate(&[12], &[], &[], false);
    let macro_stripped = strip_concrete_bodies_turbine(&macro_orig).unwrap();
    let orig_expns = extract_local_expn_kinds(&macro_orig, "nonvac_expn_orig").unwrap();
    let stripped_expns =
        extract_local_expn_kinds(&macro_stripped, "nonvac_expn_stripped").unwrap();
    assert_eq!(orig_expns, stripped_expns);
    let bad_macro_strip = macro_orig.replace(SNIPPETS[12], "let _ = x;");
    let bad_expns = extract_local_expn_kinds(&bad_macro_strip, "nonvac_expn_bad").unwrap();
    assert_ne!(
        orig_expns, bad_expns,
        "LocalExpnId oracle must detect deleted std macros"
    );
}

#[test]
fn turbine_rmeta_early_cutoff_and_svh_invalidation_matrix() {
    let rel_base = PathBuf::from(format!(
        "target/carnage_turbine_soundness_matrix_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&rel_base);
    let crate_a_src = rel_base.join("crates/crate_a/src");
    let crate_b_src = rel_base.join("crates/crate_b/src");
    let out_dir = rel_base.join("out");
    fs::create_dir_all(&crate_a_src).unwrap();
    fs::create_dir_all(&crate_b_src).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    fs::write(crate_b_src.join("helper.rs"), "pub fn k() -> u64 { 10 }\n").unwrap();
    fs::write(rel_base.join("crates/crate_a/data.txt"), "alpha").unwrap();
    fs::write(crate_a_src.join("frag.rs"), "pub const FRAG: u64 = 3;\n").unwrap();

    let lib_rs = crate_a_src.join("lib.rs");
    let write_lib = |body: &str, ret_ty: &str| {
        fs::write(
            &lib_rs,
            format!(
                r#"
#[path = "../../crate_b/src/helper.rs"]
pub mod helper;
include!("frag.rs");
pub const DATA: &str = include_str!("../data.txt");
pub struct Foo(pub u64);
impl core::fmt::Display for Foo {{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {{
        write!(f, "Foo({{}})", self.0)
    }}
}}
pub fn compute(v: &[u64]) -> {ret_ty} {{
    {body}
}}
#[derive(Clone, Copy)]
pub struct Sentinel(pub u64);
"#
            ),
        )
        .unwrap();
    };

    write_lib(
        "let buf = [0u8; 4]; let sum: u64 = v.iter().map(|x| x + helper::k() + FRAG).sum(); sum + buf.len() as u64 + DATA.len() as u64",
        "u64",
    );
    let svh1 = compute_tree_interface_svh_hex(&crate_a_src).unwrap();

    let rustc = resolve_rustc();
    let emit_rmeta = |name: &str| -> String {
        let out_rmeta = out_dir.join(name);
        let args = vec![
            rustc.clone(),
            "--crate-name".to_string(),
            "crate_a".to_string(),
            "--edition".to_string(),
            "2024".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--emit=metadata".to_string(),
            "-o".to_string(),
            out_rmeta.to_string_lossy().into_owned(),
            lib_rs.to_string_lossy().into_owned(),
        ];
        // Note: run_header_wrapper uses CARNAGE_TURBINE_SVH env var; test with turbine mode off/on.
        assert_eq!(run_header_wrapper(&args), ExitCode::SUCCESS);
        blake3::hash(&fs::read(&out_rmeta).unwrap())
            .to_hex()
            .to_string()
    };

    let meta1 = emit_rmeta("v1.rmeta");

    // 1. Same-DefId-count body edit (1 closure + 1 repeat) -> identical SVH and identical .rmeta.
    write_lib(
        "let tmp = [1u8; 8]; let s: u64 = v.iter().map(|y| y.wrapping_mul(2)).sum(); s + tmp.len() as u64",
        "u64",
    );
    let svh2 = compute_tree_interface_svh_hex(&crate_a_src).unwrap();
    let meta2 = emit_rmeta("v2.rmeta");
    assert_eq!(svh1, svh2, "same-DefId body edit must preserve SVH");
    assert_eq!(meta1, meta2, "same-DefId body edit must preserve .rmeta bytes");

    // 2. Adding a second closure -> DefId count changed -> SVH must change.
    write_lib(
        "let tmp = [1u8; 8]; let s: u64 = v.iter().map(|y| y + 1).filter(|y| *y > 0).sum(); s + tmp.len() as u64",
        "u64",
    );
    let svh_more_closures = compute_tree_interface_svh_hex(&crate_a_src).unwrap();
    assert_ne!(svh1, svh_more_closures, "changing closure count must invalidate SVH");

    // 3. Signature change -> SVH must change.
    write_lib(
        "let tmp = [1u8; 8]; let s: u64 = v.iter().map(|y| y + 1).sum(); (s + tmp.len() as u64) as usize",
        "usize",
    );
    let svh_sig = compute_tree_interface_svh_hex(&crate_a_src).unwrap();
    assert_ne!(svh1, svh_sig, "signature change must invalidate SVH");

    // Restore v1 body and test external file invalidations.
    write_lib(
        "let buf = [0u8; 4]; let sum: u64 = v.iter().map(|x| x + helper::k() + FRAG).sum(); sum + buf.len() as u64 + DATA.len() as u64",
        "u64",
    );
    fs::write(crate_b_src.join("helper.rs"), "pub fn k() -> u64 { 20 }\n").unwrap();
    let svh_ext_mod = compute_tree_interface_svh_hex(&crate_a_src).unwrap();
    assert_ne!(svh1, svh_ext_mod, "external #[path] edit must invalidate SVH");

    fs::write(rel_base.join("crates/crate_a/data.txt"), "beta").unwrap();
    let svh_ext_data = compute_tree_interface_svh_hex(&crate_a_src).unwrap();
    assert_ne!(svh_ext_mod, svh_ext_data, "external include_str! edit must invalidate SVH");

    fs::write(crate_a_src.join("frag.rs"), "pub const FRAG: u64 = 9;\n").unwrap();
    let svh_frag = compute_tree_interface_svh_hex(&crate_a_src).unwrap();
    assert_ne!(svh_ext_data, svh_frag, "include! edit must invalidate SVH");

    let _ = fs::remove_dir_all(&rel_base);
}
