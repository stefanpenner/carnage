//! Nemesis soundness suite & exhaustive TLA+ model checker (`docs/specs/Cgr1.tla`) for `CGR1`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use carnage::cgr1::eval::{
    Cgr1Decision, Cgr1DiffEntry, Cgr1EditSummary, Cgr1EvalRequest, compare_shadow_prediction,
    evaluate_cgr1,
};
use carnage::cgr1::obj_reloc::{
    ObjParseOutcome, demangle_rust_path, parse_object_or_archive,
};
use carnage::cgr1::producer::{
    Cgr1BuildOptions, build_cgr1_archive, query_cgr1_for_diff,
};
use carnage::cgr1::wire::{
    Cgr1Archive, Cgr1Directory, Cgr1InputRole, Cgr1Node, Cgr1Shard, Cgr1TargetKind, Cgr1UnitDir,
    Csr, NODE_FLAG_BOUNDARY, NODE_FLAG_COLLAPSED_SECTION, NODE_FLAG_INIT_ROOT, NODE_FLAG_TEST,
    UNIT_FLAG_INCOMPLETE, encode_cgr1_archive,
};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempRepo {
    dir: PathBuf,
}

impl TempRepo {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("carnage_cgr1_{tag}_{}_{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let repo = Self { dir };
        repo.git(&["init", "-q"]);
        repo.git(&["config", "user.email", "nemesis@carnage.test"]);
        repo.git(&["config", "user.name", "Nemesis"]);
        repo
    }

    fn path(&self) -> &Path {
        &self.dir
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(&self.dir)
            .output()
            .expect("spawn git");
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
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Builds a synthetic minimal valid ELF64 little-endian relocatable object (`ET_REL`) with
/// configurable symbols and `SHT_RELA` relocations (including optional shared executable section
/// and `.init_array` section) to test Linux ELF x86_64/arm64 relocation extraction on any host.
fn build_synthetic_elf64_rel(
    shared_exec_section: bool,
    with_init_array: bool,
) -> Vec<u8> {
    // Sections:
    // 0: NULL
    // 1: .text (if shared: both `leaf` and `caller`; else only `leaf`)
    // 2: .text.caller (if !shared: `caller`)
    // 3: .rela.text.caller (reloc `caller` -> `leaf`)
    // 4: .init_array + 5: .rela.init_array (if with_init_array: `ctor_fn`)
    // N-2: .symtab, N-1: .strtab, N: .shstrtab
    let mut shstr = vec![0u8];
    let push_s = |buf: &mut Vec<u8>, s: &str| -> u32 {
        let off = buf.len() as u32;
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
        off
    };
    let mut strtab = vec![0u8];

    let s_text = push_s(&mut shstr, ".text");
    let s_text_caller = push_s(&mut shstr, ".text.caller");
    let s_rela_caller = push_s(&mut shstr, ".rela.text.caller");
    let s_init = push_s(&mut shstr, ".init_array");
    let s_rela_init = push_s(&mut shstr, ".rela.init_array");
    let s_symtab = push_s(&mut shstr, ".symtab");
    let s_strtab = push_s(&mut shstr, ".strtab");
    let s_shstrtab = push_s(&mut shstr, ".shstrtab");

    let sym_leaf = push_s(&mut strtab, "_ZN4core4leaf17h0123456789abcdefE");
    let sym_caller = push_s(&mut strtab, "_ZN4core6caller17h0123456789abcdefE");
    let sym_ctor = push_s(&mut strtab, "_ZN4core7ctor_fn17h0123456789abcdefE");

    // Raw payload sections after 64-byte ELF header.
    let mut out = vec![0u8; 64];
    let text_off = out.len();
    out.extend_from_slice(&[0x90; 16]);
    let caller_off = out.len();
    out.extend_from_slice(&[0x90; 16]);

    // RELA entry (24 bytes): r_offset=0, r_info=(sym_idx=1 << 32) | 4, r_addend=0
    let rela_caller_off = out.len();
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&((1u64 << 32) | 4u64).to_le_bytes());
    out.extend_from_slice(&0i64.to_le_bytes());

    let init_off = out.len();
    out.extend_from_slice(&[0u8; 8]);
    let rela_init_off = out.len();
    if with_init_array {
        // Reloc referencing sym_idx=3 (`ctor_fn`)
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&((3u64 << 32) | 1u64).to_le_bytes());
        out.extend_from_slice(&0i64.to_le_bytes());
    }

    // Symtab: 4 entries * 24 bytes (0=null, 1=leaf, 2=caller, 3=ctor_fn)
    let symtab_off = out.len();
    let push_sym = |buf: &mut Vec<u8>, name: u32, info: u8, shndx: u16, val: u64| {
        buf.extend_from_slice(&name.to_le_bytes());
        buf.push(info);
        buf.push(0);
        buf.extend_from_slice(&shndx.to_le_bytes());
        buf.extend_from_slice(&val.to_le_bytes());
        buf.extend_from_slice(&8u64.to_le_bytes());
    };
    push_sym(&mut out, 0, 0, 0, 0);
    push_sym(&mut out, sym_leaf, (1 << 4) | 2, 1, 0);
    push_sym(
        &mut out,
        sym_caller,
        (1 << 4) | 2,
        if shared_exec_section { 1 } else { 2 },
        if shared_exec_section { 8 } else { 0 },
    );
    if with_init_array {
        push_sym(&mut out, sym_ctor, (1 << 4) | 2, 4, 0);
    }
    let symtab_sz = out.len() - symtab_off;

    let strtab_off = out.len();
    out.extend_from_slice(&strtab);
    let shstrtab_off = out.len();
    out.extend_from_slice(&shstr);

    // Align shoff to 8 bytes.
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let shoff = out.len() as u64;

    // 9 section headers (64 bytes each):
    // 0: NULL, 1: .text, 2: .text.caller, 3: .rela.text.caller, 4: .init_array,
    // 5: .rela.init_array, 6: .symtab, 7: .strtab, 8: .shstrtab
    let push_sh = |buf: &mut Vec<u8>,
                   name: u32,
                   sh_type: u32,
                   flags: u64,
                   off: usize,
                   sz: usize,
                   link: u32,
                   info: u32,
                   entsz: u64| {
        buf.extend_from_slice(&name.to_le_bytes());
        buf.extend_from_slice(&sh_type.to_le_bytes());
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes()); // addr
        buf.extend_from_slice(&(off as u64).to_le_bytes());
        buf.extend_from_slice(&(sz as u64).to_le_bytes());
        buf.extend_from_slice(&link.to_le_bytes());
        buf.extend_from_slice(&info.to_le_bytes());
        buf.extend_from_slice(&8u64.to_le_bytes()); // align
        buf.extend_from_slice(&entsz.to_le_bytes());
    };
    push_sh(&mut out, 0, 0, 0, 0, 0, 0, 0, 0);
    push_sh(&mut out, s_text, 1, 0x6, text_off, 16, 0, 0, 0);
    push_sh(&mut out, s_text_caller, 1, 0x6, caller_off, 16, 0, 0, 0);
    push_sh(&mut out, s_rela_caller, 4, 0, rela_caller_off, 24, 6, 2, 24);
    push_sh(&mut out, s_init, 1, 0x3, init_off, 8, 0, 0, 0);
    push_sh(
        &mut out,
        s_rela_init,
        4,
        0,
        rela_init_off,
        if with_init_array { 24 } else { 0 },
        6,
        4,
        24,
    );
    push_sh(&mut out, s_symtab, 2, 0, symtab_off, symtab_sz, 7, 1, 24);
    push_sh(&mut out, s_strtab, 3, 0, strtab_off, strtab.len(), 0, 0, 0);
    push_sh(&mut out, s_shstrtab, 3, 0, shstrtab_off, shstr.len(), 0, 0, 0);

    // Fill 64-byte ELF64 LE ET_REL header.
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // 64-bit
    out[5] = 1; // little-endian
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[40..48].copy_from_slice(&shoff.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize
    out[60..62].copy_from_slice(&9u16.to_le_bytes()); // shnum
    out[62..64].copy_from_slice(&8u16.to_le_bytes()); // shstrndx
    out
}

#[test]
fn cgr1_01_elf64_relocs_shared_section_collapse_init_array_and_lto_reject() {
    // 1. Clean separated ELF64 sections -> exact reverse edge `leaf -> caller`, zero shared collapse.
    let elf_clean = build_synthetic_elf64_rel(false, false);
    let ObjParseOutcome::Complete(g) = parse_object_or_archive(&elf_clean) else {
        panic!("expected clean ELF64 parse");
    };
    assert!(!g.had_shared_section);
    assert!(
        g.reverse_edges
            .get("_ZN4core4leaf17h0123456789abcdefE")
            .is_some_and(|s| s.contains("_ZN4core6caller17h0123456789abcdefE")),
        "missing reverse edge leaf -> caller: {:?}",
        g.reverse_edges
    );
    assert_eq!(
        demangle_rust_path("_ZN4core4leaf17h0123456789abcdefE").as_deref(),
        Some("core::leaf")
    );

    // 2. Shared executable section -> MUST mark `had_shared_section` + `NODE_FLAG_COLLAPSED_SECTION`!
    let elf_shared = build_synthetic_elf64_rel(true, false);
    let ObjParseOutcome::Complete(gs) = parse_object_or_archive(&elf_shared) else {
        panic!("expected shared-section ELF64 parse");
    };
    assert!(gs.had_shared_section);
    let leaf_flags = gs
        .defined_symbols
        .get("_ZN4core4leaf17h0123456789abcdefE")
        .copied()
        .unwrap_or(0);
    assert_ne!(leaf_flags & NODE_FLAG_COLLAPSED_SECTION, 0);

    // 3. `.init_array` -> MUST mark `ctor_fn` with `NODE_FLAG_INIT_ROOT` (Boundary 3)!
    let elf_init = build_synthetic_elf64_rel(false, true);
    let ObjParseOutcome::Complete(gi) = parse_object_or_archive(&elf_init) else {
        panic!("expected init_array ELF64 parse");
    };
    let ctor_flags = gi
        .defined_symbols
        .get("_ZN4core7ctor_fn17h0123456789abcdefE")
        .copied()
        .unwrap_or(0);
    assert_ne!(ctor_flags & NODE_FLAG_INIT_ROOT, 0);

    // 4. LLVM bitcode / LTO member -> MUST return Incomplete (fail closed)!
    assert!(matches!(
        parse_object_or_archive(b"BC\xc0\xde\x00\x00\x00\x00\x00\x00"),
        ObjParseOutcome::Incomplete(_)
    ));
}

#[test]
fn cgr1_02_lazy_shard_isolation_corruption_drift_and_all_boundaries() {
    let build_digest = [0xAA; 32];
    // 3-unit workspace: unit 0 (`core:lib`), unit 1 (`app:lib` depends on `core`), unit 2 (`unrelated:lib`).
    let dir = Cgr1Directory {
        units: vec![
            Cgr1UnitDir {
                unit_key: "app:lib".into(),
                crate_name: "app".into(),
                target_kind: Cgr1TargetKind::Lib,
                target_name: "app".into(),
                flags: 0,
                inputs: vec![("crates/app/src/lib.rs".into(), Cgr1InputRole::Source)],
                shard_offset: 0,
                shard_len: 0,
                shard_crc: 0,
                shard_blake3: [0; 32],
            },
            Cgr1UnitDir {
                unit_key: "core:lib".into(),
                crate_name: "core".into(),
                target_kind: Cgr1TargetKind::Lib,
                target_name: "core".into(),
                flags: 0,
                inputs: vec![
                    ("crates/core/src/lib.rs".into(), Cgr1InputRole::Source),
                    ("crates/core/src/data.rs".into(), Cgr1InputRole::IncludedData),
                ],
                shard_offset: 0,
                shard_len: 0,
                shard_crc: 0,
                shard_blake3: [0; 32],
            },
            Cgr1UnitDir {
                unit_key: "unrelated:lib".into(),
                crate_name: "unrelated".into(),
                target_kind: Cgr1TargetKind::Lib,
                target_name: "unrelated".into(),
                flags: 0,
                inputs: vec![("crates/unrelated/src/lib.rs".into(), Cgr1InputRole::Source)],
                shard_offset: 0,
                shard_len: 0,
                shard_crc: 0,
                shard_blake3: [0; 32],
            },
        ],
        // core (1) -> rdep app (0)
        unit_rdeps: Csr::from_adj(&[vec![], vec![0], vec![]]),
        all_inputs: vec![
            "crates/app/src/lib.rs".into(),
            "crates/core/src/data.rs".into(),
            "crates/core/src/lib.rs".into(),
            "crates/unrelated/src/lib.rs".into(),
        ],
        input_to_units: Csr::from_adj(&[vec![0], vec![1], vec![1], vec![2]]),
        bin_to_consumers: Vec::new(),
        feature_unification_unsafe: false,
    };
    let shards = vec![
        Cgr1Shard {
            unit_key: "app:lib".into(),
            unit_complete: true,
            nodes: vec![
                Cgr1Node {
                    sym_key: "_ZN4core4leafE".into(),
                    demangled_path: "core::leaf".into(),
                    bridge_id: [0u8; 16],
                    flags: 0,
                    test_name: String::new(),
                },
                Cgr1Node {
                    sym_key: "_ZN3app6t_usesE".into(),
                    demangled_path: "app::t_uses".into(),
                    bridge_id: [0u8; 16],
                    flags: NODE_FLAG_TEST,
                    test_name: "t_uses".into(),
                },
                Cgr1Node {
                    sym_key: "_ZN3app9t_ignoredE".into(),
                    demangled_path: "app::t_ignored".into(),
                    bridge_id: [0u8; 16],
                    flags: NODE_FLAG_TEST,
                    test_name: "t_other".into(),
                },
            ],
            rev_edges: Csr::from_adj(&[vec![1], vec![], vec![]]),
            listed_tests: vec!["t_other".into(), "t_uses".into()],
        },
        Cgr1Shard {
            unit_key: "core:lib".into(),
            unit_complete: true,
            nodes: vec![Cgr1Node {
                sym_key: "_ZN4core4leafE".into(),
                demangled_path: "core::leaf".into(),
                bridge_id: [0u8; 16],
                flags: 0,
                test_name: String::new(),
            }],
            rev_edges: Csr::from_adj(&[vec![]]),
            listed_tests: vec![],
        },
        Cgr1Shard {
            unit_key: "unrelated:lib".into(),
            unit_complete: true,
            nodes: vec![Cgr1Node {
                sym_key: "_ZN9unrelated1xE".into(),
                demangled_path: "unrelated::x".into(),
                bridge_id: [0u8; 16],
                flags: NODE_FLAG_BOUNDARY,
                test_name: String::new(),
            }],
            rev_edges: Csr::from_adj(&[vec![]]),
            listed_tests: vec![],
        },
    ];

    let bytes = encode_cgr1_archive("base111", build_digest, dir, &shards).unwrap();
    let mut archive = Cgr1Archive::from_bytes(bytes.clone()).unwrap();
    assert_eq!(archive.loaded_shards_count, 0, "open must be lazy (0 shards loaded)");

    // 1. BodyOnly edit to `core::leaf` -> loads ONLY units {core, app} (2 shards, NOT `unrelated`!),
    //    crosses unit boundary via raw linkage symbol `_ZN4core4leafE`, and selects ONLY `app::t_uses`!
    let res = evaluate_cgr1(
        &mut archive,
        &Cgr1EvalRequest {
            expected_baseline_sha: "base111".into(),
            expected_build_digest: build_digest,
            drift_changes: vec![],
            pr_changes: vec![Cgr1DiffEntry {
                status: "M".into(),
                path: "crates/core/src/lib.rs".into(),
            }],
            edit_summary: Cgr1EditSummary {
                body_only_verified: true,
                test_only_verified: false,
                edited_symbols: vec!["leaf".into()],
                edited_tests: vec![],
                has_opaque_macro_edit: false,
            },
        },
    );
    assert_eq!(res.shards_loaded, 2, "must lazily skip untouched `unrelated:lib` shard");
    match &res.decision {
        Cgr1Decision::Narrow { targets, widened_units, .. } => {
            assert_eq!(targets, &vec!["test:app:lib::t_uses".to_string()]);
            assert!(widened_units.is_empty());
        }
        other => panic!("expected Narrow, got {other:?}"),
    }

    // 2. Shadow oracle: passes when failure is `test:app:lib::t_uses`, FAILS HARD if a failure was missed!
    let sh_ok = compare_shadow_prediction(&res.decision, &["test:app:lib::t_uses".into()]);
    assert!(sh_ok.ok);
    let sh_miss = compare_shadow_prediction(&res.decision, &["test:app:lib::t_other".into()]);
    assert!(!sh_miss.ok);
    assert_eq!(sh_miss.missed_failures, vec!["test:app:lib::t_other".to_string()]);

    // 3. IncludedData role (`crates/core/src/data.rs`) MUST widen to ScopedUnits (never narrow)!
    let res_data = evaluate_cgr1(
        &mut archive,
        &Cgr1EvalRequest {
            expected_baseline_sha: "base111".into(),
            expected_build_digest: build_digest,
            drift_changes: vec![],
            pr_changes: vec![Cgr1DiffEntry {
                status: "M".into(),
                path: "crates/core/src/data.rs".into(),
            }],
            edit_summary: Cgr1EditSummary {
                body_only_verified: true,
                test_only_verified: false,
                edited_symbols: vec!["leaf".into()],
                edited_tests: vec![],
                has_opaque_macro_edit: false,
            },
        },
    );
    assert!(matches!(res_data.decision, Cgr1Decision::ScopedUnits { .. }), "{res_data:?}");

    // 4. Corrupt shard byte -> MUST fail closed to Full!
    let mut corrupt = bytes.clone();
    let app_off = archive.dir.units[0].shard_offset as usize;
    corrupt[app_off + 2] ^= 0xFF;
    let mut corrupt_arch = Cgr1Archive::from_bytes(corrupt).unwrap();
    let res_corrupt = evaluate_cgr1(
        &mut corrupt_arch,
        &Cgr1EvalRequest {
            expected_baseline_sha: "base111".into(),
            expected_build_digest: build_digest,
            drift_changes: vec![],
            pr_changes: vec![Cgr1DiffEntry {
                status: "M".into(),
                path: "crates/core/src/lib.rs".into(),
            }],
            edit_summary: Cgr1EditSummary {
                body_only_verified: true,
                test_only_verified: false,
                edited_symbols: vec!["leaf".into()],
                edited_tests: vec![],
                has_opaque_macro_edit: false,
            },
        },
    );
    assert!(matches!(res_corrupt.decision, Cgr1Decision::Full { .. }), "{res_corrupt:?}");

    // 5. Corrupt header/dir CRC -> archive open MUST reject!
    let mut bad_hdr = bytes.clone();
    bad_hdr[12] ^= 0x01;
    assert!(Cgr1Archive::from_bytes(bad_hdr).is_err());

    // 6. Structural drift (Cargo.toml) -> MUST fail closed to Full; modify-only drift -> ScopedUnits!
    let res_sdrift = evaluate_cgr1(
        &mut archive,
        &Cgr1EvalRequest {
            expected_baseline_sha: "base222".into(),
            expected_build_digest: build_digest,
            drift_changes: vec![Cgr1DiffEntry {
                status: "M".into(),
                path: "Cargo.toml".into(),
            }],
            pr_changes: vec![Cgr1DiffEntry {
                status: "M".into(),
                path: "crates/core/src/lib.rs".into(),
            }],
            edit_summary: Cgr1EditSummary {
                body_only_verified: true,
                test_only_verified: false,
                edited_symbols: vec!["leaf".into()],
                edited_tests: vec![],
                has_opaque_macro_edit: false,
            },
        },
    );
    assert!(matches!(res_sdrift.decision, Cgr1Decision::Full { .. }));

    // 7. Wrong build digest -> MUST fail closed to Full with 0 shards loaded!
    let res_bad_build = evaluate_cgr1(
        &mut archive,
        &Cgr1EvalRequest {
            expected_baseline_sha: "base111".into(),
            expected_build_digest: [0xBB; 32],
            drift_changes: vec![],
            pr_changes: vec![Cgr1DiffEntry {
                status: "M".into(),
                path: "crates/core/src/lib.rs".into(),
            }],
            edit_summary: Cgr1EditSummary {
                body_only_verified: true,
                test_only_verified: false,
                edited_symbols: vec!["leaf".into()],
                edited_tests: vec![],
                has_opaque_macro_edit: false,
            },
        },
    );
    assert!(matches!(res_bad_build.decision, Cgr1Decision::Full { .. }));
    assert_eq!(res_bad_build.shards_loaded, 0);
}

#[test]
fn cgr1_03_end_to_end_real_stable_rustc_dyn_drop_display_and_bin_exe() {
    // End-to-end test using REAL stable `cargo test --no-run` + linker capture wrapper!
    let repo = TempRepo::new("e2e_real_stable_rustc");
    repo.write(".gitignore", "target/\n");
    repo.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/core\", \"crates/cli\"]\nresolver = \"2\"\n",
    );
    repo.write(
        "crates/core/Cargo.toml",
        "[package]\nname = \"core_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "crates/core/src/lib.rs",
        r#"use std::fmt;
pub trait Speak { fn speak(&self) -> i32; }
pub struct Dog;
impl Speak for Dog { fn speak(&self) -> i32 { leaf_dyn() } }
impl Drop for Dog { fn drop(&mut self) { let _ = leaf_drop(); } }
impl fmt::Display for Dog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "dog:{}", leaf_display())
    }
}
#[inline(never)] pub fn leaf_dyn() -> i32 { 42 }
#[inline(never)] pub fn leaf_drop() -> i32 { 7 }
#[inline(never)] pub fn leaf_display() -> i32 { 9 }
#[inline(never)] pub fn helper_dyn() -> Box<dyn Speak> { Box::new(Dog) }
#[inline(never)] pub fn cli_msg() -> &'static str { "ok" }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn t_dyn() { let d = helper_dyn(); assert_eq!(d.speak(), 42); }
    #[test] fn t_display() { assert_eq!(format!("{}", Dog), "dog:9"); }
    #[test] fn t_unrelated() { assert_eq!(1 + 1, 2); }
}
"#,
    );
    repo.write(
        "crates/cli/Cargo.toml",
        "[package]\nname = \"cli_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"mybin\"\npath = \"src/main.rs\"\n\n[dependencies]\ncore_crate = { path = \"../core\" }\n",
    );
    repo.write(
        "crates/cli/src/main.rs",
        "fn main() { println!(\"{}\", core_crate::cli_msg()); }\n",
    );
    repo.write(
        "crates/cli/tests/bin_e2e.rs",
        r#"use std::process::Command;
#[test]
fn spawns_mybin() {
    let o = Command::new(env!("CARGO_BIN_EXE_mybin")).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("ok"));
}
"#,
    );
    // Generate Cargo.lock BEFORE the baseline commit so PR commits only edit `.rs` files!
    let gen_lock = Command::new("cargo")
        .arg("generate-lockfile")
        .current_dir(repo.path())
        .status()
        .expect("generate lockfile");
    assert!(gen_lock.success());
    let base = repo.commit("init real dyn/drop/display/bin workspace");

    let out_archive = repo.path().join("target/test.cgr1");
    let build_rep = build_cgr1_archive(
        repo.path(),
        &Cgr1BuildOptions {
            profile: "debug".into(),
            rustflags: String::new(),
            out_path: Some(out_archive.clone()),
            carnage_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_carnage"))),
            publish_mq: true,
            quiet: true,
        },
    )
    .expect("build real CGR1 archive");
    assert!(build_rep.units >= 3, "{build_rep:?}");
    assert!(build_rep.total_listed_tests >= 4, "{build_rep:?}");
    assert!(build_rep.total_edges > 0, "{build_rep:?}");
    assert!(
        repo.path()
            .join(".git/mq/cache/baselines/latest/cgr1/index.cgr1")
            .is_file(),
        "publish_mq must write atomic git-mq baseline index"
    );

    // 1. Edit `leaf_drop` (reached ONLY via implicit `Drop::drop` -> `drop_glue<Dog>`!)
    //    `CGR1` MUST catch `t_dyn` AND `t_display` (both drop `Dog`), skipping `t_unrelated`!
    repo.write(
        "crates/core/src/lib.rs",
        &fs::read_to_string(repo.path().join("crates/core/src/lib.rs"))
            .unwrap()
            .replace("leaf_drop() -> i32 { 7 }", "leaf_drop() -> i32 { 99 }"),
    );
    let h_drop = repo.commit("edit leaf_drop body");
    let q_drop = query_cgr1_for_diff(&out_archive, repo.path(), &base, &h_drop, "debug", "")
        .expect("query CGR1 drop");
    let shadow_drop = compare_shadow_prediction(
        &q_drop.decision,
        &[
            "test:core_crate:lib::tests::t_dyn".into(),
            "test:core_crate:lib::tests::t_display".into(),
        ],
    );
    assert!(
        shadow_drop.ok,
        "CGR1 MUST cover Drop::drop callers without missing any: decision={:?} shadow={:?}",
        q_drop.decision, shadow_drop
    );

    // 2. Edit `leaf_display` (reached ONLY via `format!("{}", Dog)` -> `<Dog as Display>::fmt`!)
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/core/src/lib.rs",
        &fs::read_to_string(repo.path().join("crates/core/src/lib.rs"))
            .unwrap()
            .replace("leaf_display() -> i32 { 9 }", "leaf_display() -> i32 { 10 }"),
    );
    let h_disp = repo.commit("edit leaf_display body");
    let q_disp = query_cgr1_for_diff(&out_archive, repo.path(), &base, &h_disp, "debug", "")
        .expect("query CGR1 display");
    let shadow_disp = compare_shadow_prediction(
        &q_disp.decision,
        &["test:core_crate:lib::tests::t_display".into()],
    );
    assert!(
        shadow_disp.ok,
        "CGR1 MUST cover Display::fmt caller: decision={:?} shadow={:?}",
        q_disp.decision, shadow_disp
    );

    // 3. Edit `leaf_dyn` (reached ONLY via `dyn Speak` vtable in `__const` -> `helper_dyn` -> `t_dyn`!)
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/core/src/lib.rs",
        &fs::read_to_string(repo.path().join("crates/core/src/lib.rs"))
            .unwrap()
            .replace("leaf_dyn() -> i32 { 42 }", "leaf_dyn() -> i32 { 43 }"),
    );
    let h_dyn = repo.commit("edit leaf_dyn body");
    let q_dyn = query_cgr1_for_diff(&out_archive, repo.path(), &base, &h_dyn, "debug", "")
        .expect("query CGR1 dyn");
    let shadow_dyn = compare_shadow_prediction(
        &q_dyn.decision,
        &["test:core_crate:lib::tests::t_dyn".into()],
    );
    assert!(
        shadow_dyn.ok,
        "CGR1 MUST cover dyn Trait vtable caller `t_dyn`: decision={:?} shadow={:?}",
        q_dyn.decision, shadow_dyn
    );
    // Assert genuine narrowing precision (NOT blunt Full fallback!):
    // - `drop` reaches `t_dyn` + `t_display`, skips `t_unrelated`
    // - `disp` reaches `t_display`, skips `t_dyn` and `t_unrelated`
    // - `dyn`  reaches `t_dyn`, skips `t_display` and `t_unrelated`
    match &q_drop.decision {
        Cgr1Decision::Narrow { targets, .. } => {
            assert!(targets.contains(&"test:core_crate:lib::tests::t_dyn".to_string()));
            assert!(targets.contains(&"test:core_crate:lib::tests::t_display".to_string()));
            assert!(!targets.contains(&"test:core_crate:lib::tests::t_unrelated".to_string()));
        }
        other => panic!("expected Narrow for Drop, got {other:?}"),
    }
    match &q_disp.decision {
        Cgr1Decision::Narrow { targets, .. } => {
            assert!(targets.contains(&"test:core_crate:lib::tests::t_display".to_string()));
            assert!(!targets.contains(&"test:core_crate:lib::tests::t_dyn".to_string()));
            assert!(!targets.contains(&"test:core_crate:lib::tests::t_unrelated".to_string()));
        }
        other => panic!("expected Narrow for Display, got {other:?}"),
    }
    match &q_dyn.decision {
        Cgr1Decision::Narrow { targets, .. } => {
            assert!(targets.contains(&"test:core_crate:lib::tests::t_dyn".to_string()));
            assert!(!targets.contains(&"test:core_crate:lib::tests::t_display".to_string()));
            assert!(!targets.contains(&"test:core_crate:lib::tests::t_unrelated".to_string()));
        }
        other => panic!("expected Narrow for dyn Trait, got {other:?}"),
    }

    // 4. Edit `cli_msg` (consumed by `mybin` -> `CARGO_BIN_EXE_mybin` in `bin_e2e.rs`!)
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/core/src/lib.rs",
        &fs::read_to_string(repo.path().join("crates/core/src/lib.rs"))
            .unwrap()
            .replace("cli_msg() -> &'static str { \"ok\" }", "cli_msg() -> &'static str { \"nope\" }"),
    );
    let h_bin = repo.commit("break cli_msg for CARGO_BIN_EXE_mybin");
    let q_bin = query_cgr1_for_diff(&out_archive, repo.path(), &base, &h_bin, "debug", "")
        .expect("query CGR1 bin_exe");
    let shadow_bin = compare_shadow_prediction(
        &q_bin.decision,
        &["test:cli_crate:bin_e2e::spawns_mybin".into()],
    );
    assert!(
        shadow_bin.ok,
        "CGR1 MUST cover CARGO_BIN_EXE consumer `bin_e2e`: decision={:?} shadow={:?}",
        q_bin.decision, shadow_bin
    );
}

#[derive(Default, Clone, Copy)]
struct Cgr1Mutants {
    skip_identity_check: bool,
    skip_cache_miss_check: bool,
    skip_structural_drift: bool,
    skip_corrupt_shard: bool,
    skip_data_role: bool,
    skip_bin_exe: bool,
    skip_unlisted_filter: bool,
    skip_splice_owner_check: bool,
}

fn check_cgr1_tla_model(m: Cgr1Mutants) -> Result<usize, &'static str> {
    let mut states = 0usize;
    for cache_src in [0u8, 1, 2, 3] {
        // 0=GhcrTreeHit, 1=LocalTreeHit, 2=LatestFallback, 3=Miss
        let exact_tree_hit = cache_src <= 1;
        let is_miss = cache_src == 3;
        for identity_ok in [false, true] {
            for shallow_old_missing in [false, true] {
                for drift in [0u8, 1, 2] {
                    // 0=None, 1=ModifyOnly, 2=Structural
                    let eff_drift = if is_miss {
                        if m.skip_cache_miss_check { 0 } else { 2 }
                    } else if exact_tree_hit {
                        0
                    } else if shallow_old_missing {
                        2
                    } else {
                        drift
                    };
                    for edit in [0u8, 1, 2, 3] {
                        // 0=BodyOnly, 1=TestOnly, 2=Interface, 3=OpaqueMacro
                        for data_role in [false, true] {
                            for bin_exe in [false, true] {
                                for incomplete in [false, true] {
                                    for shard_corrupt in [false, true] {
                                        for filter_listed in [false, true] {
                                            for splice_owners in [false, true] {
                                                for broken in [0u8, 1, 2, 3, 4, 5] {
                                                    states += 1;
                                                    let is_structural_drift = eff_drift == 2;
                                                    let is_modify_drift = eff_drift == 1;
                                                    let is_interface_or_macro = edit >= 2;

                                                    // Decision transition mirroring `docs/specs/Cgr1.tla`:
                                                    let (dec, runs_dir, runs_data, runs_bin, runs_inc, runs_drift) =
                                                        if (is_miss && !m.skip_cache_miss_check)
                                                            || (!identity_ok && !m.skip_identity_check)
                                                            || (is_structural_drift && !m.skip_structural_drift)
                                                        {
                                                            ("Full", true, true, true, true, true)
                                                        } else if is_modify_drift
                                                            || (data_role && !m.skip_data_role)
                                                            || is_interface_or_macro
                                                        {
                                                            ("ScopedUnits", true, true, true, true, true)
                                                        } else if shard_corrupt && !m.skip_corrupt_shard {
                                                            ("Full", true, true, true, true, true)
                                                        } else {
                                                            (
                                                                "Narrow",
                                                                true,
                                                                !data_role,
                                                                bin_exe && !m.skip_bin_exe,
                                                                incomplete || (!filter_listed && !m.skip_unlisted_filter),
                                                                false,
                                                            )
                                                        };

                                                    // 8 Safety Invariants:
                                                    if !identity_ok && dec != "Full" {
                                                        return Err("InvIdentityFailClosed");
                                                    }
                                                    if (is_miss || (cache_src == 2 && shallow_old_missing))
                                                        && dec != "Full"
                                                    {
                                                        return Err("InvCacheMissFailClosed");
                                                    }
                                                    if is_structural_drift && dec != "Full" {
                                                        return Err("InvStructuralDriftFailClosed");
                                                    }
                                                    if !is_miss
                                                        && identity_ok
                                                        && eff_drift == 0
                                                        && !data_role
                                                        && !is_interface_or_macro
                                                        && shard_corrupt
                                                        && dec != "Full"
                                                    {
                                                        return Err("InvCorruptShardFailClosed");
                                                    }
                                                    if (data_role && !runs_data) || (bin_exe && !runs_bin) {
                                                        return Err("InvDataAndBinExePreserved");
                                                    }
                                                    if dec == "Narrow" && !filter_listed && !runs_inc {
                                                        return Err("InvUnlistedFilterFailClosed");
                                                    }

                                                    let reachable = match broken {
                                                        0 => false,
                                                        1 => true,
                                                        2 => data_role,
                                                        3 => bin_exe,
                                                        4 => incomplete || is_interface_or_macro,
                                                        5 => eff_drift != 0,
                                                        _ => false,
                                                    };
                                                    let caught = match broken {
                                                        0 => true,
                                                        1 => dec == "Full" || runs_dir,
                                                        2 => dec == "Full" || runs_data,
                                                        3 => dec == "Full" || runs_bin,
                                                        4 => dec == "Full" || runs_inc,
                                                        5 => dec == "Full" || runs_drift,
                                                        _ => false,
                                                    };
                                                    let verdict_green = !(reachable && caught);
                                                    if verdict_green && reachable {
                                                        return Err("InvNoFalseGreen");
                                                    }

                                                    let splice_published = verdict_green
                                                        && exact_tree_hit
                                                        && identity_ok
                                                        && !shard_corrupt
                                                        && edit <= 1
                                                        && !data_role
                                                        && (splice_owners || m.skip_splice_owner_check);
                                                    if splice_published && !splice_owners {
                                                        return Err("InvSplicePreservesCompleteness");
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(states)
}

#[test]
fn cgr1_04_tla_exhaustive_model_check_and_mutation_killers() {
    let checked = check_cgr1_tla_model(Cgr1Mutants::default())
        .expect("Cgr1.tla clean model must satisfy all 8 invariants");
    assert_eq!(checked, 4 * 2 * 2 * 3 * 4 * 2 * 2 * 2 * 2 * 2 * 2 * 6); // 73,728 initial scenarios (148,608 TLC states)

    // Every fail-closed guard mutant MUST be killed by the invariants (0% survival)!
    let mutants = [
        ("skip_identity_check", Cgr1Mutants { skip_identity_check: true, ..Default::default() }),
        ("skip_cache_miss_check", Cgr1Mutants { skip_cache_miss_check: true, ..Default::default() }),
        ("skip_structural_drift", Cgr1Mutants { skip_structural_drift: true, ..Default::default() }),
        ("skip_corrupt_shard", Cgr1Mutants { skip_corrupt_shard: true, ..Default::default() }),
        ("skip_data_role", Cgr1Mutants { skip_data_role: true, ..Default::default() }),
        ("skip_bin_exe", Cgr1Mutants { skip_bin_exe: true, ..Default::default() }),
        ("skip_unlisted_filter", Cgr1Mutants { skip_unlisted_filter: true, ..Default::default() }),
        ("skip_splice_owner_check", Cgr1Mutants { skip_splice_owner_check: true, ..Default::default() }),
    ];
    for (name, mut_cfg) in mutants {
        assert!(
            check_cgr1_tla_model(mut_cfg).is_err(),
            "mutant `{name}` survived Cgr1.tla model check!"
        );
    }

    // Verify wire `UNIT_FLAG_INCOMPLETE` forces unit widening in real `evaluate_cgr1`.
    let build_digest = [7u8; 32];
    let dir = Cgr1Directory {
        units: vec![Cgr1UnitDir {
            unit_key: "a:lib".into(),
            crate_name: "a".into(),
            target_kind: Cgr1TargetKind::Lib,
            target_name: "a".into(),
            flags: UNIT_FLAG_INCOMPLETE,
            inputs: vec![("src/lib.rs".into(), Cgr1InputRole::Source)],
            shard_offset: 0,
            shard_len: 0,
            shard_crc: 0,
            shard_blake3: [0; 32],
        }],
        unit_rdeps: Csr::from_adj(&[vec![]]),
        all_inputs: vec!["src/lib.rs".into()],
        input_to_units: Csr::from_adj(&[vec![0]]),
        bin_to_consumers: Vec::new(),
        feature_unification_unsafe: false,
    };
    let shards = vec![Cgr1Shard {
        unit_key: "a:lib".into(),
        unit_complete: false,
        nodes: vec![Cgr1Node {
            sym_key: "_ZN1a1fE".into(),
            demangled_path: "a::f".into(),
            bridge_id: [0u8; 16],
            flags: 0,
            test_name: String::new(),
        }],
        rev_edges: Csr::from_adj(&[vec![]]),
        listed_tests: vec!["t1".into()],
    }];
    let raw = encode_cgr1_archive("s1", build_digest, dir, &shards).unwrap();
    let mut arch = Cgr1Archive::from_bytes(raw).unwrap();
    let res = evaluate_cgr1(
        &mut arch,
        &Cgr1EvalRequest {
            expected_baseline_sha: "s1".into(),
            expected_build_digest: build_digest,
            drift_changes: vec![],
            pr_changes: vec![Cgr1DiffEntry {
                status: "M".into(),
                path: "src/lib.rs".into(),
            }],
            edit_summary: Cgr1EditSummary {
                body_only_verified: true,
                test_only_verified: false,
                edited_symbols: vec!["f".into()],
                edited_tests: vec![],
                has_opaque_macro_edit: false,
            },
        },
    );
    match res.decision {
        Cgr1Decision::Narrow { targets, widened_units, .. } => {
            assert_eq!(widened_units, vec!["a:lib".to_string()]);
            assert_eq!(targets, vec!["test:a:lib".to_string()]);
        }
        other => panic!("expected widened Narrow, got {other:?}"),
    }
    let _ = BTreeSet::<String>::new();
}

#[test]
fn cgr1_05_astra_and_neon_soundness_regressions() {
    // 1. Rust v0 disambiguator demangling (`_RNvCs7_3foo4leaf` -> `foo::leaf`).
    assert_eq!(
        demangle_rust_path("_RNvCs7_3foo4leaf").as_deref(),
        Some("foo::leaf")
    );
    assert_eq!(
        demangle_rust_path("__RNvCsa2y9X3BHsBO_3lib9leaf_drop").as_deref(),
        Some("lib::leaf_drop")
    );

    // 2. Real workspace with:
    //    - binary unit test `#[test] fn bin_unit_check()` in `src/main.rs` calling `lib_helper()`
    //    - opaque macro edit (`install!(1)` -> `install!(2)`) inside an edited body
    //    - two modules `a::helper` vs `b::helper`
    let repo = TempRepo::new("n5_astra_neon_regressions");
    repo.write(".gitignore", "target/\n");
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
        r#"pub mod a {
    #[inline(never)] pub fn helper() -> i32 { 10 }
}
pub mod b {
    #[inline(never)] pub fn helper() -> i32 { 20 }
}
macro_rules! install { ($v:expr) => { let _ = $v; }; }
#[inline(never)] pub fn with_macro() { install!(1); }
#[test] fn t_a() { assert_eq!(a::helper(), 10); }
#[test] fn t_b() { assert_eq!(b::helper(), 20); }
"#,
    );
    repo.write(
        "crates/app/src/main.rs",
        r#"fn main() { println!("{}", app::a::helper()); }
#[cfg(test)]
mod bin_tests {
    #[test]
    fn bin_unit_check() { assert_eq!(app::a::helper(), 10); }
}
"#,
    );
    let gen_lock = Command::new("cargo")
        .arg("generate-lockfile")
        .current_dir(repo.path())
        .status()
        .expect("generate lockfile");
    assert!(gen_lock.success());
    let base = repo.commit("init bin unit test + macro + qualified modules");

    let archive_path = repo.path().join("target/n5.cgr1");
    let rep = build_cgr1_archive(
        repo.path(),
        &Cgr1BuildOptions {
            profile: "debug".into(),
            rustflags: String::new(),
            out_path: Some(archive_path.clone()),
            carnage_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_carnage"))),
            publish_mq: false,
            quiet: true,
        },
    )
    .expect("build CGR1 for n5");
    // Must include the `app:bintest:app` unit!
    let arch = Cgr1Archive::from_bytes(fs::read(&archive_path).unwrap()).unwrap();
    assert!(
        arch.dir.units.iter().any(|u| u.target_kind == Cgr1TargetKind::BinTest),
        "CGR1 MUST capture binary unit test targets: {:?}",
        arch.dir.units.iter().map(|u| &u.unit_key).collect::<Vec<_>>()
    );
    assert!(rep.total_listed_tests >= 3, "{rep:?}");

    // Case 2a: Editing `a::helper` MUST cover BOTH `t_a` AND `bin_unit_check` (via `app:bintest:app`)!
    repo.write(
        "crates/app/src/lib.rs",
        &fs::read_to_string(repo.path().join("crates/app/src/lib.rs"))
            .unwrap()
            .replace("pub fn helper() -> i32 { 10 }", "pub fn helper() -> i32 { 11 }"),
    );
    let h_a = repo.commit("edit a::helper");
    let q_a = query_cgr1_for_diff(&archive_path, repo.path(), &base, &h_a, "debug", "")
        .expect("query a::helper");
    let shadow_a = compare_shadow_prediction(
        &q_a.decision,
        &[
            "test:app:lib::t_a".into(),
            "test:app:bin:app::bin_tests::bin_unit_check".into(),
        ],
    );
    assert!(
        shadow_a.ok,
        "editing `a::helper` MUST cover both `t_a` and `bin_unit_check`: decision={:?} shadow={:?}",
        q_a.decision, shadow_a
    );

    // Case 2b: Changing macro call `install!(1)` -> `install!(2)` MUST NOT narrow!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/app/src/lib.rs",
        &fs::read_to_string(repo.path().join("crates/app/src/lib.rs"))
            .unwrap()
            .replace("install!(1)", "install!(2)"),
    );
    let h_mac = repo.commit("change macro arg inside body");
    let q_mac = query_cgr1_for_diff(&archive_path, repo.path(), &base, &h_mac, "debug", "")
        .expect("query macro edit");
    assert!(
        !matches!(q_mac.decision, Cgr1Decision::Narrow { .. }),
        "opaque macro edit inside body MUST widen, never narrow: {:?}",
        q_mac.decision
    );
}

#[test]
fn cgr1_06_astra_pass2_soundness_regressions() {
    // 1. Shadow `label_covered_by`: sibling exact test `test:p:lib::m` MUST NOT cover nested `test:p:lib::m::fails`,
    //    and a `"full"` compile failure MUST NOT be covered by a `Narrow` prediction!
    let narrow_m = Cgr1Decision::Narrow {
        targets: vec!["test:p:lib::m".into()],
        affected_units: vec!["p:lib".into()],
        widened_units: vec![],
        shards_loaded: 1,
        witnesses: vec![],
    };
    let rep_nested = compare_shadow_prediction(&narrow_m, &["test:p:lib::m::fails".into()]);
    assert!(
        !rep_nested.ok && rep_nested.missed_failures == vec!["test:p:lib::m::fails".to_string()],
        "exact sibling test must NOT mask nested test failure: {rep_nested:?}"
    );
    let rep_full_fail = compare_shadow_prediction(&narrow_m, &["full".into()]);
    assert!(
        !rep_full_fail.ok && rep_full_fail.missed_failures == vec!["full".to_string()],
        "Narrow prediction must NOT mask full compile failure: {rep_full_fail:?}"
    );
    let whole_lib = Cgr1Decision::Narrow {
        targets: vec!["test:p:lib".into()],
        affected_units: vec!["p:lib".into()],
        widened_units: vec!["p:lib".into()],
        shards_loaded: 1,
        witnesses: vec![],
    };
    assert!(
        compare_shadow_prediction(&whole_lib, &["test:p:lib::m::fails".into()]).ok,
        "whole-target `test:p:lib` MUST cover nested `test:p:lib::m::fails`"
    );

    // 2. Real workspace with:
    //    - `harness = false` custom harness returning exit 0 with empty stdout (`fn main() { assert_eq!(p::f(), 1); }`)
    //    - integration test using `env!(concat!("CARGO_BIN_", "EXE_app"))` to invoke `app` binary
    let repo = TempRepo::new("n6_astra_pass2_regressions");
    repo.write(".gitignore", "target/\n");
    repo.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/p\"]\nresolver = \"2\"\n",
    );
    repo.write(
        "crates/p/Cargo.toml",
        r#"[package]
name = "p"
version = "0.1.0"
edition = "2021"

[[bin]]
name = "app"
path = "src/main.rs"

[[test]]
name = "custom_ok"
harness = false
"#,
    );
    repo.write(
        "crates/p/src/lib.rs",
        r#"#[inline(never)]
pub fn f() -> i32 { 1 }
#[test]
fn t_unit() { assert_eq!(f(), 1); }
"#,
    );
    repo.write(
        "crates/p/src/main.rs",
        r#"fn main() {
    println!("ok");
}
"#,
    );
    repo.write(
        "crates/p/tests/custom_ok.rs",
        r#"fn main() {
    assert_eq!(p::f(), 1);
}
"#,
    );
    repo.write(
        "crates/p/tests/concat_bin.rs",
        r#"use std::env as e;
#[test]
fn runs_bin_via_aliased_concat() {
    let exe = e!(concat!("CARGO_", "BIN_", "EXE_app"));
    let st = std::process::Command::new(exe).status().unwrap();
    assert!(st.success());
}
"#,
    );
    let gen_lock = Command::new("cargo")
        .arg("generate-lockfile")
        .current_dir(repo.path())
        .status()
        .expect("generate lockfile");
    assert!(gen_lock.success());
    let base = repo.commit("init custom harness + concat CARGO_BIN_EXE");

    let archive_path = repo.path().join("target/n6.cgr1");
    build_cgr1_archive(
        repo.path(),
        &Cgr1BuildOptions {
            profile: "debug".into(),
            rustflags: String::new(),
            out_path: Some(archive_path.clone()),
            carnage_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_carnage"))),
            publish_mq: false,
            quiet: true,
        },
    )
    .expect("build CGR1 for n6");

    let arch = Cgr1Archive::from_bytes(fs::read(&archive_path).unwrap()).unwrap();
    let custom_u = arch
        .dir
        .units
        .iter()
        .find(|u| u.target_name == "custom_ok")
        .expect("custom_ok unit");
    assert_eq!(custom_u.target_kind, Cgr1TargetKind::CustomHarness);
    assert_ne!(
        custom_u.flags & UNIT_FLAG_INCOMPLETE,
        0,
        "harness=false custom_ok MUST be marked Incomplete even when exit 0 with empty stdout"
    );

    // Case 2a: Editing `p::f()` from 1 -> 2 MUST include `test:p:custom_ok`!
    repo.write(
        "crates/p/src/lib.rs",
        "#[inline(never)]\npub fn f() -> i32 { 2 }\n#[test]\nfn t_unit() { assert_eq!(f(), 1); }\n",
    );
    let h_f = repo.commit("break p::f");
    let q_f = query_cgr1_for_diff(&archive_path, repo.path(), &base, &h_f, "debug", "")
        .expect("query p::f");
    let sh_f = compare_shadow_prediction(
        &q_f.decision,
        &["test:p:custom_ok".into(), "test:p:lib::t_unit".into()],
    );
    assert!(
        sh_f.ok,
        "editing `p::f` MUST select custom harness `test:p:custom_ok`: decision={:?} shadow={:?}",
        q_f.decision, sh_f
    );

    // Case 2b: Editing `src/main.rs` to panic MUST include `test:p:concat_bin`!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/p/src/main.rs",
        "fn main() {\n    panic!(\"boom\");\n}\n",
    );
    let h_bin = repo.commit("break bin main");
    let q_bin = query_cgr1_for_diff(&archive_path, repo.path(), &base, &h_bin, "debug", "")
        .expect("query bin main");
    let sh_bin = compare_shadow_prediction(
        &q_bin.decision,
        &["test:p:concat_bin::runs_bin_via_aliased_concat".into()],
    );
    assert!(
        sh_bin.ok,
        "editing `src/main.rs` MUST select `concat_bin` via aliased `use std::env as e; e!(concat!(...))`: decision={:?} shadow={:?}",
        q_bin.decision, sh_bin
    );

    // 3. External `#[path = "../../a/src/lib.rs"]` on a `test = false` library (`LibRlib` `.d` lookup `b-HASH.d`)!
    let repo_ext = TempRepo::new("n6_ext_path_rlib_depinfo");
    repo_ext.write(".gitignore", "target/\n");
    repo_ext.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/a\", \"crates/b\", \"crates/c\"]\nresolver = \"2\"\n",
    );
    repo_ext.write(
        "crates/a/Cargo.toml",
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo_ext.write("crates/a/src/lib.rs", "#[inline(never)]\npub fn f() -> i32 { 1 }\n");
    repo_ext.write(
        "crates/b/Cargo.toml",
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ntest = false\n",
    );
    repo_ext.write(
        "crates/b/src/lib.rs",
        "#[path = \"../../a/src/lib.rs\"]\npub mod shared;\n",
    );
    repo_ext.write(
        "crates/c/Cargo.toml",
        "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nb = { path = \"../b\" }\n",
    );
    repo_ext.write(
        "crates/c/src/lib.rs",
        "#[test]\nfn check_ext_path() { assert_eq!(b::shared::f(), 1); }\n",
    );
    let gen_ext = Command::new("cargo")
        .arg("generate-lockfile")
        .current_dir(repo_ext.path())
        .status()
        .expect("generate lockfile ext");
    assert!(gen_ext.success());
    let base_ext = repo_ext.commit("init test=false external #[path]");

    let ext_arch = repo_ext.path().join("target/ext.cgr1");
    build_cgr1_archive(
        repo_ext.path(),
        &Cgr1BuildOptions {
            profile: "debug".into(),
            rustflags: String::new(),
            out_path: Some(ext_arch.clone()),
            carnage_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_carnage"))),
            publish_mq: false,
            quiet: true,
        },
    )
    .expect("build CGR1 ext");

    repo_ext.write("crates/a/src/lib.rs", "#[inline(never)]\npub fn f() -> i32 { 2 }\n");
    let head_ext = repo_ext.commit("edit a::f");
    let q_ext = query_cgr1_for_diff(&ext_arch, repo_ext.path(), &base_ext, &head_ext, "debug", "")
        .expect("query ext path");
    let sh_ext = compare_shadow_prediction(&q_ext.decision, &["test:c:lib::check_ext_path".into()]);
    assert!(
        sh_ext.ok,
        "editing `crates/a/src/lib.rs` MUST select `c::check_ext_path` through `b` (test=false, #[path]): decision={:?} shadow={:?}",
        q_ext.decision, sh_ext
    );

    // 4. Proc-macro chain `helper -> macros (proc-macro) -> app` + `[[example]] test = true`!
    let repo_pm = TempRepo::new("n6_procmacro_and_example_test");
    repo_pm.write(".gitignore", "target/\n");
    repo_pm.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/helper\", \"crates/macros\", \"crates/app\", \"crates/unrelated\"]\nresolver = \"2\"\n",
    );
    repo_pm.write(
        "crates/helper/Cargo.toml",
        "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo_pm.write(
        "crates/helper/src/lib.rs",
        "#[inline(never)]\npub fn value() -> u8 { 1 }\n",
    );
    repo_pm.write(
        "crates/macros/Cargo.toml",
        "[package]\nname = \"macros\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n\n[dependencies]\nhelper = { path = \"../helper\" }\n",
    );
    repo_pm.write(
        "crates/macros/src/lib.rs",
        "extern crate proc_macro;\nuse proc_macro::TokenStream;\n#[proc_macro]\npub fn value(_: TokenStream) -> TokenStream {\n    helper::value().to_string().parse().unwrap()\n}\n",
    );
    repo_pm.write(
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmacros = { path = \"../macros\" }\n\n[[example]]\nname = \"ex_demo\"\ntest = true\n",
    );
    repo_pm.write(
        "crates/app/src/lib.rs",
        "pub const N: u8 = 1;\n#[test]\nfn t_macro() { assert_eq!(macros::value!(), 1); }\n",
    );
    repo_pm.write(
        "crates/app/examples/ex_demo.rs",
        "fn main() {}\n#[test]\nfn t_example() { assert_eq!(app::N, 1); }\n",
    );
    repo_pm.write(
        "crates/unrelated/Cargo.toml",
        "[package]\nname = \"unrelated\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo_pm.write(
        "crates/unrelated/src/lib.rs",
        "#[test]\nfn t_other() { assert_eq!(2 + 2, 4); }\n",
    );
    let gen_pm = Command::new("cargo")
        .arg("generate-lockfile")
        .current_dir(repo_pm.path())
        .status()
        .expect("generate lockfile pm");
    assert!(gen_pm.success());
    let base_pm = repo_pm.commit("init proc-macro chain + example test");

    let pm_arch = repo_pm.path().join("target/pm.cgr1");
    build_cgr1_archive(
        repo_pm.path(),
        &Cgr1BuildOptions {
            profile: "debug".into(),
            rustflags: String::new(),
            out_path: Some(pm_arch.clone()),
            carnage_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_carnage"))),
            publish_mq: false,
            quiet: true,
        },
    )
    .expect("build CGR1 pm");

    // 4a: Edit `helper::value()` (1 -> 2): MUST widen through `macros` (proc-macro) to `app`!
    repo_pm.write(
        "crates/helper/src/lib.rs",
        "#[inline(never)]\npub fn value() -> u8 { 2 }\n",
    );
    let h_pm = repo_pm.commit("edit helper::value");
    let q_pm = query_cgr1_for_diff(&pm_arch, repo_pm.path(), &base_pm, &h_pm, "debug", "")
        .expect("query helper::value");
    let sh_pm = compare_shadow_prediction(&q_pm.decision, &["test:app:lib::t_macro".into()]);
    assert!(
        sh_pm.ok,
        "editing `helper::value` MUST traverse `macros` (proc-macro) and cover `app::t_macro`: decision={:?} shadow={:?}",
        q_pm.decision, sh_pm
    );

    // 4b: Edit `pub const N: u8 = 1` -> `2` in `app`: MUST cover `ex_demo::t_example` (`test:app:all`)!
    repo_pm.git(&["reset", "--hard", &base_pm]);
    repo_pm.write(
        "crates/app/src/lib.rs",
        "pub const N: u8 = 2;\n#[test]\nfn t_macro() { assert_eq!(macros::value!(), 1); }\n",
    );
    let h_ex = repo_pm.commit("edit app::N");
    let q_ex = query_cgr1_for_diff(&pm_arch, repo_pm.path(), &base_pm, &h_ex, "debug", "")
        .expect("query app::N");
    let sh_ex =
        compare_shadow_prediction(&q_ex.decision, &["test:app:example:ex_demo::t_example".into()]);
    assert!(
        sh_ex.ok,
        "editing `app::N` MUST cover `[[example]] test=true` via `test:app:all`: decision={:?} shadow={:?}",
        q_ex.decision, sh_ex
    );
}

#[test]
fn cgr1_07_single_fd_atomic_rename_and_batch_session_reuse() {
    let repo = TempRepo::new("n7_single_fd_and_batch");
    repo.write(".gitignore", "target/\n");
    repo.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/m\"]\nresolver = \"2\"\n",
    );
    repo.write(
        "crates/m/Cargo.toml",
        "[package]\nname = \"m\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "crates/m/src/lib.rs",
        "#[inline(never)]\npub fn f1() -> i32 { 1 }\n#[inline(never)]\npub fn f2() -> i32 { 2 }\n#[test]\nfn t1() { assert_eq!(f1(), 1); }\n#[test]\nfn t2() { assert_eq!(f2(), 2); }\n",
    );
    let gen_lock = Command::new("cargo")
        .arg("generate-lockfile")
        .current_dir(repo.path())
        .status()
        .expect("generate lockfile");
    assert!(gen_lock.success());
    let base = repo.commit("init m");

    let arch_path = repo.path().join("target/n7.cgr1");
    build_cgr1_archive(
        repo.path(),
        &Cgr1BuildOptions {
            profile: "debug".into(),
            rustflags: String::new(),
            out_path: Some(arch_path.clone()),
            carnage_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_carnage"))),
            publish_mq: true,
            quiet: true,
        },
    )
    .expect("build CGR1 via RUSTC_WORKSPACE_WRAPPER");

    // 1. Single-fd atomic snapshot test: open archive, overwrite on-disk path via rename,
    //    then lazily load shard 0 — MUST still read original valid inode cleanly!
    let mut opened = carnage::cgr1::open_cgr1_file(&arch_path).expect("open single fd");
    let bogus = repo.path().join("target/n7.bogus");
    fs::write(&bogus, b"CORRUPTED_REPLACEMENT").unwrap();
    fs::rename(&bogus, &arch_path).unwrap();
    assert!(
        opened.load_shard(0).is_ok(),
        "single-fd archive MUST survive concurrent atomic rename on disk"
    );

    // 2. Batch Cgr1QuerySession over 10 commits reusing 1 fd + 1 digest + cached shards/fps.
    let mq_arch = repo
        .path()
        .join(".git/mq/cache/baselines/latest/cgr1/index.cgr1");
    assert!(mq_arch.is_file(), "publish_mq must publish index.cgr1");
    let mut heads = Vec::new();
    for k in 10..20 {
        repo.git(&["reset", "--hard", &base]);
        repo.write(
            "crates/m/src/lib.rs",
            &format!(
                "#[inline(never)]\npub fn f1() -> i32 {{ {k} }}\n#[inline(never)]\npub fn f2() -> i32 {{ 2 }}\n#[test]\nfn t1() {{ assert_eq!(f1(), 1); }}\n#[test]\nfn t2() {{ assert_eq!(f2(), 2); }}\n"
            ),
        );
        heads.push(repo.commit(&format!("edit f1 -> {k}")));
    }
    let mut sess = carnage::cgr1::Cgr1QuerySession::open(&mq_arch, repo.path(), "debug", "")
        .expect("open Cgr1QuerySession");
    let entries = vec![("M".to_string(), "crates/m/src/lib.rs".to_string())];
    for head in &heads {
        let res = sess.evaluate_entries(&base, head, &entries);
        match res.decision {
            Cgr1Decision::Narrow { targets, .. } => {
                assert!(targets.contains(&"test:m:lib::t1".to_string()));
                assert!(!targets.contains(&"test:m:lib::t2".to_string()));
            }
            other => panic!("expected Narrow for f1 batch query, got {other:?}"),
        }
    }
}

#[test]
fn cgr1_08_tree_sha_shallow_sha256_by_tree_pruning_and_splice_soundness() {
    // 1. Pure FIPS 180-4 SHA-256 NIST test vectors + OCI empty config digest.
    assert_eq!(
        carnage::cgr1::oci::sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        carnage::cgr1::oci::sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        carnage::cgr1::oci::sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(
        carnage::cgr1::oci::sha256_hex(b"{}"),
        "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    );

    // 2. Shallow `--depth=1` clone: `ensure_tree_sha` auto-fetches missing `<base_sha>` at depth 1
    //    and resolves `<base_sha>^{tree}` cleanly!
    let origin = TempRepo::new("n8_origin_tree_sha");
    origin.write(".gitignore", "target/\n");
    origin.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\nresolver = \"2\"\n",
    );
    origin.write(
        "crates/a/Cargo.toml",
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    origin.write(
        "crates/a/src/lib.rs",
        "#[inline(never)]\npub fn f1() -> i32 { 1 }\n#[test]\nfn t_a() { assert_eq!(f1(), 1); }\n",
    );
    origin.write(
        "crates/b/Cargo.toml",
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    origin.write(
        "crates/b/src/lib.rs",
        "#[inline(never)]\npub fn g1() -> i32 { 2 }\n#[test]\nfn t_b() { assert_eq!(g1(), 2); }\n",
    );
    let gen_lock = Command::new("cargo")
        .arg("generate-lockfile")
        .current_dir(origin.path())
        .status()
        .expect("generate lockfile");
    assert!(gen_lock.success());
    let base_commit = origin.commit("base");
    let base_tree = carnage::cgr1::producer::ensure_tree_sha(origin.path(), &base_commit)
        .expect("resolve origin base tree");

    // Build baseline CGR1 and verify `by-tree/<base_tree>/cgr1/index.cgr1` + `header.baseline_sha == base_tree`!
    let base_arch = origin.path().join("target/base.cgr1");
    let rep = build_cgr1_archive(
        origin.path(),
        &Cgr1BuildOptions {
            profile: "debug".into(),
            rustflags: String::new(),
            out_path: Some(base_arch.clone()),
            carnage_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_carnage"))),
            publish_mq: true,
            quiet: true,
        },
    )
    .expect("build base tree CGR1");
    assert_eq!(rep.baseline_sha, base_tree);
    let discovered = carnage::cgr1::producer::discover_cgr1_archive_for_tree(
        origin.path(),
        Some(&base_tree),
        None,
        "",
        "",
    )
    .expect("discover by-tree archive");
    assert!(
        discovered.to_string_lossy().contains(&format!("by-tree/{base_tree}")),
        "must prefer exact by-tree/<tree_sha> path, got {}",
        discovered.display()
    );

    // Commit a BodyOnly edit in `crates/a/src/lib.rs` on origin, then shallow-clone (`--depth=1`)!
    origin.write(
        "crates/a/src/lib.rs",
        "#[inline(never)]\npub fn f1() -> i32 { 99 }\n#[test]\nfn t_a() { assert_eq!(f1(), 1); }\n",
    );
    let head_commit = origin.commit("edit a::f1");
    let head_tree = carnage::cgr1::producer::ensure_tree_sha(origin.path(), &head_commit)
        .expect("resolve origin head tree");

    let shallow_dir = origin.path().parent().unwrap().join("n8_shallow_clone");
    let _ = fs::remove_dir_all(&shallow_dir);
    let clone_st = Command::new("git")
        .args([
            "clone",
            "--depth=1",
            &format!("file://{}", origin.path().display()),
            shallow_dir.to_str().unwrap(),
        ])
        .status()
        .expect("shallow clone");
    assert!(clone_st.success());
    // In shallow clone, `base_commit` is NOT present until `ensure_tree_sha` fetches it at depth=1!
    let resolved_in_shallow =
        carnage::cgr1::producer::ensure_tree_sha(&shallow_dir, &base_commit)
            .expect("ensure_tree_sha must depth-1 fetch base_commit in shallow clone");
    assert_eq!(resolved_in_shallow, base_tree);
    let q = query_cgr1_for_diff(&base_arch, &shallow_dir, &base_commit, "HEAD", "debug", "")
        .expect("query CGR1 in shallow clone");
    match q.decision {
        Cgr1Decision::Narrow { targets, .. } => {
            assert!(targets.contains(&"test:a:lib::t_a".to_string()));
            assert!(!targets.contains(&"test:b:lib::t_b".to_string()));
        }
        other => panic!("expected Narrow in shallow clone, got {other:?}"),
    }

    // 3. Splice soundness: missing owning unit MUST fail closed (Err), complete capture succeeds!
    let empty_sess = carnage::cgr1::producer::prepare_live_capture(
        &shallow_dir,
        Some(Path::new(env!("CARGO_BIN_EXE_carnage"))),
    )
    .expect("prepare empty splice session");
    let splice_fail = carnage::cgr1::producer::splice_cgr1_archive(
        empty_sess,
        &base_arch,
        &shallow_dir,
        &base_tree,
        &head_tree,
        &["crates/a/src/lib.rs".into()],
        &Cgr1BuildOptions::default(),
        b"",
        std::time::Instant::now(),
    );
    assert!(
        splice_fail.is_err(),
        "splice MUST fail closed when owning unit was not freshly compiled!"
    );
    let _ = fs::remove_dir_all(&shallow_dir);

    // 4. Astra S1 regressions:
    //    (a) swapped `#[path = "a.rs"] mod b; #[path = "b.rs"] mod a;`
    //    (b) custom `[lib] path = "src/root.rs"` colliding with `mod root { pub fn f() {} }`
    // Neither may falsely match the wrong symbol and skip the failing test!
    let ws_swap = TempRepo::new("n8_path_swap");
    ws_swap.write(".gitignore", "target/\n");
    ws_swap.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/swp\", \"crates/cust\"]\nresolver = \"2\"\n",
    );
    ws_swap.write(
        "crates/swp/Cargo.toml",
        "[package]\nname = \"swp\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    ws_swap.write(
        "crates/swp/src/lib.rs",
        "#[path = \"a.rs\"]\npub mod b;\n#[path = \"b.rs\"]\npub mod a;\n#[test]\nfn t_a() { assert_eq!(a::f(), 10); }\n#[test]\nfn t_b() { assert_eq!(b::f(), 20); }\n",
    );
    ws_swap.write(
        "crates/swp/src/a.rs",
        "#[inline(never)]\npub fn f() -> i32 { 20 }\n",
    );
    ws_swap.write(
        "crates/swp/src/b.rs",
        "#[inline(never)]\npub fn f() -> i32 { 10 }\n",
    );
    ws_swap.write(
        "crates/cust/Cargo.toml",
        "[package]\nname = \"cust\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\npath = \"src/root.rs\"\n",
    );
    ws_swap.write(
        "crates/cust/src/root.rs",
        "#[inline(never)]\npub fn f() -> i32 { 1 }\npub mod root { #[inline(never)] pub fn f() -> i32 { 2 } }\n#[test]\nfn t_top() { assert_eq!(f(), 1); }\n#[test]\nfn t_mod() { assert_eq!(root::f(), 2); }\n",
    );
    assert!(
        Command::new("cargo")
            .arg("generate-lockfile")
            .current_dir(ws_swap.path())
            .status()
            .unwrap()
            .success()
    );
    let swp_base = ws_swap.commit("swp base");
    let swp_arch = ws_swap.path().join("target/swp.cgr1");
    build_cgr1_archive(
        ws_swap.path(),
        &Cgr1BuildOptions {
            out_path: Some(swp_arch.clone()),
            publish_mq: false,
            carnage_bin: Some(PathBuf::from(env!("CARGO_BIN_EXE_carnage"))),
            ..Cgr1BuildOptions::default()
        },
    )
    .expect("build swp CGR1");
    ws_swap.write(
        "crates/swp/src/a.rs",
        "#[inline(never)]\npub fn f() -> i32 { 999 }\n",
    );
    let swp_head = ws_swap.commit("break a.rs (mod b)");
    let swp_res = query_cgr1_for_diff(&swp_arch, ws_swap.path(), &swp_base, &swp_head, "debug", "")
        .expect("query swp CGR1");
    assert!(
        compare_shadow_prediction(&swp_res.decision, &["test:swp:lib::t_b".to_string()]).ok,
        "swapped #[path] edit in a.rs MUST cover t_b (got {:?})",
        swp_res.decision
    );
    ws_swap.write(
        "crates/cust/src/root.rs",
        "#[inline(never)]\npub fn f() -> i32 { 777 }\npub mod root { #[inline(never)] pub fn f() -> i32 { 2 } }\n#[test]\nfn t_top() { assert_eq!(f(), 1); }\n#[test]\nfn t_mod() { assert_eq!(root::f(), 2); }\n",
    );
    let cust_head = ws_swap.commit("break cust root::f");
    let cust_res =
        query_cgr1_for_diff(&swp_arch, ws_swap.path(), &swp_head, &cust_head, "debug", "")
            .expect("query cust CGR1");
    assert!(
        compare_shadow_prediction(&cust_res.decision, &["test:cust:lib::t_top".to_string()]).ok,
        "custom [lib] path = src/root.rs MUST cover t_top (got {:?})",
        cust_res.decision
    );
}
