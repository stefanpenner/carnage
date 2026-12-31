//! Categorical Nemesis Soundness Suite for `CGR1` (Gaps #1–#12).
//!
//! Exercises real `rustc`/`cargo` builds AND synthetic ELF64/Mach-O 64 object parsers against:
//!  1. Non-standard custom `#[link_section = ...]` / distributed slices + `.fini_array` / `__mod_term_func`
//!  2. Exported unmangled C / FFI symbols (`#[no_mangle]`, dotted `#[export_name = "plugin.value"]`)
//!  3. `#[global_allocator]` (`__rg_alloc` / `__rust_alloc`) transitive helper edits
//!  4. Target-scoped symbol matching (`tests/it.rs` `fn leaf()` vs `src/lib.rs` `pub fn leaf()`)
//!  5. Partial PR `splice_cgr1_archive` preserving cross-unit `bridge_id`s AND rebuilding `bin_to_consumers`
//!  6. Synthetic ELF64 parser torture: `.fini_array`, custom `SHF_ALLOC`, `STT_GNU_IFUNC`, `SHN_COMMON`,
//!     `SHN_XINDEX` (`Incomplete`), `SHT_RELR` (`Incomplete`), identical-offset data aliases,
//!     shared `.data` named-symbol addends (`slots + 8 -> second`), exported unmangled C symbols
//!  7. Synthetic Mach-O 64 parser torture: `ltmp0` + `_wrapper` at offset 0, missing
//!     `MH_SUBSECTIONS_VIA_SYMBOLS`, `N_INDR` indirect alias, `ARM64_RELOC_ADDEND`, scattered relocs
//!     (`Incomplete`), `S_MOD_TERM_FUNC_POINTERS`, custom `(__DATA, __my_hooks)`, exported unmangled C symbols
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use carnage::cgr1::eval::{Cgr1Decision, compare_shadow_prediction};
use carnage::cgr1::obj_reloc::{ObjParseOutcome, parse_object_or_archive};
use carnage::cgr1::producer::{
    Cgr1BuildOptions, build_cgr1_archive, ensure_tree_sha, prepare_live_capture,
    query_cgr1_for_diff, splice_cgr1_archive,
};
use carnage::cgr1::wire::{NODE_FLAG_COLLAPSED_SECTION, NODE_FLAG_INIT_ROOT};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempRepo {
    dir: PathBuf,
}

impl TempRepo {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "carnage_cgr1_cat_{tag}_{}_{n}",
            std::process::id()
        ));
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

    fn generate_lockfile(&self) {
        let st = Command::new("cargo")
            .arg("generate-lockfile")
            .current_dir(&self.dir)
            .status()
            .expect("cargo generate-lockfile");
        assert!(st.success());
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn carnage_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_carnage"))
}

#[test]
fn nemesis_01_custom_link_section_and_exported_c_and_global_allocator() {
    let repo = TempRepo::new("runtime_roots");
    repo.write(".gitignore", "target/\n");
    repo.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/custom_sec\", \"crates/c_exports\", \"crates/alloc_crate\"]\nresolver = \"2\"\n",
    );

    // 1. Custom `#[link_section]` (distributed slice pattern like `linkme` / `inventory`).
    let link_sec = if cfg!(target_os = "macos") {
        "__DATA,__my_hooks"
    } else {
        "my_hooks"
    };
    repo.write(
        "crates/custom_sec/Cargo.toml",
        "[package]\nname = \"custom_sec\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "crates/custom_sec/src/lib.rs",
        &format!(
            "#[inline(never)]\npub fn hook_leaf() -> u8 {{ 1 }}\nextern \"C\" fn hook_entry() -> u8 {{ hook_leaf() }}\n#[used]\n#[link_section = \"{link_sec}\"]\nstatic HOOK_SLOT: extern \"C\" fn() -> u8 = hook_entry;\n#[test]\nfn t_unrelated() {{ assert_eq!(2 + 2, 4); }}\n"
        ),
    );

    // 2. Exported unmangled C entry points (`#[no_mangle]` + dotted `#[export_name = "plugin.value"]`).
    repo.write(
        "crates/c_exports/Cargo.toml",
        "[package]\nname = \"c_exports\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "crates/c_exports/src/lib.rs",
        r#"#[inline(never)]
pub fn leaf_nomangle() -> u8 { 1 }
#[inline(never)]
pub fn leaf_dotted() -> u8 { 2 }
#[inline(never)]
pub fn leaf_normal() -> u8 { 3 }
#[no_mangle]
pub extern "C" fn plugin_value() -> u8 { leaf_nomangle() }
#[export_name = "plugin.value"]
pub extern "C" fn dotted_plugin() -> u8 { leaf_dotted() }
#[test]
fn t_normal() { assert_eq!(leaf_normal(), 3); }
#[test]
fn t_other() { assert_eq!(1 + 1, 2); }
"#,
    );

    // 3. `#[global_allocator]` calling a concrete helper.
    repo.write(
        "crates/alloc_crate/Cargo.toml",
        "[package]\nname = \"alloc_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "crates/alloc_crate/src/lib.rs",
        r#"use std::alloc::{GlobalAlloc, Layout, System};
#[inline(never)]
pub fn alloc_hook(size: usize) -> usize { size }
struct CountingAlloc;
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = alloc_hook(layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}
#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;
#[test]
fn t_alloc_user() {
    let v = vec![1u8, 2, 3];
    assert_eq!(v.len(), 3);
}
"#,
    );

    repo.generate_lockfile();
    let base = repo.commit("base runtime roots");
    let arch = repo.path().join("target/roots.cgr1");
    build_cgr1_archive(
        repo.path(),
        &Cgr1BuildOptions {
            out_path: Some(arch.clone()),
            publish_mq: false,
            carnage_bin: Some(carnage_bin()),
            ..Cgr1BuildOptions::default()
        },
    )
    .expect("build runtime roots CGR1");

    // 1a: Edit `custom_sec::hook_leaf` -> MUST widen and cover `t_unrelated`!
    repo.write(
        "crates/custom_sec/src/lib.rs",
        &format!(
            "#[inline(never)]\npub fn hook_leaf() -> u8 {{ 99 }}\nextern \"C\" fn hook_entry() -> u8 {{ hook_leaf() }}\n#[used]\n#[link_section = \"{link_sec}\"]\nstatic HOOK_SLOT: extern \"C\" fn() -> u8 = hook_entry;\n#[test]\nfn t_unrelated() {{ assert_eq!(2 + 2, 4); }}\n"
        ),
    );
    let h1 = repo.commit("edit custom link_section leaf");
    let q1 = query_cgr1_for_diff(&arch, repo.path(), &base, &h1, "debug", "").unwrap();
    assert!(
        compare_shadow_prediction(&q1.decision, &["test:custom_sec:lib::t_unrelated".into()]).ok,
        "custom #[link_section] helper edit MUST widen to cover crate tests: {:?}",
        q1.decision
    );

    // 2a: Edit `c_exports::leaf_nomangle` -> MUST widen via `plugin_value` INIT_ROOT!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/c_exports/src/lib.rs",
        r#"#[inline(never)]
pub fn leaf_nomangle() -> u8 { 99 }
#[inline(never)]
pub fn leaf_dotted() -> u8 { 2 }
#[inline(never)]
pub fn leaf_normal() -> u8 { 3 }
#[no_mangle]
pub extern "C" fn plugin_value() -> u8 { leaf_nomangle() }
#[export_name = "plugin.value"]
pub extern "C" fn dotted_plugin() -> u8 { leaf_dotted() }
#[test]
fn t_normal() { assert_eq!(leaf_normal(), 3); }
#[test]
fn t_other() { assert_eq!(1 + 1, 2); }
"#,
    );
    let h2a = repo.commit("edit no_mangle helper");
    let q2a = query_cgr1_for_diff(&arch, repo.path(), &base, &h2a, "debug", "").unwrap();
    assert!(
        compare_shadow_prediction(&q2a.decision, &["test:c_exports:lib::t_other".into()]).ok,
        "helper called by #[no_mangle] export MUST widen: {:?}",
        q2a.decision
    );

    // 2b: Edit `c_exports::leaf_dotted` -> MUST widen via dotted `#[export_name = "plugin.value"]`!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/c_exports/src/lib.rs",
        r#"#[inline(never)]
pub fn leaf_nomangle() -> u8 { 1 }
#[inline(never)]
pub fn leaf_dotted() -> u8 { 99 }
#[inline(never)]
pub fn leaf_normal() -> u8 { 3 }
#[no_mangle]
pub extern "C" fn plugin_value() -> u8 { leaf_nomangle() }
#[export_name = "plugin.value"]
pub extern "C" fn dotted_plugin() -> u8 { leaf_dotted() }
#[test]
fn t_normal() { assert_eq!(leaf_normal(), 3); }
#[test]
fn t_other() { assert_eq!(1 + 1, 2); }
"#,
    );
    let h2b = repo.commit("edit dotted export_name helper");
    let q2b = query_cgr1_for_diff(&arch, repo.path(), &base, &h2b, "debug", "").unwrap();
    assert!(
        compare_shadow_prediction(&q2b.decision, &["test:c_exports:lib::t_other".into()]).ok,
        "helper called by dotted #[export_name] MUST widen: {:?}",
        q2b.decision
    );

    // 2c: Negative check — editing `leaf_normal` (NOT reachable from exports) STILL narrows cleanly!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/c_exports/src/lib.rs",
        r#"#[inline(never)]
pub fn leaf_nomangle() -> u8 { 1 }
#[inline(never)]
pub fn leaf_dotted() -> u8 { 2 }
#[inline(never)]
pub fn leaf_normal() -> u8 { 99 }
#[no_mangle]
pub extern "C" fn plugin_value() -> u8 { leaf_nomangle() }
#[export_name = "plugin.value"]
pub extern "C" fn dotted_plugin() -> u8 { leaf_dotted() }
#[test]
fn t_normal() { assert_eq!(leaf_normal(), 3); }
#[test]
fn t_other() { assert_eq!(1 + 1, 2); }
"#,
    );
    let h2c = repo.commit("edit normal leaf");
    let q2c = query_cgr1_for_diff(&arch, repo.path(), &base, &h2c, "debug", "").unwrap();
    match &q2c.decision {
        Cgr1Decision::Narrow { targets, .. } => {
            assert!(targets.contains(&"test:c_exports:lib::t_normal".to_string()));
            assert!(!targets.contains(&"test:c_exports:lib::t_other".to_string()));
        }
        other => panic!("normal leaf should still narrow cleanly, got {other:?}"),
    }

    // 3a: Edit `alloc_crate::alloc_hook` -> MUST widen via `#[global_allocator]` INIT_ROOT!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/alloc_crate/src/lib.rs",
        r#"use std::alloc::{GlobalAlloc, Layout, System};
#[inline(never)]
pub fn alloc_hook(size: usize) -> usize { size.wrapping_add(1) }
struct CountingAlloc;
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = alloc_hook(layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}
#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;
#[test]
fn t_alloc_user() {
    let v = vec![1u8, 2, 3];
    assert_eq!(v.len(), 3);
}
"#,
    );
    let h3 = repo.commit("edit global_allocator helper");
    let q3 = query_cgr1_for_diff(&arch, repo.path(), &base, &h3, "debug", "").unwrap();
    assert!(
        compare_shadow_prediction(&q3.decision, &["test:alloc_crate:lib::t_alloc_user".into()]).ok,
        "helper called by #[global_allocator] MUST widen: {:?}",
        q3.decision
    );
}

#[test]
fn nemesis_02_target_scoped_symbol_matching_and_partial_splice_invariants() {
    // Tests Gap #12 (tests/it.rs `fn leaf()` vs src/lib.rs `pub fn leaf()`) AND
    // Gaps #10 & #11 (partial splice preserving cross-unit bridges + rebuilding bin_to_consumers).
    let repo = TempRepo::new("target_and_splice");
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
name = "p_cli"
path = "src/main.rs"
"#,
    );
    repo.write(
        "crates/p/src/lib.rs",
        r#"#[inline(never)]
pub fn leaf() -> u8 { 9 }
#[inline(never)]
pub fn api() -> u8 { leaf() }
#[inline(never)]
pub fn other() -> u8 { 10 }
"#,
    );
    repo.write(
        "crates/p/src/main.rs",
        r#"#[inline(never)]
fn msg() -> &'static str { "ok" }
fn main() { println!("{}", msg()); }
"#,
    );
    repo.write(
        "crates/p/tests/it.rs",
        r#"#[inline(never)]
fn leaf() -> u8 { 1 }
#[test]
fn catches() { assert_eq!(leaf(), 1); }
#[test]
fn decoy() { assert_eq!(p::leaf(), 9); }
"#,
    );
    repo.write(
        "crates/p/tests/a.rs",
        r#"#[inline(never)]
fn probe() -> u8 { p::other() }
#[test]
fn a() { assert_eq!(probe(), 10); }
"#,
    );
    repo.write(
        "crates/p/tests/b.rs",
        r#"#[test]
fn b() { assert_eq!(p::api(), 9); }
"#,
    );

    repo.generate_lockfile();
    let base = repo.commit("base p");
    let base_tree = ensure_tree_sha(repo.path(), &base).unwrap();
    let base_arch = repo.path().join("target/base.cgr1");
    build_cgr1_archive(
        repo.path(),
        &Cgr1BuildOptions {
            out_path: Some(base_arch.clone()),
            publish_mq: false,
            carnage_bin: Some(carnage_bin()),
            ..Cgr1BuildOptions::default()
        },
    )
    .expect("build base CGR1");

    // 1. Gap #12: edit `tests/it.rs`'s local `leaf()` -> MUST select `catches` (NOT falsely match `p::leaf` -> `decoy`!).
    repo.write(
        "crates/p/tests/it.rs",
        r#"#[inline(never)]
fn leaf() -> u8 { 2 }
#[test]
fn catches() { assert_eq!(leaf(), 1); }
#[test]
fn decoy() { assert_eq!(p::leaf(), 9); }
"#,
    );
    let h_it = repo.commit("edit tests/it.rs leaf");
    let q_it = query_cgr1_for_diff(&base_arch, repo.path(), &base, &h_it, "debug", "").unwrap();
    assert!(
        compare_shadow_prediction(&q_it.decision, &["test:p:it::catches".into()]).ok,
        "editing tests/it.rs::leaf MUST cover test:p:it::catches (got {:?})",
        q_it.decision
    );
    if let Cgr1Decision::Narrow { targets, .. } = &q_it.decision {
        assert!(
            !targets.contains(&"test:p:it::decoy".to_string()),
            "tests/it.rs::leaf must NOT falsely collide with p::leaf decoy: {targets:?}"
        );
    }

    // 2. Gaps #10 & #11: Partial PR splice (edit `other()` in lib.rs AND add `current_exe()` in `tests/a.rs`),
    //    compiling ONLY `p` lib + `tests/a.rs` (NOT `tests/b.rs` and NOT `p_cli` bin!).
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/p/src/lib.rs",
        r#"#[inline(never)]
pub fn leaf() -> u8 { 9 }
#[inline(never)]
pub fn api() -> u8 { leaf() }
#[inline(never)]
pub fn other() -> u8 { 11 }
"#,
    );
    repo.write(
        "crates/p/tests/a.rs",
        r#"#[inline(never)]
fn probe() -> u8 {
    let _ = std::env::current_exe();
    p::other()
}
#[test]
fn a() { assert_eq!(probe(), 10); }
"#,
    );
    let h_pr1 = repo.commit("pr1 edit other + add current_exe in tests/a");
    let pr1_tree = ensure_tree_sha(repo.path(), &h_pr1).unwrap();

    // 2a-neg: Attempting to splice a `CARGO_INCREMENTAL=1` build (different crate disambiguator!)
    //         into a `CARGO_INCREMENTAL=0` archive MUST fail closed!
    let sess_incr = prepare_live_capture(repo.path(), Some(&carnage_bin())).unwrap();
    let out_incr = Command::new("cargo")
        .args(["test", "--no-run", "-p", "p", "--lib", "--test", "a", "--message-format=json"])
        .current_dir(repo.path())
        .env("CARGO_TARGET_DIR", repo.path().join("target/incr_drift"))
        .env("RUSTC_WRAPPER", "")
        .env("RUSTC_WORKSPACE_WRAPPER", &sess_incr.rustc_shim)
        .env("CARNAGE_LINK_SHIM", &sess_incr.link_shim)
        .env("CARNAGE_LINK_CAPTURE_DIR", &sess_incr.cap_dir)
        .env("CARNAGE_LINK_TARGET_PREFIX", &sess_incr.target_prefix)
        .env("CARGO_INCREMENTAL", "1")
        .output()
        .expect("selective incr=1 cargo test --no-run");
    assert!(out_incr.status.success(), "{}", String::from_utf8_lossy(&out_incr.stderr));
    let splice_drift_res = splice_cgr1_archive(
        sess_incr,
        &base_arch,
        repo.path(),
        &base_tree,
        &pr1_tree,
        &["crates/p/src/lib.rs".into(), "crates/p/tests/a.rs".into()],
        &Cgr1BuildOptions {
            out_path: Some(repo.path().join("target/drift_should_fail.cgr1")),
            publish_mq: false,
            carnage_bin: Some(carnage_bin()),
            ..Cgr1BuildOptions::default()
        },
        &out_incr.stdout,
        Instant::now(),
    );
    assert!(
        splice_drift_res.is_err(),
        "splicing CARGO_INCREMENTAL=1 shard into CARGO_INCREMENTAL=0 base MUST fail closed on bridge_id drift!"
    );

    // Run selective capture with matching `CARGO_INCREMENTAL=0` compiling ONLY `--lib` + `--test a`
    // (leaving `tests/b.rs` untouched in base!).
    let sess = prepare_live_capture(repo.path(), Some(&carnage_bin())).unwrap();
    let out = Command::new("cargo")
        .args(["test", "--no-run", "-p", "p", "--lib", "--test", "a", "--message-format=json"])
        .current_dir(repo.path())
        .env("RUSTC_WORKSPACE_WRAPPER", &sess.rustc_shim)
        .env("CARNAGE_LINK_SHIM", &sess.link_shim)
        .env("CARNAGE_LINK_CAPTURE_DIR", &sess.cap_dir)
        .env("CARNAGE_LINK_TARGET_PREFIX", &sess.target_prefix)
        .env("CARGO_INCREMENTAL", "0")
        .output()
        .expect("selective cargo test --no-run");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let spliced_arch = repo.path().join("target/spliced.cgr1");
    splice_cgr1_archive(
        sess,
        &base_arch,
        repo.path(),
        &base_tree,
        &pr1_tree,
        &["crates/p/src/lib.rs".into(), "crates/p/tests/a.rs".into()],
        &Cgr1BuildOptions {
            out_path: Some(spliced_arch.clone()),
            publish_mq: false,
            carnage_bin: Some(carnage_bin()),
            ..Cgr1BuildOptions::default()
        },
        &out.stdout,
        Instant::now(),
    )
    .expect("splice partial PR shards cleanly");

    // 2a (Gap #10): Edit `leaf()` on top of `h_pr1` -> MUST STILL reach retained `test:p:b::b` via `api` bridge!
    repo.write(
        "crates/p/src/lib.rs",
        r#"#[inline(never)]
pub fn leaf() -> u8 { 77 }
#[inline(never)]
pub fn api() -> u8 { leaf() }
#[inline(never)]
pub fn other() -> u8 { 11 }
"#,
    );
    let h_pr2 = repo.commit("pr2 edit leaf");
    let q_pr2 = query_cgr1_for_diff(&spliced_arch, repo.path(), &h_pr1, &h_pr2, "debug", "").unwrap();
    assert!(
        compare_shadow_prediction(&q_pr2.decision, &["test:p:b::b".into()]).ok,
        "partial splice MUST preserve cross-unit bridge from lib::api to retained test:p:b::b (got {:?})",
        q_pr2.decision
    );

    // 2b (Gap #11): Edit `src/main.rs` (`p_cli` binary) on top of `h_pr1` -> MUST cover `test:p:a` via rebuilt `bin_to_consumers`!
    repo.git(&["reset", "--hard", &h_pr1]);
    repo.write(
        "crates/p/src/main.rs",
        r#"#[inline(never)]
fn msg() -> &'static str { "broken" }
fn main() { println!("{}", msg()); }
"#,
    );
    let h_bin = repo.commit("pr3 edit p_cli binary");
    let q_bin = query_cgr1_for_diff(&spliced_arch, repo.path(), &h_pr1, &h_bin, "debug", "").unwrap();
    assert!(
        compare_shadow_prediction(&q_bin.decision, &["test:p:a::a".into()]).ok,
        "partial splice MUST rebuild bin_to_consumers so editing p_cli covers tests/a.rs (got {:?})",
        q_bin.decision
    );
}

fn push_cstr(buf: &mut Vec<u8>, s: &str) -> u32 {
    let off = buf.len() as u32;
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    off
}

#[derive(Clone, Copy)]
struct SyntheticElfOpts {
    with_fini_array: bool,
    with_custom_alloc_sec: bool,
    with_ifunc: bool,
    with_exported_c: bool,
    with_data_aliases_and_addend: bool,
    with_shn_xindex: bool,
    with_sht_relr: bool,
}

fn build_synthetic_elf64_torture(o: SyntheticElfOpts) -> Vec<u8> {
    let mut shstr = vec![0u8];
    let mut strtab = vec![0u8];
    let mut syms: Vec<u8> = vec![0u8; 24]; // sym 0 = NULL
    let add_sym = |syms: &mut Vec<u8>, st: &mut Vec<u8>, name: &str, bind: u8, typ: u8, shndx: u16, val: u64| -> u32 {
        let idx = (syms.len() / 24) as u32;
        let nm = push_cstr(st, name);
        syms.extend_from_slice(&nm.to_le_bytes());
        syms.push((bind << 4) | (typ & 0x0f));
        syms.push(0);
        syms.extend_from_slice(&shndx.to_le_bytes());
        syms.extend_from_slice(&val.to_le_bytes());
        syms.extend_from_slice(&8u64.to_le_bytes());
        idx
    };

    // Sec 1: .text.leaf (exec), Sec 2: .data (shared data), Sec 3: .fini_array / hooks / .relr.dyn
    // Sec 4: .rela.sec3, Sec 5: .rela.data, Sec 6: .text.caller, Sec 7: .rela.text.caller
    let nm_text = push_cstr(&mut shstr, ".text.leaf");
    let nm_data = push_cstr(&mut shstr, ".data");
    let nm_sec3 = push_cstr(
        &mut shstr,
        if o.with_fini_array {
            ".fini_array"
        } else if o.with_custom_alloc_sec {
            "hooks"
        } else {
            ".rodata.ok"
        },
    );
    let nm_rela3 = push_cstr(&mut shstr, ".rela.sec3");
    let nm_rela_data = push_cstr(&mut shstr, ".rela.data");
    let nm_caller = push_cstr(&mut shstr, ".text.caller");
    let nm_rela_caller = push_cstr(&mut shstr, ".rela.text.caller");
    let nm_symtab = push_cstr(&mut shstr, ".symtab");
    let nm_strtab = push_cstr(&mut shstr, ".strtab");
    let nm_shstr = push_cstr(&mut shstr, ".shstrtab");

    let leaf_idx = add_sym(&mut syms, &mut strtab, "_ZN1p4leaf17h0000000000000001E", 1, 2, 1, 0);
    let _c_idx = if o.with_exported_c {
        add_sym(&mut syms, &mut strtab, "plugin_export", 1, 2, 1, 0)
    } else {
        0
    };
    let _ifunc_idx = if o.with_ifunc {
        add_sym(&mut syms, &mut strtab, "_ZN1p8resolver17h0000000000000002E", 1, 10, 1, 0)
    } else {
        0
    };
    if o.with_shn_xindex {
        add_sym(&mut syms, &mut strtab, "xidx_sym", 1, 2, 0xFFFF, 0);
    }

    // Shared .data symbols: `aaa` and `zzz` BOTH at offset 0 (alias!), `second` at offset 8.
    let aaa_idx = add_sym(&mut syms, &mut strtab, "aaa", 2, 1, 2, 0);
    let _zzz_idx = add_sym(&mut syms, &mut strtab, "zzz", 1, 1, 2, 0);
    let _second_idx = add_sym(&mut syms, &mut strtab, "second", 1, 1, 2, 8);
    let _caller_idx = add_sym(&mut syms, &mut strtab, "_ZN1p6caller17h0000000000000003E", 1, 2, 6, 0);

    let mut rela3 = Vec::new();
    if o.with_fini_array || o.with_custom_alloc_sec {
        rela3.extend_from_slice(&0u64.to_le_bytes());
        rela3.extend_from_slice(&(((leaf_idx as u64) << 32) | 1).to_le_bytes());
        rela3.extend_from_slice(&0i64.to_le_bytes());
    }
    let mut rela_data = Vec::new();
    if o.with_data_aliases_and_addend {
        // Reloc at offset 0 in .data -> `leaf` (owned by BOTH `aaa` and `zzz`)
        rela_data.extend_from_slice(&0u64.to_le_bytes());
        rela_data.extend_from_slice(&(((leaf_idx as u64) << 32) | 1).to_le_bytes());
        rela_data.extend_from_slice(&0i64.to_le_bytes());
        // Reloc at offset 8 in .data (`second`) -> `leaf`
        rela_data.extend_from_slice(&8u64.to_le_bytes());
        rela_data.extend_from_slice(&(((leaf_idx as u64) << 32) | 1).to_le_bytes());
        rela_data.extend_from_slice(&0i64.to_le_bytes());
    }
    let mut rela_caller = Vec::new();
    if o.with_data_aliases_and_addend {
        // Caller references `aaa + 8` (lands on `second` via named-symbol addend!)
        rela_caller.extend_from_slice(&0u64.to_le_bytes());
        rela_caller.extend_from_slice(&(((aaa_idx as u64) << 32) | 1).to_le_bytes());
        rela_caller.extend_from_slice(&8i64.to_le_bytes());
    }

    let mut buf = vec![0u8; 64];
    let push_blob = |buf: &mut Vec<u8>, data: &[u8]| -> (u64, u64) {
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
        let off = buf.len() as u64;
        buf.extend_from_slice(data);
        (off, data.len() as u64)
    };
    let (off_text, sz_text) = push_blob(&mut buf, &[0u8; 16]);
    let (off_data, sz_data) = push_blob(&mut buf, &[0u8; 16]);
    let (off_sec3, sz_sec3) = push_blob(&mut buf, &[0u8; 8]);
    let (off_rela3, sz_rela3) = push_blob(&mut buf, &rela3);
    let (off_rela_data, sz_rela_data) = push_blob(&mut buf, &rela_data);
    let (off_caller, sz_caller) = push_blob(&mut buf, &[0u8; 16]);
    let (off_rela_caller, sz_rela_caller) = push_blob(&mut buf, &rela_caller);
    let (off_syms, sz_syms) = push_blob(&mut buf, &syms);
    let (off_str, sz_str) = push_blob(&mut buf, &strtab);
    let (off_shstr, sz_shstr) = push_blob(&mut buf, &shstr);

    while !buf.len().is_multiple_of(8) {
        buf.push(0);
    }
    let shoff = buf.len() as u64;
    let mut push_sh = |nm: u32, typ: u32, flags: u64, off: u64, sz: u64, link: u32, info: u32, entsz: u64| {
        buf.extend_from_slice(&nm.to_le_bytes());
        buf.extend_from_slice(&typ.to_le_bytes());
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&off.to_le_bytes());
        buf.extend_from_slice(&sz.to_le_bytes());
        buf.extend_from_slice(&link.to_le_bytes());
        buf.extend_from_slice(&info.to_le_bytes());
        buf.extend_from_slice(&8u64.to_le_bytes());
        buf.extend_from_slice(&entsz.to_le_bytes());
    };
    push_sh(0, 0, 0, 0, 0, 0, 0, 0); // 0: NULL
    push_sh(nm_text, 1, 0x6, off_text, sz_text, 0, 0, 0); // 1: .text.leaf
    push_sh(nm_data, 1, 0x3, off_data, sz_data, 0, 0, 0); // 2: .data
    let sec3_type = if o.with_sht_relr {
        19
    } else if o.with_fini_array {
        15
    } else {
        1
    };
    push_sh(nm_sec3, sec3_type, 0x3, off_sec3, sz_sec3, 0, 0, 0); // 3
    push_sh(nm_rela3, 4, 0, off_rela3, sz_rela3, 8, 3, 24); // 4
    push_sh(nm_rela_data, 4, 0, off_rela_data, sz_rela_data, 8, 2, 24); // 5
    push_sh(nm_caller, 1, 0x6, off_caller, sz_caller, 0, 0, 0); // 6
    push_sh(nm_rela_caller, 4, 0, off_rela_caller, sz_rela_caller, 8, 6, 24); // 7
    push_sh(nm_symtab, 2, 0, off_syms, sz_syms, 9, 1, 24); // 8
    push_sh(nm_strtab, 3, 0, off_str, sz_str, 0, 0, 0); // 9
    push_sh(nm_shstr, 3, 0, off_shstr, sz_shstr, 0, 0, 0); // 10

    // Fill ELF64 LE header (EM_AARCH64 = 183)
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    buf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&11u16.to_le_bytes());
    buf[62..64].copy_from_slice(&10u16.to_le_bytes());
    buf
}

#[derive(Clone, Copy)]
struct SyntheticMachoOpts {
    has_subsections_via_symbols: bool,
    with_ltmp0_alias: bool,
    with_n_indr_alias: bool,
    with_arm64_addend: bool,
    with_scattered_reloc: bool,
    with_term_section: bool,
    with_custom_section: bool,
    with_exported_c: bool,
}

fn fixed16(s: &str) -> [u8; 16] {
    let mut b = [0u8; 16];
    let n = s.len().min(16);
    b[..n].copy_from_slice(&s.as_bytes()[..n]);
    b
}

fn build_synthetic_macho64_torture(o: SyntheticMachoOpts) -> Vec<u8> {
    // 3 sections:
    // 1: (__TEXT, __text) addr=0
    // 2: (__DATA, __data) addr=0x100
    // 3: (__DATA, __mod_term_func | __my_hooks | __const) addr=0x200
    let mut strtab = vec![0u8];
    let mut nlists: Vec<u8> = Vec::new();
    let add_nlist = |nlists: &mut Vec<u8>, st: &mut Vec<u8>, name: &str, n_type: u8, n_sect: u8, n_value: u64| -> u32 {
        let idx = (nlists.len() / 16) as u32;
        let strx = push_cstr(st, name);
        nlists.extend_from_slice(&strx.to_le_bytes());
        nlists.push(n_type);
        nlists.push(n_sect);
        nlists.extend_from_slice(&0u16.to_le_bytes());
        nlists.extend_from_slice(&n_value.to_le_bytes());
        idx
    };

    let leaf_sym = add_nlist(&mut nlists, &mut strtab, "__ZN1p4leaf17h0000000000000001E", 0x0E, 1, 0x20);
    let _wrap_sym = add_nlist(&mut nlists, &mut strtab, "__ZN1p7wrapper17h0000000000000002E", 0x0F, 1, 0x00);
    if o.with_ltmp0_alias {
        // Local `ltmp0` at the EXACT same address 0x00 as `wrapper` (and sorts after it!).
        add_nlist(&mut nlists, &mut strtab, "ltmp0", 0x0E, 1, 0x00);
    }
    if o.with_exported_c {
        add_nlist(&mut nlists, &mut strtab, "_plugin_c", 0x0F, 1, 0x30);
    }
    if o.with_n_indr_alias {
        let target_off = push_cstr(&mut strtab, "__ZN1p4leaf17h0000000000000001E") as u64;
        add_nlist(&mut nlists, &mut strtab, "_my_indr_alias", 0x0B, 0, target_off);
    }
    let slot_sym = add_nlist(&mut nlists, &mut strtab, "_slot", 0x0E, 2, 0x100);
    let _other_sym = add_nlist(&mut nlists, &mut strtab, "_other", 0x0E, 2, 0x108);

    // Relocations for sec 1 (__TEXT,__text):
    let mut text_relocs: Vec<u8> = Vec::new();
    let push_reloc = |buf: &mut Vec<u8>, addr: i32, symnum: u32, r_extern: u32, r_type: u32| {
        buf.extend_from_slice(&addr.to_le_bytes());
        let info = (symnum & 0x00FF_FFFF) | ((r_extern & 1) << 27) | ((r_type & 0xF) << 28);
        buf.extend_from_slice(&info.to_le_bytes());
    };
    if o.with_scattered_reloc {
        push_reloc(&mut text_relocs, -1, 0, 0, 0);
    } else {
        // At offset 0x00 (shared by `_wrapper` AND `ltmp0`): call `leaf`
        push_reloc(&mut text_relocs, 0, leaf_sym, 1, 2);
        if o.with_arm64_addend {
            // At offset 0x04 (inside `_wrapper`): ARM64_RELOC_ADDEND(8) + PAGE21(_slot) -> hits `_other`!
            push_reloc(&mut text_relocs, 4, 8, 0, 10);
            push_reloc(&mut text_relocs, 4, slot_sym, 1, 3);
        }
    }

    // Relocations for sec 3 (term or custom section):
    let mut sec3_relocs: Vec<u8> = Vec::new();
    if o.with_term_section || o.with_custom_section {
        push_reloc(&mut sec3_relocs, 0, leaf_sym, 1, 0);
    }

    // Header (32) + LC_SEGMENT_64 (72 + 3*80 = 312) + LC_SYMTAB (24) = 368 bytes
    let data_base = 368usize;
    let reloc1_off = data_base;
    let reloc3_off = reloc1_off + text_relocs.len();
    let symoff = reloc3_off + sec3_relocs.len();
    let stroff = symoff + nlists.len();

    let mut buf = Vec::new();
    // mach_header_64 (32 bytes)
    buf.extend_from_slice(&0xFEED_FACFu32.to_le_bytes());
    buf.extend_from_slice(&0x0100_000Cu32.to_le_bytes()); // CPU_TYPE_ARM64
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes()); // MH_OBJECT
    buf.extend_from_slice(&2u32.to_le_bytes()); // ncmds
    buf.extend_from_slice(&(312u32 + 24).to_le_bytes()); // sizeofcmds
    let mh_flags = if o.has_subsections_via_symbols { 0x2000u32 } else { 0u32 };
    buf.extend_from_slice(&mh_flags.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    // LC_SEGMENT_64 (72 + 240 = 312)
    buf.extend_from_slice(&0x19u32.to_le_bytes());
    buf.extend_from_slice(&312u32.to_le_bytes());
    buf.extend_from_slice(&[0u8; 16]); // segname
    buf.extend_from_slice(&0u64.to_le_bytes()); // vmaddr
    buf.extend_from_slice(&0x300u64.to_le_bytes()); // vmsize
    buf.extend_from_slice(&(data_base as u64).to_le_bytes()); // fileoff
    buf.extend_from_slice(&0u64.to_le_bytes()); // filesize
    buf.extend_from_slice(&7u32.to_le_bytes()); // maxprot
    buf.extend_from_slice(&7u32.to_le_bytes()); // initprot
    buf.extend_from_slice(&3u32.to_le_bytes()); // nsects
    buf.extend_from_slice(&0u32.to_le_bytes()); // flags

    let push_sect = |buf: &mut Vec<u8>, sect: &str, seg: &str, addr: u64, reloff: u32, nreloc: u32, flags: u32| {
        buf.extend_from_slice(&fixed16(sect));
        buf.extend_from_slice(&fixed16(seg));
        buf.extend_from_slice(&addr.to_le_bytes());
        buf.extend_from_slice(&0x100u64.to_le_bytes()); // size
        buf.extend_from_slice(&0u32.to_le_bytes()); // offset
        buf.extend_from_slice(&3u32.to_le_bytes()); // align
        buf.extend_from_slice(&reloff.to_le_bytes());
        buf.extend_from_slice(&nreloc.to_le_bytes());
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
    };
    push_sect(&mut buf, "__text", "__TEXT", 0x0, reloc1_off as u32, (text_relocs.len() / 8) as u32, 0x8000_0400);
    push_sect(&mut buf, "__data", "__DATA", 0x100, 0, 0, 0);
    let (s3_name, s3_flags) = if o.with_term_section {
        ("__mod_term_func", 0x0A)
    } else if o.with_custom_section {
        ("__my_hooks", 0)
    } else {
        ("__const", 0)
    };
    push_sect(&mut buf, s3_name, "__DATA", 0x200, reloc3_off as u32, (sec3_relocs.len() / 8) as u32, s3_flags);

    // LC_SYMTAB (24)
    buf.extend_from_slice(&0x2u32.to_le_bytes());
    buf.extend_from_slice(&24u32.to_le_bytes());
    buf.extend_from_slice(&(symoff as u32).to_le_bytes());
    buf.extend_from_slice(&((nlists.len() / 16) as u32).to_le_bytes());
    buf.extend_from_slice(&(stroff as u32).to_le_bytes());
    buf.extend_from_slice(&(strtab.len() as u32).to_le_bytes());

    assert_eq!(buf.len(), data_base);
    buf.extend_from_slice(&text_relocs);
    buf.extend_from_slice(&sec3_relocs);
    buf.extend_from_slice(&nlists);
    buf.extend_from_slice(&strtab);
    buf
}

#[test]
fn nemesis_03_synthetic_elf64_and_macho64_categorical_parser_matrix() {
    // 1. ELF64: .fini_array, custom SHF_ALLOC, STT_GNU_IFUNC, exported C, data aliases + addends.
    let elf_fini = build_synthetic_elf64_torture(SyntheticElfOpts {
        with_fini_array: true,
        with_custom_alloc_sec: false,
        with_ifunc: true,
        with_exported_c: true,
        with_data_aliases_and_addend: true,
        with_shn_xindex: false,
        with_sht_relr: false,
    });
    let ObjParseOutcome::Complete(g) = parse_object_or_archive(&elf_fini) else {
        panic!("expected Complete ELF64 torture object");
    };
    assert_ne!(
        g.defined_symbols.get("_ZN1p4leaf17h0000000000000001E").copied().unwrap_or(0) & NODE_FLAG_INIT_ROOT,
        0,
        "ELF .fini_array target MUST be flagged NODE_FLAG_INIT_ROOT"
    );
    assert_ne!(
        g.defined_symbols.get("plugin_export").copied().unwrap_or(0) & NODE_FLAG_INIT_ROOT,
        0,
        "ELF exported unmangled C symbol MUST be flagged NODE_FLAG_INIT_ROOT"
    );
    assert_ne!(
        g.defined_symbols.get("_ZN1p8resolver17h0000000000000002E").copied().unwrap_or(0) & NODE_FLAG_INIT_ROOT,
        0,
        "ELF STT_GNU_IFUNC MUST be flagged NODE_FLAG_INIT_ROOT"
    );
    // Data alias: `leaf` MUST have reverse edges to BOTH `aaa` AND `zzz` (identical offset 0)!
    let leaf_callers = g.reverse_edges.get("_ZN1p4leaf17h0000000000000001E").unwrap();
    assert!(leaf_callers.contains("aaa") && leaf_callers.contains("zzz"), "data aliases at offset 0 must both be callers: {leaf_callers:?}");
    // Named-symbol addend `aaa + 8`: `second` MUST have reverse edge to `caller`!
    let sec_callers = g.reverse_edges.get("second").unwrap();
    assert!(
        sec_callers.contains("_ZN1p6caller17h0000000000000003E"),
        "ELF named-symbol addend `aaa + 8` must connect `second` -> `caller`: {sec_callers:?}"
    );

    // 2. ELF64 custom SHF_ALLOC `hooks` section -> INIT_ROOT.
    let elf_custom = build_synthetic_elf64_torture(SyntheticElfOpts {
        with_fini_array: false,
        with_custom_alloc_sec: true,
        with_ifunc: false,
        with_exported_c: false,
        with_data_aliases_and_addend: false,
        with_shn_xindex: false,
        with_sht_relr: false,
    });
    let ObjParseOutcome::Complete(g_c) = parse_object_or_archive(&elf_custom) else {
        panic!("expected Complete ELF64 custom section object");
    };
    assert_ne!(
        g_c.defined_symbols.get("_ZN1p4leaf17h0000000000000001E").copied().unwrap_or(0) & NODE_FLAG_INIT_ROOT,
        0,
        "ELF custom SHF_ALLOC `hooks` reloc target MUST be flagged NODE_FLAG_INIT_ROOT"
    );

    // 3. ELF64 fail-closed on SHN_XINDEX and SHT_RELR.
    let elf_xidx = build_synthetic_elf64_torture(SyntheticElfOpts {
        with_fini_array: false,
        with_custom_alloc_sec: false,
        with_ifunc: false,
        with_exported_c: false,
        with_data_aliases_and_addend: false,
        with_shn_xindex: true,
        with_sht_relr: false,
    });
    assert!(matches!(parse_object_or_archive(&elf_xidx), ObjParseOutcome::Incomplete(_)));

    let elf_relr = build_synthetic_elf64_torture(SyntheticElfOpts {
        with_fini_array: false,
        with_custom_alloc_sec: false,
        with_ifunc: false,
        with_exported_c: false,
        with_data_aliases_and_addend: false,
        with_shn_xindex: false,
        with_sht_relr: true,
    });
    assert!(matches!(parse_object_or_archive(&elf_relr), ObjParseOutcome::Incomplete(_)));

    // 4. Mach-O 64: `ltmp0` + `_wrapper` at offset 0, `N_INDR`, `ARM64_RELOC_ADDEND`, `__mod_term_func`, exported C.
    let mo_ok = build_synthetic_macho64_torture(SyntheticMachoOpts {
        has_subsections_via_symbols: true,
        with_ltmp0_alias: true,
        with_n_indr_alias: true,
        with_arm64_addend: true,
        with_scattered_reloc: false,
        with_term_section: true,
        with_custom_section: false,
        with_exported_c: true,
    });
    let ObjParseOutcome::Complete(mg) = parse_object_or_archive(&mo_ok) else {
        panic!("expected Complete Mach-O 64 torture object");
    };
    let m_leaf_callers = mg.reverse_edges.get("__ZN1p4leaf17h0000000000000001E").unwrap();
    assert!(
        m_leaf_callers.contains("__ZN1p7wrapper17h0000000000000002E"),
        "Mach-O ltmp0 at address 0 must NEVER shadow _wrapper: {m_leaf_callers:?}"
    );
    assert!(
        m_leaf_callers.contains("_my_indr_alias"),
        "Mach-O N_INDR indirect alias must link target -> alias: {m_leaf_callers:?}"
    );
    let other_callers = mg.reverse_edges.get("_other").unwrap();
    assert!(
        other_callers.contains("__ZN1p7wrapper17h0000000000000002E"),
        "Mach-O ARM64_RELOC_ADDEND `_slot + 8` must connect `_other` -> `_wrapper`: {other_callers:?}"
    );
    assert_ne!(
        mg.defined_symbols.get("__ZN1p4leaf17h0000000000000001E").copied().unwrap_or(0) & NODE_FLAG_INIT_ROOT,
        0,
        "Mach-O __mod_term_func target MUST be flagged NODE_FLAG_INIT_ROOT"
    );
    assert_ne!(
        mg.defined_symbols.get("_plugin_c").copied().unwrap_or(0) & NODE_FLAG_INIT_ROOT,
        0,
        "Mach-O exported unmangled C symbol MUST be flagged NODE_FLAG_INIT_ROOT"
    );

    // 5. Mach-O 64 missing `MH_SUBSECTIONS_VIA_SYMBOLS` -> collapses shared __text!
    let mo_nosub = build_synthetic_macho64_torture(SyntheticMachoOpts {
        has_subsections_via_symbols: false,
        with_ltmp0_alias: false,
        with_n_indr_alias: false,
        with_arm64_addend: false,
        with_scattered_reloc: false,
        with_term_section: false,
        with_custom_section: true,
        with_exported_c: false,
    });
    let ObjParseOutcome::Complete(mg_no) = parse_object_or_archive(&mo_nosub) else {
        panic!("expected Complete Mach-O 64 without subsections_via_symbols");
    };
    assert!(mg_no.had_shared_section, "missing MH_SUBSECTIONS_VIA_SYMBOLS must set had_shared_section");
    assert_ne!(
        mg_no.defined_symbols.get("__ZN1p7wrapper17h0000000000000002E").copied().unwrap_or(0) & NODE_FLAG_COLLAPSED_SECTION,
        0,
        "missing MH_SUBSECTIONS_VIA_SYMBOLS must mark executable symbols COLLAPSED_SECTION"
    );
    assert_ne!(
        mg_no.defined_symbols.get("__ZN1p4leaf17h0000000000000001E").copied().unwrap_or(0) & NODE_FLAG_INIT_ROOT,
        0,
        "Mach-O custom (__DATA, __my_hooks) target MUST be flagged NODE_FLAG_INIT_ROOT"
    );

    // 6. Mach-O 64 scattered relocation -> fails closed (`Incomplete`)!
    let mo_scat = build_synthetic_macho64_torture(SyntheticMachoOpts {
        has_subsections_via_symbols: true,
        with_ltmp0_alias: false,
        with_n_indr_alias: false,
        with_arm64_addend: false,
        with_scattered_reloc: true,
        with_term_section: false,
        with_custom_section: false,
        with_exported_c: false,
    });
    assert!(matches!(parse_object_or_archive(&mo_scat), ObjParseOutcome::Incomplete(_)));
}

#[test]
fn nemesis_04_pass2_s1_regressions() {
    // 1. C export `R2D2` / `_R2D2` MUST NOT demangle as a Rust v0 symbol!
    assert_eq!(carnage::cgr1::demangle_rust_path("R2D2"), None);
    assert_eq!(carnage::cgr1::demangle_rust_path("_R2D2"), None);
    assert_eq!(carnage::cgr1::demangle_rust_path("__R2D2"), None);
    assert!(carnage::cgr1::demangle_rust_path("_RNvCs7_3foo4leaf").is_some());

    // 2. Real workspace covering:
    //    - `mod main;` in a library crate (`src/main.rs` must qualify as `p::main::leaf`, NOT `p::leaf`!)
    //    - `line!()` shift after a multiline body edit
    //    - aliased `use core::include_str as read_asset;` on a `.rs` / `.txt` asset
    //    - C export named `R2D2` (`#[export_name = "R2D2"]`)
    let repo = TempRepo::new("pass2_s1");
    repo.write(".gitignore", "target/\n");
    repo.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/mmod\", \"crates/lineshift\", \"crates/alias_inc\", \"crates/r2d2\"]\nresolver = \"2\"\n",
    );

    // 2a: `mod main;` in a lib crate
    repo.write(
        "crates/mmod/Cargo.toml",
        "[package]\nname = \"mmod\"\nversion = \"0.1.0\"\nedition = \"2021\"\nautobins = false\n[lib]\npath = \"src/lib.rs\"\n",
    );
    repo.write(
        "crates/mmod/src/lib.rs",
        "#![allow(special_module_name)]\npub mod main;\n#[inline(never)]\npub fn leaf() -> u8 { 1 }\n#[test]\nfn t_root() { assert_eq!(leaf(), 1); }\n#[test]\nfn t_mod_main() { assert_eq!(main::leaf(), 2); }\n",
    );
    repo.write(
        "crates/mmod/src/main.rs",
        "#[inline(never)]\npub fn leaf() -> u8 { 2 }\n",
    );

    // 2b: `line!()` shift after multiline body edit
    repo.write(
        "crates/lineshift/Cargo.toml",
        "[package]\nname = \"lineshift\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "crates/lineshift/src/lib.rs",
        "#[inline(never)]\npub fn unused() -> u8 { 1 }\n#[test]\nfn t_line() { assert_eq!(line!(), 4); }\n",
    );

    // 2c: aliased `use core::include_str as read_asset;`
    repo.write(
        "crates/alias_inc/Cargo.toml",
        "[package]\nname = \"alias_inc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("crates/alias_inc/src/data.txt", "ok");
    repo.write(
        "crates/alias_inc/src/lib.rs",
        "use core::include_str as read_asset;\npub fn asset() -> &'static str { read_asset!(\"data.txt\") }\n#[test]\nfn t_asset() { assert_eq!(asset(), \"ok\"); }\n",
    );

    // 2d: C export named `R2D2`
    repo.write(
        "crates/r2d2/Cargo.toml",
        "[package]\nname = \"r2d2\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "crates/r2d2/src/lib.rs",
        "#[inline(never)]\npub fn droid_leaf() -> u8 { 1 }\n#[export_name = \"R2D2\"]\npub extern \"C\" fn droid() -> u8 { droid_leaf() }\n#[test]\nfn t_droid_unrelated() { assert_eq!(1 + 1, 2); }\n",
    );

    repo.generate_lockfile();
    let base = repo.commit("base pass2");
    let arch = repo.path().join("target/pass2.cgr1");
    build_cgr1_archive(
        repo.path(),
        &Cgr1BuildOptions {
            out_path: Some(arch.clone()),
            publish_mq: false,
            carnage_bin: Some(carnage_bin()),
            ..Cgr1BuildOptions::default()
        },
    )
    .expect("build pass2 CGR1");

    // Verify 2a: editing `crates/mmod/src/main.rs::leaf` MUST cover `t_mod_main`!
    repo.write(
        "crates/mmod/src/main.rs",
        "#[inline(never)]\npub fn leaf() -> u8 { 99 }\n",
    );
    let h_mmod = repo.commit("edit mmod::main::leaf");
    let q_mmod = query_cgr1_for_diff(&arch, repo.path(), &base, &h_mmod, "debug", "").unwrap();
    assert!(
        compare_shadow_prediction(&q_mmod.decision, &["test:mmod:lib::t_mod_main".into()]).ok,
        "editing `mod main` in src/main.rs MUST cover t_mod_main: {:?}",
        q_mmod.decision
    );

    // Verify 2b: multiline edit to `unused()` shifting `line!()` MUST cover `t_line`!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/lineshift/src/lib.rs",
        "#[inline(never)]\npub fn unused() -> u8 {\n    let x = 1;\n    x\n}\n#[test]\nfn t_line() { assert_eq!(line!(), 4); }\n",
    );
    let h_line = repo.commit("multiline shift line!()");
    let q_line = query_cgr1_for_diff(&arch, repo.path(), &base, &h_line, "debug", "").unwrap();
    assert!(
        compare_shadow_prediction(&q_line.decision, &["test:lineshift:lib::t_line".into()]).ok,
        "multiline body edit shifting `line!()` MUST cover t_line: {:?}",
        q_line.decision
    );

    // Verify 2c: editing aliased `include_str!` data asset MUST cover `t_asset`!
    repo.git(&["reset", "--hard", &base]);
    repo.write("crates/alias_inc/src/data.txt", "broken");
    let h_inc = repo.commit("edit aliased include_str asset");
    let q_inc = query_cgr1_for_diff(&arch, repo.path(), &base, &h_inc, "debug", "").unwrap();
    assert!(
        compare_shadow_prediction(&q_inc.decision, &["test:alias_inc:lib::t_asset".into()]).ok,
        "aliased include_str! asset edit MUST cover t_asset: {:?}",
        q_inc.decision
    );

    // Verify 2d: editing `droid_leaf` called by `#[export_name = "R2D2"]` MUST widen to cover `t_droid_unrelated`!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/r2d2/src/lib.rs",
        "#[inline(never)]\npub fn droid_leaf() -> u8 { 99 }\n#[export_name = \"R2D2\"]\npub extern \"C\" fn droid() -> u8 { droid_leaf() }\n#[test]\nfn t_droid_unrelated() { assert_eq!(1 + 1, 2); }\n",
    );
    let h_r2 = repo.commit("edit R2D2 helper");
    let q_r2 = query_cgr1_for_diff(&arch, repo.path(), &base, &h_r2, "debug", "").unwrap();
    assert!(
        compare_shadow_prediction(&q_r2.decision, &["test:r2d2:lib::t_droid_unrelated".into()]).ok,
        "C export `R2D2` MUST be flagged INIT_ROOT and widen: {:?}",
        q_r2.decision
    );
}

#[test]
fn nemesis_05_test_harness_main_does_not_teleport_to_bin_consumers() {
    let repo = TempRepo::new("nemesis05_main_isolation");
    repo.write(".gitignore", "target/\n");
    repo.write(
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/app\"]\n",
    );
    repo.write(
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "crates/app/src/lib.rs",
        "#[inline(never)]\npub fn lib_only_leaf(x: u32) -> u32 { x + 1 }\n\
         #[inline(never)]\npub fn bin_used_leaf(x: u32) -> u32 { x * 2 }\n\
         #[cfg(test)]\nmod tests {\n\
         #[test]\nfn t_lib_leaf() { assert_eq!(super::lib_only_leaf(2), 3); }\n\
         #[test]\nfn t_other_unit() { assert_eq!(1 + 1, 2); }\n\
         }\n",
    );
    repo.write(
        "crates/app/src/main.rs",
        "fn main() { println!(\"{}\", app::bin_used_leaf(21)); }\n",
    );
    repo.write(
        "crates/app/tests/cli_it.rs",
        "#[test]\nfn t_cli_runs_bin() {\n\
         let out = std::process::Command::new(env!(\"CARGO_BIN_EXE_app\")).output().unwrap();\n\
         assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), \"42\");\n\
         }\n",
    );
    repo.generate_lockfile();
    let base = repo.commit("init app with lib, bin, and cli integration test");
    let arch = repo.path().join("target/main_isolation.cgr1");
    build_cgr1_archive(
        repo.path(),
        &Cgr1BuildOptions {
            out_path: Some(arch.clone()),
            publish_mq: false,
            carnage_bin: Some(carnage_bin()),
            ..Cgr1BuildOptions::default()
        },
    )
    .expect("build main_isolation CGR1");

    // 1. Editing `lib_only_leaf` MUST select ONLY `t_lib_leaf` and MUST NOT teleport via
    //    test-harness `main` into `app:bin:app` to widen `cli_it` or `t_other_unit`.
    repo.write(
        "crates/app/src/lib.rs",
        "#[inline(never)]\npub fn lib_only_leaf(x: u32) -> u32 { x + 10 }\n\
         #[inline(never)]\npub fn bin_used_leaf(x: u32) -> u32 { x * 2 }\n\
         #[cfg(test)]\nmod tests {\n\
         #[test]\nfn t_lib_leaf() { assert_eq!(super::lib_only_leaf(2), 3); }\n\
         #[test]\nfn t_other_unit() { assert_eq!(1 + 1, 2); }\n\
         }\n",
    );
    let h_leaf = repo.commit("edit lib_only_leaf");
    let q_leaf = query_cgr1_for_diff(&arch, repo.path(), &base, &h_leaf, "debug", "").unwrap();
    match &q_leaf.decision {
        Cgr1Decision::Narrow { targets, widened_units, .. } => {
            assert!(
                widened_units.is_empty(),
                "test-harness `main` MUST NOT teleport to `bin` and widen units: {widened_units:?}"
            );
            assert_eq!(
                targets,
                &vec!["test:app:lib::tests::t_lib_leaf".to_string()],
                "editing lib_only_leaf must select only t_lib_leaf, not cli_it: {targets:?}"
            );
        }
        other => panic!("expected Narrow for lib_only_leaf, got {other:?}"),
    }

    // 2. Editing `bin_used_leaf` (called by `app:bin:app` through `app:rlib`) MUST STILL
    //    cross `app:rlib -> app:bin:app` and cover `cli_it`!
    repo.git(&["reset", "--hard", &base]);
    repo.write(
        "crates/app/src/lib.rs",
        "#[inline(never)]\npub fn lib_only_leaf(x: u32) -> u32 { x + 1 }\n\
         #[inline(never)]\npub fn bin_used_leaf(x: u32) -> u32 { x * 3 }\n\
         #[cfg(test)]\nmod tests {\n\
         #[test]\nfn t_lib_leaf() { assert_eq!(super::lib_only_leaf(2), 3); }\n\
         #[test]\nfn t_other_unit() { assert_eq!(1 + 1, 2); }\n\
         }\n",
    );
    let h_bin = repo.commit("edit bin_used_leaf");
    let q_bin = query_cgr1_for_diff(&arch, repo.path(), &base, &h_bin, "debug", "").unwrap();
    assert!(
        compare_shadow_prediction(&q_bin.decision, &["test:app:cli_it::t_cli_runs_bin".into()]).ok,
        "editing bin_used_leaf MUST still cross rlib -> bin -> cli_it: {:?}",
        q_bin.decision
    );
}

#[test]
fn nemesis_06_feature_unification_workspace_narrows_with_unified_compile() {
    let repo = TempRepo::new("nemesis06_feature_unif");
    repo.write(".gitignore", "target/\n");
    repo.write(
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_a\", \"crates/app_b\"]\n",
    );
    repo.write(
        "crates/core_a/Cargo.toml",
        "[package]\nname = \"core_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [features]\ndefault = []\nextra = []\n",
    );
    repo.write(
        "crates/core_a/src/lib.rs",
        "#[cfg(feature = \"extra\")]\n#[inline(never)]\npub fn extra_fn(x: u32) -> u32 { x + 1 }\n\
         #[test]\nfn t_unrelated() { assert_eq!(1 + 1, 2); }\n\
         #[cfg(feature = \"extra\")]\n#[test]\nfn t_extra_only() { assert_eq!(extra_fn(2), 3); }\n",
    );
    repo.write(
        "crates/app_b/Cargo.toml",
        "[package]\nname = \"app_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [dependencies]\ncore_a = { path = \"../core_a\", features = [\"extra\"] }\n",
    );
    repo.write(
        "crates/app_b/src/lib.rs",
        "pub fn use_extra() -> u32 { core_a::extra_fn(10) }\n\
         #[test]\nfn t_b_unrelated() { assert_eq!(2 + 2, 4); }\n",
    );
    repo.generate_lockfile();
    let base = repo.commit("init workspace with sibling feature unification");
    let arch = repo.path().join("target/feat_unif.cgr1");
    build_cgr1_archive(
        repo.path(),
        &Cgr1BuildOptions {
            out_path: Some(arch.clone()),
            publish_mq: false,
            carnage_bin: Some(carnage_bin()),
            ..Cgr1BuildOptions::default()
        },
    )
    .expect("build CGR1 with sibling feature unification");

    // 1. Archive must NOT fail closed globally on workspace feature unification.
    let opened = carnage::cgr1::open_cgr1_file(&arch).unwrap();
    assert!(
        !opened.dir.feature_unification_unsafe,
        "workspace-internal feature unification must not mark CGR1 globally unsafe"
    );

    // 2. Break `extra_fn` body -> CGR1 MUST narrow to `t_extra_only` (not `t_unrelated`, not Full).
    repo.write(
        "crates/core_a/src/lib.rs",
        "#[cfg(feature = \"extra\")]\n#[inline(never)]\npub fn extra_fn(x: u32) -> u32 { x + 99 }\n\
         #[test]\nfn t_unrelated() { assert_eq!(1 + 1, 2); }\n\
         #[cfg(feature = \"extra\")]\n#[test]\nfn t_extra_only() { assert_eq!(extra_fn(2), 3); }\n",
    );
    let h_bad = repo.commit("break extra_fn");
    let q_bad = query_cgr1_for_diff(&arch, repo.path(), &base, &h_bad, "debug", "").unwrap();
    let targets = match &q_bad.decision {
        Cgr1Decision::Narrow { targets, .. } => targets.clone(),
        other => panic!("expected Narrow on feature-unified workspace, got {other:?}"),
    };
    assert!(
        targets.iter().any(|t| t == "test:core_a:lib::t_extra_only"),
        "must select feature-gated test t_extra_only: {targets:?}"
    );
    assert!(
        !targets.iter().any(|t| t.contains("t_unrelated")),
        "must skip unrelated test: {targets:?}"
    );

    // 3. Execute narrowed TargetPlan with `compile_workspace_for_features = true`:
    //    MUST activate `extra` via `--workspace --no-run` and CATCH the failure in `t_extra_only`!
    let mut plan = carnage::ci::executor::TargetPlan::parse(&targets);
    plan.compile_workspace_for_features = true;
    let cfg = carnage::ci::executor::OverlapRunConfig {
        root: repo.path(),
        plan: &plan,
        is_release: false,
        rustflags: "",
        disable_incr: false,
        skip_clippy: true,
        run_ratchet_bin: None,
        silent: true,
        gha: false,
        cgr1_capture: None,
        cgr1_json_out: None,
    };
    let (_stages, summary, all_ok) = carnage::ci::executor::execute_overlapped_plan(&cfg);
    assert!(
        !all_ok && summary.failed_targets.iter().any(|t| t.contains("t_extra_only")),
        "compile_workspace_for_features must activate `extra` and catch t_extra_only failure: ok={all_ok} summary={summary:?}"
    );
}

#[test]
fn nemesis_07_lifetime_inherent_impl_narrowing_and_inlined_decoy_guard() {
    use carnage::cgr1::{
        Cgr1Archive, Cgr1DiffEntry, Cgr1Directory, Cgr1EditSummary, Cgr1EvalRequest, Cgr1InputRole,
        Cgr1Node, Cgr1Shard, Cgr1TargetKind, Cgr1UnitDir, Csr, NODE_FLAG_TEST, blake3_bridge_id,
        encode_cgr1_archive, evaluate_cgr1,
    };

    // Part A: Real rustc/cargo E2E proof that `#[allow(...)] impl<'a> Gauge<'a>` narrows
    // directly to the calling unit test (no false widening on angle-bracketed inherent impls!).
    let repo = TempRepo::new("lifetime_impl_narrow");
    repo.write(".gitignore", "target/\n");
    repo.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/widgets\"]\nresolver = \"2\"\n",
    );
    repo.write(
        "crates/widgets/Cargo.toml",
        "[package]\nname = \"widgets\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "crates/widgets/src/lib.rs",
        "pub mod gauge;\n",
    );
    repo.write(
        "crates/widgets/src/gauge.rs",
        r#"pub struct Gauge<'a> {
    pub label: &'a str,
}

#[allow(dead_code)]
impl<'a> Gauge<'a> {
    #[inline(never)]
    pub fn render_gauge(&self) -> usize {
        self.label.len() + 1
    }
}

#[cfg(test)]
mod tests {
    use super::Gauge;

    #[test]
    fn t_gauge() {
        let g = Gauge { label: "ok" };
        assert_eq!(g.render_gauge(), 3);
    }

    #[test]
    fn t_unrelated() {
        assert_eq!(2 + 2, 4);
    }
}
"#,
    );
    repo.generate_lockfile();
    let base = repo.commit("base lifetime inherent impl");
    let arch = repo.path().join("target/widgets.cgr1");
    build_cgr1_archive(
        repo.path(),
        &Cgr1BuildOptions {
            out_path: Some(arch.clone()),
            publish_mq: false,
            carnage_bin: Some(carnage_bin()),
            ..Cgr1BuildOptions::default()
        },
    )
    .expect("build widgets CGR1");

    repo.write(
        "crates/widgets/src/gauge.rs",
        r#"pub struct Gauge<'a> {
    pub label: &'a str,
}

#[allow(dead_code)]
impl<'a> Gauge<'a> {
    #[inline(never)]
    pub fn render_gauge(&self) -> usize {
        self.label.len() + 99
    }
}

#[cfg(test)]
mod tests {
    use super::Gauge;

    #[test]
    fn t_gauge() {
        let g = Gauge { label: "ok" };
        assert_eq!(g.render_gauge(), 3);
    }

    #[test]
    fn t_unrelated() {
        assert_eq!(2 + 2, 4);
    }
}
"#,
    );
    let head = repo.commit("edit Gauge::render_gauge body");
    let q = query_cgr1_for_diff(&arch, repo.path(), &base, &head, "debug", "").unwrap();
    match &q.decision {
        Cgr1Decision::Narrow { targets, .. } => {
            assert_eq!(
                targets,
                &vec!["test:widgets:lib::gauge::tests::t_gauge".to_string()],
                "impl<'a> Gauge<'a>::render_gauge MUST narrow strictly to t_gauge"
            );
        }
        other => panic!("expected Narrow for impl<'a> Gauge<'a>::render_gauge, got {other:?}"),
    }

    // Part B: Soundness lock — when inherent `mycrate::Boxed::ping` is inlined away from the
    // object shard, decoy nodes `<mycrate::Boxed as mycrate::Decoy>::ping` AND
    // `<outer::mycrate::Boxed>::ping` MUST NOT satisfy the per-owner inlining guard!
    let dir = Cgr1Directory {
        units: vec![Cgr1UnitDir {
            unit_key: "mycrate:lib".into(),
            crate_name: "mycrate".into(),
            target_kind: Cgr1TargetKind::Lib,
            target_name: "mycrate".into(),
            flags: 0,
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
    let shard = Cgr1Shard {
        unit_key: "mycrate:lib".into(),
        unit_complete: true,
        nodes: vec![
            Cgr1Node {
                sym_key: String::new(),
                demangled_path: "<mycrate::Boxed as mycrate::Decoy>::ping".into(),
                bridge_id: blake3_bridge_id("decoy_trait"),
                flags: 0,
                test_name: String::new(),
            },
            Cgr1Node {
                sym_key: String::new(),
                demangled_path: "<outer::mycrate::Boxed>::ping".into(),
                bridge_id: blake3_bridge_id("decoy_outer"),
                flags: 0,
                test_name: String::new(),
            },
            Cgr1Node {
                sym_key: String::new(),
                demangled_path: "mycrate::t_decoy".into(),
                bridge_id: [0; 16],
                flags: NODE_FLAG_TEST,
                test_name: "t_decoy".into(),
            },
            Cgr1Node {
                sym_key: String::new(),
                demangled_path: "mycrate::t_real_inlined_caller".into(),
                bridge_id: [0; 16],
                flags: NODE_FLAG_TEST,
                test_name: "t_real_inlined_caller".into(),
            },
        ],
        rev_edges: Csr::from_adj(&[vec![2], vec![2], vec![], vec![]]),
        listed_tests: vec!["t_decoy".into(), "t_real_inlined_caller".into()],
    };
    let raw = encode_cgr1_archive("base_tree", [7u8; 32], dir, &[shard]).unwrap();
    let mut mem_arch = Cgr1Archive::from_bytes(raw).unwrap();
    let req = Cgr1EvalRequest {
        expected_baseline_sha: "base_tree".into(),
        expected_build_digest: [7u8; 32],
        drift_changes: vec![],
        pr_changes: vec![Cgr1DiffEntry {
            status: "M".into(),
            path: "src/lib.rs".into(),
        }],
        edit_summary: Cgr1EditSummary {
            body_only_verified: true,
            test_only_verified: false,
            edited_symbols: vec!["mycrate::Boxed::ping".into()],
            edited_tests: vec![],
            has_opaque_macro_edit: false,
        },
    };
    let res = evaluate_cgr1(&mut mem_arch, &req);
    assert!(
        compare_shadow_prediction(&res.decision, &["test:mycrate:lib::t_real_inlined_caller".into()])
            .ok,
        "inlined inherent method beside trait/outer decoys MUST widen to cover t_real_inlined_caller: {:?}",
        res.decision
    );
}
