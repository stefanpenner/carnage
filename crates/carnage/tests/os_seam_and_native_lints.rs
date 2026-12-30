//! End-to-end 6-mutant soundness suite for `os_seam`, `allow_os`, `dup_dep`,
//! `unsorted_read_dir`, `escape` (`#[allow]` / `#[expect]` / `#[cfg_attr]`),
//! native `[workspace.lints]` + `clippy.toml` verification, and AST cache invalidation.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use carnage::analyze::{run_analyze, run_ratchet_with_unlock};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempWs {
    dir: PathBuf,
}

impl TempWs {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "carnage_os_seam_{label}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp ws");
        Self { dir }
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&p, body).expect("write file");
    }

    fn remove(&self, rel: &str) {
        let _ = fs::remove_file(self.dir.join(rel));
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempWs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn write_clean_native_workspace(ws: &TempWs) {
    ws.write(
        "Cargo.toml",
        r#"[workspace]
resolver = "2"
members = ["core_lib", "io_seam"]

[workspace.metadata.carnage]
packs = ["fast", "safe", "live"]
enable = ["os_seam", "unsorted_read_dir", "native_lints"]

[workspace.metadata.carnage.paths."io_seam/src/platform.rs"]
allow_os = true

[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
todo = "deny"
unimplemented = "deny"
dbg_macro = "deny"
let_underscore_must_use = "deny"
undocumented_unsafe_blocks = "deny"
disallowed_methods = "deny"
disallowed_types = "deny"
await_holding_lock = "deny"
large_enum_variant = "deny"
"#,
    );
    ws.write(
        "clippy.toml",
        r#"disallowed-methods = [
    { path = "std::fs::write", reason = "Use io_seam::platform::atomic_write" },
]
"#,
    );
    ws.write(
        "core_lib/Cargo.toml",
        r#"[package]
name = "core_lib"
version = "0.1.0"
edition = "2021"

[lints]
workspace = true
"#,
    );
    ws.write(
        "core_lib/src/lib.rs",
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}
"#,
    );
    ws.write(
        "io_seam/Cargo.toml",
        r#"[package]
name = "io_seam"
version = "0.1.0"
edition = "2021"

[package.metadata.carnage]
allow_io = true

[lints]
workspace = true
"#,
    );
    ws.write(
        "io_seam/src/lib.rs",
        r#"pub mod platform;

pub fn save(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    platform::atomic_write(path, bytes)
}
"#,
    );
    ws.write(
        "io_seam/src/platform.rs",
        r#"use std::path::Path;

#[allow(clippy::disallowed_methods)]
pub fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

#[cfg(unix)]
pub fn os_tag() -> &'static str {
    "unix"
}

#[cfg(not(unix))]
pub fn os_tag() -> &'static str {
    "other"
}
"#,
    );
}

fn run_clippy(dir: &Path) -> std::process::Output {
    Command::new("cargo")
        .env("RUSTC_WRAPPER", "")
        .args(["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"])
        .current_dir(dir)
        .output()
        .expect("run cargo clippy")
}

#[test]
fn six_mutant_soundness_suite_with_real_clippy_and_ratchet() {
    let ws = TempWs::new("six_mutants");
    write_clean_native_workspace(&ws);

    // Baseline clean workspace: native unsafe_code = "forbid" satisfies TCB, os_seam = 0, clippy passes.
    let init = run_ratchet_with_unlock(ws.path(), true, false, false).expect("init baseline");
    assert!(init.ok);
    assert!(
        !init.category_counts.contains_key("os_seam"),
        "clean workspace should have 0 os_seam findings: {:?}",
        init.category_counts
    );
    let keys = run_analyze(ws.path()).expect("analyze").ratchet_keys();
    assert!(
        !keys.iter().any(|k| k.contains("missing_forbid_unsafe")),
        "workspace unsafe_code=forbid should satisfy missing_forbid_unsafe: {keys:?}"
    );
    assert!(
        !keys.iter().any(|k| k.starts_with("build_config clippy::")
            || k.starts_with("build_config lints::")),
        "clean native lint config should have zero clippy/lints gaps: {keys:?}"
    );

    // Lock os_seam=0 in .carnage/ratchet.txt.
    let ratchet_path = ws.path().join(".carnage/ratchet.txt");
    let raw = fs::read_to_string(&ratchet_path).expect("read ratchet");
    fs::write(
        &ratchet_path,
        raw.replace(
            "# carnage ratchet allowlist (sorted, 1 entry per line, zero line numbers)\n",
            "# carnage ratchet allowlist (sorted, 1 entry per line, zero line numbers)\n# lock os_seam=0\n",
        ),
    )
    .expect("lock os_seam=0");
    assert!(
        run_ratchet_with_unlock(ws.path(), false, true, false)
            .expect("check locked")
            .ok
    );

    // Real cargo clippy passes on clean baseline.
    let clippy_ok = run_clippy(ws.path());
    assert!(
        clippy_ok.status.success(),
        "baseline clippy failed:\n{}",
        String::from_utf8_lossy(&clippy_ok.stderr)
    );

    // Mutant 1: Direct call to disallowed std::fs::write outside seam -> real cargo clippy FAILS.
    ws.write(
        "io_seam/src/lib.rs",
        r#"pub mod platform;
pub fn save(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}
"#,
    );
    let clippy_m1 = run_clippy(ws.path());
    assert!(
        !clippy_m1.status.success(),
        "Mutant 1: cargo clippy must reject disallowed std::fs::write outside seam"
    );

    // Mutant 2: Bypass Mutant 1 with #[expect(clippy::disallowed_methods)] -> carnage ratchet FAILS on escape.
    ws.write(
        "io_seam/src/lib.rs",
        r#"pub mod platform;
#[expect(clippy::disallowed_methods)]
pub fn save(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}
"#,
    );
    let m2 = run_ratchet_with_unlock(ws.path(), false, true, false).expect("check m2");
    assert!(!m2.ok, "Mutant 2: #[expect] bypass must fail ratchet");
    assert!(
        m2.regressions
            .iter()
            .any(|r| r == "escape io_seam/src/lib.rs::save::allow"),
        "Mutant 2 regressions: {:?}",
        m2.regressions
    );

    // Also verify #[cfg_attr(not(test), allow(...))] bypass fails ratchet.
    ws.write(
        "io_seam/src/lib.rs",
        r#"pub mod platform;
#[cfg_attr(not(test), allow(clippy::disallowed_methods))]
pub fn save(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}
"#,
    );
    let m2b = run_ratchet_with_unlock(ws.path(), false, true, false).expect("check m2b");
    assert!(!m2b.ok, "Mutant 2b: #[cfg_attr(not(test), allow(...))] must fail ratchet");

    // Restore clean io_seam/src/lib.rs.
    ws.write(
        "io_seam/src/lib.rs",
        r#"pub mod platform;
pub fn save(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    platform::atomic_write(path, bytes)
}
"#,
    );

    // Mutant 3: Delete clippy.toml -> carnage ratchet FAILS with build_config clippy::clippy_toml.
    ws.remove("clippy.toml");
    let m3 = run_ratchet_with_unlock(ws.path(), false, true, false).expect("check m3");
    assert!(!m3.ok, "Mutant 3: deleting clippy.toml must fail ratchet");
    assert!(
        m3.regressions
            .iter()
            .any(|r| r == "build_config clippy::clippy_toml"),
        "Mutant 3 regressions: {:?}",
        m3.regressions
    );
    ws.write(
        "clippy.toml",
        "disallowed-methods = [{ path = \"std::fs::write\", reason = \"use atomic_write\" }]\n",
    );

    // Mutant 4: Drop `[lints] workspace = true` in core_lib -> carnage ratchet FAILS.
    ws.write(
        "core_lib/Cargo.toml",
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let m4 = run_ratchet_with_unlock(ws.path(), false, true, false).expect("check m4");
    assert!(!m4.ok, "Mutant 4: dropping workspace lints must fail ratchet");
    assert!(
        m4.regressions
            .iter()
            .any(|r| r == "build_config lints::missing_workspace_lints::core_lib"),
        "Mutant 4 regressions: {:?}",
        m4.regressions
    );
    ws.write(
        "core_lib/Cargo.toml",
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lints]\nworkspace = true\n",
    );

    // Mutant 5: Leak OS primitive outside allow_os -> fails os_seam + lock os_seam=0.
    ws.write(
        "io_seam/src/lib.rs",
        r#"pub mod platform;
pub fn save(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let _ = std::env::var("HOME");
    platform::atomic_write(path, bytes)
}
"#,
    );
    let m5 = run_ratchet_with_unlock(ws.path(), false, true, false).expect("check m5");
    assert!(!m5.ok, "Mutant 5: OS leak must fail ratchet");
    assert!(
        m5.regressions
            .iter()
            .any(|r| r == "os_seam io_seam/src/lib.rs::save::os_env")
            && m5
                .regressions
                .iter()
                .any(|r| r.starts_with("lock os_seam=0 violated")),
        "Mutant 5 regressions: {:?}",
        m5.regressions
    );
    ws.write(
        "io_seam/src/lib.rs",
        r#"pub mod platform;
pub fn save(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    platform::atomic_write(path, bytes)
}
"#,
    );

    // Mutant 6: Unconditional libc in [dependencies] -> fails unconditional_os_dep even in allow_os crate.
    ws.write(
        "fake_libc/Cargo.toml",
        "[package]\nname = \"libc\"\nversion = \"0.2.0\"\nedition = \"2021\"\n",
    );
    ws.write("fake_libc/src/lib.rs", "");
    ws.remove("Cargo.lock");
    ws.write(
        "io_seam/Cargo.toml",
        r#"[package]
name = "io_seam"
version = "0.1.0"
edition = "2021"

[package.metadata.carnage]
allow_io = true

[dependencies]
libc = { path = "../fake_libc" }

[lints]
workspace = true
"#,
    );
    let m6 = run_ratchet_with_unlock(ws.path(), false, true, false).expect("check m6");
    assert!(!m6.ok, "Mutant 6: unconditional libc dep must fail ratchet");
    assert!(
        m6.regressions
            .iter()
            .any(|r| r == "os_seam io_seam::unconditional_os_dep::libc"),
        "Mutant 6 regressions: {:?}",
        m6.regressions
    );
}

#[test]
fn ast_cache_invalidates_when_allow_os_or_dup_dep_changes() {
    let ws = TempWs::new("cache_inval");
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "solo"
version = "0.1.0"
edition = "2021"

[workspace.metadata.carnage]
enable = ["os_seam", "dup_dep", "unsorted_read_dir"]

[workspace.metadata.carnage.paths."src/platform.rs"]
allow_os = true
"#,
    );
    ws.write(
        "Cargo.lock",
        r#"version = 3

[[package]]
name = "solo"
version = "0.1.0"

[[package]]
name = "syn"
version = "1.0.109"

[[package]]
name = "syn"
version = "2.0.100"
"#,
    );
    ws.write("src/lib.rs", "pub mod platform;\n");
    ws.write(
        "src/platform.rs",
        r#"#[cfg(unix)]
pub fn os_only() {}
"#,
    );

    // Warm AST + meta cache with allow_os granted to src/platform.rs.
    let first = run_analyze(ws.path()).expect("first analyze").ratchet_keys();
    assert!(first.contains("dup_dep syn"), "dup_dep missing: {first:?}");
    assert!(
        !first.iter().any(|k| k.starts_with("os_seam ")),
        "platform.rs should be allowed: {first:?}"
    );

    // Remove allow_os in Cargo.toml WITHOUT editing src/platform.rs -> cache MUST invalidate.
    ws.write(
        "Cargo.toml",
        r#"[package]
name = "solo"
version = "0.1.0"
edition = "2021"

[workspace.metadata.carnage]
enable = ["os_seam", "dup_dep", "unsorted_read_dir"]
"#,
    );
    let second = run_analyze(ws.path()).expect("second analyze").ratchet_keys();
    assert!(
        second.contains("os_seam src/platform.rs::os_only::os_cfg"),
        "removing allow_os must invalidate AST cache: {second:?}"
    );
}

#[test]
fn corpus_os_seam_smoke_when_env_set() {
    let Ok(dir) = std::env::var("CARNAGE_CORPUS_DIR") else {
        return;
    };
    let root = PathBuf::from(&dir);
    let mut stack = vec![root.clone()];
    let mut files = 0usize;
    let mut by_rule: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut hit_files = 0usize;
    let mut sample: Vec<String> = Vec::new();
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if p.is_dir() {
                if matches!(
                    name_s.as_ref(),
                    "target" | "third_party" | "vendor" | "fixtures" | "node_modules" | "apps" | "corpus"
                ) || name_s.starts_with('.')
                    || name_s.starts_with("bazel-")
                {
                    continue;
                }
                if fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink()) {
                    stack.push(p);
                }
                continue;
            }
            if p.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let rel = p.strip_prefix(&root).unwrap_or(&p).display().to_string();
            if rel.contains("/tests/") || rel.ends_with("_tests.rs") || rel.ends_with("_test.rs") {
                continue;
            }
            let Ok(src) = fs::read_to_string(&p) else {
                continue;
            };
            let Ok(parsed) = syn::parse_file(&src) else {
                continue;
            };
            files += 1;
            let keys = carnage::os_seam::audit_os_seam_file(&rel, &parsed);
            if !keys.is_empty() {
                hit_files += 1;
                for k in keys {
                    if let Some(rule) = k.rsplit("::").next() {
                        *by_rule.entry(rule.to_owned()).or_default() += 1;
                    }
                    if sample.len() < 8 {
                        sample.push(k);
                    }
                }
            }
        }
    }
    eprintln!("CORPUS {dir}: {files} prod .rs files, {hit_files} hit files, rules={by_rule:?}, sample={sample:?}");
}

