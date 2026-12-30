//! Differential Clippy oracle test for `carnage-driver`'s `< 0.5 ms` `TyCtxt` policy pass.
//!
//! Runs a fixture matrix (direct calls, aliases, re-exports, macro expansions, generic nested
//! types, `#[allow]`, `#[expect]`, `unwrap`, `expect`, `exit`, and clean code) through BOTH
//! real `cargo clippy --message-format=json` and real `carnage-driver`, asserting exact parity.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use carnage::driver_client::{DriverPolicyViolation, DriverResponse};
use carnage::os_seam::{DriverPolicy, parse_clippy_toml_policy};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn locate_built_driver() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("CARNAGE_DRIVER_BIN")
        && !p.is_empty()
    {
        let pb = PathBuf::from(p);
        return pb.is_file().then_some(pb);
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent()?.parent()?;
    let bin_name = if cfg!(windows) {
        "carnage-driver.exe"
    } else {
        "carnage-driver"
    };
    let candidate = repo_root
        .join("crates/carnage-driver/target/release")
        .join(bin_name);
    candidate.is_file().then_some(candidate)
}

fn enclosing_fn_for_line(src: &str, target_line: usize) -> Option<String> {
    let mut current: Option<String> = None;
    for (idx, line) in src.lines().enumerate() {
        let ln = idx + 1;
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("pub fn ")
            .or_else(|| trimmed.strip_prefix("fn "))
            && let Some(name) = rest.split(['(', '<', ' ']).next()
        {
            current = Some(name.to_owned());
        }
        if ln == target_line {
            return current;
        }
    }
    current
}

fn parse_clippy_json_findings(stdout: &[u8], src: &str) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for line in String::from_utf8_lossy(stdout).lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if val.get("reason").and_then(|v| v.as_str()) != Some("compiler-message") {
            continue;
        }
        let Some(msg) = val.get("message") else {
            continue;
        };
        let Some(code) = msg
            .get("code")
            .and_then(|c| c.get("code"))
            .and_then(|s| s.as_str())
        else {
            continue;
        };
        if !matches!(
            code,
            "clippy::disallowed_methods"
                | "clippy::disallowed_types"
                | "clippy::unwrap_used"
                | "clippy::expect_used"
                | "clippy::exit"
        ) {
            continue;
        }
        let primary_line = msg
            .get("spans")
            .and_then(|s| s.as_array())
            .and_then(|arr| {
                let mut sp = arr
                    .iter()
                    .find(|sp| sp.get("is_primary").and_then(|b| b.as_bool()) == Some(true))
                    .or_else(|| arr.first())?;
                // Unwind macro expansion call-site spans to attribute macro diagnostics to the caller fn.
                while let Some(call_site) = sp
                    .get("expansion")
                    .and_then(|e| e.get("span"))
                {
                    sp = call_site;
                }
                sp.get("line_start")
                    .and_then(|n| n.as_u64())
                    .map(|n| n as usize)
            });
        if let Some(ln) = primary_line
            && let Some(fn_name) = enclosing_fn_for_line(src, ln)
        {
            out.insert((code.to_owned(), fn_name));
        }
    }
    out
}

fn run_driver_targeted(
    driver_bin: &Path,
    cwd: &Path,
    src_file: &Path,
    target_fns: &[&str],
    policy: &DriverPolicy,
) -> DriverResponse {
    let out_rmeta = cwd.join("liboracle_drv.rmeta");
    let args = vec![
        "rustc".to_owned(),
        src_file.to_string_lossy().into_owned(),
        "--crate-name".to_owned(),
        "oracle_fixture".to_owned(),
        "--crate-type".to_owned(),
        "lib".to_owned(),
        "--edition=2021".to_owned(),
        "--emit=metadata".to_owned(),
        "-o".to_owned(),
        out_rmeta.to_string_lossy().into_owned(),
    ];
    let req = serde_json::json!({
        "args": args,
        "env": BTreeMap::<String, String>::new(),
        "cwd": cwd,
        "target_fns": target_fns,
        "edited_files": [src_file],
        "stub_siblings": true,
        "query_graph": false,
        "policy": policy,
    });
    let mut child = Command::new(driver_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn carnage-driver");
    {
        let stdin = child.stdin.as_mut().expect("driver stdin");
        writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).expect("write req");
        writeln!(stdin, "QUIT").expect("write quit");
        stdin.flush().expect("flush");
    }
    let mut reader = BufReader::new(child.stdout.take().expect("driver stdout"));
    let mut line = String::new();
    reader.read_line(&mut line).expect("read resp");
    let _ = child.wait();
    serde_json::from_str::<DriverResponse>(&line)
        .unwrap_or_else(|e| panic!("decode driver response failed: {e}\nline={line}"))
}

fn is_strict_ci() -> bool {
    std::env::var_os("CI").is_some() || std::env::var_os("CARNAGE_REQUIRE_DRIVER").is_some()
}

fn require_or_skip<T>(item: Option<T>, strict: bool, reason: &str) -> Option<T> {
    if item.is_none() && strict {
        panic!("differential clippy oracle failed in CI: {reason}");
    }
    if item.is_none() {
        eprintln!("skipping differential clippy oracle: {reason}");
    }
    item
}

#[test]
fn require_or_skip_fails_closed_when_strict_ci() {
    assert_eq!(require_or_skip(Some(42), true, "unused"), Some(42));
    assert_eq!(require_or_skip::<u8>(None, false, "local skip"), None);
    let panicked = std::panic::catch_unwind(|| {
        let _ = require_or_skip::<u8>(None, true, "carnage-driver missing");
    })
    .is_err();
    assert!(panicked, "strict CI mode must panic instead of skipping");
}

#[test]
fn carnage_driver_policy_matches_real_cargo_clippy_oracle() {
    let strict = is_strict_ci();
    let Some(driver_bin) = require_or_skip(
        locate_built_driver(),
        strict,
        "carnage-driver release binary not built (build crates/carnage-driver with nightly or set CARNAGE_DRIVER_BIN)",
    ) else {
        return;
    };
    let has_clippy = Command::new("cargo")
        .args(["clippy", "--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if require_or_skip(has_clippy.then_some(()), strict, "cargo clippy not available").is_none() {
        return;
    }

    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "carnage_clippy_diff_{}_{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).expect("mkdir");

    let clippy_toml = r#"disallowed-types = [
    { path = "std::fs::File", reason = "Inject Fs" },
    { path = "std::collections::LinkedList", reason = "Use Vec" },
]
disallowed-methods = [
    { path = "std::fs::write", reason = "Use atomic_write" },
]
"#;
    let cargo_toml = r#"[package]
name = "oracle_fixture"
version = "0.1.0"
edition = "2021"

[lints.clippy]
disallowed_types = "warn"
disallowed_methods = "warn"
unwrap_used = "warn"
expect_used = "warn"
exit = "warn"
"#;
    let lib_rs = r#"use std::collections::LinkedList;
use std::fs as f;
use std::fs::write as w;
use std::path::Path;

macro_rules! hidden_write {
    ($p:expr, $b:expr) => {
        std::fs::write($p, $b)
    };
}

pub fn direct_disallowed_method(p: &Path) -> std::io::Result<()> {
    std::fs::write(p, b"hi")
}

pub fn aliased_mod_disallowed_method(p: &Path) -> std::io::Result<()> {
    f::write(p, b"hi")
}

pub fn aliased_fn_disallowed_method(p: &Path) -> std::io::Result<()> {
    w(p, b"hi")
}

pub fn macro_disallowed_method(p: &Path) -> std::io::Result<()> {
    hidden_write!(p, b"hi")
}

pub fn direct_disallowed_type(f_in: std::fs::File) -> std::fs::File {
    f_in
}

pub fn nested_generic_disallowed_type() -> Option<LinkedList<u8>> {
    let list: LinkedList<u8> = LinkedList::new();
    Some(list)
}

pub fn unwrap_opt_and_res(x: Option<i32>, r: Result<i32, ()>) -> i32 {
    x.unwrap() + r.unwrap()
}

pub fn expect_opt(x: Option<i32>) -> i32 {
    x.expect("needed")
}

pub fn exit_call() -> ! {
    std::process::exit(1)
}

#[allow(clippy::disallowed_methods)]
pub fn allowed_with_allow_attr(p: &Path) -> std::io::Result<()> {
    std::fs::write(p, b"ok")
}

#[expect(clippy::disallowed_methods)]
pub fn allowed_with_expect_attr(p: &Path) -> std::io::Result<()> {
    std::fs::write(p, b"ok")
}

pub fn clean_fn(a: i32, b: i32) -> i32 {
    a.saturating_add(b)
}
"#;
    fs::write(dir.join("Cargo.toml"), cargo_toml).expect("write Cargo.toml");
    fs::write(dir.join("clippy.toml"), clippy_toml).expect("write clippy.toml");
    fs::write(dir.join("src/lib.rs"), lib_rs).expect("write src/lib.rs");

    // Oracle: real cargo clippy --message-format=json
    let clippy_out = Command::new("cargo")
        .env("RUSTC_WRAPPER", "")
        .args(["clippy", "--lib", "--message-format=json"])
        .current_dir(&dir)
        .output()
        .expect("run cargo clippy");
    assert!(
        clippy_out.status.success(),
        "clippy failed to compile fixture:\n{}",
        String::from_utf8_lossy(&clippy_out.stderr)
    );
    let clippy_findings = parse_clippy_json_findings(&clippy_out.stdout, lib_rs);

    // System under test: carnage-driver reading the exact same clippy.toml + lints
    let mut policy = parse_clippy_toml_policy(clippy_toml);
    policy.deny_unwrap = true;
    policy.deny_expect = true;
    policy.deny_exit = true;
    let all_fns = [
        "direct_disallowed_method",
        "aliased_mod_disallowed_method",
        "aliased_fn_disallowed_method",
        "macro_disallowed_method",
        "direct_disallowed_type",
        "nested_generic_disallowed_type",
        "unwrap_opt_and_res",
        "expect_opt",
        "exit_call",
        "allowed_with_allow_attr",
        "allowed_with_expect_attr",
        "clean_fn",
    ];
    let resp = run_driver_targeted(&driver_bin, &dir, &dir.join("src/lib.rs"), &all_fns, &policy);
    assert!(resp.targeted, "driver must run in targeted mode: {resp:?}");
    assert!(!resp.ok, "driver must fail on policy violations");
    let driver_findings: BTreeSet<(String, String)> = resp
        .policy_violations
        .iter()
        .map(|v: &DriverPolicyViolation| (v.lint.clone(), v.def_path.clone()))
        .collect();

    assert_eq!(
        driver_findings, clippy_findings,
        "carnage-driver policy pass diverged from real cargo clippy!\ndriver: {driver_findings:#?}\nclippy: {clippy_findings:#?}"
    );

    // Also verify `os_seam` via TyCtxt catches aliased `std::os::unix` calls in targeted mode.
    #[cfg(unix)]
    {
        let os_rs = r#"use std::os::unix::fs as ufs;
use std::path::Path;

pub fn aliased_unix_symlink(a: &Path, b: &Path) -> std::io::Result<()> {
    ufs::symlink(a, b)
}

pub fn portable_add(a: i32, b: i32) -> i32 {
    a + b
}
"#;
        fs::write(dir.join("src/lib.rs"), os_rs).expect("write os fixture");
        let os_policy = DriverPolicy {
            deny_os_seam: true,
            ..Default::default()
        };
        let os_resp = run_driver_targeted(
            &driver_bin,
            &dir,
            &dir.join("src/lib.rs"),
            &["aliased_unix_symlink", "portable_add"],
            &os_policy,
        );
        assert!(os_resp.targeted);
        assert!(!os_resp.ok);
        assert!(
            os_resp
                .policy_violations
                .iter()
                .any(|v| v.lint == "os_seam" && v.def_path == "aliased_unix_symlink"),
            "missing os_seam violation: {:?}",
            os_resp.policy_violations
        );
        assert!(
            !os_resp
                .policy_violations
                .iter()
                .any(|v| v.def_path == "portable_add"),
            "false positive on portable_add: {:?}",
            os_resp.policy_violations
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
