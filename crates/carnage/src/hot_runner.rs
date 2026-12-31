use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use quote::ToTokens;
use syn::{FnArg, ItemFn, Pat, ReturnType, Type};

mod bridge;
use bridge::{
    SlotAbi, apply_byte_edits, build_patch_bridge_edits, instrument_crate_tree,
    resolve_patch_fn_chain,
};
mod worker;
use worker::HotWorkerClient;
pub use worker::{BatchOutcome, TestRunResult, maybe_run_hot_worker};

use crate::test_purity::CratePurityGraph;
use crate::workspace::{CapturedRustc, WorkspaceState};

/// Process-global monotonic counter so rebuilt `HotRunner` instances never overwrite or reuse
/// a previously `dlopen`ed patch dylib filename.
static GLOBAL_PATCH_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Detected `rustc_codegen_cranelift` availability and matching toolchain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CraneliftBackend {
    /// No usable `rustc_codegen_cranelift` backend found; use default toolchain (LLVM).
    None,
    /// Default `rustc` accepts `-Z codegen-backend=cranelift` and has the backend installed.
    DefaultRustc,
    /// `rustc +nightly` accepts `-Z codegen-backend=cranelift` and has the backend installed.
    #[allow(dead_code)]
    NightlyToolchain,
}

fn sysroot_has_cranelift(toolchain_arg: Option<&str>) -> bool {
    let mut cmd = Command::new("rustc");
    if let Some(tc) = toolchain_arg {
        cmd.arg(tc);
    }
    let Ok(out) = cmd.args(["--print", "sysroot"]).output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    let rustlib = sysroot.join("lib").join("rustlib");
    let Ok(entries) = fs::read_dir(&rustlib) else {
        return false;
    };
    for entry in entries.flatten() {
        let backends_dir = entry.path().join("codegen-backends");
        if let Ok(backends) = fs::read_dir(&backends_dir) {
            for b in backends.flatten() {
                if b.file_name()
                    .to_string_lossy()
                    .contains("rustc_codegen_cranelift")
                {
                    return true;
                }
            }
        }
    }
    false
}

fn detect_cranelift_backend() -> CraneliftBackend {
    if std::env::var("CARNAGE_NO_CRANELIFT")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        return CraneliftBackend::None;
    }
    let default_ok = Command::new("rustc")
        .args(["-Z", "codegen-backend=cranelift", "--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if default_ok && sysroot_has_cranelift(None) {
        return CraneliftBackend::DefaultRustc;
    }
    // Never mix a `+nightly` Cranelift dylib into a stable host process: unwinding a panic
    // across mismatched Rust std/unwind ABIs aborts with "Rust cannot catch foreign exceptions".
    CraneliftBackend::None
}

/// Non-LTO dev `RUSTFLAGS` for shadow hot-runner builds (`-C embed-bitcode=no` cuts dev `.rlib`
/// size by ~41% and skips LLVM bitcode serialization with zero effect on release/LTO builds;
/// `--cap-lints=allow` lets generated shadow trampolines compile under `#![forbid(unsafe_code)]`,
/// module `#[forbid]`, `[workspace.lints.*]`, `[lints.*]`, `clippy::*`, and `RUSTFLAGS="-D warnings"`
/// while still rejecting real compiler errors).
fn hot_runner_rustflags(use_cranelift: bool) -> &'static str {
    if use_cranelift {
        "-Z codegen-backend=cranelift -C embed-bitcode=no --cap-lints=allow"
    } else {
        "-C embed-bitcode=no --cap-lints=allow"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShadowRustflags {
    Rustflags(String),
    EncodedRustflags(String),
}

fn flag_conflicts_with_shadow(flag: &str) -> bool {
    let f = flag.trim();
    let cg = f
        .strip_prefix("--codegen=")
        .or_else(|| f.strip_prefix("-C"))
        .unwrap_or(f);
    cg == "embed-bitcode=yes"
        || cg == "panic=abort"
        || cg == "lto"
        || cg.starts_with("lto=")
        || f.starts_with("codegen-backend=")
        || f.starts_with("-Zcodegen-backend=")
        || f == "--cap-lints"
        || f.starts_with("--cap-lints=")
}

fn build_shadow_rustflags(
    use_cranelift: bool,
    existing_rustflags: Option<&str>,
    existing_encoded: Option<&str>,
) -> Result<ShadowRustflags, String> {
    let extra_parts: &[&str] = if use_cranelift {
        &[
            "-Z",
            "codegen-backend=cranelift",
            "-C",
            "embed-bitcode=no",
            "--cap-lints=allow",
        ]
    } else {
        &["-C", "embed-bitcode=no", "--cap-lints=allow"]
    };
    if let Some(enc) = existing_encoded
        && !enc.is_empty()
    {
        if enc.split('\x1f').any(flag_conflicts_with_shadow) {
            return Err(
                "CARGO_ENCODED_RUSTFLAGS conflicts with hot-runner shadow build flags".into(),
            );
        }
        let mut combined = enc.to_string();
        for part in extra_parts {
            combined.push('\x1f');
            combined.push_str(part);
        }
        return Ok(ShadowRustflags::EncodedRustflags(combined));
    }
    if let Some(rf) = existing_rustflags {
        let trimmed = rf.trim();
        if !trimmed.is_empty() {
            if trimmed.split_whitespace().any(flag_conflicts_with_shadow) {
                return Err("RUSTFLAGS conflicts with hot-runner shadow build flags".into());
            }
            return Ok(ShadowRustflags::Rustflags(format!(
                "{trimmed} {}",
                hot_runner_rustflags(use_cranelift)
            )));
        }
    }
    Ok(ShadowRustflags::Rustflags(
        hot_runner_rustflags(use_cranelift).to_string(),
    ))
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_toml_basic_string(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            let esc = *bytes.get(i)?;
            match esc {
                b'"' => {
                    out.push('"');
                    i += 1;
                }
                b'\\' => {
                    out.push('\\');
                    i += 1;
                }
                b'n' => {
                    out.push('\n');
                    i += 1;
                }
                b'r' => {
                    out.push('\r');
                    i += 1;
                }
                b't' => {
                    out.push('\t');
                    i += 1;
                }
                b'u' | b'U' => {
                    let digits = if esc == b'u' { 4 } else { 8 };
                    let hex_slice = bytes.get(i + 1..i + 1 + digits)?;
                    let hex_str = std::str::from_utf8(hex_slice).ok()?;
                    let code = u32::from_str_radix(hex_str, 16).ok()?;
                    out.push(char::from_u32(code)?);
                    i += 1 + digits;
                }
                other => {
                    out.push(other as char);
                    i += 1;
                }
            }
            continue;
        }
        let rest = std::str::from_utf8(&bytes[i..]).ok()?;
        let ch = rest.chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

fn parse_toml_key_segments(raw: &str) -> Option<Vec<String>> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut segs = Vec::new();
    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let seg = if bytes[i] == b'"' {
            let (s, next) = parse_toml_basic_string(bytes, i)?;
            i = next;
            s
        } else if bytes[i] == b'\'' {
            let start = i + 1;
            let rel_end = bytes[start..].iter().position(|&b| b == b'\'')?;
            let s = std::str::from_utf8(&bytes[start..start + rel_end])
                .ok()?
                .to_string();
            i = start + rel_end + 1;
            s
        } else {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
            {
                i += 1;
            }
            if i == start {
                return None;
            }
            std::str::from_utf8(&bytes[start..i]).ok()?.to_string()
        };
        segs.push(seg);
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'.' {
            i += 1;
            continue;
        }
        return None;
    }
    if segs.is_empty() { None } else { Some(segs) }
}

fn split_unquoted_eq(line: &str) -> Option<(&str, &str)> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '=' => return Some((&line[..idx], &line[idx + 1..])),
            _ => {}
        }
    }
    None
}

fn path_is_rustflags_key(full_path: &[String]) -> bool {
    if full_path.len() == 2 && full_path[0] == "build" && full_path[1] == "rustflags" {
        return true;
    }
    if full_path.len() >= 3
        && full_path[0] == "target"
        && full_path.last().map(String::as_str) == Some("rustflags")
    {
        return true;
    }
    if full_path.len() == 2
        && full_path[0] == "env"
        && matches!(
            full_path[1].as_str(),
            "RUSTFLAGS" | "CARGO_ENCODED_RUSTFLAGS" | "CARGO_BUILD_RUSTFLAGS"
        )
    {
        return true;
    }
    false
}

fn inline_table_defines_rustflags(rhs: &str, prefix: &[String]) -> bool {
    let trimmed = rhs.trim();
    let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let mut entries = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '{' | '[' => depth += 1,
            '}' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                entries.push(&inner[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    entries.push(&inner[start..]);

    for entry in entries {
        let Some((lhs, val)) = split_unquoted_eq(entry.trim()) else {
            continue;
        };
        let Some(segs) = parse_toml_key_segments(lhs) else {
            continue;
        };
        let mut full = prefix.to_vec();
        full.extend(segs);
        if path_is_rustflags_key(&full) || inline_table_defines_rustflags(val, &full) {
            return true;
        }
    }
    false
}

fn cargo_config_defines_rustflags(contents: &str) -> bool {
    let mut current_section: Vec<String> = Vec::new();
    for raw_line in contents.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line.trim_matches(|c| c == '[' || c == ']').trim();
            current_section = parse_toml_key_segments(header).unwrap_or_default();
            continue;
        }
        if let Some((lhs, rhs)) = split_unquoted_eq(line)
            && let Some(key_segs) = parse_toml_key_segments(lhs)
        {
            let mut full_path = current_section.clone();
            full_path.extend(key_segs);
            if path_is_rustflags_key(&full_path)
                || inline_table_defines_rustflags(rhs, &full_path)
            {
                return true;
            }
        }
    }
    false
}

fn find_cargo_config_rustflags(workspace_root: &Path) -> Option<PathBuf> {
    let start = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    for dir in start.ancestors() {
        for rel in [".cargo/config.toml", ".cargo/config"] {
            let candidate = dir.join(rel);
            if let Ok(contents) = fs::read_to_string(&candidate)
                && cargo_config_defines_rustflags(&contents)
            {
                return Some(candidate);
            }
        }
    }
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")));
    if let Some(ch) = cargo_home {
        for rel in ["config.toml", "config"] {
            let candidate = ch.join(rel);
            if let Ok(contents) = fs::read_to_string(&candidate)
                && cargo_config_defines_rustflags(&contents)
            {
                return Some(candidate);
            }
        }
    }
    None
}

fn ensure_no_cargo_config_rustflags(workspace_root: &Path) -> Result<(), String> {
    if let Some(cfg_path) = find_cargo_config_rustflags(workspace_root) {
        return Err(format!(
            "cargo config rustflags in {} disable hot-runner shadow builds; falling back to cargo test",
            cfg_path.display()
        ));
    }
    if std::env::vars_os().any(|(k, v)| {
        !v.is_empty()
            && k.to_str().is_some_and(|s| {
                s == "CARGO_BUILD_RUSTFLAGS"
                    || (s.starts_with("CARGO_TARGET_") && s.ends_with("_RUSTFLAGS"))
            })
    }) {
        return Err(
            "CARGO_*_RUSTFLAGS env overrides disable hot-runner shadow builds; falling back to cargo test"
                .into(),
        );
    }
    Ok(())
}

/// Locate the `rustc` target libdir (for the exact toolchain used by the shadow build)
/// and verify it contains a dynamic `libstd-*.{dylib,so}` so shadow `cdylib`s link the
/// SAME shared `libstd` runtime and unwind panics across patch boundaries cleanly.
fn rustc_target_libdir(use_nightly: bool) -> Option<PathBuf> {
    let mut cmd = Command::new("rustc");
    if use_nightly {
        cmd.arg("+nightly");
    }
    let out = cmd.args(["--print", "target-libdir"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let dir = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    if !dir.is_dir() {
        return None;
    }
    let ext = if cfg!(target_os = "macos") {
        "dylib"
    } else {
        "so"
    };
    let has_shared_std = fs::read_dir(&dir).ok()?.flatten().any(|entry| {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        name.starts_with("libstd-") && name.ends_with(&format!(".{ext}"))
    });
    has_shared_std.then_some(dir)
}

fn push_remap_arg(args: &mut Vec<String>, buf: &mut String, from: &str, to: &str) {
    buf.clear();
    let _ = write!(buf, "--remap-path-prefix={from}={to}");
    args.push(buf.clone());
}

fn shadow_remap_args(state: &WorkspaceState, shadow_root: &Path) -> Vec<String> {
    let mut args = Vec::with_capacity(state.crates.len() * 3);
    let mut buf = String::with_capacity(128);
    let mut from_buf = String::with_capacity(128);
    let mut to_buf = String::with_capacity(128);
    let canon_root = fs::canonicalize(&state.root).unwrap_or_else(|_| state.root.clone());
    let canon_shadow = fs::canonicalize(shadow_root).unwrap_or_else(|_| shadow_root.to_path_buf());
    for (crate_name, cinfo) in &state.crates {
        if cinfo.is_bin_only {
            continue;
        }
        let canon_manifest =
            fs::canonicalize(&cinfo.manifest_dir).unwrap_or_else(|_| cinfo.manifest_dir.clone());
        let rel_real = canon_manifest
            .strip_prefix(&canon_root)
            .or_else(|_| cinfo.manifest_dir.strip_prefix(&state.root))
            .ok();
        if let Some(rel) = rel_real {
            from_buf.clear();
            to_buf.clear();
            if rel.as_os_str().is_empty() {
                let _ = write!(from_buf, "crates/{crate_name}/");
            } else {
                let _ = write!(from_buf, "crates/{crate_name}");
                let _ = write!(to_buf, "{}", rel.display());
            }
            push_remap_arg(&mut args, &mut buf, &from_buf, &to_buf);
        }
        let abs_shadow = shadow_root.join("crates").join(crate_name);
        from_buf.clear();
        to_buf.clear();
        let _ = write!(from_buf, "{}", abs_shadow.display());
        let _ = write!(to_buf, "{}", cinfo.manifest_dir.display());
        push_remap_arg(&mut args, &mut buf, &from_buf, &to_buf);

        let canon_abs_shadow = canon_shadow.join("crates").join(crate_name);
        if canon_abs_shadow != abs_shadow {
            from_buf.clear();
            to_buf.clear();
            let _ = write!(from_buf, "{}", canon_abs_shadow.display());
            let _ = write!(to_buf, "{}", canon_manifest.display());
            push_remap_arg(&mut args, &mut buf, &from_buf, &to_buf);
        }
    }
    args
}

fn apply_shadow_rustflags(
    cmd: &mut Command,
    workspace_root: &Path,
    use_cranelift: bool,
    use_nightly: bool,
    extra_args: &[String],
) -> Result<(), String> {
    ensure_no_cargo_config_rustflags(workspace_root)?;
    let existing_rf = std::env::var("RUSTFLAGS").ok();
    let existing_enc = std::env::var("CARGO_ENCODED_RUSTFLAGS").ok();
    let target_libdir = rustc_target_libdir(use_nightly).ok_or_else(|| {
        "cannot locate shared dynamic libstd in rustc target-libdir; failing closed to cargo test"
            .to_string()
    })?;
    let rpath_arg = format!("-Wl,-rpath,{}", target_libdir.display());
    let needs_encoded = rpath_arg.chars().any(char::is_whitespace)
        || extra_args.iter().any(|a| a.chars().any(char::is_whitespace));
    match build_shadow_rustflags(
        use_cranelift,
        existing_rf.as_deref(),
        existing_enc.as_deref(),
    )? {
        ShadowRustflags::Rustflags(mut flags) => {
            if needs_encoded {
                let mut parts: Vec<String> = flags.split_whitespace().map(str::to_string).collect();
                parts.push("-C".into());
                parts.push("prefer-dynamic".into());
                parts.push("-C".into());
                parts.push(format!("link-arg={rpath_arg}"));
                parts.extend(extra_args.iter().cloned());
                cmd.env_remove("RUSTFLAGS")
                    .env("CARGO_ENCODED_RUSTFLAGS", parts.join("\x1f"));
            } else {
                flags.push_str(&format!(" -C prefer-dynamic -C link-arg={rpath_arg}"));
                for arg in extra_args {
                    flags.push(' ');
                    flags.push_str(arg);
                }
                cmd.env_remove("CARGO_ENCODED_RUSTFLAGS")
                    .env("RUSTFLAGS", flags);
            }
        }
        ShadowRustflags::EncodedRustflags(mut flags) => {
            flags.push_str(&format!("\x1f-C\x1fprefer-dynamic\x1f-C\x1flink-arg={rpath_arg}"));
            for arg in extra_args {
                flags.push('\x1f');
                flags.push_str(arg);
            }
            cmd.env_remove("RUSTFLAGS")
                .env("CARGO_ENCODED_RUSTFLAGS", flags);
        }
    }
    Ok(())
}

/// Locate the `carnage` binary to use as `RUSTC_WORKSPACE_WRAPPER` for shadow `--cfg test`
/// builds. Returns `None` under `cargo test` if no sibling `carnage` binary exists.
fn resolve_shadow_wrapper_exe() -> Option<PathBuf> {
    if let Some(bin) = std::env::var_os("CARGO_BIN_EXE_carnage") {
        let p = PathBuf::from(bin);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if stem == "carnage" {
            return Some(exe);
        }
        // Walk up ancestors to handle both classic `target/debug/deps/<test>` and
        // Cargo's `target/debug/build/<pkg>/<hash>/out/<test>` layout.
        for dir in exe.ancestors().skip(1).take(6) {
            let candidate = dir.join("carnage");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Warm isolated test runner backed by a single-threaded `carnage __hot-worker` process that
/// executes every test batch inside a fresh CoW `fork()` child under a kill-on-violation OS sandbox.
pub struct HotRunner {
    worker: std::sync::Mutex<HotWorkerClient>,
    cranelift_backend: CraneliftBackend,
    shadow_captures: BTreeMap<String, CapturedRustc>,
    crate_upstream_impure: BTreeMap<String, BTreeSet<String>>,
    patchable_abis: BTreeMap<String, SlotAbi>,
    active_patched_fns: std::sync::Mutex<BTreeSet<String>>,
    active_path_b_fn: std::sync::Mutex<Option<String>>,
    pub patchable_fns: BTreeSet<String>,
    pub registered_tests: BTreeSet<String>,
}

/// Recursively copy non-`.rs` asset files (e.g. `flags.json` for `include_str!`) from `src_dir`
/// into `dst_src_dir`, preserving subdirectory structure.
fn copy_src_assets(src_dir: &Path, dst_src_dir: &Path) {
    let Ok(entries) = fs::read_dir(src_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if matches!(
            name.to_string_lossy().as_ref(),
            "Cargo.toml" | "Cargo.lock" | "target" | ".git" | ".carnage"
        ) {
            continue;
        }
        let dst = dst_src_dir.join(&name);
        if path.is_dir() {
            let _ = fs::create_dir_all(&dst);
            copy_src_assets(&path, &dst);
        } else if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            let _ = fs::copy(&path, &dst);
        }
    }
}

/// Strip `[[example]]`, `[[bench]]`, `[[bin]]`, and `[[test]]` sections from a shadow
/// member's `Cargo.toml`, disable Cargo's auto-discovery of non-lib targets, and merge
/// non-cyclic `[dev-dependencies]` into `[dependencies]` so `cargo build --lib` with
/// `--cfg test` resolves test-only crates without introducing dependency cycles.
#[cfg(test)]
fn sanitize_member_manifest(raw: &str) -> String {
    sanitize_member_manifest_with_dev_deps(raw, &BTreeSet::new())
}

fn toml_bracket_delta(line: &str) -> isize {
    let mut delta = 0isize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in strip_toml_comment(line).chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '{' | '[' => delta += 1,
            '}' | ']' => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn manifest_is_proc_macro_or_non_rust_lib(raw: &str) -> bool {
    let mut in_lib = false;
    for raw_line in raw.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_lib = line == "[lib]";
            continue;
        }
        if in_lib && let Some((k, v)) = split_unquoted_eq(line) {
            let key = k.trim();
            let val = v.trim();
            if key == "proc-macro" && val == "true" {
                return true;
            }
            if key == "crate-type"
                && !val.contains("\"lib\"")
                && !val.contains("\"rlib\"")
                && !val.contains("'lib'")
                && !val.contains("'rlib'")
            {
                return true;
            }
        }
    }
    false
}

fn dep_subtable_name(header: &str, prefix: &str) -> Option<String> {
    let inner = header.strip_prefix('[')?.strip_suffix(']')?;
    let segs = parse_toml_key_segments(inner)?;
    if segs.len() == 2 && segs[0] == prefix {
        Some(segs[1].clone())
    } else {
        None
    }
}

fn format_toml_basic_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn format_toml_key(key: &str) -> String {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        key.to_string()
    } else {
        format_toml_basic_string(key)
    }
}

fn format_toml_string_array(values: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, value) in values.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&format_toml_basic_string(value));
    }
    out.push(']');
    out
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let bytes = raw.as_bytes();
    let Some(open) = bytes.iter().position(|&b| b == b'[') else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => i += 1,
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b']' => break,
            b'"' => {
                if let Some((value, next)) = parse_toml_basic_string(bytes, i) {
                    out.push(value);
                    i = next;
                } else {
                    break;
                }
            }
            b'\'' => {
                let start = i + 1;
                if let Some(rel_end) = bytes[start..].iter().position(|&b| b == b'\'') {
                    if let Ok(value) = std::str::from_utf8(&bytes[start..start + rel_end]) {
                        out.push(value.to_string());
                    }
                    i = start + rel_end + 1;
                } else {
                    break;
                }
            }
            _ => i += 1,
        }
    }
    out
}

fn strip_toml_comments(raw: &str) -> String {
    raw.lines()
        .map(strip_toml_comment)
        .collect::<Vec<_>>()
        .join("\n")
}

fn collect_toml_entry(lines: &[&str], start: usize) -> (String, usize) {
    let mut text = lines[start].to_string();
    let mut depth = toml_bracket_delta(lines[start]);
    let mut next = start + 1;
    while depth > 0 && next < lines.len() {
        text.push('\n');
        text.push_str(lines[next]);
        depth += toml_bracket_delta(lines[next]);
        next += 1;
    }
    (text, next)
}

fn split_top_level_fields(raw: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut in_comment = false;
    for (idx, ch) in raw.char_indices() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
            }
            continue;
        }
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => in_comment = true,
            '{' | '[' => depth += 1,
            '}' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                fields.push(&raw[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    fields.push(&raw[start..]);
    fields
}

fn find_matching_brace(text: &str, open: usize) -> Option<usize> {
    if text.as_bytes().get(open) != Some(&b'{') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut in_comment = false;
    for (idx, ch) in text[open..].char_indices() {
        let abs = open + idx;
        if in_comment {
            if ch == '\n' {
                in_comment = false;
            }
            continue;
        }
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => in_comment = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(abs);
                }
            }
            _ => {}
        }
    }
    None
}

fn inline_table_inner(raw: &str) -> Option<&str> {
    let trimmed = raw.trim_start();
    if !trimmed.starts_with('{') {
        return None;
    }
    let close = find_matching_brace(trimmed, 0)?;
    Some(&trimmed[1..close])
}

fn dependency_entry_features(segs: &[String], rhs: &str) -> Vec<String> {
    if segs.len() >= 2 {
        if segs[1] == "features" {
            return parse_toml_string_array(rhs);
        }
        return Vec::new();
    }
    let Some(inner) = inline_table_inner(rhs) else {
        return Vec::new();
    };
    let mut features = Vec::new();
    for field in split_top_level_fields(inner) {
        let Some((lhs, value)) = split_unquoted_eq(field.trim()) else {
            continue;
        };
        let Some(segs) = parse_toml_key_segments(lhs.trim()) else {
            continue;
        };
        if segs.len() == 1 && segs[0] == "features" {
            features.extend(parse_toml_string_array(value));
        }
    }
    features
}

fn add_features(map: &mut BTreeMap<String, Vec<String>>, name: &str, features: Vec<String>) {
    let entry = map.entry(name.to_string()).or_default();
    for feature in features {
        if !entry.contains(&feature) {
            entry.push(feature);
        }
    }
}

fn merge_feature_list(existing: &[String], extra: &[String]) -> Vec<String> {
    let mut merged = existing.to_vec();
    for feature in extra {
        if !merged.contains(feature) {
            merged.push(feature.clone());
        }
    }
    merged
}

fn merge_features_into_inline_table(entry: &str, new_features: &[String]) -> Option<String> {
    let (lhs, rhs) = split_unquoted_eq(entry)?;
    if !rhs.trim_start().starts_with('{') {
        return None;
    }
    let value_start = lhs.len() + 1;
    let open = value_start + entry[value_start..].find('{')?;
    let close = find_matching_brace(entry, open)?;
    let inner = &entry[open + 1..close];
    let fields = split_top_level_fields(inner);
    let mut replacement: Option<(usize, String)> = None;
    for (idx, field) in fields.iter().enumerate() {
        let Some((field_lhs, field_rhs)) = split_unquoted_eq(field) else {
            continue;
        };
        let Some(segs) = parse_toml_key_segments(field_lhs.trim()) else {
            continue;
        };
        if segs.len() == 1 && segs[0] == "features" {
            let merged = merge_feature_list(&parse_toml_string_array(field_rhs), new_features);
            let val_start = field_lhs.len() + 1;
            let after_eq = &field[val_start..];
            let lead_ws = after_eq.len() - after_eq.trim_start().len();
            let trailing_ws = after_eq.len() - after_eq.trim_end().len();
            let new_field = format!(
                "{}{}{}{}",
                &field[..val_start],
                &after_eq[..lead_ws],
                format_toml_string_array(&merged),
                &after_eq[after_eq.len() - trailing_ws..]
            );
            replacement = Some((idx, new_field));
            break;
        }
    }
    let new_inner = if let Some((idx, new_field)) = replacement {
        let mut rebuilt = String::with_capacity(inner.len() + new_field.len());
        for (i, field) in fields.iter().enumerate() {
            if i > 0 {
                rebuilt.push(',');
            }
            if i == idx {
                rebuilt.push_str(&new_field);
            } else {
                rebuilt.push_str(field);
            }
        }
        rebuilt
    } else if inner.trim().is_empty() {
        format!(" features = {} ", format_toml_string_array(new_features))
    } else {
        let trailing_start = inner.trim_end().len();
        let before_ws = &inner[..trailing_start];
        let trailing_ws = &inner[trailing_start..];
        let array = format_toml_string_array(new_features);
        let mut insert = String::new();
        if before_ws.trim_end().ends_with(',') {
            insert.push(' ');
        } else {
            insert.push_str(", ");
        }
        insert.push_str("features = ");
        insert.push_str(&array);
        format!("{before_ws}{insert}{trailing_ws}")
    };
    Some(format!(
        "{}{}{}",
        &entry[..open + 1],
        new_inner,
        &entry[close..]
    ))
}

fn rewrite_existing_dep_entry(
    entry: &str,
    segs: &[String],
    new_features: &[String],
) -> Option<String> {
    let (lhs, rhs) = split_unquoted_eq(entry)?;
    if segs.len() >= 2 {
        if segs[1] != "features" {
            return None;
        }
        let merged = merge_feature_list(&parse_toml_string_array(rhs), new_features);
        return Some(format!(
            "{} = {}",
            lhs.trim_end(),
            format_toml_string_array(&merged)
        ));
    }
    let rhs_trimmed = rhs.trim_start();
    if rhs_trimmed.starts_with('{') {
        return merge_features_into_inline_table(entry, new_features);
    }
    if rhs_trimmed.starts_with('"') || rhs_trimmed.starts_with('\'') {
        let version = strip_toml_comment(rhs).trim();
        let leading_len = lhs.len() - lhs.trim_start().len();
        let leading = &lhs[..leading_len];
        let key = lhs.trim();
        return Some(format!(
            "{leading}{key} = {{ version = {version}, features = {} }}",
            format_toml_string_array(new_features)
        ));
    }
    None
}

fn sanitize_member_manifest_with_dev_deps(raw: &str, cyclic_deps: &BTreeSet<String>) -> String {
    let lines: Vec<&str> = raw.lines().collect();
    let mut existing_deps = BTreeSet::new();
    let mut existing_dotted_deps = BTreeSet::new();
    let mut existing_dotted_feature_deps = BTreeSet::new();
    let mut dev_dep_entries: Vec<(String, String)> = Vec::new();
    let mut dev_features: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut has_deps_section = false;

    let mut in_deps = false;
    let mut in_dev_deps = false;
    let mut in_deps_subtable: Option<String> = None;
    let mut in_dev_deps_subtable: Option<String> = None;

    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = strip_toml_comment(line).trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_deps = trimmed == "[dependencies]";
            in_dev_deps = trimmed == "[dev-dependencies]";
            in_deps_subtable = dep_subtable_name(trimmed, "dependencies");
            in_dev_deps_subtable = dep_subtable_name(trimmed, "dev-dependencies");
            if in_deps {
                has_deps_section = true;
            }
            if let Some(name) = &in_deps_subtable {
                existing_deps.insert(name.clone());
            }
            i += 1;
            continue;
        }
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        if let Some(subtable_dep) = in_deps_subtable
            .as_deref()
            .or(in_dev_deps_subtable.as_deref())
        {
            if split_unquoted_eq(trimmed).is_some() {
                let (entry_text, next_i) = collect_toml_entry(&lines, i);
                if in_dev_deps_subtable.is_some() {
                    let cleaned = strip_toml_comments(&entry_text);
                    if let Some((lhs, rhs)) = split_unquoted_eq(&cleaned)
                        && let Some(segs) = parse_toml_key_segments(lhs.trim())
                        && segs.len() == 1
                        && segs[0] == "features"
                    {
                        let features = parse_toml_string_array(rhs);
                        if !features.is_empty() {
                            add_features(&mut dev_features, subtable_dep, features);
                        }
                    }
                }
                i = next_i;
                continue;
            }
            i += 1;
            continue;
        }
        if in_deps || in_dev_deps {
            if split_unquoted_eq(trimmed).is_some() {
                let (entry_text, next_i) = collect_toml_entry(&lines, i);
                let cleaned = strip_toml_comments(&entry_text);
                if let Some((lhs, rhs)) = split_unquoted_eq(&cleaned) {
                    let segs = parse_toml_key_segments(lhs.trim()).unwrap_or_else(|| {
                        vec![lhs.trim().trim_matches('"').trim_matches('\'').to_string()]
                    });
                    if let Some(name) = segs.first().cloned().filter(|name| !name.is_empty()) {
                        if in_deps {
                            existing_deps.insert(name.clone());
                            if segs.len() >= 2 {
                                existing_dotted_deps.insert(name.clone());
                                if segs[1] == "features" {
                                    existing_dotted_feature_deps.insert(name);
                                }
                            }
                        } else {
                            let features = dependency_entry_features(&segs, rhs);
                            if !features.is_empty() {
                                add_features(&mut dev_features, &name, features);
                            }
                            if !cyclic_deps.contains(&name) {
                                dev_dep_entries.push((name, entry_text));
                            }
                        }
                    }
                }
                i = next_i;
                continue;
            }
            i += 1;
            continue;
        }
        i += 1;
    }

    let mut merge_features: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, features) in dev_features {
        if existing_deps.contains(&name) && !features.is_empty() {
            merge_features.insert(name, features);
        }
    }

    let mut extra_deps: Vec<String> = dev_dep_entries
        .into_iter()
        .filter(|(name, _)| !existing_deps.contains(name))
        .map(|(_, entry)| entry)
        .collect();
    let mut injections: Vec<String> = Vec::new();
    for (name, features) in &merge_features {
        if existing_dotted_deps.contains(name) && !existing_dotted_feature_deps.contains(name) {
            injections.push(format!(
                "{}.features = {}",
                format_toml_key(name),
                format_toml_string_array(features)
            ));
        }
    }
    injections.append(&mut extra_deps);

    let mut out = String::with_capacity(raw.len() + 256);
    let mut skip_section = false;
    let mut injected_auto = false;
    let mut injected_dev_deps = false;
    let mut current_in_deps = false;
    let mut subtable_merge: Option<(Vec<String>, bool)> = None;

    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if let Some((features, written)) = subtable_merge.take()
                && !written
            {
                out.push_str(&format!(
                    "features = {}\n",
                    format_toml_string_array(&features)
                ));
            }
            if current_in_deps && !injected_dev_deps && !injections.is_empty() {
                for dep in &injections {
                    out.push_str(dep);
                    out.push('\n');
                }
                injected_dev_deps = true;
            }
            current_in_deps = trimmed == "[dependencies]";
            if let Some(dep_name) = dep_subtable_name(trimmed, "dev-dependencies") {
                if existing_deps.contains(&dep_name) || cyclic_deps.contains(&dep_name) {
                    skip_section = true;
                } else {
                    skip_section = false;
                    out.push_str(&format!("[dependencies.{}]\n", format_toml_key(&dep_name)));
                }
                i += 1;
                continue;
            }
            if let Some(dep_name) = dep_subtable_name(trimmed, "dependencies")
                && let Some(features) = merge_features.get(&dep_name)
            {
                subtable_merge = Some((features.clone(), false));
            }
            let is_target_dev_deps =
                trimmed.starts_with("[target.") && trimmed.contains(".dev-dependencies");
            skip_section = matches!(
                trimmed,
                "[[example]]"
                    | "[[bench]]"
                    | "[[bin]]"
                    | "[[test]]"
                    | "[dev-dependencies]"
                    | "[workspace]"
            ) || is_target_dev_deps
                || trimmed.starts_with("[workspace.")
                || trimmed.starts_with("[patch.")
                || trimmed.starts_with("[profile.");
            if !skip_section {
                out.push_str(line);
                out.push('\n');
                if trimmed == "[package]" && !injected_auto {
                    out.push_str("autobins = false\n");
                    out.push_str("autoexamples = false\n");
                    out.push_str("autotests = false\n");
                    out.push_str("autobenches = false\n");
                    injected_auto = true;
                }
            }
            i += 1;
            continue;
        }
        if skip_section {
            i += 1;
            continue;
        }
        if let Some((features, written)) = subtable_merge.as_mut() {
            let entry_trimmed = strip_toml_comment(line).trim();
            if !entry_trimmed.is_empty() && split_unquoted_eq(entry_trimmed).is_some() {
                let (entry_text, next_i) = collect_toml_entry(&lines, i);
                let cleaned = strip_toml_comments(&entry_text);
                let mut replaced = false;
                if let Some((lhs, rhs)) = split_unquoted_eq(&cleaned)
                    && let Some(segs) = parse_toml_key_segments(lhs.trim())
                    && segs.len() == 1
                    && segs[0] == "features"
                {
                    let merged =
                        merge_feature_list(&parse_toml_string_array(rhs), features.as_slice());
                    let key_part = split_unquoted_eq(&entry_text)
                        .map(|(orig_lhs, _)| orig_lhs.trim_end())
                        .unwrap_or(lhs.trim_end());
                    out.push_str(&format!(
                        "{key_part} = {}\n",
                        format_toml_string_array(&merged)
                    ));
                    *written = true;
                    replaced = true;
                }
                if !replaced {
                    out.push_str(&entry_text);
                    out.push('\n');
                }
                i = next_i;
                continue;
            }
            out.push_str(line);
            out.push('\n');
            i += 1;
            continue;
        }
        if current_in_deps {
            let entry_trimmed = strip_toml_comment(line).trim();
            if !entry_trimmed.is_empty() && split_unquoted_eq(entry_trimmed).is_some() {
                let (entry_text, next_i) = collect_toml_entry(&lines, i);
                let cleaned = strip_toml_comments(&entry_text);
                if let Some((lhs, _)) = split_unquoted_eq(&cleaned) {
                    let segs = parse_toml_key_segments(lhs.trim()).unwrap_or_else(|| {
                        vec![lhs.trim().trim_matches('"').trim_matches('\'').to_string()]
                    });
                    if let Some(name) = segs.first()
                        && let Some(features) = merge_features.get(name)
                        && let Some(rewritten) =
                            rewrite_existing_dep_entry(&entry_text, &segs, features)
                    {
                        out.push_str(&rewritten);
                        out.push('\n');
                        i = next_i;
                        continue;
                    }
                }
                out.push_str(&entry_text);
                out.push('\n');
                i = next_i;
                continue;
            }
            out.push_str(line);
            out.push('\n');
            i += 1;
            continue;
        }
        // Avoid duplicate keys if the original manifest already set auto* flags,
        // and strip `default-run` since `autobins = false` removes bin targets.
        let trimmed = line.trim();
        if trimmed.starts_with("autobins")
            || trimmed.starts_with("autoexamples")
            || trimmed.starts_with("autotests")
            || trimmed.starts_with("autobenches")
            || trimmed.starts_with("default-run")
        {
            i += 1;
            continue;
        }
        out.push_str(line);
        out.push('\n');
        i += 1;
    }

    if let Some((features, written)) = subtable_merge.take()
        && !written
    {
        out.push_str(&format!(
            "features = {}\n",
            format_toml_string_array(&features)
        ));
    }
    if !injected_dev_deps && !injections.is_empty() {
        if !has_deps_section {
            out.push_str("\n[dependencies]\n");
        }
        for dep in &injections {
            out.push_str(dep);
            out.push('\n');
        }
    }
    out
}

fn is_inheritable_root_section(line: &str) -> bool {
    let trimmed = strip_toml_comment(line).trim();
    if trimmed.starts_with("[[") || !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return false;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let Some(segs) = parse_toml_key_segments(inner) else {
        return false;
    };
    match segs.first().map(String::as_str) {
        Some("patch") => segs.len() >= 2,
        Some("workspace") => matches!(
            segs.get(1).map(String::as_str),
            Some("package" | "dependencies" | "lints" | "metadata")
        ),
        _ => false,
    }
}

fn extract_root_workspace_resolver(root: &Path) -> &'static str {
    let Ok(raw) = fs::read_to_string(root.join("Cargo.toml")) else {
        return "2";
    };
    let mut in_workspace = false;
    for raw_line in raw.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let inner = line.trim_matches(|c| c == '[' || c == ']').trim();
            in_workspace = parse_toml_key_segments(inner)
                .is_some_and(|segs| segs.len() == 1 && segs[0] == "workspace");
            continue;
        }
        if in_workspace
            && let Some((lhs, rhs)) = split_unquoted_eq(line)
            && parse_toml_key_segments(lhs)
                .is_some_and(|segs| segs.len() == 1 && segs[0] == "resolver")
        {
            match rhs.trim().trim_matches(|c| c == '"' || c == '\'') {
                "1" => return "1",
                "2" => return "2",
                "3" => return "3",
                _ => {}
            }
        }
    }
    "2"
}

/// Rewrite relative `path = "..."` dependency entries in a shadow member manifest so
/// workspace members resolve to `../<member>` (even when the real member lives at workspace root)
/// and external relative paths resolve to their canonical absolute paths.
fn rewrite_member_dep_paths(raw: &str, manifest_dir: &Path, state: &WorkspaceState) -> String {
    use std::fmt::Write as _;
    let member_dirs: Vec<(PathBuf, String)> = state
        .crates
        .iter()
        .map(|(name, info)| {
            let dir = fs::canonicalize(&info.manifest_dir)
                .unwrap_or_else(|_| info.manifest_dir.clone());
            (dir, format!("../{name}"))
        })
        .collect();
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        if let Some(pos) = line.find("path = \"") {
            let start = pos + 8;
            if let Some(end_rel) = line[start..].find('"') {
                let rel_path = &line[start..start + end_rel];
                if !Path::new(rel_path).is_absolute() {
                    let resolved = fs::canonicalize(manifest_dir.join(rel_path))
                        .unwrap_or_else(|_| manifest_dir.join(rel_path));
                    out.push_str(&line[..start]);
                    if let Some((_, shadow_rel)) =
                        member_dirs.iter().find(|(dir, _)| *dir == resolved)
                    {
                        out.push_str(shadow_rel);
                    } else {
                        let _ = write!(out, "{}", resolved.display());
                    }
                    out.push_str(&line[start + end_rel..]);
                    out.push('\n');
                    continue;
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Extract `[workspace.package]`, `[workspace.dependencies]` (including sub-tables
/// `[workspace.dependencies.<name>]`), `[workspace.lints]` / `[workspace.lints.*]`,
/// `[workspace.metadata]` / `[workspace.metadata.*]`, and `[patch.*]` sections from the real
/// root `Cargo.toml`. Relative `path = "..."` entries pointing to shadow workspace members are
/// rewritten to `crates/<member>`; external relative paths are rewritten to absolute paths.
fn extract_root_workspace_sections(root: &Path, state: &WorkspaceState) -> String {
    use std::fmt::Write as _;
    let Ok(raw) = fs::read_to_string(root.join("Cargo.toml")) else {
        return String::new();
    };
    let member_dirs: Vec<(PathBuf, String)> = state
        .crates
        .iter()
        .filter(|(_, info)| !info.is_bin_only)
        .map(|(name, info)| {
            let dir = fs::canonicalize(&info.manifest_dir)
                .unwrap_or_else(|_| info.manifest_dir.clone());
            (dir, format!("crates/{name}"))
        })
        .collect();
    let mut out = String::with_capacity(raw.len());
    let mut keep = false;
    for line in raw.lines() {
        let trimmed = strip_toml_comment(line).trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            keep = is_inheritable_root_section(trimmed);
        }
        if keep {
            if let Some(pos) = line.find("path = \"") {
                let start = pos + 8;
                if let Some(end_rel) = line[start..].find('"') {
                    let rel_path = &line[start..start + end_rel];
                    if !Path::new(rel_path).is_absolute() {
                        let resolved = fs::canonicalize(root.join(rel_path))
                            .unwrap_or_else(|_| root.join(rel_path));
                        out.push_str(&line[..start]);
                        if let Some((_, shadow_rel)) =
                            member_dirs.iter().find(|(dir, _)| *dir == resolved)
                        {
                            out.push_str(shadow_rel);
                        } else {
                            let _ = write!(out, "{}", resolved.display());
                        }
                        out.push_str(&line[start + end_rel..]);
                        out.push('\n');
                        continue;
                    }
                }
            }
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn toml_sets_dev_panic_abort(raw: &str) -> bool {
    let mut section: Vec<String> = Vec::new();
    for raw_line in raw.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line.trim_matches(|c| c == '[' || c == ']').trim();
            section = parse_toml_key_segments(header).unwrap_or_default();
            continue;
        }
        if let Some((lhs, rhs)) = split_unquoted_eq(line)
            && let Some(key_segs) = parse_toml_key_segments(lhs)
        {
            let mut full = section.clone();
            full.extend(key_segs);
            let is_dev_panic = full.len() == 3
                && full[0] == "profile"
                && (full[1] == "dev" || full[1] == "test")
                && full[2] == "panic";
            if is_dev_panic && rhs.trim().trim_matches('"').trim_matches('\'') == "abort" {
                return true;
            }
            let is_dev_table =
                full.len() == 2 && full[0] == "profile" && (full[1] == "dev" || full[1] == "test");
            if is_dev_table
                && let Some(inner) = rhs.trim().strip_prefix('{').and_then(|s| s.strip_suffix('}'))
            {
                for entry in inner.split(',') {
                    if let Some((k, v)) = split_unquoted_eq(entry)
                        && k.trim().trim_matches('"').trim_matches('\'') == "panic"
                        && v.trim().trim_matches('"').trim_matches('\'') == "abort"
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn workspace_dev_panic_is_abort(root: &Path) -> bool {
    for var in ["CARGO_PROFILE_DEV_PANIC", "CARGO_PROFILE_TEST_PANIC"] {
        if std::env::var(var).is_ok_and(|v| v.trim().eq_ignore_ascii_case("abort")) {
            return true;
        }
    }
    let mut candidates = vec![
        root.join("Cargo.toml"),
        root.join(".cargo").join("config.toml"),
        root.join(".cargo").join("config"),
    ];
    if let Some(cargo_home) = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")))
    {
        candidates.push(cargo_home.join("config.toml"));
        candidates.push(cargo_home.join("config"));
    }
    for path in candidates {
        if let Ok(raw) = fs::read_to_string(&path)
            && toml_sets_dev_panic_abort(&raw)
        {
            return true;
        }
    }
    false
}

impl HotRunner {
    /// Build (once per interface hash) and dlopen the shadow hot-runner dylib inside `<cache_dir>/hot_runner/`.
    pub fn build_and_load(state: &WorkspaceState) -> Result<Self, String> {
        ensure_no_cargo_config_rustflags(&state.root)?;
        if workspace_dev_panic_is_abort(&state.root) {
            return Err(
                "workspace uses panic = \"abort\" in dev/test profile; HotRunner fails closed to cargo test"
                    .into(),
            );
        }
        let shadow_root = crate::workspace::ensure_cache_dir(&state.root)?.join("hot_runner");
        let crates_dir = shadow_root.join("crates");
        fs::create_dir_all(&crates_dir).map_err(|e| format!("create hot_runner dir: {e}"))?;

        let mut member_paths = Vec::new();
        let mut harness_deps = Vec::new();
        let mut harness_patch_dispatches = Vec::new();
        let mut harness_has_patch_dispatches = Vec::new();
        let mut harness_test_dispatches = Vec::new();
        let mut harness_has_test_dispatches = Vec::new();
        let mut harness_expect_panic_dispatches = Vec::new();
        let mut patchable_fns = BTreeSet::new();
        let mut patchable_abis = BTreeMap::new();
        let mut registered_tests = BTreeSet::new();

        // Compute workspace crate purity graphs in topological order (deps before dependents)
        // so upstream workspace impure symbols propagate soundly across crate boundaries.
        let ordered_crates = topo_order_crates(state);
        let mut crate_purities: BTreeMap<String, CratePurityGraph> = BTreeMap::new();
        let mut crate_upstream_impure: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for crate_name in &ordered_crates {
            let Some(cinfo) = state.crates.get(crate_name) else {
                continue;
            };
            if cinfo.is_bin_only {
                continue;
            }
            let rel_crate_dir = format!("crates/{crate_name}");
            let dst_crate_dir = shadow_root.join(&rel_crate_dir);
            let dst_src_dir = dst_crate_dir.join("src");
            fs::create_dir_all(&dst_src_dir).map_err(|e| format!("create shadow src: {e}"))?;

            // Copy & sanitize Cargo.toml (strip non-lib targets, merge non-cyclic dev-dependencies)
            let mut cyclic_deps = BTreeSet::new();
            cyclic_deps.insert(crate_name.clone());
            let mut stack = vec![crate_name.clone()];
            while let Some(cur) = stack.pop() {
                for (other_name, other_info) in &state.crates {
                    if other_info.deps.contains(&cur) && cyclic_deps.insert(other_name.clone()) {
                        stack.push(other_name.clone());
                    }
                }
            }
            let src_toml = cinfo.manifest_dir.join("Cargo.toml");
            let dst_toml = dst_crate_dir.join("Cargo.toml");
            let raw_toml = fs::read_to_string(&src_toml)
                .map_err(|e| format!("read {}: {e}", src_toml.display()))?;
            let sanitized = sanitize_member_manifest_with_dev_deps(&raw_toml, &cyclic_deps);
            let rewritten = rewrite_member_dep_paths(&sanitized, &cinfo.manifest_dir, state);
            fs::write(&dst_toml, rewritten)
                .map_err(|e| format!("write {}: {e}", dst_toml.display()))?;

            // Copy build script(s) if the crate uses a build script (default or custom `build = "..."`).
            let src_build_rs = cinfo.manifest_dir.join("build.rs");
            if src_build_rs.is_file() {
                let _ = fs::copy(&src_build_rs, dst_crate_dir.join("build.rs"));
            }
            for bs in &cinfo.build_script_paths {
                if let Ok(rel) = bs.strip_prefix(&cinfo.manifest_dir) {
                    let dst_bs = dst_crate_dir.join(rel);
                    if let Some(parent) = dst_bs.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = fs::copy(bs, dst_bs);
                }
            }

            let is_non_linkable_lib = manifest_is_proc_macro_or_non_rust_lib(&raw_toml);

            let lib_rel = cinfo
                .src_root
                .strip_prefix(&cinfo.manifest_dir)
                .unwrap_or_else(|_| Path::new("src/lib.rs"));
            let dst_lib_path = dst_crate_dir.join(lib_rel);
            if let Some(parent) = dst_lib_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let src_dir = cinfo.src_root.parent().unwrap_or(&cinfo.manifest_dir);
            let dst_lib_dir = dst_lib_path.parent().unwrap_or(&dst_src_dir);

            let mut upstream_impure = BTreeSet::new();
            for dep in &cinfo.deps {
                if let Some(dep_g) = crate_purities.get(dep) {
                    upstream_impure.extend(dep_g.impure_symbols().iter().cloned());
                }
            }
            crate_upstream_impure.insert(crate_name.clone(), upstream_impure.clone());
            let parsed_files = load_and_parse_crate_files(cinfo)?;
            let parsed_refs: Vec<(PathBuf, &syn::File)> = parsed_files
                .iter()
                .map(|(p, _, f)| (p.clone(), f))
                .collect();
            let purity = CratePurityGraph::analyze(&parsed_refs, &upstream_impure);

            if is_non_linkable_lib {
                let lib_src = fs::read_to_string(&cinfo.src_root)
                    .map_err(|e| format!("read {}: {e}", cinfo.src_root.display()))?;
                fs::write(&dst_lib_path, lib_src)
                    .map_err(|e| format!("write shadow {}: {e}", dst_lib_path.display()))?;
                for rs in &cinfo.rs_files {
                    if rs != &cinfo.src_root {
                        write_shadow_rs_file(rs, src_dir, dst_lib_dir, None)?;
                    }
                }
            } else {
                let canon_root =
                    fs::canonicalize(&cinfo.src_root).unwrap_or_else(|_| cinfo.src_root.clone());
                let instrumented = instrument_crate_tree(
                    crate_name,
                    &canon_root,
                    &parsed_files,
                    &purity,
                    &mut patchable_fns,
                    &mut patchable_abis,
                    &mut registered_tests,
                )?;
                let root_out = instrumented
                    .files
                    .get(&canon_root)
                    .ok_or_else(|| format!("missing instrumented root for {crate_name}"))?;
                fs::write(&dst_lib_path, root_out)
                    .map_err(|e| format!("write shadow {}: {e}", dst_lib_path.display()))?;

                for rs in &cinfo.rs_files {
                    if rs == &cinfo.src_root {
                        continue;
                    }
                    let canon_rs = fs::canonicalize(rs).unwrap_or_else(|_| rs.clone());
                    if let Some(transformed_sub) = instrumented.files.get(&canon_rs) {
                        write_shadow_rs_file(rs, src_dir, dst_lib_dir, Some(transformed_sub))?;
                    } else {
                        write_shadow_rs_file(rs, src_dir, dst_lib_dir, None)?;
                    }
                }

                let lib_ident = &cinfo.lib_name;
                if instrumented.has_patches {
                    harness_patch_dispatches.push(format!(
                        "    if name.starts_with(\"{crate_name}::\") {{ return {lib_ident}::__carnage_patch_crate(name, fn_ptr); }}"
                    ));
                    harness_has_patch_dispatches.push(format!(
                        "    if name.starts_with(\"{crate_name}::\") {{ return i32::from({lib_ident}::__carnage_has_patch_crate(name)); }}"
                    ));
                }
                if instrumented.has_tests {
                    harness_test_dispatches.push(format!(
                        "        if name.starts_with(\"{crate_name}::\") {{ return {lib_ident}::__carnage_run_crate_test(name); }}"
                    ));
                    harness_has_test_dispatches.push(format!(
                        "    if name.starts_with(\"{crate_name}::\") {{ return i32::from({lib_ident}::__carnage_has_test_crate(name)); }}"
                    ));
                    harness_expect_panic_dispatches.push(format!(
                        "    if name.starts_with(\"{crate_name}::\") {{ return {lib_ident}::__carnage_test_expect_panic_crate(name); }}"
                    ));
                }
            }
            crate_purities.insert(crate_name.clone(), purity);

            // Copy non-.rs assets (e.g. JSON/TOML/data files used by `include_str!` / `include_bytes!`).
            copy_src_assets(src_dir, dst_lib_dir);

            member_paths.push(format!("    \"{rel_crate_dir}\","));
            if !is_non_linkable_lib {
                harness_deps.push(format!("{crate_name} = {{ path = \"../{crate_name}\" }}"));
            }
        }

        // Remove stale legacy `__brs_*` shadow crates if present from older runs.
        let _ = fs::remove_dir_all(crates_dir.join("__brs_harness"));
        let _ = fs::remove_dir_all(crates_dir.join("__brs_patch"));

        // Write __carnage_harness cdylib crate
        let harness_dir = crates_dir.join("__carnage_harness");
        let harness_src = harness_dir.join("src");
        fs::create_dir_all(&harness_src).map_err(|e| format!("create harness src: {e}"))?;
        member_paths.push("    \"crates/__carnage_harness\",".to_string());

        let harness_toml = format!(
            "[package]\nname = \"__carnage_harness\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[lints]\n\n[dependencies]\n{}\n",
            harness_deps.join("\n")
        );
        fs::write(harness_dir.join("Cargo.toml"), harness_toml)
            .map_err(|e| format!("write harness Cargo.toml: {e}"))?;

        let harness_lib = format!(
            r#"use std::cell::Cell;
use std::panic::PanicHookInfo;
use std::sync::Mutex;

type BoxedPanicHook = Box<dyn Fn(&PanicHookInfo<'_>) + Sync + Send + 'static>;

static PREV_PANIC_HOOK: Mutex<Option<BoxedPanicHook>> = Mutex::new(None);

std::thread_local! {{
    static SUPPRESS_PANIC_PRINT: Cell<bool> = const {{ Cell::new(false) }};
}}

struct SuppressPanicHookGuard;

impl SuppressPanicHookGuard {{
    fn enter() -> Self {{
        let prev = std::panic::take_hook();
        *PREV_PANIC_HOOK.lock().unwrap_or_else(|e| e.into_inner()) = Some(prev);
        SUPPRESS_PANIC_PRINT.with(|flag| flag.set(true));
        std::panic::set_hook(Box::new(|info| {{
            if !SUPPRESS_PANIC_PRINT.with(|flag| flag.get()) {{
                if let Ok(guard) = PREV_PANIC_HOOK.lock() {{
                    if let Some(ref hook) = *guard {{
                        hook(info);
                    }}
                }}
            }}
        }}));
        Self
    }}
}}

impl Drop for SuppressPanicHookGuard {{
    fn drop(&mut self) {{
        SUPPRESS_PANIC_PRINT.with(|flag| flag.set(false));
        let prev = PREV_PANIC_HOOK
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(hook) = prev {{
            std::panic::set_hook(hook);
        }}
    }}
}}

#[no_mangle]
pub extern "C" fn carnage_patch_slot(name_ptr: *const u8, name_len: usize, fn_ptr: usize) -> i32 {{
    let name = unsafe {{ std::str::from_utf8_unchecked(std::slice::from_raw_parts(name_ptr, name_len)) }};
    let _ = (name, fn_ptr);
{patch_dispatches}
    -1
}}

#[no_mangle]
pub extern "C" fn carnage_has_patch(name_ptr: *const u8, name_len: usize) -> i32 {{
    let name = unsafe {{ std::str::from_utf8_unchecked(std::slice::from_raw_parts(name_ptr, name_len)) }};
    let _ = name;
{has_patch_dispatches}
    0
}}

#[no_mangle]
pub extern "C" fn carnage_has_test(name_ptr: *const u8, name_len: usize) -> i32 {{
    let name = unsafe {{ std::str::from_utf8_unchecked(std::slice::from_raw_parts(name_ptr, name_len)) }};
    let _ = name;
{has_test_dispatches}
    0
}}

fn expected_panic_for(name: &str) -> Option<Option<&'static str>> {{
    let _ = name;
{expect_panic_dispatches}
    None
}}

#[no_mangle]
pub extern "C" fn carnage_run_test(name_ptr: *const u8, name_len: usize) -> i32 {{
    let name = unsafe {{ std::str::from_utf8_unchecked(std::slice::from_raw_parts(name_ptr, name_len)) }};
    let expected_panic = expected_panic_for(name);
    let _suppress = SuppressPanicHookGuard::enter();
    let res = std::panic::catch_unwind(|| {{
        let _ = name;
{test_dispatches}
        -1
    }});
    match (expected_panic, res) {{
        (None, Ok(code)) => code,
        (None, Err(_)) => 1,
        (Some(_), Ok(-1)) => -1,
        (Some(_), Ok(_)) => 1,
        (Some(None), Err(_)) => 0,
        (Some(Some(substr)), Err(payload)) => {{
            let msg = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str));
            if msg.is_some_and(|m| m.contains(substr)) {{ 0 }} else {{ 1 }}
        }}
    }}
}}
"#,
            patch_dispatches = harness_patch_dispatches.join("\n"),
            has_patch_dispatches = harness_has_patch_dispatches.join("\n"),
            has_test_dispatches = harness_has_test_dispatches.join("\n"),
            expect_panic_dispatches = harness_expect_panic_dispatches.join("\n"),
            test_dispatches = harness_test_dispatches.join("\n"),
        );
        fs::write(harness_src.join("lib.rs"), harness_lib)
            .map_err(|e| format!("write harness lib.rs: {e}"))?;

        let resolver = extract_root_workspace_resolver(&state.root);
        let extra_ws_sections = extract_root_workspace_sections(&state.root, state);
        let ws_toml = format!(
            "[workspace]\nresolver = \"{resolver}\"\nmembers = [\n{}\n]\n\n[profile.dev]\nopt-level = 1\n\n[profile.dev.package.\"*\"]\nopt-level = 2\n\n{}",
            member_paths.join("\n"),
            extra_ws_sections
        );
        fs::write(shadow_root.join("Cargo.toml"), ws_toml)
            .map_err(|e| format!("write shadow Cargo.toml: {e}"))?;

        // Preserve Cargo.lock if present so dependency versions match the real workspace.
        let root_lock = state.root.join("Cargo.lock");
        if root_lock.exists() {
            let _ = fs::copy(&root_lock, shadow_root.join("Cargo.lock"));
        }

        // Symlink non-member top-level workspace directories (e.g. `third_party/`) so
        // `include_dir!("$CARGO_MANIFEST_DIR/../../third_party/...")` and similar macros resolve.
        symlink_root_assets(&state.root, &shadow_root);

        // Detect `rustc_codegen_cranelift` before building so harness and patch dylibs always
        // use the exact same `rustc` toolchain (ABI-compatible). If `+nightly` fails to build
        // the harness, fall back cleanly to default stable `cargo` with `CraneliftBackend::None`.
        let mut cranelift_backend = detect_cranelift_backend();
        let wrapper_exe = resolve_shadow_wrapper_exe();
        let remap_args = shadow_remap_args(state, &shadow_root);
        let backend_tag = |b: CraneliftBackend| match b {
            CraneliftBackend::None => "llvm",
            CraneliftBackend::DefaultRustc => "cranelift_default",
            CraneliftBackend::NightlyToolchain => "cranelift_nightly",
        };
        let run_harness_build = |backend: CraneliftBackend| {
            let shadow_capture_dir = shadow_root.join(format!("captures_{}", backend_tag(backend)));
            let mut build_cmd = Command::new("cargo");
            if backend == CraneliftBackend::NightlyToolchain {
                build_cmd.arg("+nightly");
            }
            build_cmd.args(["build", "-p", "__carnage_harness"]);
            for flag in crate::check::cargo_lock_offline_flags(&state.root) {
                if flag != "--locked" {
                    build_cmd.arg(flag);
                }
            }
            // On macOS, default CC to /usr/bin/clang when unset so non-Apple cc wrappers (e.g. zig cc)
            // do not inject `___ubsan_handle_add_overflow` into C deps during cdylib linking.
            if cfg!(target_os = "macos")
                && std::env::var_os("CC").is_none()
                && Path::new("/usr/bin/clang").exists()
            {
                build_cmd.env("CC", "/usr/bin/clang");
            }
            crate::check::apply_cached_macos_sdkroot(&mut build_cmd);
            build_cmd.env_remove("CARGO_PROFILE_DEV_LTO");
            apply_shadow_rustflags(
                &mut build_cmd,
                &state.root,
                backend != CraneliftBackend::None,
                backend == CraneliftBackend::NightlyToolchain,
                &remap_args,
            )?;
            let shadow_target = shadow_root.join("target");
            if !shadow_target.exists() {
                let _ = fs::remove_dir_all(&shadow_capture_dir);
            }
            let _ = crate::seed::try_seed_if_empty(&state.root, &shadow_target, "debug");
            build_cmd
                .env("CARGO_TARGET_DIR", &shadow_target)
                .env("RUSTC_WRAPPER", "")
                .env("CARGO_BUILD_RUSTC_WRAPPER", "");
            if let Some(exe) = &wrapper_exe {
                build_cmd
                    .env("RUSTC_WORKSPACE_WRAPPER", exe)
                    .env("CARNAGE_SHADOW_CFG_TEST", "1")
                    .env("CARNAGE_SHADOW_CAPTURE_DIR", &shadow_capture_dir);
            } else {
                build_cmd.env_remove("RUSTC_WORKSPACE_WRAPPER");
            }
            build_cmd
                .current_dir(&shadow_root)
                .output()
                .map_err(|e| format!("build hot_runner: {e}"))
        };
        let mut out = run_harness_build(cranelift_backend)?;
        if !out.status.success() && cranelift_backend != CraneliftBackend::None {
            // Cranelift/nightly failed to build the shadow harness: fall back soundly to stable LLVM.
            let _ = fs::remove_dir_all(shadow_root.join("target"));
            let _ = fs::remove_dir_all(
                shadow_root.join(format!("captures_{}", backend_tag(cranelift_backend))),
            );
            cranelift_backend = CraneliftBackend::None;
            out = run_harness_build(CraneliftBackend::None)?;
        }
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("no such file or directory") && stderr.contains(".rlib") {
                // Recover from a stale/interrupted shadow target/debug/deps directory.
                let _ = fs::remove_dir_all(shadow_root.join("target"));
                let _ = fs::remove_dir_all(
                    shadow_root.join(format!("captures_{}", backend_tag(cranelift_backend))),
                );
                out = run_harness_build(cranelift_backend)?;
            }
        }
        if !out.status.success() {
            return Err(format!(
                "hot_runner build failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }

        let ext = if cfg!(target_os = "macos") {
            "dylib"
        } else {
            "so"
        };
        let dylib_path = shadow_root
            .join("target")
            .join("debug")
            .join(format!("lib__carnage_harness.{ext}"));
        if !dylib_path.exists() {
            return Err(format!("missing hot_runner dylib: {}", dylib_path.display()));
        }

        let worker_exe = wrapper_exe.ok_or_else(|| {
            "hot_runner requires the carnage worker binary for sandboxed CoW execution; failing closed"
                .to_string()
        })?;
        let mut worker = HotWorkerClient::spawn(&worker_exe, &dylib_path)?;
        let (verified_patches, verified_tests) = worker.query_symbols(
            patchable_fns.iter().cloned().collect(),
            registered_tests.iter().cloned().collect(),
        )?;

        let shadow_capture_dir =
            shadow_root.join(format!("captures_{}", backend_tag(cranelift_backend)));
        let shadow_captures = load_shadow_captures(&shadow_capture_dir);

        // Retain ONLY symbols that `rustc` actually compiled into the dylib under active `#[cfg]`s.
        patchable_fns = verified_patches.into_iter().collect();
        patchable_abis.retain(|k, _| patchable_fns.contains(k));
        registered_tests = verified_tests.into_iter().collect();

        Ok(Self {
            worker: std::sync::Mutex::new(worker),
            cranelift_backend,
            shadow_captures,
            crate_upstream_impure,
            patchable_abis,
            active_patched_fns: std::sync::Mutex::new(BTreeSet::new()),
            active_path_b_fn: std::sync::Mutex::new(None),
            patchable_fns,
            registered_tests,
        })
    }

    /// Tier 2 (Path B): Compile an arbitrary concrete function (e.g. `&str`, `Result`, structs,
    /// or private submodule functions) with real `rustc` into a single-crate patch dylib and
    /// return its path on disk (without loading it into the parent daemon process).
    pub fn compile_rustc_patch_dylib(
        &mut self,
        state: &WorkspaceState,
        crate_name: &str,
        qual_fn: &str,
    ) -> Result<PathBuf, String> {
        // Soundness guard (P0): a Path B cdylib compiles an un-instrumented crate and links
        // pre-edit dependency `.rlib`s with zeroed slots. If a DIFFERENT function is already
        // hot-patched in memory, fail closed to `cargo test` so callees are never stale.
        {
            let active = self
                .active_patched_fns
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if active.iter().any(|f| f != qual_fn) {
                return Err(format!(
                    "cannot combine Path B patch for {qual_fn} with another active hot-patched function; failing closed to cargo test"
                ));
            }
        }
        let expected_slot_abi = self.patchable_abis.get(qual_fn).cloned().ok_or_else(|| {
            format!("function {qual_fn} has no recorded trampoline slot ABI; failing closed")
        })?;

        let cinfo = state
            .crates
            .get(crate_name)
            .ok_or_else(|| format!("unknown crate {crate_name}"))?;
        let src_dir = cinfo.src_root.parent().unwrap_or(&cinfo.manifest_dir);
        let parsed_files = load_and_parse_crate_files(cinfo)?;
        let empty_upstream = BTreeSet::new();
        let upstream_impure = self
            .crate_upstream_impure
            .get(crate_name)
            .unwrap_or(&empty_upstream);
        let parsed_refs: Vec<(PathBuf, &syn::File)> = parsed_files
            .iter()
            .map(|(p, _, f)| (p.clone(), f))
            .collect();
        let purity = CratePurityGraph::analyze(&parsed_refs, upstream_impure);

        let canon_root =
            fs::canonicalize(&cinfo.src_root).unwrap_or_else(|_| cinfo.src_root.clone());
        let resolved = resolve_patch_fn_chain(crate_name, &canon_root, &parsed_files, qual_fn)?;
        if !purity.patch_fn_is_pure(&resolved.scope_files, &resolved.item_fn) {
            return Err(format!(
                "patched fn {qual_fn} has host effect; failing closed to cargo test"
            ));
        }

        let target_parsed = parsed_files
            .iter()
            .find(|(p, _, _)| p == &resolved.target_file)
            .map(|(_, _, f)| f)
            .ok_or_else(|| format!("missing parsed file for {qual_fn}"))?;
        let shadows_scalar = crate::test_purity::file_shadows_scalar_primitives(target_parsed)
            || crate::test_purity::block_shadows_scalar_primitives(&resolved.item_fn.block);

        let shadow_root = crate::workspace::ensure_cache_dir(&state.root)?.join("hot_runner");
        let dst_crate_dir = shadow_root.join("crates").join(crate_name);
        let dst_src_dir = dst_crate_dir.join("src");
        fs::create_dir_all(&dst_src_dir).map_err(|e| format!("create patch src: {e}"))?;

        let seq = GLOBAL_PATCH_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Fixed symbol and bridge names preserve incremental HIR/MIR across edits to the same
        // function; each patch outputs a process-unique dylib filename loaded with RTLD_LOCAL.
        let sym_name = "__carnage_patch_addr";
        let bridge_mod = "__carnage_patch_bridge";
        let no_mangle_attr = if cinfo.edition.parse::<u32>().unwrap_or(2021) >= 2024 {
            "#[unsafe(no_mangle)]"
        } else {
            "#[no_mangle]"
        };

        let leaf_fn_ident = resolved.item_fn.sig.ident.to_string();
        let leaf_getter_body = match &expected_slot_abi {
            SlotAbi::CUnwindScalar {
                params: expected_params,
                ret: expected_ret,
            } => {
                if shadows_scalar {
                    return Err(format!(
                        "edited fn {qual_fn} now shadows scalar primitives, mismatching C-unwind slot ABI"
                    ));
                }
                let Some((param_names, param_types, ret_ty)) = scalar_fn_sig(&resolved.item_fn)
                else {
                    return Err(format!(
                        "edited fn {qual_fn} no longer matches C-unwind scalar slot ABI"
                    ));
                };
                if param_types.len() != expected_params.len()
                    || !param_types
                        .iter()
                        .zip(expected_params.iter())
                        .all(|(a, b)| a == b)
                    || ret_ty != expected_ret
                {
                    return Err(format!(
                        "edited fn {qual_fn} signature changed, mismatching C-unwind slot ABI"
                    ));
                }
                let params_decl: Vec<String> = param_names
                    .iter()
                    .zip(param_types.iter())
                    .map(|(n, t)| format!("{n}: {t}"))
                    .collect();
                let call_args = param_names.join(", ");
                format!(
                    "#[doc(hidden)] #[allow(unsafe_code, missing_docs, non_snake_case, dead_code, unused)] extern \"C-unwind\" fn __carnage_patch_c_shim({}) -> {ret_ty} {{ super::{leaf_fn_ident}({call_args}) }} #[doc(hidden)] #[allow(unsafe_code, missing_docs, non_snake_case, dead_code, unused)] pub(crate) fn get() -> usize {{ __carnage_patch_c_shim as *const () as usize }}",
                    params_decl.join(", ")
                )
            }
            SlotAbi::NativeRust => format!(
                "#[doc(hidden)] #[allow(unsafe_code, missing_docs, non_snake_case, dead_code, unused)] pub(crate) fn get() -> usize {{ super::{leaf_fn_ident} as *const () as usize }}"
            ),
        };

        let (mut per_file_edits, mut per_file_append) = build_patch_bridge_edits(
            &canon_root,
            &resolved.steps,
            bridge_mod,
            sym_name,
            no_mangle_attr,
            &leaf_getter_body,
        );

        let lib_rel = cinfo
            .src_root
            .strip_prefix(&cinfo.manifest_dir)
            .unwrap_or_else(|_| Path::new("src/lib.rs"));
        let dst_lib_path = dst_crate_dir.join(lib_rel);
        if let Some(parent) = dst_lib_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let dst_lib_dir = dst_lib_path.parent().unwrap_or(&dst_src_dir);

        // Sync `.rs` files into the shadow crate only when contents change so `rustc`
        // preserves incremental green CGUs for every unchanged submodule. Shadow builds
        // pass `--cap-lints=allow`, so `#![forbid(unsafe_code)]`, `[workspace.lints.*]`,
        // `missing_docs`, and unused test-item lints never block compilation.
        for (canon_path, raw_src, _parsed) in &parsed_files {
            let edits = per_file_edits.remove(canon_path).unwrap_or_default();
            let mut patched = apply_byte_edits(raw_src, edits)
                .map_err(|e| format!("splice patch {}: {e}", canon_path.display()))?;
            if let Some(extra) = per_file_append.remove(canon_path) {
                patched.push_str(&extra);
            }
            if *canon_path == canon_root {
                write_if_changed(&dst_lib_path, &patched)?;
            } else {
                write_shadow_rs_file(canon_path, src_dir, dst_lib_dir, Some(&patched))?;
            }
        }

        let ext = if cfg!(target_os = "macos") { "dylib" } else { "so" };
        let pid = std::process::id();
        let unique_path = shadow_root
            .join("target")
            .join("debug")
            .join(format!("lib__carnage_patch_{pid}_{seq}.{ext}"));

        // Fast path: invoke the captured `rustc` directly as `--crate-type cdylib` with
        // `-C opt-level=0 -C debuginfo=0 -C codegen-units=256` and a backend-keyed persistent
        // incremental cache directory, bypassing Cargo startup and the `__carnage_patch` wrapper.
        let backend_key = match self.cranelift_backend {
            CraneliftBackend::None => "llvm",
            CraneliftBackend::DefaultRustc => "cranelift_default",
            CraneliftBackend::NightlyToolchain => "cranelift_nightly",
        };
        let direct_ok = self
            .shadow_captures
            .get(&cinfo.lib_name)
            .is_some_and(|cap| {
                compile_direct_rustc_patch(cap, &shadow_root, backend_key, crate_name, &unique_path)
                    .is_ok()
            });

        if !direct_ok {
            // Fallback when no shadow rustc capture is available (e.g. unit test without
            // sibling `carnage` wrapper binary): build via `__carnage_patch` Cargo wrapper.
            let patch_crate_dir = shadow_root.join("crates").join("__carnage_patch");
            let patch_src_dir = patch_crate_dir.join("src");
            fs::create_dir_all(&patch_src_dir)
                .map_err(|e| format!("create __carnage_patch: {e}"))?;
            let patch_toml = format!(
                "[package]\nname = \"__carnage_patch\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[lints]\n\n[dependencies]\n{crate_name} = {{ path = \"../{crate_name}\" }}\n"
            );
            write_if_changed(&patch_crate_dir.join("Cargo.toml"), &patch_toml)?;
            write_if_changed(
                &patch_src_dir.join("lib.rs"),
                &format!("pub use {}::{sym_name};\n", cinfo.lib_name),
            )?;

            let ws_toml_path = shadow_root.join("Cargo.toml");
            let ws_toml = fs::read_to_string(&ws_toml_path)
                .map_err(|e| format!("read shadow Cargo.toml: {e}"))?;
            if !ws_toml.contains("\"crates/__carnage_patch\"") {
                let mut updated = ws_toml.replace(
                    "\"crates/__carnage_harness\",",
                    "\"crates/__carnage_harness\",\n    \"crates/__carnage_patch\",",
                );
                if !updated.contains("[profile.dev.package.__carnage_patch]") {
                    updated.push_str("\n[profile.dev.package.__carnage_patch]\nopt-level = 0\n");
                }
                fs::write(&ws_toml_path, updated)
                    .map_err(|e| format!("update shadow Cargo.toml: {e}"))?;
            }

            let wrapper_exe = resolve_shadow_wrapper_exe();
            let remap_args = shadow_remap_args(state, &shadow_root);
            let patch_opt0_cfg = format!("profile.dev.package.\"{crate_name}\".opt-level=0");
            let mut cmd = Command::new("cargo");
            if self.cranelift_backend == CraneliftBackend::NightlyToolchain {
                cmd.arg("+nightly");
            }
            cmd.args(["build", "-p", "__carnage_patch", "--config", &patch_opt0_cfg]);
            for flag in crate::check::cargo_lock_offline_flags(&state.root) {
                if flag != "--locked" {
                    cmd.arg(flag);
                }
            }
            if cfg!(target_os = "macos")
                && std::env::var_os("CC").is_none()
                && Path::new("/usr/bin/clang").exists()
            {
                cmd.env("CC", "/usr/bin/clang");
            }
            crate::check::apply_cached_macos_sdkroot(&mut cmd);
            cmd.env_remove("CARGO_PROFILE_DEV_LTO");
            apply_shadow_rustflags(
                &mut cmd,
                &state.root,
                self.cranelift_backend != CraneliftBackend::None,
                self.cranelift_backend == CraneliftBackend::NightlyToolchain,
                &remap_args,
            )?;
            cmd.env("CARGO_TARGET_DIR", shadow_root.join("target"))
                .env("RUSTC_WRAPPER", "")
                .env("CARGO_BUILD_RUSTC_WRAPPER", "");
            if let Some(exe) = &wrapper_exe {
                cmd.env("RUSTC_WORKSPACE_WRAPPER", exe)
                    .env("CARNAGE_SHADOW_CFG_TEST", "1");
            } else {
                cmd.env_remove("RUSTC_WORKSPACE_WRAPPER");
            }
            let out = cmd
                .current_dir(&shadow_root)
                .output()
                .map_err(|e| format!("build __carnage_patch: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "__carnage_patch build failed:\n{}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            let built_path = shadow_root
                .join("target")
                .join("debug")
                .join(format!("lib__carnage_patch.{ext}"));
            fs::copy(&built_path, &unique_path)
                .map_err(|e| format!("copy patch dylib: {e}"))?;
        }

        Ok(unique_path)
    }

    /// Tier 2 (Path B): Load a compiled patch dylib inside the isolated worker and atomically
    /// patch `qual_fn_name`.
    pub fn patch_dylib(&self, qual_fn_name: &str, dylib_path: &Path) -> Result<(), String> {
        let mut active_path_b = self
            .active_path_b_fn
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if active_path_b
            .as_deref()
            .is_some_and(|existing| existing != qual_fn_name)
        {
            return Err(format!(
                "cannot patch {qual_fn_name} while a different Path B patch is active; failing closed"
            ));
        }
        let mut active = self
            .active_patched_fns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if active.iter().any(|f| f != qual_fn_name) {
            return Err(format!(
                "cannot activate Path B patch for {qual_fn_name} with another active hot-patched function; failing closed"
            ));
        }
        self.worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .patch_dylib(qual_fn_name, dylib_path, "__carnage_patch_addr")?;
        active.insert(qual_fn_name.to_string());
        *active_path_b = Some(qual_fn_name.to_string());
        Ok(())
    }

    /// Tier 2 convenience wrapper: compile a Path B dylib and patch it inside the worker.
    pub fn compile_and_patch_rustc(
        &mut self,
        state: &WorkspaceState,
        crate_name: &str,
        qual_fn: &str,
    ) -> Result<(), String> {
        let dylib_path = self.compile_rustc_patch_dylib(state, crate_name, qual_fn)?;
        self.patch_dylib(qual_fn, &dylib_path)
    }

    /// Tier 1 (Scalar JIT): Resolve `qual_fn` through the real crate module tree, verify its
    /// exact `extern "C-unwind"` scalar signature, compile it via Cranelift inside the worker,
    /// and atomically patch its live slot. Returns `Ok(cache_hit)`.
    pub fn patch_scalar(
        &self,
        state: &WorkspaceState,
        crate_name: &str,
        qual_fn: &str,
        body_hash: &str,
    ) -> Result<bool, String> {
        let item_fn = self.resolve_scalar_patch_fn(state, crate_name, qual_fn)?;
        let fn_source = item_fn.to_token_stream().to_string();
        let active_path_b = self
            .active_path_b_fn
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if active_path_b
            .as_deref()
            .is_some_and(|existing| existing != qual_fn)
        {
            return Err(format!(
                "cannot apply Tier-1 patch for {qual_fn} while a different Path B patch is active; failing closed"
            ));
        }
        let cache_hit = self
            .worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .patch_scalar(qual_fn, body_hash, &fn_source)?;
        self.active_patched_fns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(qual_fn.to_string());
        Ok(cache_hit)
    }

    /// Returns `true` iff `qual_fn_name` was instrumented with the `extern "C-unwind"` scalar
    /// trampoline slot ABI (safe for Tier-1 Cranelift JIT pointers).
    pub fn is_c_unwind_scalar_slot(&self, qual_fn_name: &str) -> bool {
        matches!(
            self.patchable_abis.get(qual_fn_name),
            Some(SlotAbi::CUnwindScalar { .. })
        )
    }

    /// Returns `true` iff patching `qual_fn_name` will not conflict with an already active
    /// Path B patch for a different function.
    pub fn can_accept_patch(&self, qual_fn_name: &str) -> bool {
        let active_path_b = self
            .active_path_b_fn
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        active_path_b
            .as_deref()
            .is_none_or(|existing| existing == qual_fn_name)
    }

    /// Resolve a Tier-1 scalar patch target via the real crate module tree (handling `#[path]`
    /// and repeated module names) and verify its exact scalar signature against the live
    /// `extern "C-unwind"` trampoline slot before Cranelift compiles it.
    pub fn resolve_scalar_patch_fn(
        &self,
        state: &WorkspaceState,
        crate_name: &str,
        qual_fn: &str,
    ) -> Result<ItemFn, String> {
        if !self.can_accept_patch(qual_fn) {
            return Err(format!(
                "cannot apply Tier-1 patch for {qual_fn} while a different Path B patch is active; failing closed"
            ));
        }
        let Some(SlotAbi::CUnwindScalar {
            params: expected_params,
            ret: expected_ret,
        }) = self.patchable_abis.get(qual_fn)
        else {
            return Err(format!("slot {qual_fn} does not use C-unwind scalar ABI"));
        };
        let cinfo = state
            .crates
            .get(crate_name)
            .ok_or_else(|| format!("unknown crate {crate_name}"))?;
        let parsed_files = load_and_parse_crate_files(cinfo)?;
        let canon_root =
            fs::canonicalize(&cinfo.src_root).unwrap_or_else(|_| cinfo.src_root.clone());
        let resolved = resolve_patch_fn_chain(crate_name, &canon_root, &parsed_files, qual_fn)?;
        let target_parsed = parsed_files
            .iter()
            .find(|(p, _, _)| p == &resolved.target_file)
            .map(|(_, _, f)| f)
            .ok_or_else(|| format!("missing parsed file for {qual_fn}"))?;
        if crate::test_purity::file_shadows_scalar_primitives(target_parsed)
            || crate::test_purity::block_shadows_scalar_primitives(&resolved.item_fn.block)
        {
            return Err(format!(
                "edited fn {qual_fn} shadows scalar primitives; failing closed"
            ));
        }
        let Some((_, param_types, ret_ty)) = scalar_fn_sig(&resolved.item_fn) else {
            return Err(format!(
                "edited fn {qual_fn} no longer matches C-unwind scalar slot ABI"
            ));
        };
        if param_types.len() != expected_params.len()
            || !param_types
                .iter()
                .zip(expected_params.iter())
                .all(|(a, b)| a == b)
            || ret_ty != expected_ret
        {
            return Err(format!(
                "edited fn {qual_fn} scalar signature changed; failing closed"
            ));
        }
        Ok(resolved.item_fn)
    }

    /// Execute a batch of unit tests inside ONE CoW `fork()` child under the OS sandbox.
    /// Every batch starts from clean CoW memory and any sandbox violation or crash returns
    /// `BatchOutcome::Violated` without harming the worker or daemon process.
    pub fn run_batch(&self, tests: &[String]) -> Result<BatchOutcome, String> {
        self.worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .run_batch(tests)
    }

    /// Execute a single real Rust test inside a sandboxed CoW batch child.
    /// Returns `Ok(true)` on pass, `Ok(false)` on test failure/panic, `Err` on unknown or
    /// sandbox/CoW violation.
    pub fn run_test(&self, qualified_test_name: &str) -> Result<bool, String> {
        match self.run_batch(&[qualified_test_name.to_string()])? {
            BatchOutcome::Completed(res) => match res.first().copied() {
                Some(TestRunResult::Pass) => Ok(true),
                Some(TestRunResult::Fail) => Ok(false),
                _ => Err(format!("unknown test in hot runner: {qualified_test_name}")),
            },
            BatchOutcome::Violated { reason, .. } => Err(format!(
                "sandboxed CoW batch violated for {qualified_test_name}: {reason}"
            )),
        }
    }
}

fn scalar_type_name(ty: &Type) -> Option<&'static str> {
    if let Type::Path(tp) = ty
        && tp.qself.is_none()
    {
        if tp.path.is_ident("i64") {
            return Some("i64");
        }
        if tp.path.is_ident("i32") {
            return Some("i32");
        }
        if tp.path.is_ident("u64") {
            return Some("u64");
        }
        if tp.path.is_ident("bool") {
            return Some("bool");
        }
    }
    None
}

fn fn_has_cfg_or_generics(item_fn: &ItemFn) -> bool {
    !item_fn.sig.generics.params.is_empty()
        || item_fn.sig.generics.where_clause.is_some()
        || item_fn
            .attrs
            .iter()
            .any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
}

/// Extract `(param_names, param_types, ret_type)` for any concrete scalar function
/// supported by `cranelift_cache.rs` (`i64`, `i32`, `u64`, `bool`).
fn scalar_fn_sig(item_fn: &ItemFn) -> Option<(Vec<String>, Vec<&'static str>, &'static str)> {
    if fn_has_cfg_or_generics(item_fn) {
        return None;
    }
    let ret_ty = match &item_fn.sig.output {
        ReturnType::Type(_, ty) => scalar_type_name(ty)?,
        ReturnType::Default => return None,
    };
    let mut names = Vec::new();
    let mut types = Vec::new();
    for input in &item_fn.sig.inputs {
        match input {
            FnArg::Typed(pat_ty) => {
                if !pat_ty.attrs.is_empty() {
                    return None;
                }
                let ty_name = scalar_type_name(&pat_ty.ty)?;
                if let Pat::Ident(pi) = pat_ty.pat.as_ref()
                    && pi.attrs.is_empty()
                    && pi.by_ref.is_none()
                    && pi.subpat.is_none()
                {
                    names.push(pi.ident.to_string());
                    types.push(ty_name);
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some((names, types, ret_ty))
}

/// Extract `(param_names, param_type_tokens, ret_type_tokens)` for any concrete non-scalar
/// function (e.g. `&str`, `Result`, structs) so `HotRunner` can hot-patch it via
/// Path B (real `rustc` / `rustc_codegen_cranelift` dylib) using native Rust `fn(...) -> ...` ABI.
fn arbitrary_fn_sig(item_fn: &ItemFn) -> Option<(Vec<String>, Vec<String>, String)> {
    if fn_has_cfg_or_generics(item_fn) || item_fn.sig.variadic.is_some() {
        return None;
    }
    let ret_ty = match &item_fn.sig.output {
        ReturnType::Type(_, ty) => ty.to_token_stream().to_string(),
        ReturnType::Default => "()".to_string(),
    };
    let mut names = Vec::new();
    let mut types = Vec::new();
    for input in &item_fn.sig.inputs {
        match input {
            FnArg::Typed(pat_ty) => {
                if !pat_ty.attrs.is_empty() {
                    return None;
                }
                if let Pat::Ident(pi) = pat_ty.pat.as_ref()
                    && pi.attrs.is_empty()
                    && pi.by_ref.is_none()
                    && pi.subpat.is_none()
                {
                    names.push(pi.ident.to_string());
                    types.push(pat_ty.ty.to_token_stream().to_string());
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }
    // Avoid ambiguous anonymous lifetime elision inside `fn(...) -> ...` pointer casts.
    if ret_ty.contains("'_")
        && types
            .iter()
            .filter(|t| t.contains('&') || t.contains("'_"))
            .count()
            > 1
    {
        return None;
    }
    Some((names, types, ret_ty))
}


fn topo_order_crates(state: &WorkspaceState) -> Vec<String> {
    let mut order = Vec::with_capacity(state.crates.len());
    let mut visited = BTreeSet::new();
    fn visit(
        name: &str,
        state: &WorkspaceState,
        visited: &mut BTreeSet<String>,
        visiting: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) {
        if visited.contains(name) || !visiting.insert(name.to_string()) {
            return;
        }
        if let Some(info) = state.crates.get(name) {
            for dep in &info.deps {
                if state.crates.contains_key(dep) {
                    visit(dep, state, visited, visiting, order);
                }
            }
        }
        visiting.remove(name);
        visited.insert(name.to_string());
        order.push(name.to_string());
    }
    let mut visiting = BTreeSet::new();
    for name in state.crates.keys() {
        visit(name, state, &mut visited, &mut visiting, &mut order);
    }
    order
}

fn load_and_parse_crate_files(
    cinfo: &crate::workspace::CrateInfo,
) -> Result<Vec<(PathBuf, String, syn::File)>, String> {
    let mut out = Vec::with_capacity(cinfo.rs_files.len());
    let mut seen = BTreeSet::new();
    let mut paths: Vec<PathBuf> = Vec::with_capacity(cinfo.rs_files.len() + 1);
    paths.push(cinfo.src_root.clone());
    for rs in &cinfo.rs_files {
        if !cinfo.is_integration_test_file(rs) {
            paths.push(rs.clone());
        }
    }
    for p in paths {
        let canon = fs::canonicalize(&p).unwrap_or(p);
        if !seen.insert(canon.clone()) {
            continue;
        }
        let Ok(src) = fs::read_to_string(&canon) else {
            continue;
        };
        if let Ok(parsed) = syn::parse_file(&src) {
            out.push((canon, src, parsed));
        }
    }
    Ok(out)
}

fn load_shadow_captures(capture_dir: &Path) -> BTreeMap<String, CapturedRustc> {
    let mut out = BTreeMap::new();
    let Ok(entries) = fs::read_dir(capture_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Ok(bytes) = fs::read(&p)
            && let Ok(cap) = serde_json::from_slice::<CapturedRustc>(&bytes)
        {
            out.insert(stem.to_string(), cap);
        }
    }
    out
}

fn compile_direct_rustc_patch(
    cap: &CapturedRustc,
    shadow_root: &Path,
    backend_key: &str,
    crate_name: &str,
    out_dylib: &Path,
) -> Result<(), String> {
    let inc_dir = shadow_root
        .join("target")
        .join(format!("patch_inc_{backend_key}"))
        .join(crate_name);
    fs::create_dir_all(&inc_dir).map_err(|e| format!("create patch_inc dir: {e}"))?;
    if let Some(parent) = out_dylib.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create patch out dir: {e}"))?;
    }

    let mut args = Vec::with_capacity(cap.args.len() + 12);
    let mut i = 0usize;
    let mut ext_buf = String::with_capacity(128);
    while i < cap.args.len() {
        let a = &cap.args[i];
        if matches!(
            a.as_str(),
            "--crate-type" | "--emit" | "-o" | "--out-dir" | "--error-format" | "--json"
        ) {
            i += 2;
            continue;
        }
        if a == "-C"
            && let Some(next) = cap.args.get(i + 1)
            && (next.starts_with("incremental=")
                || next.starts_with("opt-level=")
                || next.starts_with("debuginfo=")
                || next.starts_with("codegen-units=")
                || next.starts_with("extra-filename=")
                || next.starts_with("metadata="))
        {
            i += 2;
            continue;
        }
        if a.starts_with("--emit=")
            || a.starts_with("-Cincremental=")
            || a.starts_with("-Copt-level=")
            || a.starts_with("-Cdebuginfo=")
            || a.starts_with("-Ccodegen-units=")
            || a.starts_with("-Cextra-filename=")
            || a.starts_with("-Cmetadata=")
        {
            i += 1;
            continue;
        }
        if a == "--extern"
            && let Some(ext) = cap.args.get(i + 1)
        {
            args.push("--extern".to_string());
            if let Some((k, p)) = ext.split_once('=')
                && let Some(stem) = p.strip_suffix(".rmeta")
            {
                ext_buf.clear();
                ext_buf.push_str(stem);
                ext_buf.push_str(".rlib");
                let abs_cand = if Path::new(&ext_buf).is_absolute() {
                    PathBuf::from(&ext_buf)
                } else {
                    cap.cwd.join(&ext_buf)
                };
                if abs_cand.is_file() {
                    let mut rep = String::with_capacity(k.len() + 1 + ext_buf.len());
                    rep.push_str(k);
                    rep.push('=');
                    rep.push_str(&ext_buf);
                    args.push(rep);
                    i += 2;
                    continue;
                }
            }
            args.push(ext.clone());
            i += 2;
            continue;
        }
        args.push(a.clone());
        i += 1;
    }

    args.push("--crate-type".into());
    args.push("cdylib".into());
    args.push("--emit=link".into());
    args.push("-C".into());
    args.push("opt-level=0".into());
    args.push("-C".into());
    args.push("debuginfo=0".into());
    args.push("-C".into());
    args.push("codegen-units=256".into());
    args.push("-C".into());
    args.push(format!("incremental={}", inc_dir.display()));
    args.push("-o".into());
    args.push(out_dylib.display().to_string());

    let mut cmd = Command::new(&cap.rustc);
    cmd.args(&args).current_dir(&cap.cwd).env_clear();
    for (k, v) in &cap.env {
        cmd.env(k, v);
    }
    crate::check::apply_cached_macos_sdkroot(&mut cmd);
    let out = cmd
        .output()
        .map_err(|e| format!("spawn direct rustc patch: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "direct rustc patch failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

fn write_if_changed(dst: &Path, contents: &str) -> Result<(), String> {
    if fs::read_to_string(dst).ok().as_deref() == Some(contents) {
        return Ok(());
    }
    fs::write(dst, contents).map_err(|e| format!("write {}: {e}", dst.display()))
}

fn write_shadow_rs_file(
    rs: &Path,
    src_dir: &Path,
    dst_lib_dir: &Path,
    override_contents: Option<&str>,
) -> Result<(), String> {
    let canon_src_dir = fs::canonicalize(src_dir).unwrap_or_else(|_| src_dir.to_path_buf());
    let rel_opt = rs
        .strip_prefix(src_dir)
        .or_else(|_| rs.strip_prefix(&canon_src_dir))
        .ok();
    let dst_file = if let Some(rel) = rel_opt {
        dst_lib_dir.join(rel)
    } else if let Some(fname) = rs.file_name() {
        dst_lib_dir.join(fname)
    } else {
        return Ok(());
    };
    if let Some(parent) = dst_file.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create shadow dir: {e}"))?;
    }
    if let Some(contents) = override_contents {
        write_if_changed(&dst_file, contents)
    } else if let Ok(raw) = fs::read_to_string(rs) {
        write_if_changed(&dst_file, &raw)
    } else {
        fs::copy(rs, &dst_file)
            .map(|_| ())
            .map_err(|e| format!("copy shadow {}: {e}", dst_file.display()))
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn transform_crate_lib(
    crate_name: &str,
    _lib_name: &str,
    source: &str,
    patch_arms: &mut Vec<String>,
    test_arms: &mut Vec<String>,
    patchable_fns: &mut BTreeSet<String>,
    registered_tests: &mut BTreeSet<String>,
    register_tests: bool,
) -> Result<String, String> {
    let file = syn::parse_file(source).map_err(|e| format!("parse {crate_name}: {e}"))?;
    let virtual_root = PathBuf::from("__carnage_virtual__/src/lib.rs");
    let purity = if register_tests {
        CratePurityGraph::analyze(&[(virtual_root.clone(), &file)], &BTreeSet::new())
    } else {
        // Force test rejection when caller requests `register_tests = false`.
        let mut forced = BTreeSet::new();
        forced.insert("__forced_impure__".to_string());
        CratePurityGraph::analyze(&[], &forced)
    };
    let parsed_files = vec![(virtual_root.clone(), source.to_string(), file)];
    let before_p = patchable_fns.len();
    let before_t = registered_tests.len();
    let mut local_tests = BTreeSet::new();
    let mut local_abis = BTreeMap::new();
    let res = instrument_crate_tree(
        crate_name,
        &virtual_root,
        &parsed_files,
        &purity,
        patchable_fns,
        &mut local_abis,
        if register_tests {
            registered_tests
        } else {
            &mut local_tests
        },
    )?;
    if patchable_fns.len() > before_p {
        patch_arms.push(format!("{crate_name}::__carnage_patch_crate"));
    }
    if register_tests && registered_tests.len() > before_t {
        for t in registered_tests.iter() {
            test_arms.push(t.clone());
        }
    }
    res.files
        .get(&virtual_root)
        .cloned()
        .ok_or_else(|| format!("missing transformed output for {crate_name}"))
}

/// Symlink non-member top-level workspace directories (e.g. `third_party/`) into the shadow
/// workspace root so `include_dir!("$CARGO_MANIFEST_DIR/../../...")` resolves cleanly.
fn symlink_root_assets(ws_root: &Path, shadow_root: &Path) {
    let Ok(entries) = fs::read_dir(ws_root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            "target" | ".git" | ".carnage" | "local" | "Cargo.toml" | "Cargo.lock"
        ) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let dst = shadow_root.join(&name);
        if dst.symlink_metadata().is_ok() {
            continue;
        }
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(entry.path(), &dst);
        }
    }
}

#[cfg(test)]
mod tests;
