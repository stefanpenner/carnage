use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use quote::ToTokens;
use syn::{FnArg, Item, ItemFn, Pat, ReturnType, Type, Visibility};

use crate::gate::check_fn_isolation_eligibility;
use crate::workspace::WorkspaceState;

type PatchSlotFn = unsafe extern "C" fn(*const u8, usize, usize) -> i32;
type RunTestFn = unsafe extern "C" fn(*const u8, usize) -> i32;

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
/// size by ~41% and skips LLVM bitcode serialization with zero effect on release/LTO builds).
fn hot_runner_rustflags(use_cranelift: bool) -> &'static str {
    if use_cranelift {
        "-Z codegen-backend=cranelift -C embed-bitcode=no"
    } else {
        "-C embed-bitcode=no"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShadowRustflags {
    Rustflags(String),
    EncodedRustflags(String),
}

fn flag_conflicts_with_shadow(flag: &str) -> bool {
    let f = flag.trim();
    f == "embed-bitcode=yes"
        || f == "-Cembed-bitcode=yes"
        || f == "lto"
        || f == "-Clto"
        || f.starts_with("lto=")
        || f.starts_with("-Clto=")
        || f.starts_with("codegen-backend=")
        || f.starts_with("-Zcodegen-backend=")
}

fn build_shadow_rustflags(
    use_cranelift: bool,
    existing_rustflags: Option<&str>,
    existing_encoded: Option<&str>,
) -> Result<ShadowRustflags, String> {
    let extra_parts: &[&str] = if use_cranelift {
        &["-Z", "codegen-backend=cranelift", "-C", "embed-bitcode=no"]
    } else {
        &["-C", "embed-bitcode=no"]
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

fn apply_shadow_rustflags(
    cmd: &mut Command,
    workspace_root: &Path,
    use_cranelift: bool,
) -> Result<(), String> {
    ensure_no_cargo_config_rustflags(workspace_root)?;
    let existing_rf = std::env::var("RUSTFLAGS").ok();
    let existing_enc = std::env::var("CARGO_ENCODED_RUSTFLAGS").ok();
    match build_shadow_rustflags(
        use_cranelift,
        existing_rf.as_deref(),
        existing_enc.as_deref(),
    )? {
        ShadowRustflags::Rustflags(flags) => {
            cmd.env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env("RUSTFLAGS", flags);
        }
        ShadowRustflags::EncodedRustflags(flags) => {
            cmd.env_remove("RUSTFLAGS")
                .env("CARGO_ENCODED_RUSTFLAGS", flags);
        }
    }
    Ok(())
}

/// Locate the `carnage` binary to use as `RUSTC_WORKSPACE_WRAPPER` for shadow `--cfg test`
/// builds. Returns `None` under `cargo test` if no sibling `carnage` binary exists.
fn resolve_shadow_wrapper_exe() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if stem == "carnage" {
            return Some(exe);
        }
        if let Some(profile_dir) = exe.parent().and_then(|p| p.parent()) {
            let candidate = profile_dir.join("carnage");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Some(bin) = std::env::var_os("CARGO_BIN_EXE_carnage") {
        let p = PathBuf::from(bin);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Check whether an item at module depth `depth` (0 = crate root, 1 = direct child module, ...)
/// is addressable from the crate root (`lib.rs`).
fn is_accessible_from_crate_root(vis: &Visibility, depth: usize) -> bool {
    if depth == 0 {
        return true;
    }
    match vis {
        Visibility::Public(_) => true,
        Visibility::Restricted(r) => {
            r.path.is_ident("crate") || (depth == 1 && r.path.is_ident("super"))
        }
        Visibility::Inherited => false,
    }
}

/// Resolve a qualified function name (`<crate>::<fn>` or `<crate>::<mod>::...::<fn>`) to a
/// crate-root-addressable Rust path (`crate::...`), verifying it exists in `lib_src` (or an
/// out-of-line submodule under `src_dir`), is concrete/isolation-eligible, and is visible from
/// the crate root. Fails closed cleanly when unaddressable or missing.
fn resolve_patch_fn_item(
    crate_name: &str,
    lib_src: &str,
    src_dir: &Path,
    qual_fn: &str,
) -> Result<(String, ItemFn), String> {
    let rel_path = qual_fn
        .strip_prefix(&format!("{crate_name}::"))
        .ok_or_else(|| format!("function {qual_fn} does not belong to crate {crate_name}"))?;
    let segs: Vec<&str> = rel_path.split("::").collect();
    if segs.is_empty()
        || segs
            .iter()
            .any(|s| s.is_empty() || syn::parse_str::<syn::Ident>(s).is_err())
    {
        return Err(format!(
            "unaddressable function path for rustc patch: {qual_fn}"
        ));
    }

    let file = syn::parse_file(lib_src).map_err(|e| format!("parse {crate_name} lib.rs: {e}"))?;
    let item_fn = resolve_in_items(&file.items, &segs, 0, src_dir, qual_fn)?;
    Ok((format!("crate::{}", segs.join("::")), item_fn))
}

#[cfg(test)]
fn resolve_patch_fn_path(
    crate_name: &str,
    lib_src: &str,
    src_dir: &Path,
    qual_fn: &str,
) -> Result<String, String> {
    resolve_patch_fn_item(crate_name, lib_src, src_dir, qual_fn).map(|(p, _)| p)
}

fn resolve_in_items(
    items: &[Item],
    segs: &[&str],
    depth: usize,
    mod_dir: &Path,
    qual_fn: &str,
) -> Result<ItemFn, String> {
    if segs.len() == 1 {
        let target = segs[0];
        for item in items {
            if let Item::Fn(f) = item
                && f.sig.ident == target
            {
                if !is_accessible_from_crate_root(&f.vis, depth) {
                    return Err(format!(
                        "function {qual_fn} is private inside submodule and not addressable from crate root"
                    ));
                }
                if f.sig.unsafety.is_some() {
                    return Err(format!(
                        "function {qual_fn} is unsafe and not patch-eligible"
                    ));
                }
                if f.sig.abi.is_some() {
                    return Err(format!(
                        "function {qual_fn} has non-Rust ABI and is not patch-eligible"
                    ));
                }
                check_fn_isolation_eligibility(f)
                    .map_err(|r| format!("function {qual_fn} is not patch-eligible: {r}"))?;
                return Ok(f.clone());
            }
        }
        return Err(format!("function {qual_fn} not found for rustc patch"));
    }

    let mod_name = segs[0];
    for item in items {
        if let Item::Mod(m) = item
            && m.ident == mod_name
        {
            if !is_accessible_from_crate_root(&m.vis, depth) {
                return Err(format!(
                    "module {mod_name} in {qual_fn} is private and not addressable from crate root"
                ));
            }
            if let Some((_, sub_items)) = &m.content {
                let next_dir = mod_dir.join(mod_name);
                return resolve_in_items(sub_items, &segs[1..], depth + 1, &next_dir, qual_fn);
            }
            // Out-of-line module (`mod foo;`): inspect `foo.rs` or `foo/mod.rs`.
            let file_a = mod_dir.join(format!("{mod_name}.rs"));
            let file_b = mod_dir.join(mod_name).join("mod.rs");
            let sub_path = if file_a.is_file() {
                file_a
            } else if file_b.is_file() {
                file_b
            } else {
                return Err(format!(
                    "out-of-line module file for {mod_name} in {qual_fn} not found"
                ));
            };
            let sub_src = fs::read_to_string(&sub_path)
                .map_err(|e| format!("read {}: {e}", sub_path.display()))?;
            let sub_file = syn::parse_file(&sub_src)
                .map_err(|e| format!("parse {}: {e}", sub_path.display()))?;
            let next_dir = mod_dir.join(mod_name);
            return resolve_in_items(&sub_file.items, &segs[1..], depth + 1, &next_dir, qual_fn);
        }
    }

    Err(format!(
        "module {mod_name} in {qual_fn} not found or not addressable from crate root"
    ))
}

/// Warm resident dlopen'd test runner dylib supporting atomic in-place function patching
/// and call-graph-scoped test execution on darwin_arm64 / Linux.
pub struct HotRunner {
    handle: *mut libc::c_void,
    patch_handles: Vec<*mut libc::c_void>,
    patch_seq: u64,
    cranelift_backend: CraneliftBackend,
    patch_slot: PatchSlotFn,
    run_test: RunTestFn,
    pub patchable_fns: BTreeSet<String>,
    pub registered_tests: BTreeSet<String>,
}

unsafe impl Send for HotRunner {}

/// Recursively copy non-`.rs` asset files (e.g. `flags.json` for `include_str!`) from `src_dir`
/// into `dst_src_dir`, preserving subdirectory structure.
fn copy_src_assets(src_dir: &Path, dst_src_dir: &Path) {
    let Ok(entries) = fs::read_dir(src_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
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

fn sanitize_member_manifest_with_dev_deps(raw: &str, cyclic_deps: &BTreeSet<String>) -> String {
    let mut existing_deps = BTreeSet::new();
    let mut dev_dep_lines = Vec::new();
    let mut in_deps = false;
    let mut in_dev_deps = false;
    let mut has_deps_section = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_deps = trimmed == "[dependencies]";
            in_dev_deps = trimmed == "[dev-dependencies]";
            if in_deps {
                has_deps_section = true;
            }
            if let Some(sub) = trimmed
                .strip_prefix("[dependencies.")
                .and_then(|s| s.strip_suffix(']'))
            {
                existing_deps.insert(sub.trim().to_string());
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, _)) = trimmed.split_once('=') {
            let key = k.trim();
            if in_deps {
                existing_deps.insert(key.to_string());
            } else if in_dev_deps && !cyclic_deps.contains(key) {
                dev_dep_lines.push((key.to_string(), line.to_string()));
            }
        }
    }

    let extra_deps: Vec<String> = dev_dep_lines
        .into_iter()
        .filter(|(k, _)| !existing_deps.contains(k))
        .map(|(_, line)| line)
        .collect();

    let mut out = String::with_capacity(raw.len() + 256);
    let mut skip_section = false;
    let mut injected_auto = false;
    let mut injected_dev_deps = false;
    let mut current_in_deps = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if current_in_deps && !injected_dev_deps && !extra_deps.is_empty() {
                for dep in &extra_deps {
                    out.push_str(dep);
                    out.push('\n');
                }
                injected_dev_deps = true;
            }
            current_in_deps = trimmed == "[dependencies]";
            if let Some(sub) = trimmed
                .strip_prefix("[dev-dependencies.")
                .and_then(|s| s.strip_suffix(']'))
            {
                let dep_name = sub.trim();
                if existing_deps.contains(dep_name) || cyclic_deps.contains(dep_name) {
                    skip_section = true;
                } else {
                    skip_section = false;
                    out.push_str(&format!("[dependencies.{dep_name}]\n"));
                }
                continue;
            }
            skip_section = matches!(
                trimmed,
                "[[example]]"
                    | "[[bench]]"
                    | "[[bin]]"
                    | "[[test]]"
                    | "[dev-dependencies]"
                    | "[workspace]"
            ) || trimmed.starts_with("[workspace.")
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
            continue;
        }
        if skip_section {
            continue;
        }
        // Avoid duplicate keys if the original manifest already set auto* flags,
        // and strip `default-run` since `autobins = false` removes bin targets.
        if trimmed.starts_with("autobins")
            || trimmed.starts_with("autoexamples")
            || trimmed.starts_with("autotests")
            || trimmed.starts_with("autobenches")
            || trimmed.starts_with("default-run")
        {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }

    if !injected_dev_deps && !extra_deps.is_empty() {
        if !has_deps_section {
            out.push_str("\n[dependencies]\n");
        }
        for dep in &extra_deps {
            out.push_str(dep);
            out.push('\n');
        }
    }
    out
}

/// Rewrite relative `path = "..."` dependency entries in a shadow member manifest so
/// workspace members resolve to `../<member>` (even when the real member lives at workspace root)
/// and external relative paths resolve to their canonical absolute paths.
fn rewrite_member_dep_paths(raw: &str, manifest_dir: &Path, state: &WorkspaceState) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        if let Some(pos) = line.find("path = \"") {
            let start = pos + 8;
            if let Some(end_rel) = line[start..].find('"') {
                let rel_path = &line[start..start + end_rel];
                if !Path::new(rel_path).is_absolute() {
                    let resolved = fs::canonicalize(manifest_dir.join(rel_path))
                        .unwrap_or_else(|_| manifest_dir.join(rel_path));
                    let replacement = state
                        .crates
                        .iter()
                        .find(|(_, info)| {
                            let info_dir = fs::canonicalize(&info.manifest_dir)
                                .unwrap_or_else(|_| info.manifest_dir.clone());
                            info_dir == resolved
                        })
                        .map(|(name, _)| format!("../{name}"))
                        .unwrap_or_else(|| resolved.display().to_string());
                    out.push_str(&line[..start]);
                    out.push_str(&replacement);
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

/// Extract `[workspace.package]`, `[workspace.dependencies]`, and `[patch.*]` sections
/// from the real root `Cargo.toml`, rewriting relative `path = "..."` entries to absolute paths.
fn extract_root_workspace_sections(root: &Path) -> String {
    let Ok(raw) = fs::read_to_string(root.join("Cargo.toml")) else {
        return String::new();
    };
    let mut out = String::new();
    let mut keep = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            keep = trimmed == "[workspace.package]"
                || trimmed == "[workspace.dependencies]"
                || trimmed.starts_with("[patch.");
        }
        if keep {
            if let Some(pos) = line.find("path = \"") {
                let start = pos + 8;
                if let Some(end_rel) = line[start..].find('"') {
                    let rel_path = &line[start..start + end_rel];
                    if !Path::new(rel_path).is_absolute() {
                        let abs = root.join(rel_path);
                        out.push_str(&line[..start]);
                        out.push_str(&abs.display().to_string());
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

impl Drop for HotRunner {
    fn drop(&mut self) {
        for h in self.patch_handles.drain(..) {
            if !h.is_null() {
                unsafe {
                    libc::dlclose(h);
                }
            }
        }
        if !self.handle.is_null() {
            unsafe {
                libc::dlclose(self.handle);
            }
        }
    }
}

impl HotRunner {
    /// Build (once per interface hash) and dlopen the shadow hot-runner dylib inside `<cache_dir>/hot_runner/`.
    pub fn build_and_load(state: &WorkspaceState) -> Result<Self, String> {
        ensure_no_cargo_config_rustflags(&state.root)?;
        let shadow_root = crate::workspace::ensure_cache_dir(&state.root)?.join("hot_runner");
        let crates_dir = shadow_root.join("crates");
        fs::create_dir_all(&crates_dir).map_err(|e| format!("create hot_runner dir: {e}"))?;

        let mut member_paths = Vec::new();
        let mut harness_deps = Vec::new();
        let mut patch_arms = Vec::new();
        let mut test_arms = Vec::new();
        let mut patchable_fns = BTreeSet::new();
        let mut registered_tests = BTreeSet::new();

        for (crate_name, cinfo) in &state.crates {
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

            // Copy build.rs if the crate uses a build script.
            let src_build_rs = cinfo.manifest_dir.join("build.rs");
            if src_build_rs.is_file() {
                let _ = fs::copy(&src_build_rs, dst_crate_dir.join("build.rs"));
            }

            // Copy & instrument src/lib.rs (and any sibling .rs files)
            let lib_src = fs::read_to_string(&cinfo.src_root)
                .map_err(|e| format!("read {}: {e}", cinfo.src_root.display()))?;
            let transformed = transform_crate_lib(
                crate_name,
                &cinfo.lib_name,
                &lib_src,
                &mut patch_arms,
                &mut test_arms,
                &mut patchable_fns,
                &mut registered_tests,
            )?;
            fs::write(dst_src_dir.join("lib.rs"), transformed)
                .map_err(|e| format!("write shadow lib.rs: {e}"))?;

            // Copy any other .rs files verbatim, preserving nested module subdirectory layout.
            let src_dir = cinfo.src_root.parent().unwrap_or(&cinfo.manifest_dir);
            for rs in &cinfo.rs_files {
                if rs != &cinfo.src_root {
                    if let Ok(rel) = rs.strip_prefix(src_dir) {
                        let dst_file = dst_src_dir.join(rel);
                        if let Some(parent) = dst_file.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        let _ = fs::copy(rs, dst_file);
                    } else if let Some(fname) = rs.file_name() {
                        let _ = fs::copy(rs, dst_src_dir.join(fname));
                    }
                }
            }
            // Copy non-.rs assets (e.g. JSON/TOML/data files used by `include_str!` / `include_bytes!`).
            copy_src_assets(src_dir, &dst_src_dir);

            member_paths.push(format!("    \"{rel_crate_dir}\","));
            harness_deps.push(format!("{crate_name} = {{ path = \"../{crate_name}\" }}"));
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
            "[package]\nname = \"__carnage_harness\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\n{}\n",
            harness_deps.join("\n")
        );
        fs::write(harness_dir.join("Cargo.toml"), harness_toml)
            .map_err(|e| format!("write harness Cargo.toml: {e}"))?;

        let harness_lib = format!(
            r#"use std::sync::atomic::Ordering;

#[no_mangle]
pub extern "C" fn carnage_patch_slot(name_ptr: *const u8, name_len: usize, fn_ptr: usize) -> i32 {{
    let name = unsafe {{ std::str::from_utf8_unchecked(std::slice::from_raw_parts(name_ptr, name_len)) }};
    match name {{
{patch_cases}
        _ => -1,
    }}
}}

#[no_mangle]
pub extern "C" fn carnage_run_test(name_ptr: *const u8, name_len: usize) -> i32 {{
    let name = unsafe {{ std::str::from_utf8_unchecked(std::slice::from_raw_parts(name_ptr, name_len)) }};
    let res = std::panic::catch_unwind(|| {{
        match name {{
{test_cases}
            _ => return -1,
        }}
        0
    }});
    match res {{
        Ok(code) => code,
        Err(_) => 1,
    }}
}}
"#,
            patch_cases = patch_arms.join("\n"),
            test_cases = test_arms.join("\n"),
        );
        fs::write(harness_src.join("lib.rs"), harness_lib)
            .map_err(|e| format!("write harness lib.rs: {e}"))?;

        let extra_ws_sections = extract_root_workspace_sections(&state.root);
        let ws_toml = format!(
            "[workspace]\nresolver = \"2\"\nmembers = [\n{}\n]\n\n[profile.dev]\nopt-level = 1\n\n[profile.dev.package.\"*\"]\nopt-level = 2\n\n{}",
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
        let run_harness_build = |backend: CraneliftBackend| {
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
            )?;
            let shadow_target = shadow_root.join("target");
            let _ = crate::seed::try_seed_if_empty(&state.root, &shadow_target, "debug");
            build_cmd
                .env("CARGO_TARGET_DIR", &shadow_target)
                .env("RUSTC_WRAPPER", "")
                .env("CARGO_BUILD_RUSTC_WRAPPER", "");
            if let Some(exe) = &wrapper_exe {
                build_cmd
                    .env("RUSTC_WORKSPACE_WRAPPER", exe)
                    .env("CARNAGE_SHADOW_CFG_TEST", "1");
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
            cranelift_backend = CraneliftBackend::None;
            out = run_harness_build(CraneliftBackend::None)?;
        }
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("no such file or directory") && stderr.contains(".rlib") {
                // Recover from a stale/interrupted shadow target/debug/deps directory.
                let _ = fs::remove_dir_all(shadow_root.join("target"));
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

        let cpath = CString::new(dylib_path.to_string_lossy().as_bytes())
            .map_err(|e| format!("dylib path cstr: {e}"))?;
        let handle = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            let err = unsafe {
                let p = libc::dlerror();
                if p.is_null() {
                    "unknown dlopen error".to_string()
                } else {
                    std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
                }
            };
            return Err(format!("dlopen failed: {err}"));
        }

        let sym_patch = CString::new("carnage_patch_slot").unwrap();
        let sym_test = CString::new("carnage_run_test").unwrap();
        let patch_raw = unsafe { libc::dlsym(handle, sym_patch.as_ptr()) };
        let test_raw = unsafe { libc::dlsym(handle, sym_test.as_ptr()) };
        if patch_raw.is_null() || test_raw.is_null() {
            unsafe { libc::dlclose(handle) };
            return Err("dlsym failed for carnage_patch_slot or carnage_run_test".into());
        }

        let patch_slot: PatchSlotFn = unsafe { std::mem::transmute(patch_raw) };
        let run_test: RunTestFn = unsafe { std::mem::transmute(test_raw) };

        Ok(Self {
            handle,
            patch_handles: Vec::new(),
            patch_seq: 0,
            cranelift_backend,
            patch_slot,
            run_test,
            patchable_fns,
            registered_tests,
        })
    }

    /// Path B: Compile an arbitrary concrete function (e.g. `&str`, `Result`, structs) with real
    /// `rustc` (using `-Z codegen-backend=cranelift` when available and ABI-compatible) into a
    /// tiny single-crate patch dylib, `dlopen` it, and return the exact `rustc`-ABI function
    /// pointer as `usize`.
    pub fn compile_rustc_patch(
        &mut self,
        state: &WorkspaceState,
        crate_name: &str,
        qual_fn: &str,
    ) -> Result<usize, String> {
        let cinfo = state
            .crates
            .get(crate_name)
            .ok_or_else(|| format!("unknown crate {crate_name}"))?;
        let src_dir = cinfo.src_root.parent().unwrap_or(&cinfo.manifest_dir);
        let lib_src = fs::read_to_string(&cinfo.src_root)
            .map_err(|e| format!("read {}: {e}", cinfo.src_root.display()))?;
        let (fn_path, item_fn) = resolve_patch_fn_item(crate_name, &lib_src, src_dir, qual_fn)?;

        let shadow_root = crate::workspace::ensure_cache_dir(&state.root)?.join("hot_runner");
        let dst_crate_dir = shadow_root.join("crates").join(crate_name);
        let dst_src_dir = dst_crate_dir.join("src");
        fs::create_dir_all(&dst_src_dir).map_err(|e| format!("create patch src: {e}"))?;

        self.patch_seq += 1;
        let seq = self.patch_seq;
        let sym_name = format!("__carnage_patch_addr_{seq}");

        // Match the exact ABI expected by `transform_crate_lib`:
        // - Scalar functions use `extern "C" fn` slots -> emit an `extern "C"` forwarding shim.
        // - Non-scalar functions use native `extern "Rust" fn` slots -> export fn pointer directly.
        let getter_block = if let Some((param_names, param_types, ret_ty)) = scalar_fn_sig(&item_fn) {
            let shim_name = format!("__carnage_patch_c_shim_{seq}");
            let params_decl: Vec<String> = param_names
                .iter()
                .zip(param_types.iter())
                .map(|(n, t)| format!("{n}: {t}"))
                .collect();
            let call_args = param_names.join(", ");
            format!(
                "extern \"C\" fn {shim_name}({}) -> {ret_ty} {{\n    {fn_path}({call_args})\n}}\n\n#[no_mangle]\npub extern \"C\" fn {sym_name}() -> usize {{\n    {shim_name} as *const () as usize\n}}",
                params_decl.join(", ")
            )
        } else {
            format!(
                "#[no_mangle]\npub extern \"C\" fn {sym_name}() -> usize {{\n    {fn_path} as *const () as usize\n}}"
            )
        };

        // Write the un-instrumented edited lib.rs plus the ABI-matched getter returning the fn ptr.
        let patched_lib = format!("{lib_src}\n\n{getter_block}\n");
        fs::write(dst_src_dir.join("lib.rs"), patched_lib)
            .map_err(|e| format!("write patch lib.rs: {e}"))?;

        // Copy any sibling .rs files so multi-file crates stay in sync.
        for rs in &cinfo.rs_files {
            if rs != &cinfo.src_root
                && let Ok(rel) = rs.strip_prefix(src_dir)
            {
                let dst_file = dst_src_dir.join(rel);
                if let Some(parent) = dst_file.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::copy(rs, dst_file);
            }
        }

        // Write a minimal cdylib wrapper crate `__carnage_patch` depending only on `crate_name`.
        let patch_crate_dir = shadow_root.join("crates").join("__carnage_patch");
        let patch_src_dir = patch_crate_dir.join("src");
        fs::create_dir_all(&patch_src_dir).map_err(|e| format!("create __carnage_patch: {e}"))?;
        let patch_toml = format!(
            "[package]\nname = \"__carnage_patch\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\n{crate_name} = {{ path = \"../{crate_name}\" }}\n"
        );
        fs::write(patch_crate_dir.join("Cargo.toml"), patch_toml)
            .map_err(|e| format!("write __carnage_patch Cargo.toml: {e}"))?;
        fs::write(
            patch_src_dir.join("lib.rs"),
            format!("pub use {}::{sym_name};\n", cinfo.lib_name),
        )
        .map_err(|e| format!("write __carnage_patch lib.rs: {e}"))?;

        // Ensure `__carnage_patch` is listed in shadow workspace members with `opt-level = 0`.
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
        let run_patch_build = |use_cranelift: bool| {
            let mut cmd = Command::new("cargo");
            if self.cranelift_backend == CraneliftBackend::NightlyToolchain {
                cmd.arg("+nightly");
            }
            cmd.args(["build", "-p", "__carnage_patch"]);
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
                use_cranelift && self.cranelift_backend != CraneliftBackend::None,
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
            cmd.current_dir(&shadow_root)
                .output()
                .map_err(|e| format!("build __carnage_patch: {e}"))
        };

        let mut out = run_patch_build(self.cranelift_backend != CraneliftBackend::None)?;
        if !out.status.success() && self.cranelift_backend != CraneliftBackend::None {
            // Fall back cleanly to default LLVM codegen on the same toolchain if Cranelift rejects the crate.
            out = run_patch_build(false)?;
        }
        if !out.status.success() {
            return Err(format!(
                "__carnage_patch build failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }

        let ext = if cfg!(target_os = "macos") { "dylib" } else { "so" };
        let built_path = shadow_root
            .join("target")
            .join("debug")
            .join(format!("lib__carnage_patch.{ext}"));
        let unique_path = shadow_root
            .join("target")
            .join("debug")
            .join(format!("lib__carnage_patch_{seq}.{ext}"));
        fs::copy(&built_path, &unique_path)
            .map_err(|e| format!("copy patch dylib: {e}"))?;

        let cpath = CString::new(unique_path.to_string_lossy().as_bytes())
            .map_err(|e| format!("patch dylib cstr: {e}"))?;
        let handle = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            return Err("dlopen __carnage_patch failed".into());
        }
        self.patch_handles.push(handle);

        let csym = CString::new(sym_name.as_str()).map_err(|e| format!("csym: {e}"))?;
        let sym = unsafe { libc::dlsym(handle, csym.as_ptr()) };
        if sym.is_null() {
            return Err(format!("missing symbol {sym_name} in __carnage_patch"));
        }
        let getter: extern "C" fn() -> usize = unsafe { std::mem::transmute(sym) };
        Ok(getter())
    }

    /// Atomically patch a function slot in-place with a Cranelift native function pointer.
    pub fn patch(&self, qual_fn_name: &str, ptr: usize) -> Result<(), String> {
        let code = unsafe { (self.patch_slot)(qual_fn_name.as_ptr(), qual_fn_name.len(), ptr) };
        if code == 0 {
            Ok(())
        } else {
            Err(format!("unknown patch slot: {qual_fn_name}"))
        }
    }

    /// Execute a single real Rust test function in-process inside the warm runner.
    /// Returns `Ok(true)` on pass, `Ok(false)` on test failure/panic, `Err` if unknown.
    pub fn run_test(&self, qualified_test_name: &str) -> Result<bool, String> {
        let code = unsafe {
            (self.run_test)(qualified_test_name.as_ptr(), qualified_test_name.len())
        };
        match code {
            0 => Ok(true),
            1 => Ok(false),
            _ => Err(format!("unknown test in hot runner: {qualified_test_name}")),
        }
    }
}

fn scalar_type_name(ty: &Type) -> Option<&'static str> {
    if let Type::Path(tp) = ty {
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

/// Extract `(param_names, param_types, ret_type)` for any concrete scalar function
/// supported by `cranelift_cache.rs` (`i64`, `i32`, `u64`, `bool`).
fn scalar_fn_sig(item_fn: &ItemFn) -> Option<(Vec<String>, Vec<&'static str>, &'static str)> {
    let ret_ty = match &item_fn.sig.output {
        ReturnType::Type(_, ty) => scalar_type_name(ty)?,
        ReturnType::Default => return None,
    };
    let mut names = Vec::new();
    let mut types = Vec::new();
    for input in &item_fn.sig.inputs {
        match input {
            FnArg::Typed(pat_ty) => {
                let ty_name = scalar_type_name(&pat_ty.ty)?;
                if let Pat::Ident(pi) = pat_ty.pat.as_ref() {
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
/// top-level function (e.g. `&str`, `Result`, structs) so `HotRunner` can hot-patch it via
/// Path B (real `rustc` / `rustc_codegen_cranelift` dylib) using native Rust `fn(...) -> ...` ABI.
fn arbitrary_fn_sig(item_fn: &ItemFn) -> Option<(Vec<String>, Vec<String>, String)> {
    let ret_ty = match &item_fn.sig.output {
        ReturnType::Type(_, ty) => ty.to_token_stream().to_string(),
        ReturnType::Default => "()".to_string(),
    };
    let mut names = Vec::new();
    let mut types = Vec::new();
    for input in &item_fn.sig.inputs {
        match input {
            FnArg::Typed(pat_ty) => {
                if let Pat::Ident(pi) = pat_ty.pat.as_ref() {
                    names.push(pi.ident.to_string());
                    types.push(pat_ty.ty.to_token_stream().to_string());
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some((names, types, ret_ty))
}

fn transform_crate_lib(
    crate_name: &str,
    lib_name: &str,
    source: &str,
    patch_arms: &mut Vec<String>,
    test_arms: &mut Vec<String>,
    patchable_fns: &mut BTreeSet<String>,
    registered_tests: &mut BTreeSet<String>,
) -> Result<String, String> {
    let file = syn::parse_file(source).map_err(|e| format!("parse {crate_name}: {e}"))?;
    let mut out = String::new();

    for attr in &file.attrs {
        // Strip `#![forbid(unsafe_code)]` / `#![deny(unsafe_code)]` in the shadow AST ONLY
        // (never the real crate) so injected atomic trampoline `transmute`s compile.
        let attr_str = attr.to_token_stream().to_string();
        if attr_str.contains("unsafe_code")
            && (attr_str.contains("forbid") || attr_str.contains("deny"))
        {
            continue;
        }
        out.push_str(&attr_str);
        out.push('\n');
    }

    let mut test_mod_idx = 0usize;

    for item in &file.items {
        match item {
            Item::Fn(item_fn)
                if item_fn.sig.unsafety.is_none()
                    && item_fn.sig.abi.is_none()
                    && check_fn_isolation_eligibility(item_fn).is_ok() =>
            {
                let fn_slot_spec = if let Some((params, param_types, ret_ty)) = scalar_fn_sig(item_fn) {
                    Some((
                        params,
                        param_types.into_iter().map(str::to_string).collect::<Vec<_>>(),
                        ret_ty.to_string(),
                        "extern \"C\" fn",
                    ))
                } else if let Some((params, param_types, ret_ty)) = arbitrary_fn_sig(item_fn) {
                    Some((params, param_types, ret_ty, "fn"))
                } else {
                    None
                };
                if let Some((params, param_types, ret_ty, fn_abi)) = fn_slot_spec {
                    let fn_name = item_fn.sig.ident.to_string();
                    let slot_ident = format!("CARNAGE_SLOT_{}__{}", lib_name, fn_name);
                    let qual_key = format!("{crate_name}::{fn_name}");
                    patchable_fns.insert(qual_key.clone());

                    let arg_types = param_types.join(", ");
                    let arg_names = params.join(", ");

                    out.push_str(&format!(
                        "#[allow(non_upper_case_globals)]\npub static {slot_ident}: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);\n"
                    ));
                    let has_inline_attr = item_fn.attrs.iter().any(|a| a.path().is_ident("inline"));
                    if !has_inline_attr {
                        out.push_str("#[inline(never)]\n");
                    }
                    for attr in &item_fn.attrs {
                        out.push_str(&attr.to_token_stream().to_string());
                        out.push('\n');
                    }
                    let vis_str = item_fn.vis.to_token_stream().to_string();
                    let sig_str = item_fn.sig.to_token_stream().to_string();
                    let body_stmts: String = item_fn
                        .block
                        .stmts
                        .iter()
                        .map(|s| s.to_token_stream().to_string())
                        .collect::<Vec<_>>()
                        .join("\n");

                    out.push_str(&format!(
                        "{vis_str} {sig_str} {{\n    let __carnage_p = {slot_ident}.load(std::sync::atomic::Ordering::Relaxed);\n    if __carnage_p != 0 {{\n        let __carnage_f: {fn_abi}({arg_types}) -> {ret_ty} = unsafe {{ std::mem::transmute(__carnage_p) }};\n        return __carnage_f({arg_names});\n    }}\n    {body_stmts}\n}}\n"
                    ));

                    patch_arms.push(format!(
                        "        \"{qual_key}\" => {{ {lib_name}::{slot_ident}.store(fn_ptr, Ordering::Release); 0 }}"
                    ));
                    continue;
                }
                out.push_str(&item.to_token_stream().to_string());
                out.push('\n');
            }
            Item::Mod(item_mod) if is_cfg_test_mod(item_mod) => {
                // Expose each #[cfg(test)] mod as a uniquely named pub mod __carnage_tests_<idx>
                let mod_name = item_mod.ident.to_string();
                let carnage_mod = format!("__carnage_tests_{test_mod_idx}");
                test_mod_idx += 1;
                if let Some((_, sub_items)) = &item_mod.content {
                    out.push_str(&format!("pub mod {carnage_mod} {{\n"));
                    for sub in sub_items {
                        if let Item::Fn(tf) = sub
                            && is_hot_runnable_test_fn(tf)
                        {
                            let tname = tf.sig.ident.to_string();
                            let qual_test = format!("{crate_name}::{mod_name}::{tname}");
                            registered_tests.insert(qual_test.clone());
                            test_arms.push(format!(
                                "            \"{qual_test}\" => {{ {lib_name}::{carnage_mod}::{tname}(); }}"
                            ));
                            let sig_str = tf.sig.to_token_stream().to_string();
                            let blk_str = tf.block.to_token_stream().to_string();
                            out.push_str(&format!("    pub {sig_str} {blk_str}\n"));
                            continue;
                        }
                        out.push_str("    ");
                        out.push_str(&sub.to_token_stream().to_string());
                        out.push('\n');
                    }
                    out.push_str("}\n");
                }
            }
            other => {
                out.push_str(&other.to_token_stream().to_string());
                out.push('\n');
            }
        }
    }

    Ok(out)
}

/// Only plain synchronous unit-returning `#[test]` functions without `#[should_panic]`,
/// `#[ignore]`, `#[cfg]`, or custom test attributes may run inside `HotRunner`; all others
/// must delegate to `libtest` (`cargo test`) so Rust test semantics stay exact.
fn is_hot_runnable_test_fn(tf: &ItemFn) -> bool {
    let has_plain_test = tf.attrs.iter().any(|a| a.path().is_ident("test"));
    if !has_plain_test {
        return false;
    }
    let has_unsupported_attr = tf.attrs.iter().any(|a| {
        let Some(id) = a.path().get_ident() else {
            return true;
        };
        !matches!(
            id.to_string().as_str(),
            "test" | "allow" | "warn" | "deny" | "forbid" | "expect" | "doc"
        )
    });
    if has_unsupported_attr {
        return false;
    }
    matches!(tf.sig.output, ReturnType::Default)
        && tf.sig.asyncness.is_none()
        && tf.sig.unsafety.is_none()
        && tf.sig.constness.is_none()
        && tf.sig.abi.is_none()
        && tf.sig.inputs.is_empty()
        && tf.sig.generics.params.is_empty()
}

fn is_cfg_test_mod(item_mod: &syn::ItemMod) -> bool {
    item_mod.attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && matches!(&a.meta, syn::Meta::List(list) if list.tokens.to_string().trim() == "test")
    })
}

pub fn find_item_fn_in_file(path: &Path, target_fn_name: &str) -> Result<ItemFn, String> {
    let src = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let file = syn::parse_file(&src).map_err(|e| format!("parse {}: {e}", path.display()))?;
    let bare = target_fn_name.rsplit("::").next().unwrap_or(target_fn_name);
    for item in file.items {
        if let Item::Fn(f) = item
            && f.sig.ident == bare {
                return Ok(f);
            }
    }
    Err(format!("fn {target_fn_name} not found in {}", path.display()))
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
mod tests {
    use super::*;

    #[test]
    fn sanitize_member_manifest_strips_non_lib_targets() {
        let raw = r#"[package]
name = "exec"
version = "0.1.0"
edition = "2021"

[[example]]
name = "digests"
path = "examples/digests.rs"

[[bench]]
name = "perf"

[[bin]]
name = "exec-cli"

[[test]]
name = "integration"

[dependencies]
label = { path = "../label" }
"#;
        let out = sanitize_member_manifest(raw);
        assert!(out.contains("autobins = false"));
        assert!(out.contains("autoexamples = false"));
        assert!(out.contains("autotests = false"));
        assert!(out.contains("autobenches = false"));
        assert!(!out.contains("[[example]]"));
        assert!(!out.contains("digests"));
        assert!(!out.contains("[[bench]]"));
        assert!(!out.contains("[[bin]]"));
        assert!(!out.contains("[[test]]"));
        assert!(out.contains("[dependencies]"));
        assert!(out.contains("label = { path = \"../label\" }"));
    }

    #[test]
    fn sanitize_member_manifest_strips_root_workspace_and_default_run() {
        let raw = r#"[workspace]
members = [".", "fast-jpeg"]
resolver = "2"

[package]
name = "spacetime"
version = "0.1.0"
edition = "2021"
default-run = "spacetime"

[dependencies]
serde = "1"

[profile.release]
debug = "line-tables-only"

[patch.crates-io]
block = { path = "third_party/block" }
"#;
        let out = sanitize_member_manifest(raw);
        assert!(out.contains("autobins = false"));
        assert!(!out.contains("[workspace]"));
        assert!(!out.contains("default-run"));
        assert!(!out.contains("[profile.release]"));
        assert!(!out.contains("[patch.crates-io]"));
        assert!(out.contains("serde = \"1\""));
    }

    #[test]
    fn copy_src_assets_preserves_nested_json_files() {
        let base = std::env::temp_dir().join(format!("carnage_assets_{}", std::process::id()));
        let src = base.join("src");
        let dst = base.join("dst");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("flags.json"), "{}").unwrap();
        fs::write(src.join("nested/data.txt"), "hello").unwrap();
        fs::write(src.join("lib.rs"), "pub fn f() {}").unwrap();

        copy_src_assets(&src, &dst);

        assert!(dst.join("flags.json").exists());
        assert!(dst.join("nested/data.txt").exists());
        assert!(!dst.join("lib.rs").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn transform_instruments_u64_i32_bool_and_preserves_pub_vis() {
        let src = "pub fn is_valid(x: u64, y: i32) -> bool { x > 0 && y >= 0 }\n";
        let mut patch_arms = Vec::new();
        let mut test_arms = Vec::new();
        let mut patchable = BTreeSet::new();
        let mut tests = BTreeSet::new();
        let out = transform_crate_lib(
            "demo",
            "demo",
            src,
            &mut patch_arms,
            &mut test_arms,
            &mut patchable,
            &mut tests,
        )
        .unwrap();
        assert!(patchable.contains("demo::is_valid"));
        assert!(out.contains("pub fn is_valid"));
        assert!(out.contains("extern \"C\" fn(u64, i32) -> bool"));
        assert!(out.contains("Ordering::Relaxed"));
        assert!(patch_arms[0].contains("Ordering::Release"));
    }

    #[test]
    fn transform_preserves_cfg_test_struct_fields_for_workspace_wrapper() {
        let src = r#"
pub struct Waits {
    #[cfg(test)]
    pub lane_locks: usize,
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
mod tests {
    use super::*;
    #[test]
    fn reads_cfg_test_field() {
        let w = Waits { lane_locks: 1 };
        assert_eq!(w.lane_locks, 1);
    }
}
"#;
        let mut patch_arms = Vec::new();
        let mut test_arms = Vec::new();
        let mut patchable = BTreeSet::new();
        let mut tests = BTreeSet::new();
        let out = transform_crate_lib(
            "engine",
            "engine",
            src,
            &mut patch_arms,
            &mut test_arms,
            &mut patchable,
            &mut tests,
        )
        .unwrap();
        assert!(out.contains("lane_locks"));
        assert!(tests.contains("engine::tests::reads_cfg_test_field"));
    }

    #[test]
    fn symlink_root_assets_links_third_party_and_skips_excluded() {
        let base = std::env::temp_dir().join(format!(
            "carnage_symlink_assets_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let shadow = base.join("shadow");
        fs::create_dir_all(ws.join("third_party/builtins_bzl")).unwrap();
        fs::write(ws.join("third_party/builtins_bzl/a.bzl"), "# bzl").unwrap();
        for excluded in ["target", ".git", ".carnage", "local"] {
            fs::create_dir_all(ws.join(excluded)).unwrap();
        }
        fs::create_dir_all(ws.join("crates")).unwrap();
        fs::write(ws.join("Cargo.toml"), "[workspace]\n").unwrap();
        fs::write(ws.join("Cargo.lock"), "").unwrap();

        fs::create_dir_all(shadow.join("crates")).unwrap();
        fs::write(shadow.join("Cargo.toml"), "[workspace]\n").unwrap();

        symlink_root_assets(&ws, &shadow);

        assert!(shadow.join("third_party/builtins_bzl/a.bzl").exists());
        assert!(!shadow.join("target").exists());
        assert!(!shadow.join(".git").exists());
        assert!(!shadow.join(".carnage").exists());
        assert!(!shadow.join("local").exists());
        assert!(!shadow.join("Cargo.lock").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn sanitize_member_manifest_merges_non_cyclic_dev_deps_and_skips_cycles() {
        let raw = r#"[package]
name = "analysis"
version = "0.1.0"

[dependencies]
label = { path = "../label" }

[dev-dependencies]
modules = { path = "../modules" }
label = { path = "../label" }
cyclic_parent = { path = "../cyclic_parent" }
"#;
        let mut cyclic = BTreeSet::new();
        cyclic.insert("analysis".to_string());
        cyclic.insert("cyclic_parent".to_string());

        let out = sanitize_member_manifest_with_dev_deps(raw, &cyclic);
        assert!(out.contains("modules = { path = \"../modules\" }"));
        assert!(!out.contains("[dev-dependencies]"));
        assert!(!out.contains("cyclic_parent"));
        // `label` must not be duplicated
        assert_eq!(out.matches("label =").count(), 1);
    }

    #[test]
    fn transform_instruments_str_and_result_with_native_rust_fn_abi() {
        let src = "pub fn check_target_name(name: &str) -> Result<(), String> { if name.is_empty() { Err(\"empty\".into()) } else { Ok(()) } }\n";
        let mut patch_arms = Vec::new();
        let mut test_arms = Vec::new();
        let mut patchable = BTreeSet::new();
        let mut tests = BTreeSet::new();
        let out = transform_crate_lib(
            "label",
            "label",
            src,
            &mut patch_arms,
            &mut test_arms,
            &mut patchable,
            &mut tests,
        )
        .unwrap();
        assert!(patchable.contains("label::check_target_name"));
        assert!(out.contains("#[inline(never)]"));
        assert!(out.contains("CARNAGE_SLOT_label__check_target_name"));
        assert!(out.contains("let __carnage_f: fn(& str) -> Result < () , String >"));
        assert!(out.contains("Ordering::Relaxed"));
    }

    #[test]
    fn transform_does_not_duplicate_inline_never() {
        let src = "#[inline(never)]\npub fn keep_once(x: i64) -> i64 { x + 1 }\n";
        let mut patch_arms = Vec::new();
        let mut test_arms = Vec::new();
        let mut patchable = BTreeSet::new();
        let mut tests = BTreeSet::new();
        let out = transform_crate_lib(
            "demo",
            "demo",
            src,
            &mut patch_arms,
            &mut test_arms,
            &mut patchable,
            &mut tests,
        )
        .unwrap();
        assert_eq!(out.matches("inline").count(), 1);
    }

    #[test]
    fn transform_strips_forbid_unsafe_and_dedups_multiple_cfg_test_mods() {
        let src = r#"
#![forbid(unsafe_code)]
pub fn add(a: i64, b: i64) -> i64 { a + b }
#[cfg(test)]
mod tests_a {
    #[test]
    fn t1() {}
}
#[cfg(test)]
mod tests_b {
    #[test]
    fn t2() {}
}
"#;
        let mut patch_arms = Vec::new();
        let mut test_arms = Vec::new();
        let mut patchable = BTreeSet::new();
        let mut tests = BTreeSet::new();
        let out = transform_crate_lib(
            "label",
            "label",
            src,
            &mut patch_arms,
            &mut test_arms,
            &mut patchable,
            &mut tests,
        )
        .unwrap();
        assert!(!out.contains("forbid"));
        assert!(out.contains("pub mod __carnage_tests_0"));
        assert!(out.contains("pub mod __carnage_tests_1"));
        assert!(tests.contains("label::tests_a::t1"));
        assert!(tests.contains("label::tests_b::t2"));
    }

    #[test]
    fn resolve_patch_fn_path_supports_submodules_and_fails_closed_on_private() {
        let base = std::env::temp_dir().join(format!(
            "carnage_resolve_patch_path_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(
            base.join("ext.rs"),
            "pub fn parse_len(s: &str) -> usize { s.len() }\nfn hidden_ext() -> usize { 0 }\n",
        )
        .unwrap();

        let lib_src = r#"
fn root_fn(s: &str) -> usize { s.len() }
mod sub {
    pub fn public_sub(s: &str) -> usize { s.len() }
    pub(crate) fn crate_sub(s: &str) -> usize { s.len() }
    pub(super) fn super_sub(s: &str) -> usize { s.len() }
    fn private_sub(s: &str) -> usize { s.len() }
    pub mod nested {
        pub fn deep_pub(s: &str) -> usize { s.len() }
    }
    mod private_nested {
        pub fn unreachable(s: &str) -> usize { s.len() }
    }
}
mod ext;
"#;

        assert_eq!(
            resolve_patch_fn_path("demo", lib_src, &base, "demo::root_fn").unwrap(),
            "crate::root_fn"
        );
        assert_eq!(
            resolve_patch_fn_path("demo", lib_src, &base, "demo::sub::public_sub").unwrap(),
            "crate::sub::public_sub"
        );
        assert_eq!(
            resolve_patch_fn_path("demo", lib_src, &base, "demo::sub::crate_sub").unwrap(),
            "crate::sub::crate_sub"
        );
        assert_eq!(
            resolve_patch_fn_path("demo", lib_src, &base, "demo::sub::super_sub").unwrap(),
            "crate::sub::super_sub"
        );
        assert_eq!(
            resolve_patch_fn_path("demo", lib_src, &base, "demo::sub::nested::deep_pub").unwrap(),
            "crate::sub::nested::deep_pub"
        );
        assert_eq!(
            resolve_patch_fn_path("demo", lib_src, &base, "demo::ext::parse_len").unwrap(),
            "crate::ext::parse_len"
        );

        // Private submodule fns, private intermediate mods, and wrong-crate paths must fail closed.
        assert!(resolve_patch_fn_path("demo", lib_src, &base, "demo::sub::private_sub").is_err());
        assert!(
            resolve_patch_fn_path("demo", lib_src, &base, "demo::sub::private_nested::unreachable")
                .is_err()
        );
        assert!(resolve_patch_fn_path("demo", lib_src, &base, "demo::ext::hidden_ext").is_err());
        assert!(resolve_patch_fn_path("demo", lib_src, &base, "other::root_fn").is_err());
        assert!(resolve_patch_fn_path("demo", lib_src, &base, "demo::missing").is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn compile_rustc_patch_compiles_str_fn_and_submodule_fn_into_callable_pointers() {
        let base = std::env::temp_dir().join(format!(
            "carnage_rustc_patch_e2e_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let crate_src = base.join("crates/patch_demo/src");
        fs::create_dir_all(&crate_src).unwrap();

        fs::write(
            base.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/patch_demo\"]\n",
        )
        .unwrap();
        fs::write(
            base.join("crates/patch_demo/Cargo.toml"),
            "[package]\nname = \"patch_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let initial_lib = r#"
pub fn count_chars(s: &str) -> usize {
    s.len()
}

pub mod sub {
    pub fn trimmed_len(s: &str) -> usize {
        s.trim().len()
    }
    #[allow(dead_code)]
    fn private_helper(s: &str) -> usize {
        s.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_count() {
        assert_eq!(count_chars("hello"), 5);
    }
}
"#;
        fs::write(crate_src.join("lib.rs"), initial_lib).unwrap();

        let state = WorkspaceState::discover(&base).unwrap();
        let mut hr = HotRunner::build_and_load(&state).unwrap();
        assert!(hr.patchable_fns.contains("patch_demo::count_chars"));
        assert!(hr.run_test("patch_demo::tests::check_count").unwrap());

        // Verify shadow workspace Cargo.toml applies `-O1` harness + `-O2` deps profile split.
        let shadow_toml_path = crate::workspace::ensure_cache_dir(&state.root)
            .unwrap()
            .join("hot_runner")
            .join("Cargo.toml");
        let shadow_toml = fs::read_to_string(&shadow_toml_path).unwrap();
        assert!(shadow_toml.contains("[profile.dev]\nopt-level = 1"));
        assert!(shadow_toml.contains("[profile.dev.package.\"*\"]\nopt-level = 2"));
        assert!(!shadow_toml.contains("__brs_"));

        // Edit root `&str -> usize` body and hot-patch via `compile_rustc_patch`.
        let edited_lib = initial_lib.replace("s.len()", "s.len() + 10");
        fs::write(crate_src.join("lib.rs"), edited_lib).unwrap();

        let ptr = hr
            .compile_rustc_patch(&state, "patch_demo", "patch_demo::count_chars")
            .unwrap();
        assert_ne!(ptr, 0);
        let shadow_toml_after_patch = fs::read_to_string(&shadow_toml_path).unwrap();
        assert!(
            shadow_toml_after_patch
                .contains("[profile.dev.package.__carnage_patch]\nopt-level = 0")
        );
        let patched_fn: fn(&str) -> usize = unsafe { std::mem::transmute(ptr) };
        assert_eq!(patched_fn("hello"), 15);

        // Patching the live slot makes the warm test observe the new implementation immediately.
        hr.patch("patch_demo::count_chars", ptr).unwrap();
        assert!(!hr.run_test("patch_demo::tests::check_count").unwrap());

        // Also verify concrete function inside a submodule compiles and returns a callable pointer.
        let sub_ptr = hr
            .compile_rustc_patch(&state, "patch_demo", "patch_demo::sub::trimmed_len")
            .unwrap();
        assert_ne!(sub_ptr, 0);
        let sub_fn: fn(&str) -> usize = unsafe { std::mem::transmute(sub_ptr) };
        assert_eq!(sub_fn("  hi  "), 2);

        // Private submodule function must fail closed cleanly.
        assert!(
            hr.compile_rustc_patch(&state, "patch_demo", "patch_demo::sub::private_helper")
                .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn hot_runner_rustflags_disables_bitcode_on_dev_builds() {
        assert_eq!(hot_runner_rustflags(false), "-C embed-bitcode=no");
        assert_eq!(
            hot_runner_rustflags(true),
            "-Z codegen-backend=cranelift -C embed-bitcode=no"
        );
    }

    #[test]
    fn transform_rejects_result_should_panic_ignore_async_and_unsafe_tests() {
        let src = r#"
pub fn f() -> u64 { 1 }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_ok() {
        assert_eq!(f(), 1);
    }

    #[test]
    fn returns_result() -> Result<(), &'static str> {
        if f() == 1 { Ok(()) } else { Err("wrong") }
    }

    #[test]
    #[should_panic]
    fn expects_panic() {
        panic!("boom");
    }

    #[test]
    #[ignore]
    fn ignored_test() {
        assert_eq!(f(), 1);
    }

    #[test]
    async fn async_test() {
        assert_eq!(f(), 1);
    }

    #[test]
    unsafe fn unsafe_test() {
        assert_eq!(f(), 1);
    }
}
"#;
        let mut patch_arms = Vec::new();
        let mut test_arms = Vec::new();
        let mut patchable = BTreeSet::new();
        let mut tests = BTreeSet::new();
        let _out = transform_crate_lib(
            "demo",
            "demo",
            src,
            &mut patch_arms,
            &mut test_arms,
            &mut patchable,
            &mut tests,
        )
        .unwrap();
        assert_eq!(
            tests,
            BTreeSet::from(["demo::tests::plain_ok".to_string()]),
            "only plain synchronous unit-returning #[test] fns may register in HotRunner: {tests:?}"
        );
        assert_eq!(test_arms.len(), 1);
    }

    #[test]
    fn build_shadow_rustflags_preserves_user_flags_and_fails_closed_on_conflicts() {
        assert_eq!(
            build_shadow_rustflags(false, None, None).unwrap(),
            ShadowRustflags::Rustflags("-C embed-bitcode=no".into())
        );
        assert_eq!(
            build_shadow_rustflags(false, Some("--cfg audit"), None).unwrap(),
            ShadowRustflags::Rustflags("--cfg audit -C embed-bitcode=no".into())
        );
        assert_eq!(
            build_shadow_rustflags(true, Some("--cfg audit"), None).unwrap(),
            ShadowRustflags::Rustflags(
                "--cfg audit -Z codegen-backend=cranelift -C embed-bitcode=no".into()
            )
        );
        assert_eq!(
            build_shadow_rustflags(false, Some("--ignored"), Some("--cfg\x1faudit")).unwrap(),
            ShadowRustflags::EncodedRustflags("--cfg\x1faudit\x1f-C\x1fembed-bitcode=no".into())
        );
        assert!(
            build_shadow_rustflags(false, None, Some("--cfg\x1faudit\x1f-Cembed-bitcode=yes"))
                .is_err()
        );
        assert!(
            build_shadow_rustflags(false, None, Some("-Z\x1fcodegen-backend=llvm")).is_err()
        );
        assert!(build_shadow_rustflags(false, Some("-C lto=fat"), None).is_err());
    }

    #[test]
    fn cargo_config_rustflags_fails_closed_for_shadow_builds() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_cfg_rustflags_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join(".cargo")).unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"cfg_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn f() -> u64 { 1 }\n").unwrap();

        // 1. `[build] rustflags` in `.cargo/config.toml` must fail closed.
        let cfg_path = ws.join(".cargo/config.toml");
        fs::write(&cfg_path, "[build]\nrustflags = [\"--cfg\", \"audit\"]\n").unwrap();
        assert_eq!(
            find_cargo_config_rustflags(&ws).as_deref(),
            Some(fs::canonicalize(&cfg_path).unwrap().as_path())
        );
        let state = WorkspaceState::discover(&ws).unwrap();
        let err = HotRunner::build_and_load(&state)
            .err()
            .expect("HotRunner must fail closed when .cargo/config.toml sets [build] rustflags");
        assert!(
            err.contains("cargo config rustflags"),
            "unexpected error: {err}"
        );

        // 2. `[target.*] rustflags` in ancestor `.cargo/config` must also fail closed.
        fs::remove_file(&cfg_path).unwrap();
        let legacy_cfg = ws.join(".cargo/config");
        fs::write(
            &legacy_cfg,
            "[target.'cfg(all())']\nrustflags = [\"--cfg\", \"audit\"]\n",
        )
        .unwrap();
        assert!(find_cargo_config_rustflags(&ws.join("src")).is_some());
        assert!(ensure_no_cargo_config_rustflags(&ws).is_err());

        // 3. Quoted TOML keys (`"rustflags"`, `'rustflags'`, `["build"]`, dotted & inline tables)
        // must also fail closed.
        for cfg_src in [
            "[build]\n\"rustflags\" = [\"--cfg\", \"audit\"]\n",
            "[\"build\"]\n'rustflags' = [\"--cfg\", \"audit\"]\n",
            "[target.'cfg(target_os = \"macos\")']\n\"rustflags\" = [\"--cfg\", \"audit\"]\n",
            "target.'cfg(target_os = \"macos\")'.\"rustflags\" = [\"--cfg\", \"audit\"]\n",
            "build = { \"rustflags\" = [\"--cfg\", \"audit\"] }\n",
        ] {
            fs::write(&legacy_cfg, cfg_src).unwrap();
            assert!(
                find_cargo_config_rustflags(&ws).is_some(),
                "quoted TOML rustflags must be detected: {cfg_src}"
            );
            assert!(ensure_no_cargo_config_rustflags(&ws).is_err());
        }

        // 4. Config without rustflags (e.g., jobs / linker only) must NOT trip.
        fs::write(&legacy_cfg, "[build]\njobs = 4\n# rustflags = [\"--cfg\"]\n").unwrap();
        assert!(find_cargo_config_rustflags(&ws).is_none());

        let _ = fs::remove_dir_all(&ws);
    }
}
