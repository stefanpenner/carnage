use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use quote::ToTokens;
use syn::{FnArg, ItemFn, Pat, ReturnType, Type};

use crate::workspace::{CapturedRustc, WorkspaceState};

pub(super) fn scalar_type_name(ty: &Type) -> Option<&'static str> {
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

pub(super) fn fn_has_cfg_or_generics(item_fn: &ItemFn) -> bool {
    !item_fn.sig.generics.params.is_empty()
        || item_fn.sig.generics.where_clause.is_some()
        || item_fn
            .attrs
            .iter()
            .any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
}

/// Extract `(param_names, param_types, ret_type)` for any concrete scalar function
/// supported by `cranelift_cache.rs` (`i64`, `i32`, `u64`, `bool`).
pub(super) fn scalar_fn_sig(item_fn: &ItemFn) -> Option<(Vec<String>, Vec<&'static str>, &'static str)> {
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
pub(super) fn arbitrary_fn_sig(item_fn: &ItemFn) -> Option<(Vec<String>, Vec<String>, String)> {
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


pub(super) fn topo_order_crates(state: &WorkspaceState) -> Vec<String> {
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

pub(super) fn load_and_parse_crate_files(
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

pub(super) fn load_shadow_captures(capture_dir: &Path) -> BTreeMap<String, CapturedRustc> {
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

pub(super) fn compile_direct_rustc_patch(
    cap: &CapturedRustc,
    patch_inc_root: &Path,
    crate_name: &str,
    out_dylib: &Path,
) -> Result<(), String> {
    let inc_dir = patch_inc_root.join(crate_name);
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

pub(super) fn write_if_changed(dst: &Path, contents: &str) -> Result<(), String> {
    if fs::read_to_string(dst).ok().as_deref() == Some(contents) {
        return Ok(());
    }
    fs::write(dst, contents).map_err(|e| format!("write {}: {e}", dst.display()))
}

pub(super) fn write_shadow_rs_file(
    rs: &Path,
    src_dir: &Path,
    dst_lib_dir: &Path,
    override_contents: Option<&str>,
) -> Result<(), String> {
    let canon_src_dir = fs::canonicalize(src_dir).unwrap_or_else(|_| src_dir.to_path_buf());
    let canon_rs = fs::canonicalize(rs).unwrap_or_else(|_| rs.to_path_buf());
    let rel = rs
        .strip_prefix(src_dir)
        .or_else(|_| canon_rs.strip_prefix(&canon_src_dir))
        .map_err(|_| {
            format!(
                "source file {} escapes crate source root {}; failing closed",
                rs.display(),
                src_dir.display()
            )
        })?;
    let dst_file = dst_lib_dir.join(rel);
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

