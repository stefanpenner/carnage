//! Source-role and test-listing scanners for the `CGR1` archive producer.
//!
//! Scans `.rs` files for `include*!`, `CARGO_BIN_EXE_*` / `current_exe`, and `#[path = ...]`
//! (including `#[cfg_attr(..., path = ...)]` and `r#path`) so remapped files or included assets
//! never cause false skips, and queries libtest `--list` with custom-harness detection.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

pub(crate) fn manifest_declares_custom_harness(manifest_dir: &Path, target_name: &str) -> bool {
    let Ok(raw) = fs::read_to_string(manifest_dir.join("Cargo.toml")) else {
        return false;
    };
    let mut in_matching_section = false;
    let mut section_has_harness_false = false;
    let mut section_name: Option<String> = None;
    let flush = |in_sec: bool, hfalse: bool, name: &Option<String>| -> bool {
        if !in_sec || !hfalse {
            return false;
        }
        name.as_deref().is_none_or(|n| n == target_name)
    };
    for raw_line in raw.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if flush(in_matching_section, section_has_harness_false, &section_name) {
                return true;
            }
            in_matching_section = line == "[[test]]" || line == "[lib]" || line == "[[bin]]";
            section_has_harness_false = false;
            section_name = None;
            continue;
        }
        if !in_matching_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            if key == "name" {
                section_name = Some(val.to_string());
            } else if key == "harness" && val == "false" {
                section_has_harness_false = true;
            }
        }
    }
    flush(in_matching_section, section_has_harness_false, &section_name)
}

fn parse_libtest_summary_footer(line: &str) -> Option<usize> {
    let (left, right) = line.split_once(',')?;
    let tests: usize = left
        .trim()
        .strip_suffix(" tests")
        .or_else(|| left.trim().strip_suffix(" test"))?
        .parse()
        .ok()?;
    let benches: usize = right
        .trim()
        .strip_suffix(" benchmarks")
        .or_else(|| right.trim().strip_suffix(" benchmark"))?
        .parse()
        .ok()?;
    Some(tests + benches)
}

pub(crate) fn parse_list_terse(
    exe: &Path,
    manifest_dir: &Path,
    target_name: &str,
) -> Result<Vec<String>, String> {
    if manifest_declares_custom_harness(manifest_dir, target_name) {
        return Err(format!("target `{target_name}` declares harness = false"));
    }
    let out = Command::new(exe)
        .arg("--list")
        .current_dir(manifest_dir)
        .output()
        .map_err(|e| format!("spawn {} --list: {e}", exe.display()))?;
    if !out.status.success() {
        return Err(format!("{} --list exited {:?}", exe.display(), out.status.code()));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut footer_total: Option<usize> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(name) = trimmed
            .strip_suffix(": test")
            .or_else(|| trimmed.strip_suffix(": benchmark"))
        {
            names.insert(name.to_string());
        } else if let Some(total) = parse_libtest_summary_footer(trimmed) {
            footer_total = Some(total);
        }
    }
    // Fail closed if `--list` did not print libtest's `<N> test(s), <M> benchmark(s)` footer
    // (catches `harness = false` binaries exiting 0 with empty or custom stdout!).
    match footer_total {
        Some(total) if total == names.len() => Ok(names.into_iter().collect()),
        _ => Err(format!("{} --list missing valid libtest summary footer", exe.display())),
    }
}

pub(crate) fn normalize_rel(root: &Path, p: &Path) -> Option<String> {
    let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    canon
        .strip_prefix(root)
        .ok()
        .map(|r| r.to_string_lossy().replace('\\', "/"))
}

pub(crate) fn scan_file_for_data_includes_and_bins(
    root: &Path,
    rs_path: &Path,
    data_out: &mut BTreeSet<String>,
    bins_out: &mut BTreeSet<String>,
    unresolved_include: &mut bool,
    wildcard_bin_consumer: &mut bool,
) {
    let Ok(src) = fs::read_to_string(rs_path) else {
        return;
    };
    if !src.contains("include")
        && !src.contains("BIN_EXE")
        && !src.contains("CARGO_BIN")
        && !src.contains("env")
        && !src.contains("current_exe")
        && !src.contains("path")
    {
        return;
    }
    let Ok(ts) = src.parse::<proc_macro2::TokenStream>() else {
        *unresolved_include = true;
        *wildcard_bin_consumer = true;
        return;
    };
    let dir = rs_path.parent().unwrap_or(root);
    scan_stream_roles(
        root,
        dir,
        ts,
        data_out,
        bins_out,
        unresolved_include,
        wildcard_bin_consumer,
    );
}

fn extract_first_env_literal(stream: proc_macro2::TokenStream) -> Option<String> {
    let tts: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    let valid_shape = tts.len() == 1
        || (tts.len() == 3
            && matches!(&tts[1], proc_macro2::TokenTree::Punct(p) if p.as_char() == ',')
            && matches!(&tts[2], proc_macro2::TokenTree::Literal(_)));
    if !valid_shape {
        return None;
    }
    let proc_macro2::TokenTree::Literal(lit) = &tts[0] else {
        return None;
    };
    syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit.clone()).into())
        .ok()
        .map(|s| s.value())
}

fn scan_stream_roles(
    root: &Path,
    dir: &Path,
    stream: proc_macro2::TokenStream,
    data_out: &mut BTreeSet<String>,
    bins_out: &mut BTreeSet<String>,
    unresolved_include: &mut bool,
    wildcard_bin_consumer: &mut bool,
) {
    let tts: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    for (i, tt) in tts.iter().enumerate() {
        match tt {
            proc_macro2::TokenTree::Ident(id)
                if {
                    let s = id.to_string();
                    matches!(s.strip_prefix("r#").unwrap_or(&s), "include_str" | "include_bytes" | "include")
                } =>
            {
                let id_raw = id.to_string();
                let id_s = id_raw.strip_prefix("r#").unwrap_or(&id_raw);
                let is_macro_call = matches!(tts.get(i + 1), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '!');
                if is_macro_call && let Some(proc_macro2::TokenTree::Group(g)) = tts.get(i + 2) {
                    if let Ok(lit) = syn::parse2::<syn::LitStr>(g.stream()) {
                        if let Some(rel) = normalize_rel(root, &dir.join(lit.value())) {
                            data_out.insert(rel);
                        } else {
                            *unresolved_include = true;
                        }
                    } else {
                        *unresolved_include = true;
                    }
                } else if id_s != "include"
                    || matches!(tts.get(i.wrapping_sub(1)), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == ':')
                    || matches!(tts.get(i + 1), Some(proc_macro2::TokenTree::Ident(kw)) if kw == "as")
                {
                    // Aliased `use core::include_str as read_asset;` or `use std::{include as load};`: fail closed!
                    *unresolved_include = true;
                }
            }
            proc_macro2::TokenTree::Ident(id)
                if {
                    let s = id.to_string();
                    matches!(s.strip_prefix("r#").unwrap_or(&s), "env" | "option_env")
                }
                    && matches!(tts.get(i + 1), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '!')
                    && let Some(proc_macro2::TokenTree::Group(g)) = tts.get(i + 2) =>
            {
                if let Some(val) = extract_first_env_literal(g.stream()) {
                    if let Some(rest) = val.strip_prefix("CARGO_BIN_EXE_")
                        && !rest.is_empty()
                    {
                        bins_out.insert(rest.to_string());
                    }
                } else {
                    // Non-literal `env!(concat!("CARGO_BIN_", "EXE_app"))` or macro variable:
                    // fail closed by attaching this unit as a consumer of EVERY workspace binary.
                    *wildcard_bin_consumer = true;
                }
            }
            proc_macro2::TokenTree::Ident(id)
                if {
                    let s = id.to_string();
                    s.strip_prefix("r#").unwrap_or(&s) == "current_exe"
                } => {
                // Runtime sibling-binary discovery (`current_exe().parent().join("../app")`).
                *wildcard_bin_consumer = true;
            }
            proc_macro2::TokenTree::Literal(lit) => {
                if let Ok(s) = syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit.clone()).into()) {
                    let val = s.value();
                    if let Some(rest) = val.strip_prefix("CARGO_BIN_EXE_")
                        && !rest.is_empty()
                    {
                        bins_out.insert(rest.to_string());
                    } else if val.contains("BIN_EXE_") || val.contains("CARGO_BIN_") {
                        *wildcard_bin_consumer = true;
                    }
                }
            }
            proc_macro2::TokenTree::Punct(p) if p.as_char() == '#' => {
                let attr_group = match (tts.get(i + 1), tts.get(i + 2)) {
                    (Some(proc_macro2::TokenTree::Group(g)), _)
                        if g.delimiter() == proc_macro2::Delimiter::Bracket =>
                    {
                        Some(g.stream())
                    }
                    (
                        Some(proc_macro2::TokenTree::Punct(bang)),
                        Some(proc_macro2::TokenTree::Group(g)),
                    ) if bang.as_char() == '!'
                        && g.delimiter() == proc_macro2::Delimiter::Bracket =>
                    {
                        Some(g.stream())
                    }
                    _ => None,
                };
                if let Some(attr_ts) = attr_group {
                    scan_path_attr_stream(root, dir, attr_ts, data_out, unresolved_include);
                }
            }
            proc_macro2::TokenTree::Group(g) => {
                scan_stream_roles(
                    root,
                    dir,
                    g.stream(),
                    data_out,
                    bins_out,
                    unresolved_include,
                    wildcard_bin_consumer,
                );
            }
            _ => {}
        }
    }
}

/// Detects `#[path = ...]` (including inside `#[cfg_attr(..., path = ...)]` and `r#path`) so
/// remapped module files NEVER collide with filename-inferred module paths. Leaf `.rs` files
/// without out-of-line child `mod` declarations are marked `IncludedData`; dynamic, directory, or
/// parent-module `#[path = ...]` fail closed by marking the unit incomplete.
fn scan_path_attr_stream(
    root: &Path,
    dir: &Path,
    stream: proc_macro2::TokenStream,
    data_out: &mut BTreeSet<String>,
    unresolved_include: &mut bool,
) {
    let tts: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    let Some(proc_macro2::TokenTree::Ident(head)) = tts.first() else {
        return;
    };
    let head_s = head.to_string();
    let head_name = head_s.strip_prefix("r#").unwrap_or(&head_s);
    if head_name == "path"
        && matches!(tts.get(1), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '=')
    {
        let lit_opt = match tts.get(2) {
            Some(proc_macro2::TokenTree::Literal(lit)) if tts.len() == 3 => {
                syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit.clone()).into()).ok()
            }
            _ => None,
        };
        if let Some(lit) = lit_opt {
            let target = dir.join(lit.value());
            if target.is_file()
                && let Some(rel) = normalize_rel(root, &target)
                && !file_has_out_of_line_mod(&target)
            {
                data_out.insert(rel);
            } else {
                *unresolved_include = true;
            }
        } else {
            *unresolved_include = true;
        }
    } else if head_name == "cfg_attr"
        && let Some(proc_macro2::TokenTree::Group(g)) = tts.get(1)
        && g.delimiter() == proc_macro2::Delimiter::Parenthesis
    {
        // Split top-level comma-separated args; skip the cfg predicate (arg 0) and inspect every attr.
        let mut current: Vec<proc_macro2::TokenTree> = Vec::new();
        let mut arg_idx = 0usize;
        for tt in g.stream() {
            if matches!(&tt, proc_macro2::TokenTree::Punct(p) if p.as_char() == ',') {
                if arg_idx > 0 && !current.is_empty() {
                    scan_path_attr_stream(
                        root,
                        dir,
                        current.drain(..).collect(),
                        data_out,
                        unresolved_include,
                    );
                } else {
                    current.clear();
                }
                arg_idx += 1;
            } else {
                current.push(tt);
            }
        }
        if arg_idx > 0 && !current.is_empty() {
            scan_path_attr_stream(
                root,
                dir,
                current.into_iter().collect(),
                data_out,
                unresolved_include,
            );
        }
    }
}

fn file_has_out_of_line_mod(path: &Path) -> bool {
    let Ok(src) = fs::read_to_string(path) else {
        return true;
    };
    let Ok(file) = syn::parse_file(&src) else {
        return true;
    };
    fn walk_items(items: &[syn::Item]) -> bool {
        for item in items {
            if let syn::Item::Mod(m) = item {
                if m.content.is_none() {
                    return true;
                }
                if let Some((_, sub)) = &m.content
                    && walk_items(sub)
                {
                    return true;
                }
            }
        }
        false
    }
    walk_items(&file.items)
}
