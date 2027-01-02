mod strip;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use quote::ToTokens;
use syn::visit::Visit;
use syn::Item;

use crate::gate::{FileFingerprint, crate_interface_svh_hex, fingerprint_source};
pub use strip::{
    TurbineBodyStubSpec, analyze_turbine_body_stub, block_is_def_index_free,
    strip_concrete_bodies, strip_concrete_bodies_turbine,
};
use strip::{is_cfg_test_item, strip_concrete_bodies_with_mode};

/// Extracts a single string literal from a macro's token stream (e.g. `include_str!("../a")`).
fn parse_single_str_lit(tokens: proc_macro2::TokenStream) -> Option<String> {
    syn::parse2::<syn::LitStr>(tokens).ok().map(|s| s.value())
}

/// Extracts a leading parent-relative directory literal from `concat!("../dir/", ...)`.
fn parse_concat_parent_dir_prefix(tokens: proc_macro2::TokenStream) -> Option<String> {
    let mac = syn::parse2::<syn::Macro>(tokens).ok()?;
    if !mac.path.is_ident("concat") {
        return None;
    }
    let first_tt = mac.tokens.into_iter().next()?;
    let lit = syn::parse2::<syn::LitStr>(proc_macro2::TokenStream::from(first_tt)).ok()?;
    let val = lit.value();
    if !(val.starts_with("../") || val.starts_with("..\\")) {
        return None;
    }
    let split_pos = val.rfind(['/', '\\'])?;
    Some(val[..=split_pos].to_string())
}

fn token_stream_contains_parent_rel(stream: proc_macro2::TokenStream) -> bool {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Literal(lit) => {
                let s = lit.to_string();
                if s.contains("../") || s.contains("..\\") {
                    return true;
                }
            }
            proc_macro2::TokenTree::Group(g)
                if token_stream_contains_parent_rel(g.stream()) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn hash_one_dir_file(
    base: &Path,
    p: &Path,
    key_prefix: &str,
    asset_out: &mut Vec<(String, String)>,
) -> Result<(), String> {
    let rel = p
        .strip_prefix(base)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/");
    let bytes = fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?;
    asset_out.push((
        format!("{key_prefix}/{rel}"),
        blake3::hash(&bytes).to_hex().to_string(),
    ));
    Ok(())
}

fn hash_dir_assets_recursive(
    base: &Path,
    dir: &Path,
    key_prefix: &str,
    asset_out: &mut Vec<(String, String)>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read entry {}: {e}", dir.display()))?;
        let p = entry.path();
        if p.is_dir() {
            hash_dir_assets_recursive(base, &p, key_prefix, asset_out)?;
        } else {
            hash_one_dir_file(base, &p, key_prefix, asset_out)?;
        }
    }
    Ok(())
}

struct ExternalInputCollector<'a> {
    file_dir: &'a Path,
    rel_file: &'a str,
    asset_out: &'a mut Vec<(String, String)>,
    included_rs: &'a mut BTreeSet<PathBuf>,
    has_parent_ref: bool,
    err: Option<String>,
}

impl ExternalInputCollector<'_> {
    fn hash_external_file(&mut self, rel_target: &str, tag: &str) -> Option<PathBuf> {
        let target = self.file_dir.join(rel_target);
        match fs::read(&target) {
            Ok(bytes) => {
                self.asset_out.push((
                    format!("__{tag}:{}:{rel_target}", self.rel_file),
                    blake3::hash(&bytes).to_hex().to_string(),
                ));
                Some(fs::canonicalize(&target).unwrap_or(target))
            }
            Err(e) => {
                self.err = Some(format!(
                    "resolve {tag} {rel_target} from {}: {e}",
                    self.rel_file
                ));
                None
            }
        }
    }

    fn inspect_macro(&mut self, mac: &syn::Macro) {
        if self.err.is_some() {
            return;
        }
        let Some(ident) = mac.path.segments.last().map(|s| s.ident.to_string()) else {
            return;
        };
        match ident.as_str() {
            "env" | "option_env" => {
                let Some(key) = parse_single_str_lit(mac.tokens.clone()) else {
                    self.err = Some(format!("dynamic {ident}! in {}", self.rel_file));
                    return;
                };
                let val = std::env::var(&key).ok();
                let digest = match val {
                    Some(v) => format!("some:{}", blake3::hash(v.as_bytes()).to_hex()),
                    None => "none".to_string(),
                };
                self.asset_out.push((format!("__env:{key}"), digest));
            }
            "include" => {
                let Some(rel_target) = parse_single_str_lit(mac.tokens.clone()) else {
                    self.err = Some(format!("dynamic include! in {}", self.rel_file));
                    return;
                };
                if rel_target.contains("../") || rel_target.contains("..\\") {
                    self.has_parent_ref = true;
                }
                if let Some(canon) = self.hash_external_file(&rel_target, "include") {
                    self.included_rs.insert(canon);
                }
            }
            "include_str" | "include_bytes" => {
                if !token_stream_contains_parent_rel(mac.tokens.clone()) {
                    return;
                }
                self.has_parent_ref = true;
                if let Some(rel_target) = parse_single_str_lit(mac.tokens.clone()) {
                    self.hash_external_file(&rel_target, &ident);
                } else if let Some(dir_prefix) = parse_concat_parent_dir_prefix(mac.tokens.clone())
                {
                    let dir_path = self.file_dir.join(&dir_prefix);
                    let key_prefix = format!("__{ident}_dir:{}:{dir_prefix}", self.rel_file);
                    if let Err(e) =
                        hash_dir_assets_recursive(&dir_path, &dir_path, &key_prefix, self.asset_out)
                    {
                        self.err = Some(e);
                    }
                } else {
                    self.err = Some(format!(
                        "dynamic parent-relative {ident}! in {}",
                        self.rel_file
                    ));
                }
            }
            _ => {}
        }
    }
}

impl<'ast> Visit<'ast> for ExternalInputCollector<'_> {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if self.err.is_some() {
            return;
        }
        if attr.path().is_ident("path")
            && let syn::Meta::NameValue(nv) = &attr.meta
            && let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
        {
            let val = s.value();
            if val.contains("../") || val.contains("..\\") {
                self.has_parent_ref = true;
                if let Some(target_path) = self.hash_external_file(&val, "path_mod") {
                    // Fail closed if the external `#[path]` file declares out-of-line submodules
                    // whose transitive files are not hashed here.
                    let ok = fs::read_to_string(&target_path)
                        .ok()
                        .and_then(|s| syn::parse_file(&s).ok())
                        .is_some_and(|f| {
                            !f.items.iter().any(|i| {
                                !is_cfg_test_item(i)
                                    && matches!(i, Item::Mod(m) if m.content.is_none())
                            })
                        });
                    if !ok {
                        self.err = Some(format!(
                            "external #[path] file {} has out-of-line submodules or failed to parse",
                            target_path.display()
                        ));
                    }
                }
            }
        }
        syn::visit::visit_attribute(self, attr);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.inspect_macro(mac);
        syn::visit::visit_macro(self, mac);
    }
}

struct ParentRefFinder(bool);

impl<'ast> Visit<'ast> for ParentRefFinder {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if self.0 {
            return;
        }
        if attr.path().is_ident("path")
            && let syn::Meta::NameValue(nv) = &attr.meta
            && let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
        {
            let val = s.value();
            if val.contains("../") || val.contains("..\\") {
                self.0 = true;
                return;
            }
        }
        syn::visit::visit_attribute(self, attr);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if self.0 {
            return;
        }
        if let Some(ident) = mac.path.segments.last().map(|s| s.ident.to_string())
            && matches!(ident.as_str(), "include_str" | "include_bytes" | "include")
            && token_stream_contains_parent_rel(mac.tokens.clone())
        {
            self.0 = true;
            return;
        }
        syn::visit::visit_macro(self, mac);
    }
}

/// Returns `true` only when a non-`#[cfg(test)]` AST item contains a parent-relative path
/// (`../` or `..\`) inside `include_str!`, `include_bytes!`, `include!`, or `#[path = ...]`.
/// Ignores ordinary string literals like `name.starts_with("../")` and `#[cfg(test)]` items.
fn has_parent_relative_ref(src: &str) -> bool {
    let Ok(mut file) = syn::parse_file(src) else {
        return true;
    };
    file.items.retain(|item| !is_cfg_test_item(item));
    let mut finder = ParentRefFinder(false);
    finder.visit_file(&file);
    finder.0
}

fn copy_and_strip_tree_inner(
    src_dir: &Path,
    dst_dir: &Path,
    turbine_svh: bool,
    allow_parent_refs: bool,
    included_rs: &BTreeSet<PathBuf>,
) -> Result<(), String> {
    let entries = fs::read_dir(src_dir).map_err(|e| format!("read {}: {e}", src_dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let dst = dst_dir.join(entry.file_name());
        if path.is_dir() {
            fs::create_dir_all(&dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
            copy_and_strip_tree_inner(&path, &dst, turbine_svh, allow_parent_refs, included_rs)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            if !allow_parent_refs && has_parent_relative_ref(&raw) {
                return Err(format!("parent-relative path in {}", path.display()));
            }
            let canon = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            let out = if included_rs.contains(&canon) {
                raw
            } else {
                strip_concrete_bodies_with_mode(&raw, turbine_svh).unwrap_or(raw)
            };
            fs::write(&dst, out).map_err(|e| format!("write {}: {e}", dst.display()))?;
        } else {
            let _ = fs::copy(&path, &dst);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn symlink_ancestor_siblings(orig_dir: &Path, shadow_dir: &Path) -> Result<(), String> {
    let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    let mut cur = orig_dir.to_path_buf();
    while let Some(child_name) = cur.file_name().map(|s| s.to_os_string()) {
        let parent = cur.parent().unwrap_or_else(|| Path::new(""));
        let real_parent = if parent.as_os_str().is_empty() {
            cwd.clone()
        } else {
            cwd.join(parent)
        };
        let shadow_parent = if parent.as_os_str().is_empty() {
            shadow_dir.to_path_buf()
        } else {
            shadow_dir.join(parent)
        };
        fs::create_dir_all(&shadow_parent)
            .map_err(|e| format!("mkdir {}: {e}", shadow_parent.display()))?;
        let entries = fs::read_dir(&real_parent)
            .map_err(|e| format!("read {}: {e}", real_parent.display()))?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name == child_name {
                continue;
            }
            let link_path = shadow_parent.join(&name);
            if !link_path.exists() && link_path.symlink_metadata().is_err() {
                let target = real_parent.join(&name);
                let _ = std::os::unix::fs::symlink(&target, &link_path);
            }
        }
        cur = parent.to_path_buf();
    }
    Ok(())
}

#[cfg(not(unix))]
fn symlink_ancestor_siblings(_orig_dir: &Path, _shadow_dir: &Path) -> Result<(), String> {
    Err("mirrored shadow symlinks unsupported on non-unix".to_string())
}

fn can_mirror_relative_dir(orig_dir: &Path) -> bool {
    orig_dir.is_relative()
        && orig_dir.components().next().is_some()
        && orig_dir
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
}

/// Builds the stripped shadow tree for `orig_root`, returning `(shadow_root, remap_arg)`.
/// For relative Bazel paths (`crates/foo/src/lib.rs`), mirrors the directory path inside
/// `shadow_dir` and symlinks ancestor siblings so `#[path = "../../..."]` and
/// `include_str!("../../../...")` resolve cleanly inside Bazel sandboxes and RBE workers.
fn prepare_shadow_tree(
    orig_root: &Path,
    orig_dir: &Path,
    file_name: &std::ffi::OsStr,
    shadow_dir: &Path,
    turbine_svh: bool,
    included_rs: &BTreeSet<PathBuf>,
) -> Result<(PathBuf, String), String> {
    if cfg!(unix) && can_mirror_relative_dir(orig_dir) {
        let shadow_src_dir = shadow_dir.join(orig_dir);
        fs::create_dir_all(&shadow_src_dir)
            .map_err(|e| format!("mkdir {}: {e}", shadow_src_dir.display()))?;
        symlink_ancestor_siblings(orig_dir, shadow_dir)?;
        copy_and_strip_tree_inner(orig_dir, &shadow_src_dir, turbine_svh, true, included_rs)?;
        let shadow_root = shadow_dir.join(orig_root);
        let remap = format!("--remap-path-prefix={}/=", shadow_dir.display());
        return Ok((shadow_root, remap));
    }
    fs::create_dir_all(shadow_dir).map_err(|e| format!("mkdir {}: {e}", shadow_dir.display()))?;
    copy_and_strip_tree_inner(orig_dir, shadow_dir, turbine_svh, false, included_rs)?;
    let shadow_root = shadow_dir.join(file_name);
    let remap = format!(
        "--remap-path-prefix={}={}",
        shadow_dir.display(),
        orig_dir.display()
    );
    Ok((shadow_root, remap))
}

/// Returns `true` when `rules_rust`'s `process_wrapper` args (before `--`) include
/// `--rustc-quit-on-rmeta true` (or `--rustc-quit-on-rmeta=true`), which is how
/// `rules_rust 0.75.0` (`rustc.bzl:1974`) signals a `RustcMetadata`-only action even
/// when `--emit=dep-info,metadata,link` is passed to `rustc`.
fn has_quit_on_rmeta(pw_args: &[String]) -> bool {
    let mut i = 0;
    while i < pw_args.len() {
        if pw_args[i] == "--rustc-quit-on-rmeta=true" {
            return true;
        }
        if pw_args[i] == "--rustc-quit-on-rmeta"
            && pw_args.get(i + 1).map(String::as_str) == Some("true")
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` only when `rustc_args` requests `--emit=metadata` and does NOT emit `link`
/// (or `obj`/`asm`/`llvm-bc`/`llvm-ir`), ensuring full codegen/link actions never get stripped bodies.
fn is_metadata_only_emit(rustc_args: &[String]) -> bool {
    let mut has_metadata = false;
    let mut i = 0;
    while i < rustc_args.len() {
        let val = if let Some(v) = rustc_args[i].strip_prefix("--emit=") {
            Some(v)
        } else if rustc_args[i] == "--emit" {
            i += 1;
            rustc_args.get(i).map(String::as_str)
        } else {
            None
        };
        if let Some(emit_list) = val {
            for kind in emit_list.split(',') {
                let kind = kind.split('=').next().unwrap_or(kind).trim();
                match kind {
                    "metadata" => has_metadata = true,
                    "link" | "obj" | "asm" | "llvm-bc" | "llvm-ir" | "mir" => return false,
                    _ => {}
                }
            }
        }
        i += 1;
    }
    has_metadata
}

fn push_turbine_header_fingerprint(
    path: &Path,
    rel: &str,
    raw: &str,
    rs_out: &mut Vec<(String, FileFingerprint)>,
    asset_out: &mut Vec<(String, String)>,
) -> Result<(), String> {
    let turbine_hdr = strip_concrete_bodies_turbine(raw)
        .ok_or_else(|| format!("strip turbine header {}", path.display()))?;
    let fp = fingerprint_source(&turbine_hdr)
        .map_err(|e| format!("fingerprint {}: {e}", path.display()))?;
    asset_out.push((
        format!("__turbine_hdr:{rel}"),
        blake3::hash(turbine_hdr.as_bytes()).to_hex().to_string(),
    ));
    rs_out.push((rel.to_string(), fp));
    Ok(())
}

fn collect_tree_fingerprints(
    root: &Path,
    dir: &Path,
    rs_out: &mut Vec<(String, FileFingerprint)>,
    asset_out: &mut Vec<(String, String)>,
    included_rs: &mut BTreeSet<PathBuf>,
    has_parent_ref: &mut bool,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read entry in {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_tree_fingerprints(root, &path, rs_out, asset_out, included_rs, has_parent_ref)?;
        } else {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if path.extension().and_then(|s| s.to_str()) == Some("rs") {
                let raw = fs::read_to_string(&path)
                    .map_err(|e| format!("read {}: {e}", path.display()))?;
                let mut parsed = syn::parse_file(&raw)
                    .map_err(|e| format!("parse {}: {e}", path.display()))?;
                parsed.items.retain(|item| !is_cfg_test_item(item));
                let file_dir = path.parent().unwrap_or(dir);
                let mut collector = ExternalInputCollector {
                    file_dir,
                    rel_file: &rel,
                    asset_out,
                    included_rs,
                    has_parent_ref: false,
                    err: None,
                };
                collector.visit_file(&parsed);
                if let Some(err) = collector.err {
                    return Err(err);
                }
                if collector.has_parent_ref {
                    *has_parent_ref = true;
                }
                push_turbine_header_fingerprint(&path, &rel, &raw, rs_out, asset_out)?;
            } else {
                let bytes = fs::read(&path)
                    .map_err(|e| format!("read asset {}: {e}", path.display()))?;
                asset_out.push((rel, blake3::hash(&bytes).to_hex().to_string()));
            }
        }
    }
    Ok(())
}

/// Fingerprints all `.rs` files (and non-`.rs` assets) in `src_dir` using `gate::fingerprint_source`
/// (failing closed on any I/O, parse, `../`, or `env!`/`include!` macro) and returns the
/// deterministic 16-char lowercase hex interface SVH via `gate::crate_interface_svh_hex`.
#[allow(dead_code)]
pub fn compute_tree_interface_svh_hex(src_dir: &Path) -> Result<String, String> {
    compute_tree_interface_svh_hex_with_args(src_dir, &[])
}

fn is_codegen_only_c_flag(val: &str) -> bool {
    let key = val.split('=').next().unwrap_or(val).trim();
    matches!(
        key,
        "opt-level"
            | "codegen-units"
            | "debuginfo"
            | "embed-bitcode"
            | "linker"
            | "strip"
            | "lto"
            | "incremental"
            | "extra-filename"
            | "metadata"
    )
}

fn expand_paramfiles(rustc_args: &[String]) -> Vec<String> {
    let mut expanded = Vec::with_capacity(rustc_args.len());
    for a in rustc_args {
        if let Some(pf_path) = a.strip_prefix('@')
            && let Ok(raw) = fs::read_to_string(pf_path)
        {
            for line in raw.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    expanded.push(trimmed.to_string());
                }
            }
            continue;
        }
        expanded.push(a.clone());
    }
    expanded
}

struct ConsumerVisitor<'a> {
    dep: &'a str,
    used: BTreeSet<String>,
    glob_or_ambiguous: bool,
}

impl<'a> ConsumerVisitor<'a> {
    fn collect_use_tree(&mut self, tree: &syn::UseTree, matched_dep: bool) {
        match tree {
            syn::UseTree::Path(p) => {
                let ident = p.ident.to_string();
                if matched_dep {
                    self.used.insert(ident);
                } else if ident == self.dep {
                    self.collect_use_tree(&p.tree, true);
                }
            }
            syn::UseTree::Name(n) => {
                if matched_dep {
                    self.used.insert(n.ident.to_string());
                }
            }
            syn::UseTree::Rename(r) => {
                if matched_dep {
                    self.used.insert(r.ident.to_string());
                }
            }
            syn::UseTree::Glob(_) => {
                if matched_dep {
                    self.glob_or_ambiguous = true;
                }
            }
            syn::UseTree::Group(g) => {
                for sub in &g.items {
                    self.collect_use_tree(sub, matched_dep);
                }
            }
        }
    }
}

impl<'ast, 'a> Visit<'ast> for ConsumerVisitor<'a> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        self.collect_use_tree(&node.tree, false);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let mut segs = node.segments.iter();
        if let Some(first) = segs.next()
            && first.ident == self.dep
            && let Some(second) = segs.next()
        {
            self.used.insert(second.ident.to_string());
        }
        syn::visit::visit_path(self, node);
    }
}

/// Extracts top-level symbol names imported or referenced from `dep_crate_ident` across
/// `consumer_srcs`. Fails closed (`None`) on parse errors or glob imports (`use dep::*;`).
pub fn extract_consumer_used_symbols(
    consumer_srcs: &[&str],
    dep_crate_ident: &str,
) -> Option<BTreeSet<String>> {

    let mut visitor = ConsumerVisitor {
        dep: dep_crate_ident,
        used: BTreeSet::new(),
        glob_or_ambiguous: false,
    };
    for src in consumer_srcs {
        let parsed = syn::parse_file(src).ok()?;
        visitor.visit_file(&parsed);
        if visitor.glob_or_ambiguous {
            return None;
        }
    }
    Some(visitor.used)
}

fn top_level_item_ident(item: &Item) -> Option<String> {
    match item {
        Item::Fn(i) => Some(i.sig.ident.to_string()),
        Item::Struct(i) => Some(i.ident.to_string()),
        Item::Enum(i) => Some(i.ident.to_string()),
        Item::Trait(i) => Some(i.ident.to_string()),
        Item::Type(i) => Some(i.ident.to_string()),
        Item::Const(i) => Some(i.ident.to_string()),
        Item::Static(i) => Some(i.ident.to_string()),
        Item::Mod(i) => Some(i.ident.to_string()),
        _ => None,
    }
}

/// Prunes unreferenced `pub` items from `src` for a specific consumer's `used_symbols`
/// (after stripping concrete bodies), keeping all transitive type/trait dependencies and
/// `impl` blocks for kept types/traits. Fails closed (`None`) on parse errors.
pub fn prune_pub_items_for_consumer(src: &str, used_symbols: &BTreeSet<String>) -> Option<String> {
    let stripped = strip_concrete_bodies(src)?;
    let mut file = syn::parse_file(&stripped).ok()?;

    let mut kept: Vec<bool> = file
        .items
        .iter()
        .map(|item| match item {
            Item::Use(_) | Item::ExternCrate(_) | Item::Macro(_) => true,
            Item::Impl(_) => false,
            _ => top_level_item_ident(item)
                .map(|name| used_symbols.contains(&name))
                .unwrap_or(true),
        })
        .collect();

    loop {
        let kept_names: BTreeSet<String> = file
            .items
            .iter()
            .zip(kept.iter())
            .filter(|(_, is_kept)| **is_kept)
            .filter_map(|(item, _)| top_level_item_ident(item))
            .collect();
        let kept_tokens: String = file
            .items
            .iter()
            .zip(kept.iter())
            .filter(|(_, is_kept)| **is_kept)
            .map(|(item, _)| item.to_token_stream().to_string())
            .collect::<Vec<_>>()
            .join(" ");

        let mut changed = false;
        for (item, is_kept) in file.items.iter().zip(kept.iter_mut()) {
            if *is_kept {
                continue;
            }
            match item {
                Item::Impl(imp) => {
                    let ty_tokens = imp.self_ty.to_token_stream().to_string();
                    let tr_tokens = imp
                        .trait_
                        .as_ref()
                        .map(|(_, p, _)| p.to_token_stream().to_string())
                        .unwrap_or_default();
                    if kept_names
                        .iter()
                        .any(|n| ty_tokens.contains(n.as_str()) || tr_tokens.contains(n.as_str()))
                    {
                        *is_kept = true;
                        changed = true;
                    }
                }
                _ => {
                    if let Some(name) = top_level_item_ident(item)
                        && kept_tokens.contains(&name)
                    {
                        *is_kept = true;
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    let mut keep_iter = kept.into_iter();
    file.items.retain(|_| keep_iter.next().unwrap_or(true));
    Some(file.to_token_stream().to_string())
}

/// Computes a pinned crate-identity SVH (`hash(crate_name, target, edition, cfg)`) so a
/// consumer-filtered `.rmeta` and the full `.rlib` share the same SVH with zero `E0460`.
pub fn compute_pinned_crate_svh_hex(rustc_args: &[String]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"CARNAGE_SVH_PINNED_V1:\n");
    let expanded = expand_paramfiles(rustc_args);
    let mut i = 0;
    while i < expanded.len() {
        let a = &expanded[i];
        match a.as_str() {
            "--crate-name" | "--edition" | "--target" | "--cfg" => {
                if let Some(val) = expanded.get(i + 1) {
                    hasher.update(a.as_bytes());
                    hasher.update(b"=");
                    hasher.update(val.as_bytes());
                    hasher.update(b"\n");
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    let hex = hasher.finalize().to_hex();
    hex[..16].to_string()
}

fn hash_one_pw_env_file(p: &str, assets: &mut Vec<(String, String)>) -> Result<(), String> {
    let bytes = fs::read(p).map_err(|e| format!("read --env-file {p}: {e}"))?;
    assets.push((
        format!("__pw_env_file:{p}"),
        blake3::hash(&bytes).to_hex().to_string(),
    ));
    Ok(())
}

fn hash_pw_env_files(pw_args: &[String], assets: &mut Vec<(String, String)>) -> Result<(), String> {
    let mut i = 0;
    while i < pw_args.len() {
        let env_path = if let Some(v) = pw_args[i].strip_prefix("--env-file=") {
            Some(v)
        } else if pw_args[i] == "--env-file" {
            i += 1;
            pw_args.get(i).map(String::as_str)
        } else {
            None
        };
        if let Some(p) = env_path {
            hash_one_pw_env_file(p, assets)?;
        }
        i += 1;
    }
    Ok(())
}

struct TreeSvhPlan {
    svh_hex: String,
    included_rs: BTreeSet<PathBuf>,
}

fn compute_tree_svh_plan(
    src_dir: &Path,
    pw_args: &[String],
    rustc_args: &[String],
) -> Result<TreeSvhPlan, String> {
    let mut rs_fps = Vec::new();
    let mut assets = Vec::new();
    let mut included_rs = BTreeSet::new();
    let mut has_parent_ref = false;
    collect_tree_fingerprints(
        src_dir,
        src_dir,
        &mut rs_fps,
        &mut assets,
        &mut included_rs,
        &mut has_parent_ref,
    )?;
    if has_parent_ref && !(cfg!(unix) && can_mirror_relative_dir(src_dir)) {
        return Err(format!(
            "parent-relative ref in {} requires relative mirrored shadow tree",
            src_dir.display()
        ));
    }
    hash_pw_env_files(pw_args, &mut assets)?;
    let refs: Vec<(&str, &FileFingerprint)> = rs_fps
        .iter()
        .map(|(rel, fp)| (rel.as_str(), fp))
        .collect();
    let base_svh = crate_interface_svh_hex(&refs);

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"CARNAGE_SVH_V2:");
    hasher.update(base_svh.as_bytes());
    hasher.update(b"\n");

    assets.sort_by(|a, b| a.0.cmp(&b.0));
    assets.dedup();
    for (rel, digest) in &assets {
        hasher.update(b"ASSET:");
        hasher.update(rel.as_bytes());
        hasher.update(b"=");
        hasher.update(digest.as_bytes());
        hasher.update(b"\n");
    }

    // Expand `@paramfile` arguments so Action A (`RustcMetadata`) and Action B (`Rustc`)
    // hash the exact same interface-affecting flags and `--extern` dependency digests.
    let expanded_args = expand_paramfiles(rustc_args);
    let mut i = 0;
    while i < expanded_args.len() {
        let a = &expanded_args[i];
        match a.as_str() {
            "--cfg" | "--edition" | "--target" | "--crate-name" | "--crate-type" | "-C" => {
                if let Some(val) = expanded_args.get(i + 1) {
                    if !(a == "-C" && is_codegen_only_c_flag(val)) {
                        hasher.update(b"FLAG:");
                        hasher.update(a.as_bytes());
                        hasher.update(b"=");
                        hasher.update(val.as_bytes());
                        hasher.update(b"\n");
                    }
                    i += 2;
                    continue;
                }
            }
            "--extern" => {
                if let Some(spec) = expanded_args.get(i + 1) {
                    hasher.update(b"EXTERN:");
                    if let Some((name, path_str)) = spec.split_once('=') {
                        hasher.update(name.as_bytes());
                        hasher.update(b"=");
                        let dep_bytes = fs::read(path_str)
                            .map_err(|e| format!("read --extern {path_str}: {e}"))?;
                        hasher.update(blake3::hash(&dep_bytes).to_hex().as_bytes());
                    } else {
                        hasher.update(spec.as_bytes());
                    }
                    hasher.update(b"\n");
                    i += 2;
                    continue;
                }
            }
            _ => {
                if let Some(c_val) = a.strip_prefix("-C") {
                    if !c_val.is_empty() && !is_codegen_only_c_flag(c_val) {
                        hasher.update(b"FLAG:-C=");
                        hasher.update(c_val.as_bytes());
                        hasher.update(b"\n");
                    }
                } else if a.starts_with("--cfg=")
                    || a.starts_with("--edition=")
                    || a.starts_with("--target=")
                    || a.starts_with("--crate-name=")
                    || a.starts_with("--crate-type=")
                {
                    hasher.update(b"FLAG:");
                    hasher.update(a.as_bytes());
                    hasher.update(b"\n");
                } else if let Some(spec) = a.strip_prefix("--extern=") {
                    hasher.update(b"EXTERN:");
                    if let Some((name, path_str)) = spec.split_once('=') {
                        hasher.update(name.as_bytes());
                        hasher.update(b"=");
                        let dep_bytes = fs::read(path_str)
                            .map_err(|e| format!("read --extern {path_str}: {e}"))?;
                        hasher.update(blake3::hash(&dep_bytes).to_hex().as_bytes());
                    } else {
                        hasher.update(spec.as_bytes());
                    }
                    hasher.update(b"\n");
                }
            }
        }
        i += 1;
    }

    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest.as_bytes()[..8]);
    let mut v = u64::from_le_bytes(bytes);
    if v == 0 {
        v = 1;
    }
    Ok(TreeSvhPlan {
        svh_hex: format!("{v:016x}"),
        included_rs,
    })
}

/// Computes the deterministic interface SVH incorporating `.rs` interface hashes, non-`.rs`
/// assets in `src_dir`, external `#[path]`/`include*!`/`env!` inputs, and interface-affecting
/// `rustc` CLI flags + `--extern` dependency digests.
pub fn compute_tree_interface_svh_hex_with_args(
    src_dir: &Path,
    rustc_args: &[String],
) -> Result<String, String> {
    compute_tree_svh_plan(src_dir, &[], rustc_args).map(|p| p.svh_hex)
}

fn turbine_svh_enabled() -> bool {
    std::env::var("CARNAGE_TURBINE_SVH").ok().as_deref() == Some("1")
}

/// Returns `true` when the final effective `opt-level` in `rustc_args` (including expanded
/// `@paramfile`s) is an optimized release level (`2`, `3`, `s`, or `z`, or `-O`).
///
/// Optimized builds enable MIR inlining (`-Z inline-mir=yes`), which can copy upstream
/// `.rmeta` HIR `SyntaxContext` IDs (shifted by stripped `for`/`while`/`?`/`..` bodies) into
/// downstream `optimized_mir` and trigger `decode_syntax_context` ICEs — and release builds
/// also want full cross-crate inlining rather than Turbine's `InliningThreshold::Never`.
fn has_optimized_opt_level(rustc_args: &[String]) -> bool {
    let expanded = expand_paramfiles(rustc_args);
    let mut last_level: Option<&str> = None;
    let mut i = 0;
    while i < expanded.len() {
        let a = expanded[i].as_str();
        if a == "-O" {
            last_level = Some("2");
        } else if a == "-C" || a == "--codegen" {
            if let Some(next) = expanded.get(i + 1) {
                if let Some(val) = next
                    .strip_prefix("opt-level=")
                    .or_else(|| next.strip_prefix("opt_level="))
                {
                    last_level = Some(val.trim());
                }
                i += 2;
                continue;
            }
        } else if let Some(rest) = a
            .strip_prefix("-C")
            .or_else(|| a.strip_prefix("--codegen="))
            && let Some(val) = rest
                .strip_prefix("opt-level=")
                .or_else(|| rest.strip_prefix("opt_level="))
        {
            last_level = Some(val.trim());
        }
        i += 1;
    }
    matches!(last_level, Some("2" | "3" | "s" | "z"))
}

fn resolve_turbine_plan(
    orig_dir: &Path,
    pw_args: &[String],
    rustc_args: &[String],
    enabled: bool,
) -> Option<TreeSvhPlan> {
    if !enabled || has_optimized_opt_level(rustc_args) {
        return None;
    }
    if std::env::var("CARNAGE_SVH_PINNED").ok().as_deref() == Some("1") {
        return Some(TreeSvhPlan {
            svh_hex: compute_pinned_crate_svh_hex(rustc_args),
            included_rs: BTreeSet::new(),
        });
    }
    compute_tree_svh_plan(orig_dir, pw_args, rustc_args).ok()
}

fn extract_crate_name_from_args(rustc_args: &[String]) -> Option<String> {
    let expanded = expand_paramfiles(rustc_args);
    let mut i = 0;
    while i < expanded.len() {
        if expanded[i] == "--crate-name" {
            return expanded.get(i + 1).cloned();
        }
        if let Some(val) = expanded[i].strip_prefix("--crate-name=") {
            return Some(val.to_string());
        }
        i += 1;
    }
    None
}

fn apply_consumer_filter_if_configured(shadow_root_rs: &Path, rustc_args: &[String]) {
    let Ok(filter_for) = std::env::var("CARNAGE_FILTER_FOR") else {
        return;
    };
    let paths: Vec<&str> = filter_for
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if paths.is_empty() {
        return;
    }
    let Some(crate_name) = extract_crate_name_from_args(rustc_args) else {
        return;
    };
    let mut consumer_owned = Vec::with_capacity(paths.len());
    for p in paths {
        let Ok(raw) = fs::read_to_string(p) else {
            return;
        };
        consumer_owned.push(raw);
    }
    let consumer_refs: Vec<&str> = consumer_owned.iter().map(String::as_str).collect();
    let Some(used) = extract_consumer_used_symbols(&consumer_refs, &crate_name) else {
        return;
    };
    let Ok(root_src) = fs::read_to_string(shadow_root_rs) else {
        return;
    };
    if let Some(pruned) = prune_pub_items_for_consumer(&root_src, &used) {
        let _ = fs::write(shadow_root_rs, pruned);
    }
}

/// Computes the exact list of `#[test]` function names whose bodies changed between
/// `old_src` and `new_src`. Returns `None` (fail-closed -> run full test suite) if any
/// non-test production code changed or if either file fails to parse.
#[allow(dead_code)]
pub fn compute_changed_test_filter(old_src: &str, new_src: &str) -> Option<Vec<String>> {
    fn collect_tests(items: &[Item], out: &mut std::collections::BTreeMap<String, String>) {
        for item in items {
            match item {
                Item::Fn(f) if f.attrs.iter().any(|a| a.path().is_ident("test")) => {
                    out.insert(f.sig.ident.to_string(), f.to_token_stream().to_string());
                }
                Item::Mod(m) => {
                    if let Some((_, sub)) = &m.content {
                        collect_tests(sub, out);
                    }
                }
                _ => {}
            }
        }
    }

    fn strip_tests_for_skeleton(items: &mut Vec<Item>) {
        items.retain(|item| match item {
            Item::Fn(f) => !f.attrs.iter().any(|a| a.path().is_ident("test")),
            Item::Mod(m) => !is_cfg_test_item(&Item::Mod(m.clone())),
            _ => true,
        });
        for item in items.iter_mut() {
            if let Item::Mod(m) = item
                && let Some((_, sub)) = &mut m.content
            {
                strip_tests_for_skeleton(sub);
            }
        }
    }

    let mut old_ast = syn::parse_file(old_src).ok()?;
    let mut new_ast = syn::parse_file(new_src).ok()?;

    let mut old_tests = std::collections::BTreeMap::new();
    let mut new_tests = std::collections::BTreeMap::new();
    collect_tests(&old_ast.items, &mut old_tests);
    collect_tests(&new_ast.items, &mut new_tests);

    strip_tests_for_skeleton(&mut old_ast.items);
    strip_tests_for_skeleton(&mut new_ast.items);
    if old_ast.to_token_stream().to_string() != new_ast.to_token_stream().to_string() {
        return None;
    }

    let mut changed = Vec::new();
    for (name, new_body) in &new_tests {
        if old_tests.get(name) != Some(new_body) {
            changed.push(name.clone());
        }
    }
    Some(changed)
}

fn find_src_dir_from_args(rustc_args: &[String], search_start: usize) -> Option<PathBuf> {
    if let Some(rs_arg) = rustc_args
        .iter()
        .skip(search_start)
        .find(|a| !a.starts_with('-') && a.ends_with(".rs"))
    {
        return Path::new(rs_arg).parent().map(Path::to_path_buf);
    }
    let pf_arg = rustc_args
        .iter()
        .skip(search_start)
        .find(|a| a.starts_with('@'))?;
    let raw_pf = fs::read_to_string(&pf_arg[1..]).ok()?;
    let rs_line = raw_pf
        .lines()
        .find(|l| !l.starts_with('-') && l.ends_with(".rs"))?;
    Path::new(rs_line).parent().map(Path::to_path_buf)
}

/// `carnage header -- <rustc> <rustc_args...>`
///
/// Hermetic Rust header compiler ("Bazel Turbine for Rust"):
/// Strips eligible concrete function bodies in a temporary shadow tree, invokes `rustc`
/// with `--remap-path-prefix` so embedded spans/paths match the original crate, and
/// emits a deterministic `.rmeta` whose SHA-256 digest is invariant under concrete
/// function-body edits.
pub fn run_header_wrapper(args: &[String]) -> ExitCode {
    run_header_wrapper_inner(args, turbine_svh_enabled())
}

fn run_header_wrapper_inner(args: &[String], turbine_svh: bool) -> ExitCode {
    if args.is_empty()
        || args[0] == "-h"
        || args[0] == "--help"
    {
        println!("usage: carnage header -- <rustc> <rustc_args...>");
        println!("Hermetic Rust header compiler: strips concrete fn bodies for deterministic .rmeta early cutoff.");
        return if args.is_empty() {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }
    let rest = if args.first().map(String::as_str) == Some("--") {
        &args[1..]
    } else {
        args
    };
    if rest.is_empty() {
        eprintln!("usage: carnage header -- <rustc> <rustc_args...>");
        return ExitCode::from(2);
    }
    let rustc = &rest[0];
    let rustc_args = &rest[1..];

    // Support both direct `carnage header -- rustc <args...>` and `rules_rust`
    // `carnage header -- <process_wrapper> <pw_args...> -- <rustc> <rustc_args...>`.
    let dd_pos = rustc_args.iter().position(|a| a == "--");
    let pw_args = match dd_pos {
        Some(i) => &rustc_args[..i],
        None => &[],
    };
    let search_start = dd_pos.map(|i| i + 2).unwrap_or(0);

    // Only strip bodies on metadata-only actions:
    // (a) rules_rust `process_wrapper --rustc-quit-on-rmeta true -- ...`, OR
    // (b) direct `rustc --emit=metadata` (without `link`/codegen).
    let is_metadata_only =
        has_quit_on_rmeta(pw_args) || is_metadata_only_emit(&rustc_args[search_start..]);
    if !is_metadata_only {
        let svh = if turbine_svh {
            find_src_dir_from_args(rustc_args, search_start)
                .and_then(|dir| resolve_turbine_plan(&dir, pw_args, &rustc_args[search_start..], true))
                .map(|p| p.svh_hex)
        } else {
            None
        };
        return exec_passthrough_with_svh(rustc, rustc_args, svh.as_deref());
    }

    // Locate the crate root `.rs` argument (direct or inside a `@paramfile`).
    let rs_idx = rustc_args
        .iter()
        .enumerate()
        .skip(search_start)
        .find(|(_, a)| !a.starts_with('-') && a.ends_with(".rs"))
        .map(|(i, _)| i);
    let Some(rs_idx) = rs_idx else {
        // Check if `rules_rust` passed rustc args inside a `@paramfile`.
        if let Some((pf_idx, pf_arg)) = rustc_args
            .iter()
            .enumerate()
            .skip(search_start)
            .find(|(_, a)| a.starts_with('@'))
        {
            return run_header_with_paramfile(
                rustc,
                pw_args,
                rustc_args,
                pf_idx,
                &pf_arg[1..],
                turbine_svh,
            );
        }
        // Probe call (e.g. --version / --print): pass through unchanged.
        return exec_passthrough(rustc, rustc_args);
    };

    let orig_root = PathBuf::from(&rustc_args[rs_idx]);
    let Some(orig_dir) = orig_root.parent() else {
        return exec_passthrough(rustc, rustc_args);
    };
    let Some(file_name) = orig_root.file_name() else {
        return exec_passthrough(rustc, rustc_args);
    };

    let plan = resolve_turbine_plan(orig_dir, pw_args, &rustc_args[search_start..], turbine_svh);
    if turbine_svh && plan.is_none() {
        return exec_passthrough(rustc, rustc_args);
    }
    let svh = plan.as_ref().map(|p| p.svh_hex.as_str());
    let empty_included = BTreeSet::new();
    let included_rs = plan
        .as_ref()
        .map(|p| &p.included_rs)
        .unwrap_or(&empty_included);

    // Build an isolated temp shadow directory for the stripped source tree.
    let shadow_dir = std::env::temp_dir().join(format!(
        "carnage_header_{}_{}",
        std::process::id(),
        blake3::hash(orig_root.to_string_lossy().as_bytes()).to_hex()
    ));
    let _ = fs::remove_dir_all(&shadow_dir);
    let Ok((shadow_root, remap_arg)) = prepare_shadow_tree(
        &orig_root,
        orig_dir,
        file_name,
        &shadow_dir,
        turbine_svh,
        included_rs,
    ) else {
        let _ = fs::remove_dir_all(&shadow_dir);
        return exec_passthrough(rustc, rustc_args);
    };

    apply_consumer_filter_if_configured(&shadow_root, &rustc_args[search_start..]);

    let mut new_args = rustc_args.to_vec();
    new_args[rs_idx] = shadow_root.to_string_lossy().into_owned();
    new_args.push("--cap-lints=allow".to_string());
    new_args.push(remap_arg);

    let code = exec_passthrough_with_svh(rustc, &new_args, svh);
    let _ = fs::remove_dir_all(&shadow_dir);
    code
}

fn run_header_with_paramfile(
    rustc: &str,
    pw_args: &[String],
    rustc_args: &[String],
    pf_idx: usize,
    pf_path: &str,
    turbine_svh: bool,
) -> ExitCode {
    let Ok(raw_pf) = fs::read_to_string(pf_path) else {
        return exec_passthrough(rustc, rustc_args);
    };
    let mut lines: Vec<String> = raw_pf.lines().map(str::to_string).collect();
    let Some(rs_line_idx) = lines
        .iter()
        .position(|l| !l.starts_with('-') && l.ends_with(".rs"))
    else {
        return exec_passthrough(rustc, rustc_args);
    };
    let orig_root = PathBuf::from(&lines[rs_line_idx]);
    let (Some(orig_dir), Some(file_name)) = (orig_root.parent(), orig_root.file_name()) else {
        return exec_passthrough(rustc, rustc_args);
    };

    let plan = resolve_turbine_plan(orig_dir, pw_args, &lines, turbine_svh);
    if turbine_svh && plan.is_none() {
        return exec_passthrough(rustc, rustc_args);
    }
    let svh = plan.as_ref().map(|p| p.svh_hex.as_str());
    let empty_included = BTreeSet::new();
    let included_rs = plan
        .as_ref()
        .map(|p| &p.included_rs)
        .unwrap_or(&empty_included);

    let shadow_dir = std::env::temp_dir().join(format!(
        "carnage_header_pf_{}_{}",
        std::process::id(),
        blake3::hash(orig_root.to_string_lossy().as_bytes()).to_hex()
    ));
    let _ = fs::remove_dir_all(&shadow_dir);
    let Ok((shadow_root, remap_arg)) = prepare_shadow_tree(
        &orig_root,
        orig_dir,
        file_name,
        &shadow_dir,
        turbine_svh,
        included_rs,
    ) else {
        let _ = fs::remove_dir_all(&shadow_dir);
        return exec_passthrough(rustc, rustc_args);
    };

    lines[rs_line_idx] = shadow_root.to_string_lossy().into_owned();
    lines.push("--cap-lints=allow".to_string());
    lines.push(remap_arg);
    let shadow_pf = shadow_dir.join("__carnage_params");
    if fs::write(&shadow_pf, lines.join("\n") + "\n").is_err() {
        let _ = fs::remove_dir_all(&shadow_dir);
        return exec_passthrough(rustc, rustc_args);
    }

    let mut new_args = rustc_args.to_vec();
    new_args[pf_idx] = format!("@{}", shadow_pf.display());
    let code = exec_passthrough_with_svh(rustc, &new_args, svh);
    let _ = fs::remove_dir_all(&shadow_dir);
    code
}

fn exec_passthrough(rustc: &str, args: &[String]) -> ExitCode {
    exec_passthrough_with_svh(rustc, args, None)
}

fn exec_passthrough_with_svh(rustc: &str, args: &[String], svh_hex: Option<&str>) -> ExitCode {
    let mut cmd = Command::new(rustc);
    cmd.args(args);
    if let Some(svh) = svh_hex {
        cmd.env("CARNAGE_SVH_HEX", svh);
    }
    match cmd.status() {
        Ok(s) => ExitCode::from(s.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("carnage header failed to exec {rustc}: {e}");
            ExitCode::from(1)
        }
    }
}

