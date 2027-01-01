use std::fs;
use std::path::{Path, PathBuf};
use syn::visit::Visit;

use super::CapturedRustc;

#[derive(Debug, Clone)]
pub(super) struct OutDirContext {
    pub(super) out_dir: PathBuf,
    pub(super) rerun_files: Vec<PathBuf>,
    pub(super) rerun_dirs: Vec<PathBuf>,
    pub(super) rerun_env_vars: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildScriptRerunEntries {
    pub files: Vec<PathBuf>,
    pub dirs: Vec<PathBuf>,
    pub env_vars: Vec<String>,
}

const MAX_WATCHED_DIR_ENTRIES: usize = 4096;

fn has_symlink_component(path: &Path, stop_at: &Path) -> bool {
    let mut cur = path;
    loop {
        if let Ok(meta) = fs::symlink_metadata(cur)
            && meta.file_type().is_symlink()
        {
            return true;
        }
        if cur == stop_at {
            return false;
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => return false,
        }
    }
}

fn collect_watched_dir_recursive(
    dir: &Path,
    files: &mut Vec<PathBuf>,
    dirs: &mut Vec<PathBuf>,
    seen_entries: &mut usize,
) -> Option<()> {
    let meta = fs::symlink_metadata(dir).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if !dirs.contains(&canon_dir) {
        dirs.push(canon_dir);
    }
    let entries = fs::read_dir(dir).ok()?;
    for entry_res in entries {
        let entry = entry_res.ok()?;
        *seen_entries += 1;
        if *seen_entries > MAX_WATCHED_DIR_ENTRIES {
            return None;
        }
        let p = entry.path();
        let em = fs::symlink_metadata(&p).ok()?;
        if em.file_type().is_symlink() {
            return None;
        }
        if em.is_dir() {
            collect_watched_dir_recursive(&p, files, dirs, seen_entries)?;
        } else if em.is_file() {
            let canon = fs::canonicalize(&p).unwrap_or(p);
            if !files.contains(&canon) {
                files.push(canon);
            }
        } else {
            return None;
        }
    }
    Some(())
}

impl OutDirContext {
    pub(super) fn read_captured_stdout(cap: &CapturedRustc, pkg_name: &str) -> Option<String> {
        if let Some(cap_pkg) = cap.env.get("CARGO_PKG_NAME")
            && cap_pkg != pkg_name
        {
            return None;
        }
        let out_dir = PathBuf::from(cap.env.get("OUT_DIR")?);
        if !out_dir.is_dir() {
            return None;
        }
        let parent = out_dir.parent()?;
        // Cargo <= 1.100 writes build.rs stdout to `<OUT_DIR>/../output`;
        // Cargo 1.101+ `build-dir` layout writes it to `<OUT_DIR>/../run/stdout`.
        fs::read_to_string(parent.join("output"))
            .or_else(|_| fs::read_to_string(parent.join("run").join("stdout")))
            .ok()
    }

    pub(super) fn from_capture(
        cap: &CapturedRustc,
        pkg_name: &str,
        manifest_dir: &Path,
    ) -> Option<Self> {
        let output_text = Self::read_captured_stdout(cap, pkg_name)?;
        let out_dir = PathBuf::from(cap.env.get("OUT_DIR")?);
        let entries = parse_build_script_rerun_entries(&output_text, manifest_dir)?;
        Some(Self {
            out_dir,
            rerun_files: entries.files,
            rerun_dirs: entries.dirs,
            rerun_env_vars: entries.env_vars,
        })
    }
}

/// Parse Cargo `build.rs` stdout (`<OUT_DIR>/../output` or `<OUT_DIR>/../run/stdout`)
/// into the complete Cargo build-script rerun contract: regular files, recursively watched
/// directories, and `rerun-if-env-changed` variable names.
/// Returns `None` (fail closed) on zero directives (Cargo default package watch), empty names,
/// missing paths, symlinks, or oversized watched trees.
pub fn parse_build_script_rerun_entries(
    output_text: &str,
    manifest_dir: &Path,
) -> Option<BuildScriptRerunEntries> {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut env_vars = Vec::new();
    let mut seen_entries = 0usize;
    for raw_line in output_text.lines() {
        let line = raw_line.trim();
        let env_str = line
            .strip_prefix("cargo:rerun-if-env-changed=")
            .or_else(|| line.strip_prefix("cargo::rerun-if-env-changed="));
        if let Some(var) = env_str {
            let var = var.trim();
            if var.is_empty() {
                return None;
            }
            let var_str = var.to_string();
            if !env_vars.contains(&var_str) {
                env_vars.push(var_str);
            }
            continue;
        }
        let path_str = line
            .strip_prefix("cargo:rerun-if-changed=")
            .or_else(|| line.strip_prefix("cargo::rerun-if-changed="));
        if let Some(p) = path_str {
            let p = p.trim();
            if p.is_empty() {
                return None;
            }
            let rel = Path::new(p);
            let resolved = if rel.is_absolute() {
                rel.to_path_buf()
            } else {
                manifest_dir.join(rel)
            };
            if has_symlink_component(&resolved, manifest_dir) {
                return None;
            }
            let meta = fs::symlink_metadata(&resolved).ok()?;
            if meta.file_type().is_symlink() {
                return None;
            }
            if meta.is_file() {
                let canon = fs::canonicalize(&resolved).unwrap_or(resolved);
                if !files.contains(&canon) {
                    files.push(canon);
                }
            } else if meta.is_dir() {
                collect_watched_dir_recursive(&resolved, &mut files, &mut dirs, &mut seen_entries)?;
            } else {
                return None;
            }
        }
    }
    if files.is_empty() && dirs.is_empty() && env_vars.is_empty() {
        None
    } else {
        Some(BuildScriptRerunEntries {
            files,
            dirs,
            env_vars,
        })
    }
}

/// Parse Cargo `build.rs` stdout into canonical tracked regular file paths only.
/// Returns `None` (fail closed) if env-dependent, empty, missing, symlinked, or pointing at a directory.
pub fn parse_build_script_rerun_files(
    output_text: &str,
    manifest_dir: &Path,
) -> Option<Vec<PathBuf>> {
    let entries = parse_build_script_rerun_entries(output_text, manifest_dir)?;
    if !entries.dirs.is_empty() || !entries.env_vars.is_empty() || entries.files.is_empty() {
        None
    } else {
        Some(entries.files)
    }
}

fn is_std_or_bare_macro_path(path: &syn::Path, expected: &str) -> bool {
    if path.is_ident(expected) {
        return true;
    }
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    segs.len() == 2 && matches!(segs[0].as_str(), "std" | "core") && segs[1] == expected
}

/// Parse `concat!(env!("OUT_DIR"), "/foo.rs")` (or multi-literal suffix) into a clean relative path.
/// Requires an explicit leading path separator (`/` on Unix) and rejects shadowed/custom macro paths.
pub fn parse_out_dir_include_suffix(tokens: proc_macro2::TokenStream) -> Option<String> {
    let expr: syn::Expr = syn::parse2(tokens).ok()?;
    let syn::Expr::Macro(em) = expr else {
        return None;
    };
    if !is_std_or_bare_macro_path(&em.mac.path, "concat") {
        return None;
    }
    let parser = syn::punctuated::Punctuated::<syn::Expr, syn::token::Comma>::parse_terminated;
    let args = syn::parse::Parser::parse2(parser, em.mac.tokens).ok()?;
    let mut iter = args.iter();
    let first = iter.next()?;
    let syn::Expr::Macro(env_mac) = first else {
        return None;
    };
    if !is_std_or_bare_macro_path(&env_mac.mac.path, "env") {
        return None;
    }
    let env_key: syn::LitStr = syn::parse2(env_mac.mac.tokens.clone()).ok()?;
    if env_key.value() != "OUT_DIR" {
        return None;
    }
    let mut suffix = String::new();
    for arg in iter {
        let syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(s),
            ..
        }) = arg
        else {
            return None;
        };
        suffix.push_str(&s.value());
    }
    let stripped = if cfg!(windows) {
        suffix.strip_prefix('/').or_else(|| suffix.strip_prefix('\\'))
    } else {
        if suffix.contains('\\') {
            return None;
        }
        suffix.strip_prefix('/')
    }?;
    let trimmed = stripped.trim_start_matches('/');
    if trimmed.is_empty()
        || Path::new(trimmed).components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return None;
    }
    Some(trimmed.to_string())
}

struct OutDirMacroShadowCheck {
    shadowed: bool,
}

impl<'ast> Visit<'ast> for OutDirMacroShadowCheck {
    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if let Some(id) = &node.ident
            && (id == "concat" || id == "env")
        {
            self.shadowed = true;
        }
        syn::visit::visit_item_macro(self, node);
    }

    fn visit_use_rename(&mut self, node: &'ast syn::UseRename) {
        if node.rename == "concat" || node.rename == "env" {
            self.shadowed = true;
        }
    }

    fn visit_use_name(&mut self, node: &'ast syn::UseName) {
        if node.ident == "concat" || node.ident == "env" {
            self.shadowed = true;
        }
    }
}

pub(super) fn file_shadows_out_dir_macros(file: &syn::File) -> bool {
    let mut chk = OutDirMacroShadowCheck { shadowed: false };
    chk.visit_file(file);
    chk.shadowed
}
