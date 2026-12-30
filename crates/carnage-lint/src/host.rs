//! Narrow host boundary decoupling `carnage-lint` from the `carnage` build/daemon engine.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use syn::{Attribute, Block, File, Signature, Visibility};

pub type ImpureTestCollector = fn(&str, &File, &mut BTreeSet<String>);

#[derive(Debug, Clone)]
pub struct LintCrate {
    pub name: String,
    pub lib_name: String,
    pub edition: String,
    pub manifest_dir: PathBuf,
    pub src_root: PathBuf,
    pub is_bin_only: bool,
    pub deps: Vec<String>,
    pub rdeps: Vec<String>,
    pub rs_files: Vec<PathBuf>,
    pub integration_test_files: Vec<PathBuf>,
    pub build_deps: Vec<String>,
    pub build_script_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct LintWorkspace {
    pub root: PathBuf,
    pub target_dir: PathBuf,
    pub crates: BTreeMap<String, LintCrate>,
}

impl LintWorkspace {
    pub fn has_build_rdeps(&self, crate_name: &str) -> bool {
        self.crates.values().any(|c| c.build_deps.iter().any(|d| d == crate_name))
    }
}

pub trait LintHost {
    fn discover_workspace(&self, workspace: &Path) -> Result<LintWorkspace, String>;
    fn cache_dir(&self, workspace: &Path) -> PathBuf;
    fn ensure_cache_dir(&self, workspace: &Path) -> Result<PathBuf, String>;
    fn collect_rs_files(&self, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String>;
    fn captured_build_script_stdout(&self, ws_root: &Path, info: &LintCrate) -> Option<String>;
    fn crate_has_ast_dynamic_include_or_unresolved_path(
        &self,
        ws_root: &Path,
        info: &LintCrate,
    ) -> bool;
    fn check_sig_and_body_eligibility(
        &self,
        vis: &Visibility,
        attrs: &[Attribute],
        sig: &Signature,
        block: &Block,
    ) -> Result<(), &'static str>;
    fn impure_test_collector(&self) -> Option<ImpureTestCollector>;
}
