//! Thin host adapter connecting `carnage` core state to the standalone `carnage-lint` crate.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub use carnage_lint::analyze::{
    AnalyzeReport, AstAuditVisitor, BuildConfigGap, DependencyAudit, DependencyResult,
    SansIoHotspot, VelocityHotspot, audit_build_config, audit_formal_workspace,
    check_pub_fanout_hotspot, dependency_closures, has_workspace_dep_glob, host_target_triple,
    is_test_source_path, offline_metadata, parse_cargo_lock_dep_names, parse_cargo_metadata,
    ratchet_read_only, run_analyze_with_host, run_ratchet_with_host,
    run_ratchet_with_unlock_and_host,
};
pub use carnage_lint::ratchet::{
    RATCHET_HEADER, RatchetResult, count_ratchet_categories, evaluate_ratchet,
    evaluate_ratchet_with_locks, format_category_breakdown, format_ratchet_txt,
    format_ratchet_txt_with_locks, parse_ratchet_locks, parse_ratchet_txt,
};
use carnage_lint::host::{ImpureTestCollector, LintCrate, LintHost, LintWorkspace};
use syn::{Attribute, Block, Signature, Visibility};

use crate::build_inputs::BuildInputSnapshot;
use crate::workspace::{CrateInfo, WorkspaceState, cache_dir, collect_rs_files, ensure_cache_dir};

struct CarnageLintHost;

fn lint_crate_to_info(c: &LintCrate) -> CrateInfo {
    CrateInfo {
        name: c.name.clone(),
        lib_name: c.lib_name.clone(),
        edition: c.edition.clone(),
        manifest_dir: c.manifest_dir.clone(),
        src_root: c.src_root.clone(),
        is_bin_only: c.is_bin_only,
        deps: c.deps.clone(),
        rdeps: c.rdeps.clone(),
        rs_files: c.rs_files.clone(),
        integration_test_files: c.integration_test_files.clone(),
        shared_target_files: BTreeSet::new(),
        has_unresolved_refs: true,
        build_deps: c.build_deps.clone(),
        build_script_paths: c.build_script_paths.clone(),
        renamed_deps: Vec::new(),
    }
}

fn minimal_state_for(ws_root: &Path) -> WorkspaceState {
    WorkspaceState {
        root: ws_root.to_path_buf(),
        target_dir: ws_root.join("target"),
        crates: BTreeMap::new(),
        file_to_crate: BTreeMap::new(),
        fingerprints: BTreeMap::new(),
        stamps: BTreeMap::new(),
        build_inputs: BuildInputSnapshot::default(),
        rustc_invocations: WorkspaceState::load_captured_invocations(ws_root),
    }
}

impl LintHost for CarnageLintHost {
    fn discover_workspace(&self, workspace: &Path) -> Result<LintWorkspace, String> {
        let state = WorkspaceState::discover_structure(workspace)?;
        let crates = state
            .crates
            .into_iter()
            .map(|(k, c)| {
                (
                    k,
                    LintCrate {
                        name: c.name,
                        lib_name: c.lib_name,
                        edition: c.edition,
                        manifest_dir: c.manifest_dir,
                        src_root: c.src_root,
                        is_bin_only: c.is_bin_only,
                        deps: c.deps,
                        rdeps: c.rdeps,
                        rs_files: c.rs_files,
                        integration_test_files: c.integration_test_files,
                        build_deps: c.build_deps,
                        build_script_paths: c.build_script_paths,
                    },
                )
            })
            .collect();
        Ok(LintWorkspace {
            root: state.root,
            target_dir: state.target_dir,
            crates,
        })
    }

    fn cache_dir(&self, workspace: &Path) -> PathBuf {
        cache_dir(workspace)
    }

    fn ensure_cache_dir(&self, workspace: &Path) -> Result<PathBuf, String> {
        ensure_cache_dir(workspace)
    }

    fn collect_rs_files(&self, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
        collect_rs_files(dir, out)
    }

    fn captured_build_script_stdout(&self, ws_root: &Path, info: &LintCrate) -> Option<String> {
        let state = minimal_state_for(ws_root);
        state.captured_build_script_stdout(&lint_crate_to_info(info))
    }

    fn crate_has_ast_dynamic_include_or_unresolved_path(
        &self,
        ws_root: &Path,
        info: &LintCrate,
    ) -> bool {
        let state = minimal_state_for(ws_root);
        state.crate_has_ast_dynamic_include_or_unresolved_path(&lint_crate_to_info(info))
    }

    fn check_sig_and_body_eligibility(
        &self,
        vis: &Visibility,
        attrs: &[Attribute],
        sig: &Signature,
        block: &Block,
    ) -> Result<(), &'static str> {
        crate::gate::check_sig_and_body_eligibility(vis, attrs, sig, block)
    }

    fn impure_test_collector(&self) -> Option<ImpureTestCollector> {
        Some(crate::test_purity::collect_impure_unit_tests)
    }
}

pub fn run_analyze(workspace: &Path) -> Result<AnalyzeReport, String> {
    run_analyze_with_host(workspace, &CarnageLintHost)
}

pub fn run_ratchet(
    workspace: &Path,
    update: bool,
    check_only: bool,
) -> Result<RatchetResult, String> {
    run_ratchet_with_host(workspace, update, check_only, &CarnageLintHost)
}

pub fn run_ratchet_with_unlock(
    workspace: &Path,
    update: bool,
    check_only: bool,
    unlock: bool,
) -> Result<RatchetResult, String> {
    run_ratchet_with_unlock_and_host(
        workspace,
        update,
        check_only,
        unlock,
        &std::collections::BTreeSet::new(),
        &CarnageLintHost,
    )
}

pub fn run_ratchet_with_categories(
    workspace: &Path,
    update: bool,
    check_only: bool,
    unlock: bool,
    categories: &std::collections::BTreeSet<String>,
) -> Result<RatchetResult, String> {
    run_ratchet_with_unlock_and_host(
        workspace,
        update,
        check_only,
        unlock,
        categories,
        &CarnageLintHost,
    )
}

#[cfg(test)]
mod tests;
