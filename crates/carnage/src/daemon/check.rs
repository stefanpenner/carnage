use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;


use super::*;

impl ResidentWorker {
    pub(super) fn refresh_analysis_after_edit(&mut self, external_refs_changed: bool) {
        if external_refs_changed {
            let extras = self.state.collect_extras();
            self.extras_rebuilds += 1;
            for p in extras.file_to_crates.keys() {
                if !self.stamps.contains_key(p)
                    && let Some(st) = read_stamp(p)
                {
                    self.stamps.insert(p.clone(), st);
                }
            }
            self.file_to_crates = extras.file_to_crates;
            self.included_files = extras.included_files;
            self.path_attr_files = extras.path_attr_files;
            self.dynamic_include_crates = extras.dynamic_include_crates;
            self.unresolved_path_crates = extras.unresolved_path_crates;
            self.ambiguous_test_target_crates = extras.ambiguous_test_target_crates;
        }
        self.test_analysis_dirty = true;
    }

    /// Refresh stamps and fingerprints ONLY for files owned exclusively by crates in `scope_closure`
    /// so a package-scoped fallback never absorbs unverified dirty edits in unrelated crates.
    pub(super) fn refresh_scoped_after_fallback(
        &mut self,
        scope_closure: &BTreeSet<String>,
        client_env: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<String>, String> {
        let mut changed_crates = Vec::new();
        let mut external_refs_changed = false;
        let scoped_paths: Vec<(PathBuf, BTreeSet<String>)> = self
            .file_to_crates
            .iter()
            .filter(|(_, owners)| {
                !owners.is_empty() && owners.iter().all(|c| scope_closure.contains(c))
            })
            .map(|(p, o)| (p.clone(), o.clone()))
            .collect();
        for (path, owners) in scoped_paths {
            let Some(new_stamp) = read_stamp(&path) else {
                continue;
            };
            if self.stamps.get(&path) == Some(&new_stamp) {
                continue;
            }
            if path.extension().and_then(|s| s.to_str()) == Some("rs")
                && let Ok(src) = fs::read_to_string(&path)
                && let Ok(fp) = fingerprint_source(&src)
            {
                if self
                    .state
                    .fingerprints
                    .get(&path)
                    .is_none_or(|prev| {
                        prev.external_refs_hash.is_empty()
                            || prev.external_refs_hash != fp.external_refs_hash
                    })
                {
                    external_refs_changed = true;
                }
                self.state.fingerprints.insert(path.clone(), fp);
            }
            self.stamps.insert(path, new_stamp);
            for c in owners {
                if !changed_crates.contains(&c) {
                    changed_crates.push(c);
                }
            }
        }
        // Reload captured rustc invocations and merge `.d` dep-info so newly added
        // `include_bytes!`/`include_str!`/`env!`/`option_env!` dependencies in scoped
        // packages are immediately tracked.
        self.state.rustc_invocations = WorkspaceState::load_captured_invocations(&self.root);
        merge_dep_info_into_build_inputs(
            &self.state.crates,
            &self.state.file_to_crate,
            &self.state.rustc_invocations,
            &mut self.state.build_inputs,
            client_env,
        );
        if !changed_crates.is_empty() {
            self.refresh_analysis_after_edit(external_refs_changed);
            if self.state.crates.len() > 1 {
                self.symbols = SymbolIndex::build(&self.state);
            }
            self.invalidate_hot_runner();
        }
        Ok(changed_crates)
    }

    pub(super) fn ensure_test_analysis_fresh(&mut self) {
        if !self.test_analysis_dirty {
            return;
        }
        self.unresolved_test_macro_crates = collect_unresolved_test_macro_crates(&self.state);
        self.callgraph = CallGraph::build(&self.state);
        self.enrich_callgraph_from_driver();
        self.test_analysis_dirty = false;
    }

    /// Fast synchronous refresh after a fallback check/test when no files were
    /// added/deleted and Cargo manifests did not change: only re-fingerprints
    /// the files whose `(mtime, len)` actually changed, skipping `cargo metadata`
    /// and re-parsing all unchanged workspace files. Falls back to `refresh_full()`
    /// if any manifest changed, any file disappeared, or any parse fails.
    pub(super) fn refresh_after_fallback(
        &mut self,
        client_env: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<String>, String> {
        if self.build_input_change(client_env).is_some() {
            return self.refresh_full(client_env);
        }
        let mut changed_files: Vec<(PathBuf, BTreeSet<String>)> = Vec::new();
        for (path, owners) in &self.file_to_crates {
            let Some(new_stamp) = read_stamp(path) else {
                return self.refresh_full(client_env);
            };
            if self.stamps.get(path) != Some(&new_stamp) {
                changed_files.push((path.clone(), owners.clone()));
            }
        }
        // If no tracked .rs file changed (e.g. Cargo.toml edit or new file), or if any
        // non-.rs / `include!`-referenced / `#[path]` / multi-crate shared file changed,
        // do a full discovery so included file graphs and stamps stay exact.
        if changed_files.is_empty()
            || changed_files.iter().any(|(p, owners)| {
                owners.len() > 1
                    || p.extension().and_then(|s| s.to_str()) != Some("rs")
                    || self.included_files.contains(p)
                    || self.path_attr_files.contains(p)
            })
        {
            return self.refresh_full(client_env);
        }
        let mut changed_crates: Vec<String> = Vec::new();
        let mut external_refs_changed = false;
        for (path, owners) in &changed_files {
            let Ok(src) = fs::read_to_string(path) else {
                return self.refresh_full(client_env);
            };
            let Ok(fp) = fingerprint_source(&src) else {
                return self.refresh_full(client_env);
            };
            let Some(stamp) = read_stamp(path) else {
                return self.refresh_full(client_env);
            };
            if self.state.fingerprints.get(path).is_none_or(|prev| {
                prev.external_refs_hash.is_empty()
                    || prev.external_refs_hash != fp.external_refs_hash
            }) {
                external_refs_changed = true;
            }
            self.state.fingerprints.insert(path.clone(), fp);
            self.stamps.insert(path.clone(), stamp);
            for crate_name in owners {
                if !changed_crates.contains(crate_name) {
                    changed_crates.push(crate_name.clone());
                }
            }
        }
        // Refresh captured rustc invocations and merge `.d` dep-info so newly added
        // `include_bytes!`/`include_str!`/`env!`/`option_env!` dependencies are tracked.
        self.state.rustc_invocations = WorkspaceState::load_captured_invocations(&self.root);
        merge_dep_info_into_build_inputs(
            &self.state.crates,
            &self.state.file_to_crate,
            &self.state.rustc_invocations,
            &mut self.state.build_inputs,
            client_env,
        );
        // Rebuild extras only when external refs changed; callgraph/test-macro refresh stays lazy.
        self.refresh_analysis_after_edit(external_refs_changed);
        if self.state.crates.len() > 1 {
            self.symbols = SymbolIndex::build(&self.state);
        }
        self.invalidate_hot_runner();
        Ok(changed_crates)
    }

    pub(super) fn refresh_full(
        &mut self,
        client_env: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<String>, String> {
        let mut state = WorkspaceState::discover(&self.root)?;
        if let Some(env_map) = client_env {
            state.build_inputs.env = crate::build_inputs::filter_build_env(
                env_map.iter().map(|(k, v)| (k.clone(), v.clone())),
            );
            let watched_keys: Vec<String> =
                state.build_inputs.watched_env.keys().cloned().collect();
            for var in watched_keys {
                state
                    .build_inputs
                    .watched_env
                    .insert(var.clone(), env_map.get(&var).cloned());
            }
        }
        let extras = state.collect_extras();
        self.extras_rebuilds += 1;
        let changed_crates = diff_changed_crates(
            &self.state,
            &self.file_to_crates,
            &state,
            &extras.file_to_crates,
        );
        state.save()?;
        self.stamps = collect_stamps(&state, &extras.file_to_crates);
        self.cargo_config_hashes =
            crate::workspace::snapshot_cargo_configs(&self.root, &state.crates);
        self.file_to_crates = extras.file_to_crates;
        self.included_files = extras.included_files;
        self.path_attr_files = extras.path_attr_files;
        self.dynamic_include_crates = extras.dynamic_include_crates;
        self.unresolved_path_crates = extras.unresolved_path_crates;
        self.ambiguous_test_target_crates = extras.ambiguous_test_target_crates;
        self.test_analysis_dirty = true;
        self.symbols = if state.crates.len() > 1 {
            SymbolIndex::build(&state)
        } else {
            SymbolIndex::default()
        };
        self.invalidate_hot_runner();
        self.state = state;
        self.refresh_driver_health_cache();
        Ok(changed_crates)
    }

    /// Scan ONLY files whose mtime/len changed since last check, then run T1 gate.
    /// When `scope_crates` is `Some`, only files belonging to crates in that closure are scanned
    /// so unrelated crates keep their unabsorbed disk edits intact.
    /// Never returns early on an interface-gate fallback before verifying all remaining files in scope.
    pub(super) fn scan_changes_for(
        &self,
        scope_crates: Option<&BTreeSet<String>>,
        client_env: Option<&BTreeMap<String, String>>,
    ) -> Result<ScanChanges, String> {
        let ineligible_fallback = |reason: String| ScanChanges {
            updated_fps: Vec::new(),
            edited_crates: Vec::new(),
            changed_fn_details: Vec::new(),
            changed_tests: Vec::new(),
            fallback: Some(reason),
            fallback_crates: Vec::new(),
            fallback_fps: Vec::new(),
            symbol_cutoff_eligible: false,
            external_refs_changed: true,
        };
        if let Some(reason) = self.build_input_change(client_env) {
            return Ok(ineligible_fallback(reason));
        }
        let mut updated_fps = Vec::new();
        let mut edited_crates = Vec::new();
        let mut changed_fn_details = Vec::new();
        let mut changed_tests = Vec::new();
        let mut first_fallback: Option<String> = None;
        let mut fallback_crates = Vec::new();
        let mut fallback_fps = Vec::new();
        let mut symbol_cutoff_eligible = true;
        let mut external_refs_changed = false;

        for (path, owners) in &self.file_to_crates {
            if let Some(allowed) = scope_crates
                && !owners.iter().any(|c| allowed.contains(c))
            {
                continue;
            }
            let Some(new_stamp) = read_stamp(path) else {
                return Ok(ineligible_fallback(format!("file missing: {}", path.display())));
            };
            if self.stamps.get(path) == Some(&new_stamp) {
                continue;
            }
            if owners.len() > 1 {
                return Ok(ineligible_fallback(format!(
                    "shared included file changed: {}",
                    path.display()
                )));
            }
            if path.extension().and_then(|s| s.to_str()) != Some("rs")
                || self.included_files.contains(path)
            {
                return Ok(ineligible_fallback(format!(
                    "included file changed: {}",
                    path.display()
                )));
            }
            if self.path_attr_files.contains(path) {
                return Ok(ineligible_fallback(format!(
                    "#[path] module file changed: {}",
                    path.display()
                )));
            }
            let Some(crate_name) = owners.iter().next() else {
                continue;
            };
            let src = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let curr_fp = match fingerprint_source(&src) {
                Ok(fp) => fp,
                Err(e) => {
                    return Ok(ineligible_fallback(format!(
                        "parse error in {}: {e}",
                        path.display()
                    )));
                }
            };
            let Some(prev_fp) = self.state.fingerprints.get(path) else {
                return Ok(ineligible_fallback("missing fingerprint".into()));
            };
            if prev_fp.external_refs_hash.is_empty()
                || prev_fp.external_refs_hash != curr_fp.external_refs_hash
            {
                external_refs_changed = true;
            }
            match evaluate_gate(prev_fp, &curr_fp) {
                GateDecision::NoChange => {
                    updated_fps.push((path.clone(), crate_name.clone(), curr_fp));
                }
                GateDecision::BodyOnly { changed_fns } => {
                    if self.state.has_build_rdeps(crate_name) {
                        return Ok(ineligible_fallback(format!(
                            "build-dependency crate `{crate_name}` edited"
                        )));
                    }
                    if !edited_crates.contains(crate_name) {
                        edited_crates.push(crate_name.clone());
                    }
                    for f in changed_fns {
                        let qual = format!("{crate_name}::{f}");
                        let body_hash = curr_fp
                            .private_bodies
                            .get(&f)
                            .cloned()
                            .unwrap_or_default();
                        changed_fn_details.push((qual, path.clone(), body_hash));
                    }
                    updated_fps.push((path.clone(), crate_name.clone(), curr_fp));
                }
                GateDecision::TestOnly {
                    changed_tests: tests,
                } => {
                    if !edited_crates.contains(crate_name) {
                        edited_crates.push(crate_name.clone());
                    }
                    let cinfo = self.state.crates.get(crate_name);
                    if let Some(c) = cinfo
                        && c.is_integration_test_file(path)
                    {
                        let Some((target, mod_prefix)) = c.integration_test_target_and_prefix(path)
                        else {
                            return Ok(ineligible_fallback(format!(
                                "test edit in integration helper module: {}",
                                path.display()
                            )));
                        };
                        let test_target = TestTarget::Integration(target);
                        for t in tests {
                            let libtest_path = if mod_prefix.is_empty() {
                                t
                            } else {
                                format!("{mod_prefix}::{t}")
                            };
                            let cg_qual = test_target.qualified(crate_name, "", &libtest_path);
                            changed_tests.push((
                                crate_name.clone(),
                                test_target.clone(),
                                libtest_path,
                                cg_qual,
                            ));
                        }
                    } else if let Some(c) = cinfo
                        && !c.bin_targets_for_file(path).is_empty()
                    {
                        let bins = c.bin_targets_for_file(path);
                        for (bin_name, mod_prefix) in bins {
                            let test_target = TestTarget::Bin(bin_name);
                            for t in &tests {
                                let libtest_path = if mod_prefix.is_empty() {
                                    t.clone()
                                } else {
                                    format!("{mod_prefix}::{t}")
                                };
                                let cg_qual = test_target.qualified(crate_name, "", &libtest_path);
                                changed_tests.push((
                                    crate_name.clone(),
                                    test_target.clone(),
                                    libtest_path,
                                    cg_qual,
                                ));
                            }
                        }
                    } else {
                        for t in tests {
                            let libtest_path = libtest_path_for_file(cinfo, path, &t);
                            let cg_qual = TestTarget::Lib.qualified(crate_name, "", &libtest_path);
                            changed_tests.push((
                                crate_name.clone(),
                                TestTarget::Lib,
                                libtest_path,
                                cg_qual,
                            ));
                        }
                    }
                    updated_fps.push((path.clone(), crate_name.clone(), curr_fp));
                }
                GateDecision::Fallback { reason } => {
                    if self.state.has_build_rdeps(crate_name)
                        || self
                            .state
                            .crates
                            .get(crate_name)
                            .is_some_and(|c| c.is_integration_test_file(path))
                    {
                        symbol_cutoff_eligible = false;
                    }
                    if first_fallback.is_none() {
                        first_fallback = Some(reason);
                    }
                    if !fallback_crates.contains(crate_name) {
                        fallback_crates.push(crate_name.clone());
                    }
                    fallback_fps.push((path.clone(), crate_name.clone(), curr_fp));
                }
            }
        }
        Ok(ScanChanges {
            updated_fps,
            edited_crates,
            changed_fn_details,
            changed_tests,
            fallback: first_fallback,
            fallback_crates,
            fallback_fps,
            symbol_cutoff_eligible,
            external_refs_changed,
        })
    }

    pub(super) fn handle_check(
        &mut self,
        package: Option<&str>,
        color: bool,
        client_env: Option<&BTreeMap<String, String>>,
    ) -> Result<CheckReport, String> {
        let total_t0 = Instant::now();
        let gate_t0 = Instant::now();
        let scope_closure = match package {
            Some(pkg) => match self.package_closure(pkg) {
                Some(c) => Some(c),
                None => {
                    let gate_ms = gate_t0.elapsed().as_secs_f64() * 1000.0;
                    let rustc_t0 = Instant::now();
                    let (ok, stderr) =
                        run_cargo_check_with_capture_opts(&self.root, Some(pkg), color, client_env)?;
                    let rustc_ms = rustc_t0.elapsed().as_secs_f64() * 1000.0;
                    return Ok(CheckReport {
                        mode: "fallback-full".into(),
                        elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                        gate_ms,
                        rustc_ms,
                        edited_crates: Vec::new(),
                        skipped_rdeps: Vec::new(),
                        changed_fns: Vec::new(),
                        fallback_reason: Some(format!("unknown package: {pkg}")),
                        ok,
                        stderr,
                    });
                }
            },
            None => None,
        };
        let ScanChanges {
            updated_fps,
            edited_crates,
            changed_fn_details,
            changed_tests,
            fallback,
            fallback_crates,
            fallback_fps,
            symbol_cutoff_eligible,
            external_refs_changed,
        } = self.scan_changes_for(scope_closure.as_ref(), client_env)?;
        let gate_ms = gate_t0.elapsed().as_secs_f64() * 1000.0;
        let is_test_only = !changed_tests.is_empty() && changed_fn_details.is_empty();
        let has_dynamic_in_scope = match &scope_closure {
            Some(closure) => closure
                .iter()
                .any(|c| self.dynamic_include_crates.contains(c)),
            None => !self.dynamic_include_crates.is_empty(),
        };
        let has_unresolved_path_in_scope = match &scope_closure {
            Some(closure) => closure
                .iter()
                .any(|c| self.unresolved_path_crates.contains(c)),
            None => !self.unresolved_path_crates.is_empty(),
        };
        let fallback = fallback.or_else(|| {
            if has_dynamic_in_scope {
                Some("workspace uses dynamic or missing include!(...)".into())
            } else if has_unresolved_path_in_scope {
                Some("workspace uses unresolved #[path = ...]".into())
            } else {
                None
            }
        });

        if let Some(reason) = fallback {
            // Salsa-style early cutoff (credit: https://salsa-rs.github.io/salsa/):
            // ONLY permitted on full workspace checks when EVERY dirty file was a clean `.rs`
            // interface-gate edit, NO dynamic includes or unresolved `#[path]` crates exist,
            // NO opaque interface changed, and NO edited crate is a build-dependency.
            let can_try_symbol_cutoff = package.is_none()
                && symbol_cutoff_eligible
                && self.state.crates.len() > 1
                && !has_dynamic_in_scope
                && !has_unresolved_path_in_scope
                && !fallback_crates.is_empty()
                && !external_refs_changed;
            let (new_symbols, scoped) = if can_try_symbol_cutoff {
                let ns = SymbolIndex::build(&self.state);
                if has_opaque_symbol_change(&self.symbols, &ns) {
                    (None, Vec::new())
                } else {
                    let impacted = impacted_crates_for_symbol_diff(&self.symbols, &ns);
                    let mut all_dirty: BTreeSet<String> = edited_crates.iter().cloned().collect();
                    all_dirty.extend(fallback_crates.iter().cloned());
                    // Every fallback crate MUST be explained by the exported symbol diff;
                    // otherwise an untracked interface surface changed -> fail closed.
                    let all_explained = fallback_crates.iter().all(|c| impacted.contains(c));
                    if !all_explained || impacted.is_empty() {
                        (None, Vec::new())
                    } else {
                        let mut sc_set: BTreeSet<String> = all_dirty.clone();
                        for c in &impacted {
                            sc_set.insert(c.clone());
                            // Propagate transitive rdeps of impacted downstream crates
                            // (e.g. re-export chains) while keeping 0-ref defining crates isolated.
                            if !fallback_crates.contains(c) {
                                sc_set.extend(self.state.transitive_rdeps(c));
                            }
                        }
                        if sc_set.iter().any(|c| self.state.has_build_rdeps(c)) {
                            (None, Vec::new())
                        } else {
                            (Some(ns), sc_set.into_iter().collect())
                        }
                    }
                }
            } else {
                (None, Vec::new())
            };
            if let Some(new_symbols) = new_symbols
                && !scoped.is_empty()
                && scoped.len() < self.state.crates.len()
            {
                let rustc_t0 = Instant::now();
                let mut symbol_dep_infos = Vec::new();
                let mut symbol_used_cargo_capture = false;
                let (ok, stderr, mode) = if scoped.len() == 1
                    && let Some(cinfo) = self.state.crates.get(&scoped[0])
                    && self.state.captured_rustc_for(cinfo).is_some()
                {
                    let scratch_dir = crate::workspace::cache_dir(&self.root).join("scratch");
                    let _ = fs::create_dir_all(&scratch_dir);
                    let direct = run_direct_rustc_check_with_dep_info(
                        &self.state,
                        cinfo,
                        &[],
                        &scratch_dir,
                        color,
                        client_env,
                    )?;
                    if direct.ok {
                        symbol_dep_infos = direct.dep_infos;
                    }
                    (direct.ok, direct.stderr, "daemon-symbol-direct")
                } else {
                    let cache = crate::workspace::ensure_cache_dir(&self.root)?;
                    let cap_dir = WorkspaceState::capture_dir(&self.root);
                    let _ = fs::create_dir_all(&cap_dir);
                    let capture_target = cache.join("capture-target");
                    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
                    let mut cmd = Command::new("cargo");
                    cmd.args(["check", "--keep-going"]);
                    for c in &scoped {
                        cmd.args(["-p", c]);
                    }
                    for flag in crate::check::cargo_lock_offline_flags(&self.root) {
                        cmd.arg(flag);
                    }
                    if color {
                        cmd.arg("--color=always");
                    }
                    if let Some(env_map) = client_env {
                        crate::check::apply_build_env(&mut cmd, env_map);
                    }
                    crate::check::apply_cached_macos_sdkroot(&mut cmd);
                    let out = cmd
                        .current_dir(&self.root)
                        .env("CARGO_TARGET_DIR", &capture_target)
                        .env("RUSTC_WRAPPER", "")
                        .env("CARGO_BUILD_RUSTC_WRAPPER", "")
                        .env("RUSTC_WORKSPACE_WRAPPER", &exe)
                        .env("CARNAGE_CAPTURE_DIR", &cap_dir)
                        .output()
                        .map_err(|e| format!("scoped cargo check: {e}"))?;
                    symbol_used_cargo_capture = true;
                    (
                        out.status.success(),
                        String::from_utf8_lossy(&out.stderr).into_owned(),
                        "daemon-symbol-scoped",
                    )
                };
                let rustc_ms = rustc_t0.elapsed().as_secs_f64() * 1000.0;
                if ok {
                    let dep_changed = if symbol_used_cargo_capture {
                        self.state.rustc_invocations =
                            WorkspaceState::load_captured_invocations(&self.root);
                        merge_dep_info_into_build_inputs(
                            &self.state.crates,
                            &self.state.file_to_crate,
                            &self.state.rustc_invocations,
                            &mut self.state.build_inputs,
                            client_env,
                        )
                    } else {
                        merge_emitted_dep_infos_into_build_inputs(
                            &self.state.crates,
                            &self.state.file_to_crate,
                            &symbol_dep_infos,
                            &mut self.state.build_inputs,
                            client_env,
                        )
                    };
                    self.symbols = new_symbols;
                    // Commit ONLY stamps & fingerprints for files verified in `scoped` —
                    // never absorb unverified files from skipped crates.
                    for (p, cname, fp) in updated_fps.into_iter().chain(fallback_fps) {
                        if scoped.contains(&cname) {
                            if let Some(st) = read_stamp(&p) {
                                self.stamps.insert(p.clone(), st);
                            }
                            if let Some(ws_st) = crate::workspace::read_file_stamp(&p) {
                                self.state.stamps.insert(p.clone(), ws_st);
                            }
                            self.state.fingerprints.insert(p, fp);
                        }
                    }
                    if dep_changed {
                        let _ = self.state.save();
                    }
                    self.test_analysis_dirty = true;
                    self.invalidate_hot_runner();
                    let affected = self.affected_crates(&scoped);
                    self.test_session.demote_affected(&affected, None);
                }
                let skipped_rdeps: Vec<String> = self
                    .state
                    .crates
                    .keys()
                    .filter(|k| !scoped.contains(k))
                    .cloned()
                    .collect();
                return Ok(CheckReport {
                    mode: mode.into(),
                    elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                    gate_ms,
                    rustc_ms,
                    edited_crates: scoped,
                    skipped_rdeps,
                    changed_fns: Vec::new(),
                    fallback_reason: Some(reason),
                    ok,
                    stderr,
                });
            }

            let rustc_t0 = Instant::now();
            let (ok, stderr) =
                run_cargo_check_with_capture_opts(&self.root, package, color, client_env)?;
            let rustc_ms = rustc_t0.elapsed().as_secs_f64() * 1000.0;
            if ok {
                if let Some(ref closure) = scope_closure {
                    // Only commit interface-changed stamps on `-p <pkg>` fallback when no
                    // workspace crate outside `closure` depends on any crate in `closure`;
                    // otherwise leave `closure` unabsorbed so the next workspace check validates
                    // downstream consumers.
                    if !self.closure_has_external_rdeps(closure)
                        && self.build_input_change(client_env).is_none()
                    {
                        let changed = self.refresh_scoped_after_fallback(closure, client_env)?;
                        let affected = if changed.is_empty() {
                            closure.clone()
                        } else {
                            self.affected_crates(&changed)
                        };
                        self.test_session.demote_affected(&affected, None);
                    } else {
                        self.test_session.demote_affected(closure, None);
                    }
                } else {
                    let _ = self.refresh_after_fallback(client_env)?;
                    self.test_session.demote_all_verified();
                }
            }
            return Ok(CheckReport {
                mode: "fallback-full".into(),
                elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                gate_ms,
                rustc_ms,
                edited_crates: Vec::new(),
                skipped_rdeps: Vec::new(),
                changed_fns: Vec::new(),
                fallback_reason: Some(reason),
                ok,
                stderr,
            });
        }

        if edited_crates.is_empty() {
            for (p, _, fp) in updated_fps {
                if let Some(st) = read_stamp(&p) {
                    self.stamps.insert(p.clone(), st);
                }
                self.state.fingerprints.insert(p, fp);
            }
            return Ok(CheckReport {
                mode: "daemon-no-change".into(),
                elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                gate_ms,
                rustc_ms: 0.0,
                edited_crates,
                skipped_rdeps: Vec::new(),
                changed_fns: Vec::new(),
                fallback_reason: None,
                ok: true,
                stderr: String::new(),
            });
        }

        let rustc_t0 = Instant::now();
        let scratch_dir = crate::workspace::ensure_cache_dir(&self.root)?.join("scratch");
        fs::create_dir_all(&scratch_dir).map_err(|e| format!("scratch dir: {e}"))?;

        let mut skipped_rdeps = Vec::new();
        let mut all_used_driver = !edited_crates.is_empty();
        let mut combined_stderr = String::new();
        let mut emitted_dep_infos = Vec::new();
        for cname in &edited_crates {
            let cinfo = self
                .state
                .crates
                .get(cname)
                .cloned()
                .ok_or_else(|| format!("unknown crate {cname}"))?;
            for rdep in self.state.transitive_rdeps(cname) {
                if !edited_crates.contains(&rdep) && !skipped_rdeps.contains(&rdep) {
                    skipped_rdeps.push(rdep);
                }
            }
            let crate_files: Vec<PathBuf> = updated_fps
                .iter()
                .filter(|(p, c, _)| c == cname && !cinfo.is_integration_test_file(p))
                .map(|(p, _, _)| p.clone())
                .collect();
            let crate_fns: Vec<String> = changed_fn_details
                .iter()
                .filter(|(_, p, _)| !cinfo.is_integration_test_file(p))
                .filter_map(|(q, _, _)| q.strip_prefix(&format!("{cname}::")).map(str::to_string))
                .collect();

            let mut crate_used_driver = false;
            let direct = self.check_single_crate(
                &cinfo,
                &scratch_dir,
                &crate_fns,
                &crate_files,
                &mut crate_used_driver,
                color,
                client_env,
            )?;
            all_used_driver &= crate_used_driver;
            combined_stderr.push_str(&direct.stderr);
            if !direct.ok {
                let mut report_fns: Vec<String> =
                    changed_fn_details.into_iter().map(|(q, _, _)| q).collect();
                report_fns.extend(changed_tests.into_iter().map(|(_, _, _, q)| q));
                return Ok(CheckReport {
                    mode: if is_test_only {
                        "daemon-test-only-error".into()
                    } else if crate_used_driver {
                        "daemon-driver-error".into()
                    } else {
                        "daemon-body-only-error".into()
                    },
                    elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                    gate_ms,
                    rustc_ms: rustc_t0.elapsed().as_secs_f64() * 1000.0,
                    edited_crates,
                    skipped_rdeps,
                    changed_fns: report_fns,
                    fallback_reason: None,
                    ok: false,
                    stderr: combined_stderr,
                });
            }
            emitted_dep_infos.extend(direct.dep_infos);
        }
        let rustc_ms = rustc_t0.elapsed().as_secs_f64() * 1000.0;

        let dep_changed = merge_emitted_dep_infos_into_build_inputs(
            &self.state.crates,
            &self.state.file_to_crate,
            &emitted_dep_infos,
            &mut self.state.build_inputs,
            client_env,
        );
        for (p, _, fp) in updated_fps {
            if let Some(st) = read_stamp(&p) {
                self.stamps.insert(p.clone(), st);
            }
            if let Some(ws_st) = crate::workspace::read_file_stamp(&p) {
                self.state.stamps.insert(p.clone(), ws_st);
            }
            self.state.fingerprints.insert(p, fp);
        }
        if dep_changed && package.is_none() {
            let _ = self.state.save();
        }
        // Refresh workspace extras only when external refs changed; test analysis stays lazy.
        self.refresh_analysis_after_edit(external_refs_changed);
        // Disk source changed without patching HotRunner; evict so next test run never uses stale code.
        self.invalidate_hot_runner();
        self.edits_handled += 1;
        let affected = self.affected_crates(&edited_crates);
        self.test_session.demote_affected(&affected, None);

        let mut report_fns: Vec<String> =
            changed_fn_details.into_iter().map(|(q, _, _)| q).collect();
        report_fns.extend(changed_tests.into_iter().map(|(_, _, _, q)| q));

        Ok(CheckReport {
            mode: if is_test_only {
                "daemon-test-only".into()
            } else if all_used_driver {
                "daemon-driver-targeted".into()
            } else {
                "daemon-body-only".into()
            },
            elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            gate_ms,
            rustc_ms,
            edited_crates,
            skipped_rdeps,
            changed_fns: report_fns,
            fallback_reason: None,
            ok: true,
            stderr: combined_stderr,
        })
    }


    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_single_crate(
        &mut self,
        cinfo: &crate::workspace::CrateInfo,
        scratch_dir: &Path,
        target_fns: &[String],
        edited_files: &[PathBuf],
        used_driver: &mut bool,
        color: bool,
        client_env: Option<&BTreeMap<String, String>>,
    ) -> Result<DirectCheckOutput, String> {
        let caps = self
            .state
            .captured_rustc_for_edited_files(cinfo, edited_files);
        if let Some(drv) = self.driver.as_mut()
            && caps.len() == 1
            && !target_fns.is_empty()
            && drv.is_compatible(caps[0])
        {
            let policy = crate::driver_client::load_driver_policy(
                &self.state.root,
                &cinfo.manifest_dir,
                edited_files,
            );
            if let Ok((resp, stderr)) = drv.check_targeted_with_policy(
                caps[0],
                &cinfo.lib_name,
                scratch_dir,
                target_fns,
                edited_files,
                client_env,
                policy.as_ref(),
            ) && resp.targeted
            {
                if !resp.ok && (resp.dep_info_reported || client_env.is_none()) {
                    *used_driver = true;
                    let err_msg = if stderr.is_empty() {
                        resp.error
                            .unwrap_or_else(|| "carnage-driver reported error".into())
                    } else {
                        stderr
                    };
                    return Ok(DirectCheckOutput {
                        ok: false,
                        stderr: err_msg,
                        dep_infos: Vec::new(),
                    });
                }
                if resp.ok && resp.dep_info_reported {
                    *used_driver = true;
                    return Ok(DirectCheckOutput {
                        ok: true,
                        stderr,
                        dep_infos: vec![EmittedDepInfo {
                            cwd: caps[0].cwd.clone(),
                            parsed: Ok(ParsedDepInfo {
                                files: resp.dep_files,
                                env_deps: resp.env_deps,
                            }),
                        }],
                    });
                }
            }
        }
        run_direct_rustc_check_with_dep_info(
            &self.state,
            cinfo,
            edited_files,
            scratch_dir,
            color,
            client_env,
        )
    }

}
