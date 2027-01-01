use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;


use super::*;

impl ResidentWorker {
    pub(super) fn handle_test(&mut self, scope: TestScope, stream_opts: StreamOptions<'_>) -> Result<TestReport, String> {
        let total_t0 = Instant::now();
        let gate_t0 = Instant::now();
        self.poll_hot_runner();
        let filter = TestFilter::parse(&scope.test_args);
        let scope_closure = self.scope_closure(&scope);
        let ScanChanges {
            updated_fps,
            edited_crates,
            changed_fn_details,
            changed_tests,
            fallback,
            external_refs_changed,
            ..
        } = self.scan_changes_for(scope_closure.as_ref(), stream_opts.client_env)?;
        let gate_ms = gate_t0.elapsed().as_secs_f64() * 1000.0;

        if let Some(reason) = fallback {
            return self.full_cargo_test(
                &scope,
                reason,
                &[],
                true,
                true,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        // Soundness guard (P0 #5 & #6): dynamic/missing `include!(...)` or unresolved `#[path]`
        // files escape stamp tracking, so fail closed even when no tracked file changed.
        if self.scope_intersects(&scope, &self.dynamic_include_crates) {
            return self.full_cargo_test(
                &scope,
                "crate contains dynamic or missing include!(...)".into(),
                &[],
                true,
                true,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }
        if self.scope_intersects(&scope, &self.unresolved_path_crates) {
            return self.full_cargo_test(
                &scope,
                "crate contains unresolved #[path = ...]".into(),
                &[],
                true,
                true,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }
        if self.scope_intersects(&scope, &self.ambiguous_test_target_crates) {
            return self.full_cargo_test(
                &scope,
                "crate has multiple [[test]] targets sharing one source file".into(),
                &[],
                true,
                true,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        // Materialize callgraph and test-macro analysis before any test decision reads them.
        self.ensure_test_analysis_fresh();

        // Soundness guard (P0 #4): unresolved custom macros in `#[cfg(test)]` / `proptest!`
        // strategy positions hide callees from static call-graph analysis -> fail closed on edits.
        if (!edited_crates.is_empty() || !changed_tests.is_empty())
            && self.scope_intersects(&scope, &self.unresolved_test_macro_crates)
        {
            return self.full_cargo_test(
                &scope,
                "crate contains unresolved custom macro in test/proptest scope".into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        if !changed_tests.is_empty() && !changed_fn_details.is_empty() {
            return self.full_cargo_test(
                &scope,
                "both production and test bodies changed".into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        if !changed_tests.is_empty() {
            if filter.force_full || !self.test_session.can_test_only(&scope) {
                let reason = if filter.force_full {
                    "test args require full cargo test"
                } else {
                    match self.test_session.state_for(&scope) {
                        TestBaselineState::Unverified => "initial test baseline not verified",
                        TestBaselineState::Failed => "previous test run failed",
                        TestBaselineState::Verified => "previous test failures still open",
                    }
                };
                let rep = self.full_cargo_test(
                    &scope,
                    reason.into(),
                    &[],
                    true,
                    false,
                    total_t0,
                    gate_ms,
                    stream_opts,
                )?;
                if rep.ok {
                    self.ensure_hot_runner_warming();
                    self.wait_hot_runner();
                }
                return Ok(rep);
            }
            return self.run_test_only(
                &scope,
                &filter,
                updated_fps,
                edited_crates,
                changed_tests,
                external_refs_changed,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        if edited_crates.is_empty() {
            match self.test_session.no_change_action(&scope) {
                NoChangeTestAction::FullScope(reason) => {
                    let rep = self.full_cargo_test(
                        &scope,
                        reason.into(),
                        &[],
                        false,
                        false,
                        total_t0,
                        gate_ms,
                        stream_opts,
                    )?;
                    if rep.ok {
                        self.ensure_hot_runner_warming();
                        self.wait_hot_runner();
                    }
                    return Ok(rep);
                }
                NoChangeTestAction::ReuseGreen => {
                    self.ensure_hot_runner_warming();
                    let tests_skipped = self
                        .callgraph
                        .tests
                        .iter()
                        .filter(|t| {
                            scope
                                .package
                                .as_ref()
                                .is_none_or(|pkg| pkg == &t.crate_name)
                                && filter.matches(&t.test_name)
                        })
                        .map(|t| t.qualified.clone())
                        .collect();
                    return Ok(TestReport {
                        mode: "daemon-no-change".into(),
                        elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                        gate_ms,
                        rustc_ms: 0.0,
                        cranelift_ms: 0.0,
                        patch_ms: 0.0,
                        run_ms: 0.0,
                        cache_hits: self.clif_hits,
                        cache_misses: self.clif_misses,
                        edited_crates,
                        changed_fns: Vec::new(),
                        tests_run: Vec::new(),
                        tests_passed: Vec::new(),
                        tests_failed: Vec::new(),
                        tests_skipped,
                        fallback_reason: None,
                        ok: true,
                        exit_code: 0,
                        stderr: String::new(),
                    });
                }
            }
        }

        if self.has_integration_test_edit(&updated_fps) {
            return self.full_cargo_test(
                &scope,
                "helper body changed in integration test".into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        if filter.force_full || !self.test_session.can_hot_patch(&scope) {
            let reason = if filter.force_full {
                "test args require full cargo test"
            } else {
                "initial test baseline not verified"
            };
            let rep = self.full_cargo_test(
                &scope,
                reason.into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            )?;
            if rep.ok {
                self.ensure_hot_runner_warming();
                self.wait_hot_runner();
            }
            return Ok(rep);
        }

        // Step 1: Real rustc --emit=metadata (or resident carnage-driver) type/borrow check on ONLY the edited crate(s).
        let rustc_t0 = Instant::now();
        let scratch_dir = crate::workspace::ensure_cache_dir(&self.root)?.join("scratch");
        fs::create_dir_all(&scratch_dir).map_err(|e| format!("scratch dir: {e}"))?;
        let changed_fn_names: Vec<String> =
            changed_fn_details.iter().map(|(q, _, _)| q.clone()).collect();

        let mut emitted_dep_infos = Vec::new();
        for cname in &edited_crates {
            let cinfo = self
                .state
                .crates
                .get(cname)
                .cloned()
                .ok_or_else(|| format!("unknown crate {cname}"))?;
            let crate_fns: Vec<String> = changed_fn_details
                .iter()
                .filter_map(|(q, _, _)| q.strip_prefix(&format!("{cname}::")).map(str::to_string))
                .collect();
            let crate_files: Vec<PathBuf> = updated_fps
                .iter()
                .filter(|(_, c, _)| c == cname)
                .map(|(p, _, _)| p.clone())
                .collect();
            let mut crate_used_driver = false;
            let direct = self.check_single_crate(
                &cinfo,
                &scratch_dir,
                &crate_fns,
                &crate_files,
                &mut crate_used_driver,
                stream_opts.color,
                stream_opts.client_env,
            )?;
            if !direct.ok {
                return Ok(TestReport {
                    mode: if crate_used_driver {
                        "daemon-driver-error".into()
                    } else {
                        "daemon-rustc-error".into()
                    },
                    elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                    gate_ms,
                    rustc_ms: rustc_t0.elapsed().as_secs_f64() * 1000.0,
                    cranelift_ms: 0.0,
                    patch_ms: 0.0,
                    run_ms: 0.0,
                    cache_hits: self.clif_hits,
                    cache_misses: self.clif_misses,
                    edited_crates,
                    changed_fns: changed_fn_names,
                    tests_run: Vec::new(),
                    tests_passed: Vec::new(),
                    tests_failed: Vec::new(),
                    tests_skipped: Vec::new(),
                    fallback_reason: None,
                    ok: false,
                    exit_code: 101,
                    stderr: direct.stderr,
                });
            }
            emitted_dep_infos.extend(direct.dep_infos);
        }
        let rustc_ms = rustc_t0.elapsed().as_secs_f64() * 1000.0;
        merge_emitted_dep_infos_into_build_inputs(
            &self.state.crates,
            &self.state.file_to_crate,
            &emitted_dep_infos,
            &mut self.state.build_inputs,
            stream_opts.client_env,
        );

        // Soundness guard (P0 #3): if any compiled baseline test is absent from the static
        // call graph (e.g. macro-generated tests, dynamic `include!`, `#[path]`), fail closed
        // to full `cargo test` BEFORE hot patching, scoped execution, or zero-test success.
        if self.has_unmapped_baseline_tests(&scope) {
            return self.full_cargo_test(
                &scope,
                "baseline contains tests absent from static call graph".into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        // Compute the call-graph-impacted tests for this scope & filter using typed TestId identity.
        let plan = self.callgraph.impacted_tests(&changed_fn_names);
        let mut scoped_test_ids: Vec<TestId> = Vec::new();
        for t in &plan.impacted_tests {
            if scope
                .package
                .as_ref()
                .is_none_or(|pkg| pkg == &t.crate_name)
                && filter.matches(&t.test_name)
            {
                let id = t.id();
                if !scoped_test_ids.contains(&id) {
                    scoped_test_ids.push(id);
                }
            }
        }
        let open_failed = self.test_session.failed_tests_for(&scope);

        // Step 2: Check if all changed functions are patchable and every impacted/open test in
        // this scope is registered in HotRunner (fail closed to cargo test otherwise).
        // HotRunner only executes `--lib` unit tests, so any impacted bin/integration test disables it.
        let has_non_lib_test = scoped_test_ids
            .iter()
            .any(|id| id.target != TestTarget::Lib)
            || open_failed
                .iter()
                .any(|f| f.contains("#test:") || f.contains("#bin:"));
        let can_hot_patch = !has_non_lib_test
            && self.hot_runner.as_ref().is_some_and(|hr| {
                changed_fn_details
                    .iter()
                    .all(|(q, _, _)| hr.patchable_fns.contains(q) && hr.can_accept_patch(q))
                    && scoped_test_ids.iter().all(|id| {
                        id.target == TestTarget::Lib
                            && hr.registered_tests.contains(&id.edge_key())
                    })
                    && open_failed.iter().all(|f| hr.registered_tests.contains(f))
            });

        let mut violation_fallback_reason: Option<String> = None;
        let mut keep_hot_runner_after_violation = false;

        if can_hot_patch {
            // Fail closed for bin files (`main.rs` or `src/bin/*`) inside mixed lib+bin crates:
            // `--lib` would skip bin tests and could false-green if lib.rs defines a same-named test.
            if self.has_mixed_bin_edit(&updated_fps) {
                return self.full_cargo_test(
                    &scope,
                    "edit in bin target of mixed lib+bin crate".into(),
                    &[],
                    true,
                    false,
                    total_t0,
                    gate_ms,
                    stream_opts,
                );
            }

            let clif_t0 = Instant::now();
            let mut clif_ok = true;
            for (qual, path, body_hash) in &changed_fn_details {
                let cname = self
                    .state
                    .file_to_crate
                    .get(path)
                    .cloned()
                    .unwrap_or_default();
                // Tier 1: Cranelift scalar JIT inside the isolated single-threaded hot worker.
                let tier1 = self
                    .hot_runner
                    .as_ref()
                    .ok_or_else(|| "hot_runner unavailable".to_string())
                    .and_then(|hr| hr.patch_scalar(&self.state, &cname, qual, body_hash));
                let patched = match tier1 {
                    Ok(cache_hit) => {
                        if cache_hit {
                            self.clif_hits += 1;
                        } else {
                            self.clif_misses += 1;
                        }
                        Ok(())
                    }
                    Err(_) if changed_fn_details.len() == 1 => {
                        // Tier 2 (Path B): direct `rustc` single-crate dylib loaded inside worker.
                        self.hot_runner
                            .as_mut()
                            .ok_or_else(|| "hot_runner unavailable".to_string())
                            .and_then(|hr| hr.compile_and_patch_rustc(&self.state, &cname, qual))
                    }
                    Err(e) => Err(e),
                };
                if patched.is_err() {
                    clif_ok = false;
                    break;
                }
            }
            let cranelift_ms = clif_t0.elapsed().as_secs_f64() * 1000.0;

            if clif_ok {
                let patch_ms = 0.0;
                // Step 3: Execute all impacted tests inside ONE sandboxed CoW batch fork.
                let run_t0 = Instant::now();
                let mut hot_tests_to_run: Vec<String> = scoped_test_ids
                    .iter()
                    .map(TestId::edge_key)
                    .collect();
                for f in &open_failed {
                    if !hot_tests_to_run.contains(f) {
                        hot_tests_to_run.push(f.clone());
                    }
                }
                let scoped_id_set: BTreeSet<&TestId> = scoped_test_ids.iter().collect();
                let tests_skipped: Vec<String> = self
                    .callgraph
                    .tests
                    .iter()
                    .filter(|t| {
                        scope
                            .package
                            .as_ref()
                            .is_none_or(|pkg| pkg == &t.crate_name)
                            && !scoped_id_set.contains(&t.id())
                            && !open_failed.contains(&t.edge_key())
                    })
                    .map(|t| t.qualified.clone())
                    .collect();

                let batch_outcome = self
                    .hot_runner
                    .as_ref()
                    .ok_or_else(|| "hot_runner unavailable".to_string())
                    .and_then(|hr| hr.run_batch(&hot_tests_to_run));

                match batch_outcome {
                    Ok(BatchOutcome::Completed(results))
                        if results.len() == hot_tests_to_run.len()
                            && results.iter().all(|r| *r != TestRunResult::Unknown) =>
                    {
                        let mut tests_run = Vec::with_capacity(hot_tests_to_run.len());
                        let mut tests_passed = Vec::new();
                        let mut tests_failed = Vec::new();
                        for (qualified, outcome) in hot_tests_to_run.into_iter().zip(results) {
                            tests_run.push(qualified.clone());
                            match outcome {
                                TestRunResult::Pass => tests_passed.push(qualified),
                                TestRunResult::Fail => tests_failed.push(qualified),
                                TestRunResult::Unknown => unreachable!(),
                            }
                        }
                        let run_ms = run_t0.elapsed().as_secs_f64() * 1000.0;
                        let ok = tests_failed.is_empty();

                        for (p, _, fp) in updated_fps {
                            if let Some(st) = read_stamp(&p) {
                                self.stamps.insert(p.clone(), st);
                            }
                            self.state.fingerprints.insert(p, fp);
                        }
                        self.refresh_analysis_after_edit(external_refs_changed);
                        self.edits_handled += 1;
                        let affected = self.affected_crates(&edited_crates);
                        self.test_session.record_hot_patch_test(
                            &scope,
                            ok,
                            &tests_passed,
                            &tests_failed,
                            &affected,
                        );

                        return Ok(TestReport {
                            mode: "daemon-hot-patch".into(),
                            elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                            gate_ms,
                            rustc_ms,
                            cranelift_ms,
                            patch_ms,
                            run_ms,
                            cache_hits: self.clif_hits,
                            cache_misses: self.clif_misses,
                            edited_crates,
                            changed_fns: changed_fn_names,
                            tests_run,
                            tests_passed,
                            tests_failed,
                            tests_skipped,
                            fallback_reason: None,
                            ok,
                            exit_code: if ok { 0 } else { 101 },
                            stderr: String::new(),
                        });
                    }
                    Ok(BatchOutcome::Violated {
                        offending_test,
                        reason,
                    }) => {
                        // Sandbox violation, early exit, or crash inside the CoW child: evict
                        // ONLY the confirmed offending test (or the whole batch on contamination),
                        // preserve the patched HotRunner, and fail closed to Tier 3 (`cargo test`)
                        // with the exact human-readable reason.
                        eprintln!("carnage daemon: hot runner sandbox demoted to cargo test: {reason}");
                        if let Some(offender) = offending_test {
                            self.sandbox_evicted_tests.insert(offender.clone());
                            if let Some(hr) = self.hot_runner.as_mut() {
                                hr.registered_tests.remove(&offender);
                            }
                        } else {
                            for t in &hot_tests_to_run {
                                self.sandbox_evicted_tests.insert(t.clone());
                                if let Some(hr) = self.hot_runner.as_mut() {
                                    hr.registered_tests.remove(t);
                                }
                            }
                        }
                        violation_fallback_reason =
                            Some(format!("hot runner sandbox demoted to cargo test: {reason}"));
                        keep_hot_runner_after_violation = true;
                    }
                    Ok(BatchOutcome::Completed(_)) | Err(_) => {
                        // Unknown symbol or worker crash: discard HotRunner and fail closed to Tier 3.
                        self.invalidate_hot_runner();
                    }
                }
            }
        }

        // Path B: Categorical, zero-AST-rewriting call-graph test scoping.
        // When `scope` has a verified (or failed-with-open-tests) baseline and changed functions
        // were isolated, run only the call-graph-impacted + open failed tests via `cargo test -- --exact`.
        if self.test_session.can_hot_patch(&scope) && !changed_fn_names.is_empty() {
            let had_impacted_in_scope = plan.impacted_tests.iter().any(|t| {
                scope
                    .package
                    .as_ref()
                    .is_none_or(|pkg| pkg == &t.crate_name)
            });
            if let Some(report) = self.try_run_callgraph_scoped(
                &scope,
                &filter,
                &updated_fps,
                &edited_crates,
                &changed_fn_names,
                &scoped_test_ids,
                had_impacted_in_scope,
                external_refs_changed,
                violation_fallback_reason.clone(),
                keep_hot_runner_after_violation,
                total_t0,
                gate_ms,
                rustc_ms,
                stream_opts,
            )? {
                return Ok(report);
            }
        }

        // Fail-closed fallback: package or symbol-scoped full cargo test.
        if scope.package.is_some() {
            let reason = violation_fallback_reason
                .unwrap_or_else(|| self.hot_runner_fallback_reason("ran package cargo test"));
            return self.full_cargo_test(
                &scope,
                reason,
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        let mut scoped = edited_crates.clone();
        for t in &plan.impacted_tests {
            if !scoped.contains(&t.crate_name) {
                scoped.push(t.crate_name.clone());
            }
        }
        // Fail-fast: if there are downstream crates too, run `edited_crates` first (~1-2s)
        // so local test failures report immediately without compiling/linking rdeps.
        if scoped.len() > edited_crates.len() {
            let local_reason = violation_fallback_reason
                .clone()
                .unwrap_or_else(|| self.hot_runner_fallback_reason("fail-fast local crate test"));
            let local_res = self.full_cargo_test(
                &scope,
                local_reason,
                &edited_crates,
                false,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            )?;
            if !local_res.ok {
                return Ok(local_res);
            }
        }
        let scoped_reason = violation_fallback_reason
            .unwrap_or_else(|| self.hot_runner_fallback_reason("ran symbol-scoped cargo test"));
        self.full_cargo_test(
            &scope,
            scoped_reason,
            &scoped,
            true,
            false,
            total_t0,
            gate_ms,
            stream_opts,
        )
    }

    /// True if any edited file belongs to `<manifest_dir>/tests/`.
    pub(super) fn has_integration_test_edit(
        &self,
        updated_fps: &[(PathBuf, String, crate::gate::FileFingerprint)],
    ) -> bool {
        updated_fps.iter().any(|(path, cname, _)| {
            self.state
                .crates
                .get(cname)
                .is_some_and(|cinfo| cinfo.is_integration_test_file(path))
        })
    }

    /// True if any edited file belongs to a `main.rs` or `src/bin/*` target of a mixed lib+bin crate.
    pub(super) fn has_mixed_bin_edit(
        &self,
        updated_fps: &[(PathBuf, String, crate::gate::FileFingerprint)],
    ) -> bool {
        for (path, cname, _) in updated_fps {
            if let Some(cinfo) = self.state.crates.get(cname)
                && !cinfo.is_bin_only
                && !cinfo.is_integration_test_file(path)
            {
                let rel = path.strip_prefix(&cinfo.manifest_dir).unwrap_or(path);
                let is_bin_file = rel.file_name().and_then(|s| s.to_str()) == Some("main.rs")
                    || rel.components().any(|c| c.as_os_str() == "bin");
                if is_bin_file {
                    return true;
                }
            }
        }
        false
    }

    /// True if any compiled test in `scope`'s verified baseline is absent from the static
    /// call graph (e.g. macro-generated tests, dynamic `include!`, `#[path = ...]`, or
    /// incomplete target attribution). Compares target-qualified `edge_key` identities so a
    /// visible integration/bin test can never mask a same-named generated library test.
    pub(super) fn has_unmapped_baseline_tests(&self, scope: &TestScope) -> bool {
        let baseline_known_tests = self.test_session.known_tests_for(scope);
        if baseline_known_tests.is_empty() {
            return false;
        }
        let cg_known_keys: BTreeSet<String> = self
            .callgraph
            .tests
            .iter()
            .filter(|t| {
                scope
                    .package
                    .as_ref()
                    .is_none_or(|pkg| pkg == &t.crate_name)
            })
            .map(|t| t.edge_key())
            .collect();
        baseline_known_tests
            .iter()
            .any(|bt| !cg_known_keys.contains(bt))
    }

    /// Parse Cargo `stderr` target headers (`Running unittests ...`, `Running tests/...`,
    /// `Doc-tests ...`) alongside `libtest` `stdout` sections (`running N test(s)`) into
    /// target-qualified `TestId::edge_key()` identities. Fails closed with an unattributed
    /// sentinel whenever section counts mismatch or any non-doctest target cannot be resolved.
    pub(super) fn attribute_cargo_test_output(
        &self,
        scope: &TestScope,
        stdout: &str,
        stderr: &str,
    ) -> (Vec<String>, Vec<String>) {
        enum ParsedTarget {
            Crate(String, TestTarget),
            DocTests,
            Unknown,
        }

        let extract_exe_stem = |exe_path: &str| -> String {
            let base = Path::new(exe_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let no_ext = base.strip_suffix(".exe").unwrap_or(base);
            if let Some((prefix, suffix)) = no_ext.rsplit_once('-')
                && suffix.len() >= 8
                && suffix.chars().all(|c| c.is_ascii_hexdigit())
            {
                return prefix.to_string();
            }
            no_ext.to_string()
        };

        let candidate_crates: Vec<&crate::workspace::CrateInfo> = match &scope.package {
            Some(pkg) => self.state.crates.get(pkg).into_iter().collect(),
            None => self.state.crates.values().collect(),
        };

        let resolve_running_header =
            |is_unittests: bool, rel_src: &str, exe_stem: &str| -> ParsedTarget {
                let mut matches: Vec<(String, TestTarget)> = Vec::new();
                // 1. Try resolving `rel_src` directly from workspace root (`crates/foo/src/lib.rs`).
                let ws_abs = self.root.join(rel_src);
                if ws_abs.is_file() {
                    let canon = fs::canonicalize(&ws_abs).unwrap_or_else(|_| ws_abs.clone());
                    let cinfo_opt = self
                        .state
                        .file_to_crate
                        .get(&canon)
                        .and_then(|c| self.state.crates.get(c))
                        .or_else(|| {
                            candidate_crates
                                .iter()
                                .copied()
                                .filter(|c| {
                                    let canon_dir = fs::canonicalize(&c.manifest_dir)
                                        .unwrap_or_else(|_| c.manifest_dir.clone());
                                    canon.starts_with(&canon_dir)
                                        || ws_abs.starts_with(&c.manifest_dir)
                                })
                                .max_by_key(|c| c.manifest_dir.components().count())
                        });
                    if let Some(cinfo) = cinfo_opt {
                        if is_unittests {
                            if let Some(bin_name) =
                                cinfo.resolve_bin_name_for_exe(&canon, exe_stem)
                            {
                                matches.push((cinfo.name.clone(), TestTarget::Bin(bin_name)));
                            } else if !cinfo.is_bin_only {
                                matches.push((cinfo.name.clone(), TestTarget::Lib));
                            }
                        } else if let Some((target, _)) =
                            cinfo.integration_test_target_and_prefix(&canon)
                        {
                            matches.push((cinfo.name.clone(), TestTarget::Integration(target)));
                        }
                    }
                }

                // 2. Cargo prints paths relative to each package's `manifest_dir`
                //    (e.g. `Running unittests src/lib.rs (target/debug/deps/foo-xxxx)`).
                if matches.is_empty() {
                    for &cinfo in &candidate_crates {
                        let pkg_abs = cinfo.manifest_dir.join(rel_src);
                        if !pkg_abs.is_file() {
                            continue;
                        }
                        let canon = fs::canonicalize(&pkg_abs).unwrap_or(pkg_abs);
                        if is_unittests {
                            if let Some(bin_name) =
                                cinfo.resolve_bin_name_for_exe(&canon, exe_stem)
                            {
                                if bin_name.replace('-', "_") == exe_stem
                                    || bin_name == exe_stem
                                    || candidate_crates.len() == 1
                                {
                                    matches.push((cinfo.name.clone(), TestTarget::Bin(bin_name)));
                                }
                            } else if !cinfo.is_bin_only
                                && (cinfo.lib_name == exe_stem
                                    || cinfo.name.replace('-', "_") == exe_stem
                                    || candidate_crates.len() == 1)
                            {
                                matches.push((cinfo.name.clone(), TestTarget::Lib));
                            }
                        } else if let Some((target, _)) =
                            cinfo.integration_test_target_and_prefix(&canon)
                            && (target.replace('-', "_") == exe_stem
                                || target == exe_stem
                                || candidate_crates.len() == 1)
                        {
                            matches.push((cinfo.name.clone(), TestTarget::Integration(target)));
                        }
                    }
                }

                if matches.len() == 1
                    && let Some((cname, target)) = matches.pop()
                {
                    ParsedTarget::Crate(cname, target)
                } else {
                    ParsedTarget::Unknown
                }
            };

        let push_prefixed = |out: &mut Vec<String>, prefix: &str, name: &str| {
            let mut s = String::with_capacity(prefix.len() + name.len());
            s.push_str(prefix);
            s.push_str(name);
            out.push(s);
        };

        let mut headers = Vec::new();
        for line in stderr.lines() {
            let clean: std::borrow::Cow<'_, str> = if line.as_bytes().contains(&0x1b) {
                std::borrow::Cow::Owned(strip_ansi_codes(line))
            } else {
                std::borrow::Cow::Borrowed(line)
            };
            let trimmed = clean.trim();
            if trimmed.starts_with("Doc-tests ") {
                headers.push(ParsedTarget::DocTests);
                continue;
            }
            let Some(rest) = trimmed.strip_prefix("Running ") else {
                continue;
            };
            let (is_unittests, body) = if let Some(u) = rest.strip_prefix("unittests ") {
                (true, u)
            } else {
                (false, rest)
            };
            let Some((rel_src, paren_rest)) = body.rsplit_once(" (") else {
                headers.push(ParsedTarget::Unknown);
                continue;
            };
            let exe_path = paren_rest.trim_end_matches(')');
            let exe_stem = extract_exe_stem(exe_path);
            headers.push(resolve_running_header(
                is_unittests,
                rel_src.trim(),
                &exe_stem,
            ));
        }

        struct Section {
            run: Vec<String>,
            failed: Vec<String>,
        }
        let mut sections: Vec<Section> = Vec::new();
        let mut in_section = false;
        let mut seen_result = false;
        for line in stdout.lines() {
            let clean: std::borrow::Cow<'_, str> = if line.as_bytes().contains(&0x1b) {
                std::borrow::Cow::Owned(strip_ansi_codes(line))
            } else {
                std::borrow::Cow::Borrowed(line)
            };
            let trimmed = clean.trim();
            if let Some(rest) = trimmed.strip_prefix("running ")
                && let Some(num) = rest
                    .strip_suffix(" tests")
                    .or_else(|| rest.strip_suffix(" test"))
                && num.trim().parse::<usize>().is_ok()
            {
                sections.push(Section {
                    run: Vec::new(),
                    failed: Vec::new(),
                });
                in_section = true;
                seen_result = false;
                continue;
            }
            if !in_section || seen_result {
                continue;
            }
            if trimmed.starts_with("test result:") {
                seen_result = true;
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("test ")
                && let Some((name, status)) = rest.rsplit_once(" ... ")
                && let Some(sec) = sections.last_mut()
            {
                let trimmed_name = normalize_libtest_test_name(name);
                match status.trim() {
                    "ok" => push_prefixed(&mut sec.run, "", trimmed_name),
                    "FAILED" => {
                        push_prefixed(&mut sec.run, "", trimmed_name);
                        push_prefixed(&mut sec.failed, "", trimmed_name);
                    }
                    _ => {}
                }
            }
        }

        let mut attributed_run = Vec::new();
        let mut attributed_failed = Vec::new();
        if headers.len() != sections.len() {
            let (raw_run, _, raw_failed) = parse_libtest_output(stdout);
            attributed_run.push("__unattributed_baseline__".to_string());
            for name in &raw_run {
                push_prefixed(&mut attributed_run, "__unattributed__::", name);
            }
            attributed_failed.extend(raw_failed);
            return (attributed_run, attributed_failed);
        }

        for (header, section) in headers.into_iter().zip(sections) {
            match header {
                ParsedTarget::Crate(crate_name, target) => {
                    for name in section.run {
                        attributed_run.push(
                            TestId {
                                crate_name: crate_name.clone(),
                                target: target.clone(),
                                test_name: name,
                            }
                            .edge_key(),
                        );
                    }
                    for name in section.failed {
                        attributed_failed.push(
                            TestId {
                                crate_name: crate_name.clone(),
                                target: target.clone(),
                                test_name: name,
                            }
                            .edge_key(),
                        );
                    }
                }
                ParsedTarget::DocTests => {
                    for name in &section.run {
                        push_prefixed(&mut attributed_run, "__doctest__::", name);
                    }
                    for name in &section.failed {
                        push_prefixed(&mut attributed_failed, "__doctest__::", name);
                    }
                }
                ParsedTarget::Unknown => {
                    push_prefixed(&mut attributed_run, "__unattributed_baseline__", "");
                    for name in &section.run {
                        push_prefixed(&mut attributed_run, "__unattributed__::", name);
                    }
                    attributed_failed.extend(section.failed);
                }
            }
        }

        (attributed_run, attributed_failed)
    }

    /// True if any edited file is loaded via a `#[path = "..."]` module attribute.
    pub(super) fn has_path_attr_edit(
        &self,
        updated_fps: &[(PathBuf, String, crate::gate::FileFingerprint)],
    ) -> bool {
        updated_fps.iter().any(|(path, _, _)| {
            self.path_attr_files.contains(path)
                || fs::canonicalize(path)
                    .ok()
                    .is_some_and(|c| self.path_attr_files.contains(&c))
        })
    }

    /// Resolve every impacted `TestId` and open failed test entry to
    /// `((crate_name, target) -> BTreeSet<libtest_path>, resolved_ids)`.
    /// Returns `None` if any open failed entry cannot be resolved cleanly, so callers fail closed.
    #[allow(clippy::type_complexity)]
    pub(super) fn resolve_scoped_tests(
        &self,
        scope: &TestScope,
        scoped_test_ids: &[TestId],
        open_failed: &BTreeSet<String>,
    ) -> Option<(
        BTreeMap<(String, TestTarget), BTreeSet<String>>,
        BTreeSet<TestId>,
    )> {
        let mut by_target: BTreeMap<(String, TestTarget), BTreeSet<String>> = BTreeMap::new();
        let mut resolved_ids = BTreeSet::new();

        for id in scoped_test_ids {
            by_target
                .entry((id.crate_name.clone(), id.target.clone()))
                .or_default()
                .insert(id.test_name.clone());
            resolved_ids.insert(id.clone());
        }

        for entry in open_failed {
            let mut matched = false;
            for t in &self.callgraph.tests {
                if scope
                    .package
                    .as_ref()
                    .is_some_and(|pkg| pkg != &t.crate_name)
                {
                    continue;
                }
                if t.edge_key() == *entry {
                    by_target
                        .entry((t.crate_name.clone(), t.target()))
                        .or_default()
                        .insert(t.test_name.clone());
                    resolved_ids.insert(t.id());
                    matched = true;
                }
            }
            if matched {
                continue;
            }
            for t in &self.callgraph.tests {
                if scope
                    .package
                    .as_ref()
                    .is_some_and(|pkg| pkg != &t.crate_name)
                {
                    continue;
                }
                if t.test_name == *entry {
                    by_target
                        .entry((t.crate_name.clone(), t.target()))
                        .or_default()
                        .insert(t.test_name.clone());
                    resolved_ids.insert(t.id());
                    matched = true;
                }
            }
            if !matched {
                return None;
            }
        }

        Some((by_target, resolved_ids))
    }

}
