use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;


use super::*;

impl ResidentWorker {
    /// Attempt Path B call-graph-scoped test execution via `cargo test -p <crate> -- --exact ...`.
    /// Returns `Ok(Some(report))` when handled soundly, or `Ok(None)` to fail closed to `full_cargo_test`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_run_callgraph_scoped(
        &mut self,
        scope: &TestScope,
        filter: &TestFilter,
        updated_fps: &[(PathBuf, String, crate::gate::FileFingerprint)],
        edited_crates: &[String],
        changed_fn_names: &[String],
        scoped_test_ids: &[TestId],
        had_impacted_in_scope: bool,
        external_refs_changed: bool,
        explicit_fallback_reason: Option<String>,
        keep_hot_runner: bool,
        total_t0: Instant,
        gate_ms: f64,
        rustc_ms: f64,
        stream_opts: StreamOptions<'_>,
    ) -> Result<Option<TestReport>, String> {
        if self.has_mixed_bin_edit(updated_fps) || self.has_unmapped_baseline_tests(scope) {
            return Ok(None);
        }

        let open_failed = self.test_session.failed_tests_for(scope);
        let baseline_known_tests = self.test_session.known_tests_for(scope);

        let finish_zero_run = |worker: &mut Self| -> TestReport {
            for (p, _, fp) in updated_fps {
                if let Some(st) = read_stamp(p) {
                    worker.stamps.insert(p.clone(), st);
                }
                worker.state.fingerprints.insert(p.clone(), fp.clone());
            }
            worker.refresh_analysis_after_edit(external_refs_changed);
            let fallback_reason = explicit_fallback_reason.clone().or_else(|| {
                (worker.hot_runner.is_none() && worker.hot_runner_error.is_some())
                    .then(|| worker.hot_runner_fallback_reason("ran call-graph-scoped cargo test"))
            });
            if !keep_hot_runner {
                worker.invalidate_hot_runner();
                worker.ensure_hot_runner_warming();
            }
            let _ = worker.state.save();
            worker.edits_handled += 1;
            let affected = worker.affected_crates(edited_crates);
            worker
                .test_session
                .record_hot_patch_test(scope, true, &[], &[], &affected);
            let tests_skipped: Vec<String> = worker
                .callgraph
                .tests
                .iter()
                .filter(|t| {
                    scope
                        .package
                        .as_ref()
                        .is_none_or(|pkg| pkg == &t.crate_name)
                })
                .map(|t| t.qualified.clone())
                .collect();
            TestReport {
                mode: "daemon-callgraph-scoped".into(),
                elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                gate_ms,
                rustc_ms,
                cranelift_ms: 0.0,
                patch_ms: 0.0,
                run_ms: 0.0,
                cache_hits: worker.clif_hits,
                cache_misses: worker.clif_misses,
                edited_crates: edited_crates.to_vec(),
                changed_fns: changed_fn_names.to_vec(),
                tests_run: Vec::new(),
                tests_passed: Vec::new(),
                tests_failed: Vec::new(),
                tests_skipped,
                fallback_reason,
                ok: true,
                exit_code: 0,
                stderr: String::new(),
            }
        };

        // Case 2: Every impacted test in this scope was excluded by the user's filter (e.g. `--skip`),
        // and there are no open failed tests for this scope. If `plan.impacted_tests` had zero tests
        // in scope even before filtering, fail closed (0 false greens for macro/trait callers).
        if scoped_test_ids.is_empty() && open_failed.is_empty() {
            if !had_impacted_in_scope {
                return Ok(None);
            }
            return Ok(Some(finish_zero_run(self)));
        }

        // Case 1: Resolve every entry in `scoped_test_ids` + `open_failed` to typed targets.
        let Some((mut by_target, mut resolved_ids)) =
            self.resolve_scoped_tests(scope, scoped_test_ids, &open_failed)
        else {
            return Ok(None);
        };

        // Exclude `#[cfg]`-disabled tests not present in the verified baseline's compiled test set.
        // We already checked `!has_unmapped_baseline_tests(scope)` above, so every compiled test
        // in the baseline is represented in the static call graph with target identity.
        if !baseline_known_tests.is_empty() {
            for ((cname, target), libtest_paths) in &mut by_target {
                libtest_paths.retain(|p| {
                    let id = TestId {
                        crate_name: cname.clone(),
                        target: target.clone(),
                        test_name: p.clone(),
                    };
                    let key = id.edge_key();
                    let keep = baseline_known_tests.contains(&key)
                        || open_failed.contains(p)
                        || open_failed.contains(&key);
                    if !keep {
                        resolved_ids.remove(&id);
                    }
                    keep
                });
            }
            by_target.retain(|_, paths| !paths.is_empty());
        }

        if by_target.is_empty() {
            if !open_failed.is_empty() || !had_impacted_in_scope {
                return Ok(None);
            }
            return Ok(Some(finish_zero_run(self)));
        }

        // Order edited crates first for fail-fast feedback before downstream crates.
        let mut ordered_targets: Vec<(String, TestTarget)> =
            Vec::with_capacity(by_target.len());
        for c in edited_crates {
            for key in by_target.keys() {
                if &key.0 == c && !ordered_targets.contains(key) {
                    ordered_targets.push(key.clone());
                }
            }
        }
        for key in by_target.keys() {
            if !ordered_targets.contains(key) {
                ordered_targets.push(key.clone());
            }
        }

        let run_t0 = Instant::now();
        let mut tests_run = Vec::new();
        let mut tests_passed = Vec::new();
        let mut tests_failed = Vec::new();
        let mut session_passed = Vec::new();
        let mut session_failed = Vec::new();
        let mut combined_out = Vec::new();
        let mut all_ok = true;
        let mut exit_code = 0;

        for (cname, target) in &ordered_targets {
            let libtest_paths = &by_target[&(cname.clone(), target.clone())];
            let mut cmd = Command::new("cargo");
            cmd.arg("test").args(["-p", cname]);
            match target {
                TestTarget::Integration(t) => {
                    cmd.args(["--test", t]);
                }
                TestTarget::Bin(b) => {
                    cmd.args(["--bin", b]);
                }
                TestTarget::Lib => {
                    if self
                        .state
                        .crates
                        .get(cname)
                        .is_some_and(|c| c.is_bin_only)
                    {
                        cmd.arg("--bins");
                    } else {
                        cmd.arg("--lib");
                    }
                }
            }
            for flag in crate::check::cargo_lock_offline_flags(&self.root) {
                cmd.arg(flag);
            }
            if let Some(env_map) = stream_opts.client_env {
                crate::check::apply_build_env(&mut cmd, env_map);
            }
            crate::check::apply_cached_macos_sdkroot(&mut cmd);
            if stream_opts.color {
                cmd.arg("--color=always");
            }
            cmd.arg("--").arg("--exact");
            if stream_opts.color && !has_color_arg(&filter.passthrough_flags) {
                cmd.args(["--color", "always"]);
            }
            for flag in &filter.passthrough_flags {
                cmd.arg(flag);
            }
            for p in libtest_paths {
                cmd.arg(p);
            }
            cmd.current_dir(&self.root);
            let (status, stdout, stderr_raw) =
                run_command_capturing(&mut cmd, stream_opts.sink, "cargo test (callgraph-scoped)")?;
            let ok = status.success();
            let (run, passed, failed) = parse_libtest_output(&stdout);

            // Case 3: Fail closed on compile/link failure (no tests executed) or if `libtest`
            // exited 0 while executing fewer tests than requested (e.g. `#[path = ...]` mismatch).
            if !ok && run.is_empty() && failed.is_empty() {
                return Ok(None);
            }
            if ok && run.len() < libtest_paths.len() {
                return Ok(None);
            }

            if !ok {
                all_ok = false;
                exit_code = status.code().unwrap_or(101);
            }
            for p in &passed {
                session_passed.push(p.clone());
                session_passed.push(
                    TestId {
                        crate_name: cname.clone(),
                        target: target.clone(),
                        test_name: p.clone(),
                    }
                    .edge_key(),
                );
            }
            for f in &failed {
                session_failed.push(
                    TestId {
                        crate_name: cname.clone(),
                        target: target.clone(),
                        test_name: f.clone(),
                    }
                    .edge_key(),
                );
            }
            tests_run.extend(run);
            tests_passed.extend(passed);
            tests_failed.extend(failed);
            if !stdout.is_empty() {
                combined_out.push(stdout);
            }
            if !stderr_raw.is_empty() {
                combined_out.push(stderr_raw);
            }
        }

        let run_ms = run_t0.elapsed().as_secs_f64() * 1000.0;
        let tests_skipped: Vec<String> = self
            .callgraph
            .tests
            .iter()
            .filter(|t| {
                scope
                    .package
                    .as_ref()
                    .is_none_or(|pkg| pkg == &t.crate_name)
                    && !resolved_ids.contains(&t.id())
            })
            .map(|t| t.qualified.clone())
            .collect();

        let tested_crates: Vec<String> = ordered_targets
            .iter()
            .map(|(c, _)| c.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        merge_target_dep_info_into_build_inputs(
            &self.root,
            &self.state.target_dir,
            &self.state.crates,
            &self.state.file_to_crate,
            &tested_crates,
            &mut self.state.build_inputs,
            stream_opts.client_env,
        );

        for (p, _, fp) in updated_fps {
            if let Some(st) = read_stamp(p) {
                self.stamps.insert(p.clone(), st);
            }
            if let Some(ws_st) = crate::workspace::read_file_stamp(p) {
                self.state.stamps.insert(p.clone(), ws_st);
            }
            self.state.fingerprints.insert(p.clone(), fp.clone());
        }
        self.refresh_analysis_after_edit(external_refs_changed);
        // Disk source changed without patching HotRunner; evict so next edit never uses stale bodies
        // unless `HotRunner` was already patched and only a sandbox violation triggered Tier 3.
        let fallback_reason = explicit_fallback_reason.or_else(|| {
            (self.hot_runner.is_none() && self.hot_runner_error.is_some())
                .then(|| self.hot_runner_fallback_reason("ran call-graph-scoped cargo test"))
        });
        if !keep_hot_runner {
            self.invalidate_hot_runner();
            if all_ok {
                self.ensure_hot_runner_warming();
            }
        }
        let _ = self.state.save();
        self.edits_handled += 1;
        let affected = self.affected_crates(edited_crates);
        self.test_session.record_hot_patch_test(
            scope,
            all_ok,
            &session_passed,
            &session_failed,
            &affected,
        );

        Ok(Some(TestReport {
            mode: "daemon-callgraph-scoped".into(),
            elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            gate_ms,
            rustc_ms,
            cranelift_ms: 0.0,
            patch_ms: 0.0,
            run_ms,
            cache_hits: self.clif_hits,
            cache_misses: self.clif_misses,
            edited_crates: edited_crates.to_vec(),
            changed_fns: changed_fn_names.to_vec(),
            tests_run,
            tests_passed,
            tests_failed,
            tests_skipped,
            fallback_reason,
            ok: all_ok,
            exit_code,
            stderr: combined_out.join("\n"),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_test_only(
        &mut self,
        scope: &TestScope,
        filter: &TestFilter,
        updated_fps: Vec<(PathBuf, String, crate::gate::FileFingerprint)>,
        edited_crates: Vec<String>,
        changed_tests: Vec<(String, TestTarget, String, String)>,
        external_refs_changed: bool,
        total_t0: Instant,
        gate_ms: f64,
        stream_opts: StreamOptions<'_>,
    ) -> Result<TestReport, String> {
        // Fail closed for bin files (`main.rs` or `src/bin/*`) inside mixed lib+bin crates:
        // `--lib` would skip bin tests and could false-green if lib.rs defines a same-named test.
        if self.has_mixed_bin_edit(&updated_fps) {
            return self.full_cargo_test(
                scope,
                "test-only edit in bin target of mixed lib+bin crate".into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }
        // Fail closed when editing a file loaded via `#[path = ...]` or when the compiled
        // baseline contains tests absent from the static call graph (e.g. `--exact suite::t`
        // where filename-derived `case::t` would be filtered out and falsely absorbed).
        if self.has_path_attr_edit(&updated_fps) || self.has_unmapped_baseline_tests(scope) {
            return self.full_cargo_test(
                scope,
                "test-only edit requires compiled module resolution (#[path] or unmapped baseline)"
                    .into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        let run_t0 = Instant::now();
        let mut by_target: BTreeMap<(String, TestTarget), Vec<String>> = BTreeMap::new();
        let mut changed_ids = BTreeSet::new();
        let mut changed_names = Vec::new();
        let mut skipped_unmapped_test = false;
        for (cname, test_target, libtest_path, cg_qual) in &changed_tests {
            if scope.package.as_ref().is_some_and(|pkg| pkg != cname) {
                continue;
            }
            let id = TestId {
                crate_name: cname.clone(),
                target: test_target.clone(),
                test_name: libtest_path.clone(),
            };
            if !filter.matches(libtest_path) {
                if !self.callgraph.tests.iter().any(|t| t.id() == id) {
                    skipped_unmapped_test = true;
                }
                continue;
            }
            by_target
                .entry((cname.clone(), test_target.clone()))
                .or_default()
                .push(libtest_path.clone());
            changed_ids.insert(id);
            changed_names.push(cg_qual.clone());
        }
        if by_target.is_empty() && skipped_unmapped_test {
            return self.full_cargo_test(
                scope,
                "test-only edit did not match known callgraph test under active filter".into(),
                &[],
                true,
                false,
                total_t0,
                gate_ms,
                stream_opts,
            );
        }

        let mut tests_run = Vec::new();
        let mut tests_passed = Vec::new();
        let mut tests_failed = Vec::new();
        let mut session_passed = Vec::new();
        let mut session_failed = Vec::new();
        let mut combined_out = Vec::new();
        let mut all_ok = true;
        let mut exit_code = 0;

        for ((cname, target), libtest_paths) in &by_target {
            let mut cmd = Command::new("cargo");
            cmd.arg("test").args(["-p", cname]);
            match target {
                TestTarget::Integration(t) => {
                    cmd.args(["--test", t]);
                }
                TestTarget::Bin(b) => {
                    cmd.args(["--bin", b]);
                }
                TestTarget::Lib => {
                    if self
                        .state
                        .crates
                        .get(cname)
                        .is_some_and(|c| c.is_bin_only)
                    {
                        cmd.arg("--bins");
                    } else {
                        cmd.arg("--lib");
                    }
                }
            }
            for flag in crate::check::cargo_lock_offline_flags(&self.root) {
                cmd.arg(flag);
            }
            if let Some(env_map) = stream_opts.client_env {
                crate::check::apply_build_env(&mut cmd, env_map);
            }
            crate::check::apply_cached_macos_sdkroot(&mut cmd);
            if stream_opts.color {
                cmd.arg("--color=always");
            }
            cmd.arg("--").arg("--exact");
            if stream_opts.color && !has_color_arg(&filter.passthrough_flags) {
                cmd.args(["--color", "always"]);
            }
            for flag in &filter.passthrough_flags {
                cmd.arg(flag);
            }
            for p in libtest_paths {
                cmd.arg(p);
            }
            cmd.current_dir(&self.root);
            let (status, stdout, stderr_raw) =
                run_command_capturing(&mut cmd, stream_opts.sink, "cargo test (test-only)")?;
            let ok = status.success();
            let (run, passed, failed) = parse_libtest_output(&stdout);

            // Fail closed if `libtest` exited 0 while executing fewer tests than edited
            // (e.g., `#[path = ...]` module layout mismatch).
            if ok && run.len() < libtest_paths.len() {
                return self.full_cargo_test(
                    scope,
                    "test-only filter matched fewer tests than edited".into(),
                    &[],
                    true,
                    false,
                    total_t0,
                    gate_ms,
                    stream_opts,
                );
            }

            if !ok {
                all_ok = false;
                exit_code = status.code().unwrap_or(101);
            }
            for p in &passed {
                session_passed.push(p.clone());
                session_passed.push(
                    TestId {
                        crate_name: cname.clone(),
                        target: target.clone(),
                        test_name: p.clone(),
                    }
                    .edge_key(),
                );
            }
            for f in &failed {
                session_failed.push(
                    TestId {
                        crate_name: cname.clone(),
                        target: target.clone(),
                        test_name: f.clone(),
                    }
                    .edge_key(),
                );
            }
            tests_run.extend(run);
            tests_passed.extend(passed);
            tests_failed.extend(failed);
            if !stdout.is_empty() {
                combined_out.push(stdout);
            }
            if !stderr_raw.is_empty() {
                combined_out.push(stderr_raw);
            }
        }

        let run_ms = run_t0.elapsed().as_secs_f64() * 1000.0;
        let tests_skipped: Vec<String> = self
            .callgraph
            .tests
            .iter()
            .filter(|t| {
                scope
                    .package
                    .as_ref()
                    .is_none_or(|pkg| pkg == &t.crate_name)
                    && !changed_ids.contains(&t.id())
            })
            .map(|t| t.qualified.clone())
            .collect();

        // Soundness guard (NEW P0): a test-only edit changes compiled test bodies on disk;
        // always evict HotRunner so a subsequent production edit NEVER runs a stale test body.
        self.invalidate_hot_runner();

        let absorbed = if all_ok || !tests_failed.is_empty() {
            let tested_crates: Vec<String> = by_target
                .keys()
                .map(|(c, _)| c.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let dep_changed = merge_target_dep_info_into_build_inputs(
                &self.root,
                &self.state.target_dir,
                &self.state.crates,
                &self.state.file_to_crate,
                &tested_crates,
                &mut self.state.build_inputs,
                stream_opts.client_env,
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
            if dep_changed && all_ok && scope.package.is_none() {
                let _ = self.state.save();
            }
            self.refresh_analysis_after_edit(external_refs_changed);
            self.edits_handled += 1;
            self.affected_crates(&edited_crates)
        } else {
            BTreeSet::new()
        };
        self.test_session.record_hot_patch_test(
            scope,
            all_ok,
            &session_passed,
            &session_failed,
            &absorbed,
        );
        if all_ok {
            self.ensure_hot_runner_warming();
        }

        Ok(TestReport {
            mode: "daemon-test-only".into(),
            elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            gate_ms,
            rustc_ms: 0.0,
            cranelift_ms: 0.0,
            patch_ms: 0.0,
            run_ms,
            cache_hits: self.clif_hits,
            cache_misses: self.clif_misses,
            edited_crates,
            changed_fns: changed_names,
            tests_run,
            tests_passed,
            tests_failed,
            tests_skipped,
            fallback_reason: None,
            ok: all_ok,
            exit_code,
            stderr: combined_out.join("\n"),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn full_cargo_test(
        &mut self,
        scope: &TestScope,
        reason: String,
        scoped_crates: &[String],
        refresh_state: bool,
        was_fallback: bool,
        total_t0: Instant,
        gate_ms: f64,
        stream_opts: StreamOptions<'_>,
    ) -> Result<TestReport, String> {
        let rustc_t0 = Instant::now();
        let mut cmd = Command::new("cargo");
        cmd.arg("test");
        if let Some(pkg) = &scope.package {
            cmd.args(["-p", pkg, "--tests"]);
        } else if scoped_crates.is_empty() {
            cmd.arg("--workspace");
        } else {
            for c in scoped_crates {
                cmd.args(["-p", c]);
            }
            cmd.arg("--tests");
        }
        for flag in crate::check::cargo_lock_offline_flags(&self.root) {
            cmd.arg(flag);
        }
        if stream_opts.color {
            cmd.arg("--color=always");
        }
        let add_libtest_color = stream_opts.color && !has_color_arg(&scope.test_args);
        if !scope.test_args.is_empty() || add_libtest_color {
            cmd.arg("--");
            if add_libtest_color {
                cmd.args(["--color", "always"]);
            }
            cmd.args(&scope.test_args);
        }
        cmd.current_dir(&self.root);
        if let Some(env_map) = stream_opts.client_env {
            crate::check::apply_build_env(&mut cmd, env_map);
        }
        crate::check::apply_cached_macos_sdkroot(&mut cmd);
        let scope_closure = self.scope_closure(scope);
        let config_changed = self.build_input_change(stream_opts.client_env).is_some();
        let gen_inputs_drifted = self.generator_inputs_drifted(scope_closure.as_ref());
        let (status, stdout, stderr_raw) =
            run_command_capturing(&mut cmd, stream_opts.sink, "cargo test")?;
        let rustc_ms = rustc_t0.elapsed().as_secs_f64() * 1000.0;
        let ok = status.success();
        let exit_code = if ok {
            0
        } else {
            status.code().unwrap_or(101)
        };
        let (tests_run, tests_passed, tests_failed) = parse_libtest_output(&stdout);
        let (attributed_run, attributed_failed) =
            self.attribute_cargo_test_output(scope, &stdout, &stderr_raw);
        let combined = if stdout.is_empty() {
            stderr_raw
        } else if stderr_raw.is_empty() {
            stdout
        } else {
            format!("{stdout}\n{stderr_raw}")
        };
        let target_dep_crates: Vec<String> = if let Some(ref closure) = scope_closure {
            closure.iter().cloned().collect()
        } else if !scoped_crates.is_empty() {
            scoped_crates.to_vec()
        } else {
            self.state.crates.keys().cloned().collect()
        };
        let affected = if ok && refresh_state {
            if let Some(ref closure) = scope_closure {
                // Scoped `test -p <pkg>` NEVER runs workspace-wide `refresh_full()` (which could
                // absorb unrelated dirty/broken edits outside `closure`) and NEVER commits an
                // interface change when downstream rdeps exist outside `closure`.
                if config_changed || gen_inputs_drifted {
                    self.state.rustc_invocations.clear();
                    self.state.crates.keys().cloned().collect()
                } else if !self.closure_has_external_rdeps(closure) {
                    let changed =
                        self.refresh_scoped_after_fallback(closure, stream_opts.client_env)?;
                    merge_target_dep_info_into_build_inputs(
                        &self.root,
                        &self.state.target_dir,
                        &self.state.crates,
                        &self.state.file_to_crate,
                        &target_dep_crates,
                        &mut self.state.build_inputs,
                        stream_opts.client_env,
                    );
                    if was_fallback && changed.is_empty() {
                        closure.clone()
                    } else {
                        self.affected_crates(&changed)
                    }
                } else {
                    closure.clone()
                }
            } else {
                let mut recapture_ok = true;
                if (config_changed || gen_inputs_drifted) && self.capture_enabled {
                    recapture_ok = matches!(
                        run_cargo_check_with_capture_opts(
                            &self.root,
                            None,
                            stream_opts.color,
                            stream_opts.client_env,
                        ),
                        Ok((true, _))
                    );
                }
                if !recapture_ok {
                    // Fail closed: do NOT run `refresh_full()` (which would reload stale captures
                    // from disk and commit unverified stamps).
                    self.state.rustc_invocations.clear();
                    self.state.crates.keys().cloned().collect()
                } else {
                    let changed = self.refresh_after_fallback(stream_opts.client_env)?;
                    let dep_changed = merge_target_dep_info_into_build_inputs(
                        &self.root,
                        &self.state.target_dir,
                        &self.state.crates,
                        &self.state.file_to_crate,
                        &target_dep_crates,
                        &mut self.state.build_inputs,
                        stream_opts.client_env,
                    );
                    if dep_changed {
                        let _ = self.state.save();
                    }
                    if config_changed || gen_inputs_drifted || (was_fallback && changed.is_empty())
                    {
                        self.state.crates.keys().cloned().collect()
                    } else {
                        self.affected_crates(&changed)
                    }
                }
            }
        } else {
            if ok {
                // Baseline `cargo test` may generate `Cargo.lock`; sync build inputs
                // with the workspace state that `cargo test` just verified as green.
                let mut synced = self.state.current_build_inputs();
                if let Some(env_map) = stream_opts.client_env {
                    synced.env = crate::build_inputs::filter_build_env(
                        env_map.iter().map(|(k, v)| (k.clone(), v.clone())),
                    );
                    let watched_keys: Vec<String> =
                        synced.watched_env.keys().cloned().collect();
                    for var in watched_keys {
                        synced
                            .watched_env
                            .insert(var.clone(), env_map.get(&var).cloned());
                    }
                }
                let dep_changed = merge_target_dep_info_into_build_inputs(
                    &self.root,
                    &self.state.target_dir,
                    &self.state.crates,
                    &self.state.file_to_crate,
                    &target_dep_crates,
                    &mut synced,
                    stream_opts.client_env,
                );
                self.state.build_inputs = synced;
                if dep_changed && scope.package.is_none() {
                    let _ = self.state.save();
                }
            }
            BTreeSet::new()
        };
        let is_full_for_scope = scope.package.is_some() || scoped_crates.is_empty();
        self.test_session.record_full_test(
            scope,
            ok,
            is_full_for_scope,
            &attributed_run,
            &attributed_failed,
            &affected,
        );
        if ok {
            self.ensure_hot_runner_warming();
        }
        Ok(TestReport {
            mode: if scoped_crates.is_empty() {
                "fallback-full-test".into()
            } else {
                "fallback-scoped-test".into()
            },
            elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            gate_ms,
            rustc_ms,
            cranelift_ms: 0.0,
            patch_ms: 0.0,
            run_ms: 0.0,
            cache_hits: self.clif_hits,
            cache_misses: self.clif_misses,
            edited_crates: scoped_crates.to_vec(),
            changed_fns: Vec::new(),
            tests_run,
            tests_passed,
            tests_failed,
            tests_skipped: Vec::new(),
            fallback_reason: Some(reason),
            ok,
            exit_code,
            stderr: combined,
        })
    }

}
