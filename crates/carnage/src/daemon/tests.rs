use super::*;

#[cfg(test)]
pub(crate) struct TestDaemonHarness(ResidentWorker);

#[cfg(test)]
impl TestDaemonHarness {
    pub(crate) fn new(workspace_dir: &Path) -> Result<Self, String> {
        let root = fs::canonicalize(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf());
        let state = WorkspaceState::discover(&root)?;
        let extras = state.collect_extras();
        let stamps = collect_stamps(&state, &extras.file_to_crates);
        let cargo_config_hashes =
            crate::workspace::snapshot_cargo_configs(&root, &state.crates);
        let callgraph = CallGraph::build(&state);
        let unresolved_test_macro_crates = collect_unresolved_test_macro_crates(&state);
        let symbols = SymbolIndex::build(&state);
        Ok(Self(ResidentWorker {
            root,
            started_at: Instant::now(),
            state,
            stamps,
            cargo_config_hashes,
            callgraph,
            file_to_crates: extras.file_to_crates,
            included_files: extras.included_files,
            path_attr_files: extras.path_attr_files,
            dynamic_include_crates: extras.dynamic_include_crates,
            unresolved_path_crates: extras.unresolved_path_crates,
            ambiguous_test_target_crates: extras.ambiguous_test_target_crates,
            unresolved_test_macro_crates,
            test_analysis_dirty: false,
            symbols,
            clif_hits: 0,
            clif_misses: 0,
            hot_runner: None,
            hot_runner_error: None,
            hot_runner_failed_gen: None,
            hot_runner_rx: None,
            hot_runner_thread: None,
            hot_runner_gen: 0,
            hot_runner_dirty: false,
            sandbox_evicted_tests: BTreeSet::new(),
            driver: None,
            driver_issue: None,
            driver_bin_stamp: None,
            driver_warning_cache: None,
            edits_handled: 0,
            extras_rebuilds: 0,
            capture_enabled: false,
            test_session: TestSession::default(),
        }))
    }

    pub(crate) fn check(&mut self) -> Result<CheckReport, String> {
        self.0.handle_check(None, false, None)
    }

    pub(crate) fn check_scoped(&mut self, package: &str) -> Result<CheckReport, String> {
        self.0.handle_check(Some(package), false, None)
    }

    pub(crate) fn check_with_env(
        &mut self,
        client_env: &BTreeMap<String, String>,
    ) -> Result<CheckReport, String> {
        self.0.handle_check(None, false, Some(client_env))
    }

    pub(crate) fn extras_rebuilds(&self) -> u64 {
        self.0.extras_rebuilds
    }

    pub(crate) fn test(&mut self) -> Result<TestReport, String> {
        self.0
            .handle_test(TestScope::workspace(), StreamOptions::default())
    }

    pub(crate) fn test_scoped(
        &mut self,
        package: Option<&str>,
        test_args: &[&str],
    ) -> Result<TestReport, String> {
        self.0.handle_test(
            TestScope::new(
                package.map(str::to_string),
                test_args.iter().map(|s| (*s).to_string()).collect(),
            ),
            StreamOptions::default(),
        )
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn scope(pkg: Option<&str>, args: &[&str]) -> TestScope {
        TestScope::new(
            pkg.map(str::to_string),
            args.iter().map(|s| (*s).to_string()).collect(),
        )
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| (*s).to_string()).collect()
    }

    /// TLA+ Hazard (a): Per-crate baseline (`-p A` verifies `A` independently of `B`).
    #[test]
    fn per_crate_baseline_verifies_a_independently_of_b() {
        let mut session = TestSession::default();
        let scope_a = scope(Some("A"), &[]);
        let scope_b = scope(Some("B"), &[]);
        let scope_ws = scope(None, &[]);

        session.record_full_test(&scope_a, true, true, &[], &[], &set(&[]));

        assert_eq!(session.state_for(&scope_a), TestBaselineState::Verified);
        assert_eq!(
            session.no_change_action(&scope_a),
            NoChangeTestAction::ReuseGreen
        );
        assert!(session.can_hot_patch(&scope_a));

        // B and workspace remain Unverified (no false-green).
        assert_eq!(session.state_for(&scope_b), TestBaselineState::Unverified);
        assert!(matches!(
            session.no_change_action(&scope_b),
            NoChangeTestAction::FullScope(_)
        ));
        assert_eq!(session.state_for(&scope_ws), TestBaselineState::Unverified);
        assert!(matches!(
            session.no_change_action(&scope_ws),
            NoChangeTestAction::FullScope(_)
        ));
    }

    /// TLA+ Hazard (b): Cross-filter isolation (`(A, --skip slow)` pass does not verify `(A, [])`
    /// and demotes `(A, [])` when `A` was edited).
    #[test]
    fn cross_filter_isolation_does_not_verify_and_demotes_on_edit() {
        let mut session = TestSession::default();
        let a_all = scope(Some("A"), &[]);
        let a_fast = scope(Some("A"), &["--skip", "slow"]);

        // Passing (A, --skip slow) does NOT verify (A, []).
        session.record_full_test(&a_fast, true, true, &[], &[], &set(&[]));
        assert_eq!(session.state_for(&a_fast), TestBaselineState::Verified);
        assert_eq!(session.state_for(&a_all), TestBaselineState::Unverified);

        // Now verify (A, []) as well.
        session.record_full_test(&a_all, true, true, &[], &[], &set(&[]));
        assert_eq!(session.state_for(&a_all), TestBaselineState::Verified);

        // Edit A and pass (A, --skip slow), absorbing A -> (A, []) MUST be demoted to Unverified!
        session.record_full_test(&a_fast, true, true, &[], &[], &set(&["A"]));
        assert_eq!(session.state_for(&a_fast), TestBaselineState::Verified);
        assert_eq!(session.state_for(&a_all), TestBaselineState::Unverified);
        assert!(matches!(
            session.no_change_action(&a_all),
            NoChangeTestAction::FullScope(_)
        ));
    }

    /// TLA+ Hazard (c): Transitive rdep demotion (`A -> B`: verifying `B`, then editing `A`
    /// and running `check` or `test -p A`, demotes `B` to `Unverified`).
    #[test]
    fn transitive_rdep_demotion_demotes_b_when_a_is_absorbed() {
        let mut session = TestSession::default();
        let scope_a = scope(Some("A"), &[]);
        let scope_b = scope(Some("B"), &[]);
        let scope_c = scope(Some("C"), &[]); // independent crate
        let scope_ws = scope(None, &[]);

        for s in [&scope_a, &scope_b, &scope_c, &scope_ws] {
            session.record_full_test(s, true, true, &[], &[], &set(&[]));
            assert_eq!(session.state_for(s), TestBaselineState::Verified);
        }

        // Case 1: `carnage test -p A` absorbs A (affected = {A, B}).
        session.record_full_test(&scope_a, true, true, &[], &[], &set(&["A", "B"]));
        assert_eq!(session.state_for(&scope_a), TestBaselineState::Verified);
        assert_eq!(session.state_for(&scope_b), TestBaselineState::Unverified);
        assert_eq!(session.state_for(&scope_ws), TestBaselineState::Unverified);
        assert_eq!(session.state_for(&scope_c), TestBaselineState::Verified);

        // Re-verify B and workspace, then run `carnage check` absorbing A (affected = {A, B}).
        session.record_full_test(&scope_b, true, true, &[], &[], &set(&[]));
        session.record_full_test(&scope_ws, true, true, &[], &[], &set(&[]));
        session.demote_affected(&set(&["A", "B"]), None);
        assert_eq!(session.state_for(&scope_a), TestBaselineState::Unverified);
        assert_eq!(session.state_for(&scope_b), TestBaselineState::Unverified);
        assert_eq!(session.state_for(&scope_ws), TestBaselineState::Unverified);
        assert_eq!(session.state_for(&scope_c), TestBaselineState::Verified);
    }

    /// TLA+ Hazard (d): Cross-filter failure preservation (`(A, [])` failure is not cleared
    /// by `(A, --skip slow)` pass).
    #[test]
    fn cross_filter_failure_preservation() {
        let mut session = TestSession::default();
        let a_all = scope(Some("A"), &[]);
        let a_fast = scope(Some("A"), &["--skip", "slow"]);

        // (A, []) fails on slow_test.
        session.record_full_test(
            &a_all,
            false,
            true,
            &[],
            &["A::tests::slow_test".into()],
            &set(&[]),
        );
        assert_eq!(session.state_for(&a_all), TestBaselineState::Failed);
        assert!(session.failed_tests_for(&a_all).contains("A::tests::slow_test"));

        // (A, --skip slow) passes (even absorbing edits to A) -> (A, []) MUST stay Failed!
        session.record_full_test(&a_fast, true, true, &[], &[], &set(&["A"]));
        assert_eq!(session.state_for(&a_fast), TestBaselineState::Verified);
        assert_eq!(session.state_for(&a_all), TestBaselineState::Failed);
        assert!(session.failed_tests_for(&a_all).contains("A::tests::slow_test"));
        assert!(matches!(
            session.no_change_action(&a_all),
            NoChangeTestAction::FullScope(_)
        ));
    }

    #[test]
    fn test_filter_parses_skip_positional_exact_and_force_full() {
        let args: Vec<String> = ["--skip", "gpu::", "--skip=bench::", "frame::"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let f = TestFilter::parse(&args);
        assert!(!f.force_full);
        assert!(f.matches("frame::tests::step_ok"));
        assert!(!f.matches("gpu::frame::render"));
        assert!(!f.matches("bench::frame::perf"));
        assert!(!f.matches("look::tests::retone"));

        let exact_args: Vec<String> = ["--exact", "tests::t_one"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let ef = TestFilter::parse(&exact_args);
        assert!(ef.matches("tests::t_one"));
        assert!(!ef.matches("tests::t_one_extra"));

        let ignored_args: Vec<String> = ["--ignored"].iter().map(|s| (*s).to_string()).collect();
        assert!(TestFilter::parse(&ignored_args).force_full);
    }

    #[test]
    fn daemon_request_check_deserializes_with_default_color() {
        let req: DaemonRequest = serde_json::from_str(r#"{"Check":{}}"#).unwrap();
        assert!(matches!(
            req,
            DaemonRequest::Check {
                color: false,
                client_env: None,
            }
        ));

        let req_colored: DaemonRequest =
            serde_json::from_str(r#"{"Check":{"color":true}}"#).unwrap();
        assert!(matches!(
            req_colored,
            DaemonRequest::Check {
                color: true,
                client_env: None,
            }
        ));

        let scoped: DaemonRequest =
            serde_json::from_str(r#"{"CheckScoped":{"package":"spacetime"}}"#).unwrap();
        assert!(matches!(
            scoped,
            DaemonRequest::CheckScoped {
                package,
                color: false,
                client_env: None,
            } if package == "spacetime"
        ));
    }

    #[test]
    fn daemon_request_test_deserializes_with_default_test_args() {
        let req: DaemonRequest = serde_json::from_str(r#"{"Test":{}}"#).unwrap();
        assert!(matches!(
            req,
            DaemonRequest::Test {
                test_args,
                stream: false,
                color: false,
                client_env: None,
            } if test_args.is_empty()
        ));

        let scoped: DaemonRequest =
            serde_json::from_str(r#"{"TestScoped":{"package":"spacetime"}}"#).unwrap();
        assert!(matches!(
            scoped,
            DaemonRequest::TestScoped {
                package,
                test_args,
                stream: false,
                color: false,
                client_env: None,
            } if package == "spacetime" && test_args.is_empty()
        ));

        let with_args: DaemonRequest = serde_json::from_str(
            r#"{"TestScoped":{"package":"spacetime","test_args":["--skip","gpu::"],"stream":true,"color":true}}"#,
        )
        .unwrap();
        assert!(matches!(
            with_args,
            DaemonRequest::TestScoped {
                package,
                test_args,
                stream: true,
                color: true,
                client_env: None,
            } if package == "spacetime" && test_args == vec!["--skip", "gpu::"]
        ));
    }

    #[test]
    fn stream_chunk_serde_roundtrip() {
        let out_chunk = DaemonResponse::StreamChunk {
            is_stderr: false,
            data: "test a::b ... \x1b[32mok\x1b[0m\n".into(),
        };
        let encoded = serde_json::to_string(&out_chunk).unwrap();
        let decoded: DaemonResponse = serde_json::from_str(&encoded).unwrap();
        assert!(matches!(
            decoded,
            DaemonResponse::StreamChunk {
                is_stderr: false,
                data,
            } if data == "test a::b ... \x1b[32mok\x1b[0m\n"
        ));

        let err_chunk = DaemonResponse::StreamChunk {
            is_stderr: true,
            data: "   Compiling app v0.1.0\n".into(),
        };
        let encoded_err = serde_json::to_string(&err_chunk).unwrap();
        let decoded_err: DaemonResponse = serde_json::from_str(&encoded_err).unwrap();
        assert!(matches!(
            decoded_err,
            DaemonResponse::StreamChunk {
                is_stderr: true,
                data,
            } if data == "   Compiling app v0.1.0\n"
        ));
    }

    #[test]
    fn send_request_streaming_receives_chunks_then_final_response() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_stream_sock_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(&ws).unwrap();
        let sock = socket_path(&ws);
        let _ = fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let req: DaemonRequest = serde_json::from_str(&req_line).unwrap();
            assert!(matches!(
                req,
                DaemonRequest::Test {
                    stream: true,
                    color: true,
                    ..
                }
            ));

            let chunks = [
                DaemonResponse::StreamChunk {
                    is_stderr: true,
                    data: "   Compiling demo v0.1.0\n".into(),
                },
                DaemonResponse::StreamChunk {
                    is_stderr: false,
                    data: "test demo::ok ... ok\n".into(),
                },
                DaemonResponse::Ack("done".into()),
            ];
            for msg in &chunks {
                writeln!(conn, "{}", serde_json::to_string(msg).unwrap()).unwrap();
                conn.flush().unwrap();
            }
        });

        let mut received: Vec<(bool, String)> = Vec::new();
        let final_resp = send_request_streaming(
            &ws,
            &DaemonRequest::Test {
                test_args: Vec::new(),
                stream: true,
                color: true,
                client_env: None,
            },
            |is_stderr, data| {
                received.push((is_stderr, data.to_string()));
            },
        )
        .unwrap();

        server.join().unwrap();
        assert_eq!(
            received,
            vec![
                (true, "   Compiling demo v0.1.0\n".to_string()),
                (false, "test demo::ok ... ok\n".to_string()),
            ]
        );
        assert!(matches!(final_resp, DaemonResponse::Ack(msg) if msg == "done"));

        let _ = fs::remove_file(&sock);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn parse_libtest_output_strips_ansi_colors() {
        let stdout = "\
running 2 tests
test sub::tests::alpha ... \x1b[32mok\x1b[0m
test sub::tests::beta ... \x1b[31mFAILED\x1b[0m
";
        let (run, passed, failed) = parse_libtest_output(stdout);
        assert_eq!(run, vec!["sub::tests::alpha", "sub::tests::beta"]);
        assert_eq!(passed, vec!["sub::tests::alpha"]);
        assert_eq!(failed, vec!["sub::tests::beta"]);
    }

    #[test]
    fn format_fast_path_output_no_change_and_hot_patch() {
        let no_change = TestReport {
            mode: "daemon-no-change".into(),
            elapsed_ms: 1.2,
            gate_ms: 1.0,
            rustc_ms: 0.0,
            cranelift_ms: 0.0,
            patch_ms: 0.0,
            run_ms: 0.0,
            cache_hits: 0,
            cache_misses: 0,
            edited_crates: Vec::new(),
            changed_fns: Vec::new(),
            tests_run: Vec::new(),
            tests_passed: Vec::new(),
            tests_failed: Vec::new(),
            tests_skipped: vec!["a::t1".into(), "a::t2".into(), "a::t3".into()],
            fallback_reason: None,
            ok: true,
            exit_code: 0,
            stderr: String::new(),
        };
        assert_eq!(
            format_fast_path_test_output(&no_change, false).as_deref(),
            Some("test result: ok. 0 run (3 cached); 0 failed; 0 ignored; finished in 0.00s\n")
        );
        assert_eq!(
            format_fast_path_test_output(&no_change, true).as_deref(),
            Some("test result: \x1b[32mok\x1b[0m. 0 run (3 cached); 0 failed; 0 ignored; finished in 0.00s\n")
        );

        let hot_patch_ok = TestReport {
            mode: "daemon-hot-patch".into(),
            elapsed_ms: 48.0,
            gate_ms: 2.0,
            rustc_ms: 35.0,
            cranelift_ms: 0.5,
            patch_ms: 0.01,
            run_ms: 10.0,
            cache_hits: 1,
            cache_misses: 0,
            edited_crates: vec!["a".into()],
            changed_fns: vec!["a::f".into()],
            tests_run: vec!["a::tests::t1".into(), "a::tests::t2".into()],
            tests_passed: vec!["a::tests::t1".into(), "a::tests::t2".into()],
            tests_failed: Vec::new(),
            tests_skipped: vec!["a::tests::t3".into(), "a::tests::t4".into()],
            fallback_reason: None,
            ok: true,
            exit_code: 0,
            stderr: String::new(),
        };
        assert_eq!(
            format_fast_path_test_output(&hot_patch_ok, false).as_deref(),
            Some(
                "test a::tests::t1 ... ok\n\
                 test a::tests::t2 ... ok\n\
                 \n\
                 test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.01s\n"
            )
        );
        assert_eq!(
            format_fast_path_test_output(&hot_patch_ok, true).as_deref(),
            Some(
                "test a::tests::t1 ... \x1b[32mok\x1b[0m\n\
                 test a::tests::t2 ... \x1b[32mok\x1b[0m\n\
                 \n\
                 test result: \x1b[32mok\x1b[0m. 2 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.01s\n"
            )
        );

        let hot_patch_fail = TestReport {
            tests_passed: vec!["a::tests::t1".into()],
            tests_failed: vec!["a::tests::t2".into()],
            ok: false,
            exit_code: 101,
            ..hot_patch_ok
        };
        assert_eq!(
            format_fast_path_test_output(&hot_patch_fail, true).as_deref(),
            Some(
                "test a::tests::t1 ... \x1b[32mok\x1b[0m\n\
                 test a::tests::t2 ... \x1b[31mFAILED\x1b[0m\n\
                 \n\
                 test result: \x1b[31mFAILED\x1b[0m. 1 passed; 1 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.01s\n"
            )
        );

        let cargo_mode = TestReport {
            mode: "fallback-full-test".into(),
            ..no_change
        };
        assert!(format_fast_path_test_output(&cargo_mode, false).is_none());
    }

    #[test]
    fn e2e_per_scope_test_args_forwarding_and_demotion() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_e2e_per_scope_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("crate_a/src")).unwrap();
        fs::create_dir_all(ws.join("crate_b/src")).unwrap();

        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crate_a\", \"crate_b\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("crate_a/Cargo.toml"),
            "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("crate_b/Cargo.toml"),
            "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncrate_a = { path = \"../crate_a\" }\n",
        )
        .unwrap();

        let a_lib = ws.join("crate_a/src/lib.rs");
        let a_src = r#"pub fn val() -> i64 { 1 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fast_ok() { assert_eq!(val(), 1); }
    #[test]
    fn slow_ok() { assert_eq!(val(), 1); }
}
"#;
        fs::write(&a_lib, a_src).unwrap();
        fs::write(
            ws.join("crate_b/src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn b_uses_a() { assert_eq!(crate_a::val(), 1); }\n}\n",
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();

        // 1. `-p crate_a -- --skip slow_` runs only `fast_ok` and verifies that scope.
        let r1 = daemon
            .test_scoped(Some("crate_a"), &["--skip", "slow_"])
            .unwrap();
        assert!(r1.ok, "r1 failed: {}", r1.stderr);
        assert_eq!(r1.tests_run, vec!["tests::fast_ok"]);

        // 2. Repeating the same scope with no edits returns ReuseGreen (`daemon-no-change`).
        let r2 = daemon
            .test_scoped(Some("crate_a"), &["--skip", "slow_"])
            .unwrap();
        assert!(r2.ok);
        assert_eq!(r2.mode, "daemon-no-change");

        // 3. Running `-p crate_a` (unfiltered) does NOT reuse green — runs both tests.
        let r3 = daemon.test_scoped(Some("crate_a"), &[]).unwrap();
        assert!(r3.ok, "r3 failed: {}", r3.stderr);
        assert_eq!(r3.mode, "fallback-full-test");
        assert_eq!(r3.tests_run.len(), 2);

        // 4. Verify `crate_b`, then edit `crate_a` and run `check` -> `crate_b` is demoted.
        let rb = daemon.test_scoped(Some("crate_b"), &[]).unwrap();
        assert!(rb.ok, "rb failed: {}", rb.stderr);
        assert_eq!(
            daemon.test_scoped(Some("crate_b"), &[]).unwrap().mode,
            "daemon-no-change"
        );

        let a_edited = a_src.replace("pub fn val() -> i64 { 1 }", "pub fn val() -> i64 { 2 }");
        fs::write(&a_lib, &a_edited).unwrap();
        // `test -p crate_b` must NOT return ReuseGreen (sees unabsorbed edit in dep crate_a).
        let rb_after = daemon.test_scoped(Some("crate_b"), &[]).unwrap();
        assert!(!rb_after.ok, "crate_b must fail when crate_a::val() changed to 2");
        assert_ne!(rb_after.mode, "daemon-no-change");

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn test_filter_preserves_passthrough_flags() {
        let args: Vec<String> = [
            "--skip",
            "gpu::",
            "--nocapture",
            "--test-threads",
            "1",
            "--color=never",
            "sub::",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        let f = TestFilter::parse(&args);
        assert!(!f.force_full);
        assert_eq!(f.include, vec!["sub::"]);
        assert_eq!(f.skip, vec!["gpu::"]);
        assert_eq!(
            f.passthrough_flags,
            vec!["--nocapture", "--test-threads", "1", "--color=never"]
        );
    }

    #[test]
    fn e2e_path_b_callgraph_scoped_submodule_pass_fail_and_skip_demotion() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_e2e_path_b_scoped_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("app/src")).unwrap();

        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"app\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();

        fs::write(
            ws.join("app/src/lib.rs"),
            r#"pub mod sub;

pub fn unrelated_val() -> i64 { 7 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unrelated_ok() { assert_eq!(unrelated_val(), 7); }
}
"#,
        )
        .unwrap();

        let sub_rs = ws.join("app/src/sub.rs");
        let sub_src = r#"pub struct Foo {
    pub x: i64,
}

impl Foo {
    pub fn bar(&self) -> i64 {
        self.x + 1
    }

    pub fn gpu_only(&self) -> i64 {
        self.x * 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bar_works() {
        let f = Foo { x: 41 };
        assert_eq!(f.bar(), 42);
    }

    #[test]
    fn gpu_render_works() {
        let f = Foo { x: 21 };
        assert_eq!(f.gpu_only(), 42);
    }
}
"#;
        fs::write(&sub_rs, sub_src).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();

        // 1. Establish Verified baseline for unfiltered `-p app` (runs all 3 tests).
        let base = daemon.test_scoped(Some("app"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.mode, "fallback-full-test");
        assert_eq!(base.tests_run.len(), 3);

        // 2. Submodule production body edit (`impl Foo { pub fn bar() }` in `src/sub.rs`)
        //    must run ONLY `sub::tests::bar_works` via `daemon-callgraph-scoped`, skipping
        //    `tests::unrelated_ok` and `sub::tests::gpu_render_works`.
        let sub_pass_edit = sub_src.replace("self.x + 1", "self.x + (2 - 1)");
        fs::write(&sub_rs, &sub_pass_edit).unwrap();
        let r_pass = daemon.test_scoped(Some("app"), &[]).unwrap();
        assert!(r_pass.ok, "scoped pass failed: {}", r_pass.stderr);
        assert_eq!(r_pass.mode, "daemon-callgraph-scoped");
        assert_eq!(r_pass.tests_run, vec!["sub::tests::bar_works"]);
        assert_eq!(r_pass.tests_passed, vec!["sub::tests::bar_works"]);
        assert!(r_pass.tests_failed.is_empty());
        assert!(r_pass
            .tests_skipped
            .iter()
            .any(|t| t == "app::tests::unrelated_ok"));
        assert!(r_pass
            .tests_skipped
            .iter()
            .any(|t| t == "app::sub::tests::gpu_render_works"));

        // 3. Breaking `Foo::bar()` must fail in `daemon-callgraph-scoped` with 0 false greens.
        let sub_break_edit = sub_src.replace("self.x + 1", "self.x + 9999");
        fs::write(&sub_rs, &sub_break_edit).unwrap();
        let r_fail = daemon.test_scoped(Some("app"), &[]).unwrap();
        assert!(!r_fail.ok, "broken Foo::bar() must fail");
        assert_eq!(r_fail.mode, "daemon-callgraph-scoped");
        assert_eq!(r_fail.tests_failed, vec!["sub::tests::bar_works"]);

        // Fixing `Foo::bar()` re-runs the open failed test via `daemon-callgraph-scoped` and
        // transitions the scope back to Verified.
        let sub_fix_edit = sub_src.replace("self.x + 1", "self.x + (3 - 2)");
        fs::write(&sub_rs, &sub_fix_edit).unwrap();
        let r_fix = daemon.test_scoped(Some("app"), &[]).unwrap();
        assert!(r_fix.ok, "fixed Foo::bar() failed: {}", r_fix.stderr);
        assert_eq!(r_fix.mode, "daemon-callgraph-scoped");
        assert_eq!(r_fix.tests_passed, vec!["sub::tests::bar_works"]);

        // 4. Verify `--skip gpu_` scope as well, then edit `Foo::gpu_only()` (only called by
        //    the skipped test `sub::tests::gpu_render_works`).
        let skip_base = daemon
            .test_scoped(Some("app"), &["--skip", "gpu_"])
            .unwrap();
        assert!(skip_base.ok, "skip_base failed: {}", skip_base.stderr);
        assert_eq!(skip_base.tests_run.len(), 2);

        let sub_gpu_edit = sub_fix_edit.replace("self.x * 2", "self.x * 999");
        fs::write(&sub_rs, &sub_gpu_edit).unwrap();

        // Under `--skip gpu_`, `daemon-callgraph-scoped` runs 0 tests and succeeds,
        // while demoting the unfiltered `(app, [])` scope to Unverified!
        let r_skip = daemon
            .test_scoped(Some("app"), &["--skip", "gpu_"])
            .unwrap();
        assert!(r_skip.ok, "r_skip failed: {}", r_skip.stderr);
        assert_eq!(r_skip.mode, "daemon-callgraph-scoped");
        assert!(r_skip.tests_run.is_empty());

        // Unfiltered `(app, [])` MUST be demoted to Unverified and catch the broken `gpu_only()`!
        let r_unfiltered = daemon.test_scoped(Some("app"), &[]).unwrap();
        assert!(
            !r_unfiltered.ok,
            "unfiltered scope must fail on broken gpu_only()"
        );
        assert_eq!(r_unfiltered.mode, "fallback-full-test");
        assert_eq!(r_unfiltered.tests_failed, vec!["sub::tests::gpu_render_works"]);

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_path_b_skips_cfg_disabled_phantom_tests_without_double_run() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_e2e_path_b_cfg_phantom_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("phantom_app/src")).unwrap();

        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"phantom_app\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("phantom_app/Cargo.toml"),
            "[package]\nname = \"phantom_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();

        fs::write(
            ws.join("phantom_app/src/lib.rs"),
            r#"pub mod sub;

pub fn unrelated_val() -> i64 { 7 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unrelated_ok() { assert_eq!(unrelated_val(), 7); }
}
"#,
        )
        .unwrap();

        let sub_rs = ws.join("phantom_app/src/sub.rs");
        let sub_src = r#"pub struct Calc {
    pub x: i64,
}

impl Calc {
    pub fn compute(&self) -> i64 {
        self.x + 1
    }

    pub fn phantom_only(&self) -> i64 {
        self.x * 3
    }
}

#[cfg(test)]
#[allow(unexpected_cfgs)]
mod tests {
    use super::*;

    #[test]
    fn real_test() {
        let c = Calc { x: 41 };
        assert_eq!(c.compute(), 42);
    }

    #[allow(unexpected_cfgs)]
    #[cfg(never_enabled)]
    #[test]
    fn phantom_test() {
        let c = Calc { x: 41 };
        assert_eq!(c.compute(), 42);
    }

    #[allow(unexpected_cfgs)]
    #[cfg(never_enabled)]
    #[test]
    fn phantom_only_test() {
        let c = Calc { x: 14 };
        assert_eq!(c.phantom_only(), 42);
    }
}
"#;
        fs::write(&sub_rs, sub_src).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();

        // 1. Establish Verified baseline: only the 2 compiled tests (`unrelated_ok`, `real_test`) run.
        let base = daemon.test_scoped(Some("phantom_app"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.mode, "fallback-full-test");
        assert_eq!(base.tests_run.len(), 2);

        // 2. Edit `Calc::compute()`, which is called by both compiled `real_test` and
        //    `#[cfg(never_enabled)] phantom_test`. Path B must filter out `phantom_test`
        //    using `baseline_known_tests` and succeed in `daemon-callgraph-scoped` without
        //    falling back to `full_cargo_test`.
        let sub_edit = sub_src.replace("self.x + 1", "self.x + (2 - 1)");
        fs::write(&sub_rs, &sub_edit).unwrap();
        let r = daemon.test_scoped(Some("phantom_app"), &[]).unwrap();
        assert!(r.ok, "scoped run failed: {}", r.stderr);
        assert_eq!(r.mode, "daemon-callgraph-scoped");
        assert!(r.fallback_reason.is_none());
        assert_eq!(r.tests_run, vec!["sub::tests::real_test"]);
        assert_eq!(r.tests_passed, vec!["sub::tests::real_test"]);
        assert!(r.tests_failed.is_empty());

        // 3. Edit `Calc::phantom_only()`, which is called ONLY by `#[cfg(never_enabled)] phantom_only_test`.
        //    Filtering removes all tests from `by_crate`; with no open failures and an impacted test
        //    in scope, Path B returns a 0-run `daemon-callgraph-scoped` pass.
        let sub_edit2 = sub_edit.replace("self.x * 3", "self.x * (6 / 2)");
        fs::write(&sub_rs, &sub_edit2).unwrap();
        let r2 = daemon.test_scoped(Some("phantom_app"), &[]).unwrap();
        assert!(r2.ok, "phantom-only scoped run failed: {}", r2.stderr);
        assert_eq!(r2.mode, "daemon-callgraph-scoped");
        assert!(r2.fallback_reason.is_none());
        assert!(r2.tests_run.is_empty());

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_include_macro_tests_run_and_catch_injected_bug() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage-include-bug-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"inc_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let orig = "pub fn compute(x: u64) -> u64 { x + 1 }\n#[cfg(test)]\nmod tests { include!(\"cases.rs\"); }\n";
        fs::write(&lib_rs, orig).unwrap();
        fs::write(
            ws.join("src/cases.rs"),
            "use super::*;\n#[test]\nfn case_01() { assert_eq!(compute(41), 42); }\n",
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("inc_app"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run, vec!["tests::case_01"]);

        // Breaking `compute()` MUST fail `tests::case_01` (zero false greens on `include!`).
        fs::write(&lib_rs, orig.replace("x + 1", "x.wrapping_mul(0)")).unwrap();
        let r_fail = daemon.test_scoped(Some("inc_app"), &[]).unwrap();
        assert!(!r_fail.ok, "broken compute() behind include!() must fail!");
        assert_eq!(r_fail.tests_failed, vec!["tests::case_01"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn check_and_test_write_zero_files_to_workspace_dot_carnage() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage-no-repo-cache-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        let crate_dir = ws.join("sample");
        fs::create_dir_all(crate_dir.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"sample\"]\n",
        )
        .unwrap();
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = crate_dir.join("src/lib.rs");
        let orig = r#"pub fn add_one(x: i32) -> i32 {
    x + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn works() {
        assert_eq!(add_one(41), 42);
    }
}
"#;
        fs::write(&lib_rs, orig).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();

        // 1. Baseline test run.
        let t0 = daemon.test().unwrap();
        assert!(t0.ok, "baseline test failed: {}", t0.stderr);
        assert!(
            !ws.join(".carnage").exists(),
            "daemon test must not create ws/.carnage"
        );

        // 2. Concrete body edit -> daemon check + daemon test.
        let edit1 = orig.replace("x + 1", "x + (2 - 1)");
        fs::write(&lib_rs, &edit1).unwrap();
        let c1 = daemon.check().unwrap();
        assert!(c1.ok, "daemon check failed: {}", c1.stderr);
        assert!(
            !ws.join(".carnage").exists(),
            "daemon check must not create ws/.carnage"
        );

        let edit2 = orig.replace("x + 1", "x + (3 - 2)");
        fs::write(&lib_rs, &edit2).unwrap();
        let t1 = daemon.test().unwrap();
        assert!(t1.ok, "daemon scoped test failed: {}", t1.stderr);
        assert!(
            !ws.join(".carnage").exists(),
            "daemon scoped test must not create ws/.carnage"
        );

        // 3. Direct `check::run_check` warm fast-path (writes state.json + scratch/ into cache_dir).
        let state = WorkspaceState::discover(&ws).unwrap();
        state.save().unwrap();
        let edit3 = orig.replace("x + 1", "x + (4 - 3)");
        fs::write(&lib_rs, &edit3).unwrap();
        let c2 = crate::check::run_check(&ws).unwrap();
        assert!(c2.ok, "run_check failed: {}", c2.stderr);
        assert_eq!(c2.mode, "body-only");

        // Zero files in ws/.carnage/; cache artifacts live strictly under cache_dir(&ws).
        assert!(
            !ws.join(".carnage").exists(),
            "ws/.carnage must not exist after check and test"
        );
        let cache = crate::workspace::cache_dir(&ws);
        assert!(cache.join("state.json").is_file());
        assert!(cache.join("scratch").is_dir());

        let _ = fs::remove_dir_all(&cache);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_integration_tests_discovered_scoped_and_never_false_green() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_integration_tests_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("calc_crate/src")).unwrap();
        fs::create_dir_all(ws.join("calc_crate/tests")).unwrap();

        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"calc_crate\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("calc_crate/Cargo.toml"),
            "[package]\nname = \"calc_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();

        let lib_rs = ws.join("calc_crate/src/lib.rs");
        let lib_src = r#"pub fn calc(x: i64) -> i64 {
    x + 1
}

pub fn unrelated() -> i64 {
    7
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_unrelated_ok() {
        assert_eq!(unrelated(), 7);
    }
}
"#;
        fs::write(&lib_rs, lib_src).unwrap();

        let integ_rs = ws.join("calc_crate/tests/integration.rs");
        let integ_src = r#"#[test]
fn integration_calc_works() {
    assert_eq!(calc_crate::calc(41), 42);
}
"#;
        fs::write(&integ_rs, integ_src).unwrap();

        let other_rs = ws.join("calc_crate/tests/other.rs");
        fs::write(
            &other_rs,
            r#"#[test]
fn other_unrelated_works() {
    assert_eq!(calc_crate::unrelated(), 7);
}
"#,
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();

        // (a) Baseline `carnage test -p calc_crate` runs unit tests + tests/integration.rs + tests/other.rs.
        let base = daemon.test_scoped(Some("calc_crate"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.mode, "fallback-full-test");
        assert!(
            base.tests_run.iter().any(|t| t == "tests::unit_unrelated_ok"),
            "missing unit test in baseline: {:?}",
            base.tests_run
        );
        assert!(
            base.tests_run.iter().any(|t| t == "integration_calc_works"),
            "missing integration.rs test in baseline: {:?}",
            base.tests_run
        );
        assert!(
            base.tests_run.iter().any(|t| t == "other_unrelated_works"),
            "missing other.rs test in baseline: {:?}",
            base.tests_run
        );
        assert_eq!(base.tests_run.len(), 3);

        // (b) Breaking `calc()` in `src/lib.rs` MUST FAIL and report `integration_calc_works`
        //     (0 false greens!), while callgraph-scoping skips `tests/other.rs`.
        let lib_broken = lib_src.replace("x + 1", "x + 999");
        fs::write(&lib_rs, &lib_broken).unwrap();
        let r_fail = daemon.test_scoped(Some("calc_crate"), &[]).unwrap();
        assert!(!r_fail.ok, "broken calc() must fail integration test!");
        assert_eq!(r_fail.mode, "daemon-callgraph-scoped");
        assert_eq!(r_fail.tests_failed, vec!["integration_calc_works"]);
        assert!(
            !r_fail
                .tests_run
                .iter()
                .any(|t| t == "other_unrelated_works"),
            "unrelated tests/other.rs should be skipped, ran: {:?}",
            r_fail.tests_run
        );
        assert!(
            r_fail
                .tests_skipped
                .iter()
                .any(|t| t == "calc_crate::test::other::other_unrelated_works"),
            "tests/other.rs should be in tests_skipped: {:?}",
            r_fail.tests_skipped
        );

        // (c) Fixing `calc()` recovers green and enables ReuseGreen.
        let lib_fixed = lib_src.replace("x + 1", "x + (2 - 1)");
        fs::write(&lib_rs, &lib_fixed).unwrap();
        let r_fix = daemon.test_scoped(Some("calc_crate"), &[]).unwrap();
        assert!(r_fix.ok, "fixed calc() failed: {}", r_fix.stderr);
        assert_eq!(r_fix.mode, "daemon-callgraph-scoped");
        assert_eq!(r_fix.tests_passed, vec!["integration_calc_works"]);

        let r_reuse = daemon.test_scoped(Some("calc_crate"), &[]).unwrap();
        assert!(r_reuse.ok);
        assert_eq!(r_reuse.mode, "daemon-no-change");

        // (d) Breaking an assertion inside `tests/integration.rs` invalidates ReuseGreen
        //     and fails `carnage test`.
        let integ_broken = integ_src.replace("42", "999");
        fs::write(&integ_rs, &integ_broken).unwrap();
        let r_integ_fail = daemon.test_scoped(Some("calc_crate"), &[]).unwrap();
        assert!(
            !r_integ_fail.ok,
            "broken assertion in tests/integration.rs must fail!"
        );
        assert_ne!(r_integ_fail.mode, "daemon-no-change");
        assert_eq!(r_integ_fail.tests_failed, vec!["integration_calc_works"]);

        // Re-running with no further edits must NOT return ReuseGreen while failed.
        let r_still_fail = daemon.test_scoped(Some("calc_crate"), &[]).unwrap();
        assert!(!r_still_fail.ok);
        assert_ne!(r_still_fail.mode, "daemon-no-change");

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_integration_test_never_collides_with_mod_test_unit_test() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_integ_collision_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join("tests")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let lib_src = r#"pub fn f() -> u64 { 1 }

#[cfg(test)]
mod test {
    mod api {
        #[test]
        fn works() {}
    }
}
"#;
        fs::write(&lib_rs, lib_src).unwrap();
        fs::write(
            ws.join("tests/api.rs"),
            "#[test]\nfn works() {\n    assert_eq!(demo::f(), 1);\n}\n",
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("demo"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run.len(), 2);

        fs::write(&lib_rs, lib_src.replace("{ 1 }", "{ 2 }")).unwrap();
        let res = daemon.test_scoped(Some("demo"), &[]).unwrap();
        assert!(!res.ok, "breaking f() must fail tests/api.rs::works");
        assert_eq!(res.tests_failed, vec!["works"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_macro_generated_hidden_test_fails_closed_even_when_smoke_passes() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_macro_hidden_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"macro_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let lib_src = r#"pub fn f() -> u64 { 1 }

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! cases {
        () => {
            #[test]
            fn hidden() {
                assert_eq!(f(), 1);
            }
        };
    }

    cases!();

    #[test]
    fn smoke() {
        let _ = f();
    }
}
"#;
        fs::write(&lib_rs, lib_src).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("macro_app"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run.len(), 2);

        fs::write(&lib_rs, lib_src.replace("{ 1 }", "{ 2 }")).unwrap();
        let res = daemon.test_scoped(Some("macro_app"), &[]).unwrap();
        assert!(
            !res.ok,
            "macro-generated hidden() test must fail closed even when visible smoke() passes"
        );
        assert_eq!(res.mode, "fallback-full-test");
        assert_eq!(res.tests_failed, vec!["tests::hidden"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_non_rs_include_file_edit_invalidates_green_reuse() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_non_rs_inc_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"inc_ext\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    include!(\"case.inc\");\n}\n",
        )
        .unwrap();
        let inc_path = ws.join("src/case.inc");
        fs::write(&inc_path, "#[test]\nfn from_inc() { assert_eq!(1, 1); }\n").unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("inc_ext"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run, vec!["tests::from_inc"]);

        let reuse = daemon.test_scoped(Some("inc_ext"), &[]).unwrap();
        assert!(reuse.ok);
        assert_eq!(reuse.mode, "daemon-no-change");

        fs::write(
            &inc_path,
            "#[test]\nfn from_inc() { assert_eq!(1, 999); }\n",
        )
        .unwrap();
        let broken = daemon.test_scoped(Some("inc_ext"), &[]).unwrap();
        assert!(
            !broken.ok,
            "editing included case.inc must invalidate green reuse and fail"
        );
        assert_ne!(broken.mode, "daemon-no-change");
        assert_eq!(broken.tests_failed, vec!["tests::from_inc"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_exact_filter_with_path_attr_fails_closed_on_test_only_edit() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_exact_path_attr_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"path_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "#[cfg(test)]\n#[path = \"case.rs\"]\nmod suite;\n",
        )
        .unwrap();
        let case_rs = ws.join("src/case.rs");
        fs::write(&case_rs, "#[test]\nfn t() { assert_eq!(1, 1); }\n").unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon
            .test_scoped(Some("path_app"), &["--exact", "suite::t"])
            .unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run, vec!["suite::t"]);

        fs::write(&case_rs, "#[test]\nfn t() { assert_eq!(1, 200); }\n").unwrap();
        let broken = daemon
            .test_scoped(Some("path_app"), &["--exact", "suite::t"])
            .unwrap();
        assert!(
            !broken.ok,
            "test-only edit in #[path = \"case.rs\"] mod suite under --exact must fail closed"
        );
        assert_eq!(broken.tests_failed, vec!["suite::t"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_stale_hot_runner_evicted_after_test_only_edit() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_stale_hr_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"stale_hr\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let v1 = r#"pub fn f() -> i64 { 1 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_f() {
        assert!(f() > 0);
    }
}
"#;
        fs::write(&lib_rs, v1).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        // Preload HotRunner built against the initial test body (`assert!(f() > 0)`).
        let hr = HotRunner::build_and_load(&daemon.0.state).unwrap();
        daemon.0.hot_runner = Some(hr);

        let base = daemon.test_scoped(Some("stale_hr"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);

        // Test-only edit tightens assertion to `assert_eq!(f(), 1)` and passes.
        let v2 = v1.replace("assert!(f() > 0);", "assert_eq!(f(), 1);");
        fs::write(&lib_rs, &v2).unwrap();
        let test_edit = daemon.test_scoped(Some("stale_hr"), &[]).unwrap();
        assert!(test_edit.ok, "test-only edit failed: {}", test_edit.stderr);
        assert_eq!(test_edit.mode, "daemon-test-only");
        assert!(
            daemon.0.hot_runner.is_none(),
            "HotRunner must be evicted after test-only edit"
        );

        // Production edit changes `f()` to `2`: old HotRunner body (`f() > 0`) would have
        // falsely passed; the new test body (`f() == 1`) MUST fail!
        let v3 = v2.replace("{ 1 }", "{ 2 }");
        fs::write(&lib_rs, &v3).unwrap();
        let prod_edit = daemon.test_scoped(Some("stale_hr"), &[]).unwrap();
        assert!(
            !prod_edit.ok,
            "subsequent production edit must run NEW test body and fail (never stale HotRunner)"
        );
        assert_eq!(prod_edit.tests_failed, vec!["tests::check_f"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_issue5_workspace_lints_forbid_unsafe_runs_daemon_hot_patch() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_issue5_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("crates/core_lib/src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            r#"[workspace]
resolver = "3"
members = ["crates/core_lib"]

[workspace.lints.rust]
unsafe_code = "forbid"
"#,
        )
        .unwrap();
        fs::write(
            ws.join("crates/core_lib/Cargo.toml"),
            r#"[package]
name = "core_lib"
version = "0.1.0"
edition = "2024"

[lints]
workspace = true
"#,
        )
        .unwrap();
        let lib_rs = ws.join("crates/core_lib/src/lib.rs");
        let v1 = r#"pub fn add_one(x: i64) -> i64 {
    x + 1
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_add_one() {
        assert_eq!(add_one(41), 42);
    }
}
"#;
        fs::write(&lib_rs, v1).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        daemon.0.hot_runner_dirty = true;
        let base = daemon.test_scoped(Some("core_lib"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);

        // Wait deterministically for the background HotRunner build triggered by baseline test.
        if let Some(rx) = daemon.0.hot_runner_rx.take() {
            let (build_gen, res) = rx.recv().expect("hot_runner builder thread disconnected");
            daemon.0.apply_hot_runner_result(build_gen, res);
        }
        assert!(
            daemon.0.hot_runner.is_some(),
            "HotRunner failed to build on workspace with [workspace.lints.rust] unsafe_code = forbid: {:?}",
            daemon.0.hot_runner_error
        );

        // Body edit must execute on the fast `daemon-hot-patch` path and catch the failure!
        let v2 = v1.replace("x + 1", "x + 2");
        fs::write(&lib_rs, &v2).unwrap();
        let fail_run = daemon.test_scoped(Some("core_lib"), &[]).unwrap();
        assert_eq!(fail_run.mode, "daemon-hot-patch");
        assert!(!fail_run.ok, "broken body must fail test");
        assert_eq!(fail_run.tests_failed, vec!["core_lib::tests::check_add_one"]);

        // Fixing the body must pass via `daemon-hot-patch`.
        fs::write(&lib_rs, v1).unwrap();
        let pass_run = daemon.test_scoped(Some("core_lib"), &[]).unwrap();
        assert_eq!(pass_run.mode, "daemon-hot-patch");
        assert!(pass_run.ok, "fixed body must pass: {}", pass_run.stderr);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_lib_and_bin_same_named_test_never_false_greens() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_lib_bin_collision_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"dual_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let lib_src = "pub fn f() -> u64 { 1 }\n\n#[test]\nfn same_name() {}\n";
        fs::write(&lib_rs, lib_src).unwrap();
        fs::write(
            ws.join("src/main.rs"),
            "fn main() {}\n\n#[test]\nfn same_name() { assert_eq!(dual_bin::f(), 1); }\n",
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("dual_bin"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run.len(), 2);

        fs::write(&lib_rs, lib_src.replace("{ 1 }", "{ 2 }")).unwrap();
        let res = daemon.test_scoped(Some("dual_bin"), &[]).unwrap();
        assert!(
            !res.ok,
            "breaking lib fn called only by main.rs::same_name must fail bin test, never silently run only --lib"
        );
        assert_eq!(res.tests_failed, vec!["same_name"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_visible_integration_test_never_masks_same_named_macro_lib_test() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_target_baseline_mask_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join("tests")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"mask_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let lib_src = r#"pub fn f() -> u64 { 1 }

#[cfg(test)]
macro_rules! gen_test {
    () => {
        #[test]
        fn works() {
            assert_eq!(f(), 1);
        }
    };
}

#[cfg(test)]
gen_test!();
"#;
        fs::write(&lib_rs, lib_src).unwrap();
        fs::write(
            ws.join("tests/api.rs"),
            "#[test]\nfn works() { assert_eq!(1, 1); }\n",
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("mask_app"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run.len(), 2);

        // Even though `tests/api.rs::works` has the same bare name `works`, the baseline
        // tracks target-qualified identities (`mask_app::works` vs `mask_app#test:api::works`)
        // and must fail closed to full cargo test when `f()` changes.
        assert!(daemon
            .0
            .has_unmapped_baseline_tests(&TestScope::new(Some("mask_app".into()), vec![])));

        fs::write(&lib_rs, lib_src.replace("{ 1 }", "{ 2 }")).unwrap();
        let res = daemon.test_scoped(Some("mask_app"), &[]).unwrap();
        assert!(
            !res.ok,
            "macro-generated lib test `works` must fail closed even when tests/api.rs also has `works`"
        );
        assert_eq!(res.mode, "fallback-full-test");
        assert_eq!(res.tests_failed, vec!["works"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_dynamic_include_concat_fails_closed_on_included_file_edit() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_dyn_include_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"dyn_inc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    include!(concat!(\"case\", \".inc\"));\n}\n",
        )
        .unwrap();
        let inc_path = ws.join("src/case.inc");
        fs::write(&inc_path, "#[test]\nfn from_dyn() { assert_eq!(1, 1); }\n").unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("dyn_inc"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);

        // Edit the dynamically included file without touching src/lib.rs.
        fs::write(
            &inc_path,
            "#[test]\nfn from_dyn() { assert_eq!(1, 999); }\n",
        )
        .unwrap();
        let broken = daemon.test_scoped(Some("dyn_inc"), &[]).unwrap();
        assert!(
            !broken.ok,
            "include!(concat!(...)) must fail closed and catch edits to case.inc"
        );
        assert_eq!(broken.mode, "fallback-full-test");
        assert_eq!(broken.tests_failed, vec!["tests::from_dyn"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_shared_include_across_two_crates_invalidates_both() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_shared_inc_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("a/src")).unwrap();
        fs::create_dir_all(ws.join("b/src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"a\", \"b\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        for name in ["a", "b"] {
            fs::write(
                ws.join(name).join("Cargo.toml"),
                format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
            )
            .unwrap();
            fs::write(
                ws.join(name).join("src/lib.rs"),
                "#[cfg(test)]\nmod tests {\n    include!(\"../../shared.inc\");\n}\n",
            )
            .unwrap();
        }
        let shared = ws.join("shared.inc");
        fs::write(&shared, "#[test]\nfn shared_case() { assert_eq!(1, 1); }\n").unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        assert!(daemon.test_scoped(Some("a"), &[]).unwrap().ok);
        assert!(daemon.test_scoped(Some("b"), &[]).unwrap().ok);

        // Verify both scopes can reuse green before editing shared.inc.
        assert_eq!(
            daemon.test_scoped(Some("b"), &[]).unwrap().mode,
            "daemon-no-change"
        );

        // Break shared.inc -> crate `b` (discovered second!) MUST fail, never reuse green.
        fs::write(
            &shared,
            "#[test]\nfn shared_case() { assert_eq!(1, 777); }\n",
        )
        .unwrap();
        let b_res = daemon.test_scoped(Some("b"), &[]).unwrap();
        assert!(
            !b_res.ok,
            "editing shared.inc must invalidate crate b as well as crate a"
        );
        assert_eq!(b_res.tests_failed, vec!["tests::shared_case"]);

        let a_res = daemon.test_scoped(Some("a"), &[]).unwrap();
        assert!(
            !a_res.ok,
            "editing shared.inc must also fail crate a"
        );
        assert_eq!(a_res.tests_failed, vec!["tests::shared_case"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_external_path_attr_outside_src_invalidates_green_reuse() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_ext_path_attr_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join("fixtures")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"ext_path\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "#[cfg(test)]\n#[path = \"../fixtures/case.rs\"]\nmod ext;\n",
        )
        .unwrap();
        let ext_case = ws.join("fixtures/case.rs");
        fs::write(&ext_case, "#[test]\nfn ext_case() { assert_eq!(1, 1); }\n").unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("ext_path"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run, vec!["ext::ext_case"]);

        let reuse = daemon.test_scoped(Some("ext_path"), &[]).unwrap();
        assert!(reuse.ok);
        assert_eq!(reuse.mode, "daemon-no-change");

        fs::write(
            &ext_case,
            "#[test]\nfn ext_case() { assert_eq!(1, 999); }\n",
        )
        .unwrap();
        let broken = daemon.test_scoped(Some("ext_path"), &[]).unwrap();
        assert!(
            !broken.ok,
            "editing external #[path = \"../fixtures/case.rs\"] must invalidate green reuse and fail"
        );
        assert_eq!(broken.mode, "fallback-full-test");
        assert_eq!(broken.tests_failed, vec!["ext::ext_case"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_proptest_strategy_macro_fails_closed_to_cargo_test() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_proptest_strat_macro_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"prop_strat\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let lib_src = r#"pub fn f() -> u64 { 1 }

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! my_strat {
        () => { f() };
    }

    macro_rules! proptest {
        (#[test] fn $name:ident ($arg:ident in $strat:expr) $body:block) => {
            #[test]
            fn $name() {
                let $arg = $strat;
                $body
            }
        };
    }

    proptest! {
        #[test]
        fn law(x in my_strat!()) {
            assert_eq!(x, 1);
        }
    }
}
"#;
        fs::write(&lib_rs, lib_src).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("prop_strat"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);

        fs::write(&lib_rs, lib_src.replace("{ 1 }", "{ 2 }")).unwrap();
        let res = daemon.test_scoped(Some("prop_strat"), &[]).unwrap();
        assert!(
            !res.ok,
            "proptest strategy macro expanding to f() must fail closed and catch broken f()"
        );
        assert_eq!(res.mode, "fallback-full-test");
        assert_eq!(res.tests_failed, vec!["tests::law"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_stale_callgraph_refreshed_after_test_only_edit() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_stale_cg_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"stale_cg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let v1 = r#"pub fn f() -> i64 { 1 }
pub fn g() -> i64 { 1 }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_a() {
        assert_eq!(f(), 1);
    }

    #[test]
    fn test_b() {
        assert!(g() > 0);
    }
}
"#;
        fs::write(&lib_rs, v1).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("stale_cg"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);

        // Edit test_a to call `g()` instead of `f()` (passes via daemon-test-only).
        let v2 = v1.replace("assert_eq!(f(), 1);", "assert_eq!(g(), 1);");
        fs::write(&lib_rs, &v2).unwrap();
        let test_edit = daemon.test_scoped(Some("stale_cg"), &[]).unwrap();
        assert!(test_edit.ok, "test-only edit failed: {}", test_edit.stderr);
        assert_eq!(test_edit.mode, "daemon-test-only");

        // Now edit `g()` to return `2`: test_a MUST be selected via refreshed callgraph and FAIL!
        let v3 = v2.replace("pub fn g() -> i64 { 1 }", "pub fn g() -> i64 { 2 }");
        fs::write(&lib_rs, &v3).unwrap();
        let prod_edit = daemon.test_scoped(Some("stale_cg"), &[]).unwrap();
        assert!(
            !prod_edit.ok,
            "editing g() after test_a switched from f() to g() MUST fail (never stale callgraph)"
        );
        assert!(
            prod_edit.tests_failed.iter().any(|t| t == "tests::test_a"),
            "expected tests::test_a to fail, got {:?}",
            prod_edit.tests_failed
        );

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_assert_eq_include_in_macro_tokens_fails_closed() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_macro_arg_inc_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"mac_inc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let inc_path = ws.join("src/n.inc");
        fs::write(&inc_path, "1u64\n").unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn check_inc() {\n        assert_eq!(include!(\"n.inc\"), 1);\n    }\n}\n",
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("mac_inc"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);

        // Edit `n.inc` without touching `src/lib.rs`: must fail closed and catch the failure!
        fs::write(&inc_path, "2u64\n").unwrap();
        let broken = daemon.test_scoped(Some("mac_inc"), &[]).unwrap();
        assert!(
            !broken.ok,
            "assert_eq!(include!(\"n.inc\"), 1) must fail closed on n.inc edit"
        );
        assert_eq!(broken.mode, "fallback-full-test");
        assert_eq!(broken.tests_failed, vec!["tests::check_inc"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_cargo_config_toml_invalidates_cached_green() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_cargo_cfg_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"cfg_audit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "#[test]\nfn audit_flag_off() {\n    assert!(option_env!(\"CARNAGE_AUDIT_CFG\").is_none(), \"audit cfg enabled\");\n}\n",
        )
        .unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("cfg_audit"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);
        assert_eq!(base.tests_run, vec!["audit_flag_off"]);

        // Confirm cached green reuse works before `.cargo/config.toml` changes.
        let reuse = daemon.test_scoped(Some("cfg_audit"), &[]).unwrap();
        assert!(reuse.ok);
        assert_eq!(reuse.mode, "daemon-no-change");

        // Writing `.cargo/config.toml` with `[env]` must invalidate cached green and fail!
        fs::create_dir_all(ws.join(".cargo")).unwrap();
        fs::write(
            ws.join(".cargo/config.toml"),
            "[env]\nCARNAGE_AUDIT_CFG = \"1\"\n",
        )
        .unwrap();
        let broken = daemon.test_scoped(Some("cfg_audit"), &[]).unwrap();
        assert!(
            !broken.ok,
            ".cargo/config.toml adding [env] must invalidate cached green and fail"
        );
        assert_eq!(broken.mode, "fallback-full-test");
        assert_eq!(broken.tests_failed, vec!["audit_flag_off"]);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn e2e_use_as_alias_call_marks_test_impacted_after_edit() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage_e2e_use_alias_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"alias_e2e\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        let v1 = r#"pub fn g() -> i64 { 1 }

#[cfg(test)]
mod tests {
    use super::g as alias;

    #[test]
    fn test_a() {
        assert_eq!(alias(), 1);
    }
}
"#;
        fs::write(&lib_rs, v1).unwrap();

        let mut daemon = TestDaemonHarness::new(&ws).unwrap();
        let base = daemon.test_scoped(Some("alias_e2e"), &[]).unwrap();
        assert!(base.ok, "baseline failed: {}", base.stderr);

        // Edit `g()` -> `test_a` calls `g` via `use super::g as alias;` and MUST fail!
        fs::write(&lib_rs, v1.replace("{ 1 }", "{ 2 }")).unwrap();
        let res = daemon.test_scoped(Some("alias_e2e"), &[]).unwrap();
        assert!(!res.ok, "editing g() must fail test_a even when called through `as alias`");
        assert!(
            res.tests_failed.iter().any(|t| t == "tests::test_a"),
            "expected tests::test_a to fail, got {:?}",
            res.tests_failed
        );

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn daemon_fails_closed_on_cargo_toml_build_rs_and_new_target_dirs() {
        #[allow(clippy::disallowed_types)]
        let uniq = format!(
            "carnage-daemon-build-inputs-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let ws = std::env::temp_dir().join(&uniq);
        fs::create_dir_all(ws.join("src")).unwrap();
        let manifest = "[package]\nname = \"demo_d\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
        fs::write(ws.join("Cargo.toml"), manifest).unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "pub fn answer() -> i32 { let unused = 1; 42 }\n",
        )
        .unwrap();

        let mut harness = TestDaemonHarness::new(&ws).unwrap();
        let warm = harness.check().unwrap();
        assert!(warm.ok);
        assert_eq!(warm.mode, "daemon-no-change");

        fs::write(
            ws.join("Cargo.toml"),
            format!("{manifest}\n[lints.rust]\nunused_variables = \"deny\"\n"),
        )
        .unwrap();
        let scan_manifest = harness.0.scan_changes_for(None, None).unwrap();
        assert!(
            scan_manifest
                .fallback
                .as_deref()
                .is_some_and(|r| r.contains("Cargo.toml")),
            "expected Cargo.toml fallback, got {:?}",
            scan_manifest.fallback
        );
        fs::write(ws.join("Cargo.toml"), manifest).unwrap();
        harness.0.state.build_inputs = harness.0.state.current_build_inputs();
        assert_eq!(harness.check().unwrap().mode, "daemon-no-change");

        fs::write(ws.join("build.rs"), "fn main() {}\n").unwrap();
        let scan_build = harness.0.scan_changes_for(None, None).unwrap();
        assert!(
            scan_build
                .fallback
                .as_deref()
                .is_some_and(|r| r.contains("build.rs")),
            "expected build.rs fallback, got {:?}",
            scan_build.fallback
        );
        fs::remove_file(ws.join("build.rs")).unwrap();
        harness.0.state.build_inputs = harness.0.state.current_build_inputs();

        fs::create_dir_all(ws.join("tests")).unwrap();
        fs::write(ws.join("tests/new_broken.rs"), "#[test] fn t() {}\n").unwrap();
        let scan_test = harness.0.scan_changes_for(None, None).unwrap();
        assert!(
            scan_test
                .fallback
                .as_deref()
                .is_some_and(|r| r.contains("tests")),
            "expected tests/ fallback, got {:?}",
            scan_test.fallback
        );

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn body_edit_skips_workspace_extras_rebuild_and_client_env_fails_closed() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_extras_env_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"fast_ref\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib = ws.join("src/lib.rs");
        fs::write(&lib, "pub fn calc(x: i32) -> i32 {\n    x + 1\n}\n").unwrap();

        let mut harness = TestDaemonHarness::new(&ws).unwrap();
        assert_eq!(harness.extras_rebuilds(), 0);
        assert_eq!(harness.check().unwrap().mode, "daemon-no-change");

        // Ordinary body edit MUST NOT rebuild workspace extras (0 unchanged files parsed).
        fs::write(&lib, "pub fn calc(x: i32) -> i32 {\n    x + 2\n}\n").unwrap();
        let rep = harness.check().unwrap();
        assert!(rep.ok && rep.mode == "daemon-body-only", "got {rep:?}");
        assert_eq!(
            harness.extras_rebuilds(),
            0,
            "ordinary body edit must skip collect_extras() completely"
        );

        // Changing client RUSTFLAGS env MUST invalidate build inputs (fail closed).
        let mut custom_env = harness.0.state.build_inputs.env.clone();
        let prev = custom_env.get("RUSTFLAGS").cloned().unwrap_or_default();
        custom_env.insert("RUSTFLAGS".into(), format!("{prev} -C debug-assertions=on"));
        let env_scan = harness.0.scan_changes_for(None, Some(&custom_env)).unwrap();
        assert!(
            env_scan
                .fallback
                .as_deref()
                .is_some_and(|r| r.contains("RUSTFLAGS")),
            "changed client RUSTFLAGS must trigger fallback, got {:?}",
            env_scan.fallback
        );
        assert!(
            !env_scan.symbol_cutoff_eligible,
            "env drift must disable symbol cutoff"
        );

        // Package-scoped check on clean crate succeeds via check_scoped and check_with_env.
        let scoped = harness.check_scoped("fast_ref").unwrap();
        assert!(scoped.ok && scoped.mode == "daemon-no-change", "got {scoped:?}");
        let same_env = harness.0.state.build_inputs.env.clone();
        let env_ok = harness.check_with_env(&same_env).unwrap();
        assert!(env_ok.ok && env_ok.mode == "daemon-no-change", "got {env_ok:?}");

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn hot_runner_disconnect_sets_error_and_ignores_stale_gen() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_hr_lifecycle_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"hr_life\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();
        let mut harness = TestDaemonHarness::new(&ws).unwrap();

        // Simulate worker thread panic / channel disconnect.
        let (tx, rx) = std::sync::mpsc::sync_channel::<(u64, Result<HotRunner, String>)>(1);
        drop(tx);
        harness.0.hot_runner_rx = Some(rx);
        harness.0.poll_hot_runner();
        assert!(
            harness.0.hot_runner_error.is_some(),
            "disconnected hot_runner builder must record explicit error"
        );

        // Simulate late result from stale generation after invalidation.
        harness.0.invalidate_hot_runner();
        let stale_gen = harness.0.hot_runner_gen.wrapping_sub(1);
        let (tx2, rx2) = std::sync::mpsc::sync_channel::<(u64, Result<HotRunner, String>)>(1);
        tx2.send((stale_gen, Err("stale error".into()))).unwrap();
        harness.0.hot_runner_rx = Some(rx2);
        harness.0.poll_hot_runner();
        assert_eq!(
            harness.0.hot_runner_error.as_deref(),
            Some("hot_runner builder thread terminated unexpectedly"),
            "stale hot_runner generation result must be ignored while preserving prior error"
        );

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn invalidate_hot_runner_preserves_error_until_rebuild_succeeds() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_hr_err_persist_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"hr_err_persist\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();
        let mut harness = TestDaemonHarness::new(&ws).unwrap();

        let cur_gen = harness.0.hot_runner_gen;
        harness
            .0
            .apply_hot_runner_result(cur_gen, Err("cdylib link failed: missing -lfoo".into()));
        assert_eq!(
            harness.0.hot_runner_error.as_deref(),
            Some("cdylib link failed: missing -lfoo")
        );

        // Editing a file invalidates the runner for retry, but must NOT wipe the diagnostic.
        assert_eq!(harness.0.hot_runner_failed_gen, Some(cur_gen));
        harness.0.invalidate_hot_runner();
        assert_eq!(
            harness.0.hot_runner_error.as_deref(),
            Some("cdylib link failed: missing -lfoo"),
            "invalidate_hot_runner must preserve hot_runner_error until a rebuild succeeds"
        );
        assert_eq!(
            harness.0.hot_runner_failed_gen, None,
            "invalidate_hot_runner must clear failed_gen so the next test retries"
        );
        assert!(
            harness.0.hot_runner_dirty,
            "invalidate_hot_runner must still mark hot_runner dirty for retry"
        );

        let fallback = harness
            .0
            .hot_runner_fallback_reason("ran package cargo test");
        assert!(
            fallback.contains("hot_runner disabled: cdylib link failed: missing -lfoo"),
            "fallback reason must surface hot_runner_error, got: {fallback}"
        );

        let st = harness.0.status();
        assert!(!st.hot_runner_ready);
        assert_eq!(
            st.hot_runner_error.as_deref(),
            Some("cdylib link failed: missing -lfoo")
        );
        assert!(
            st.daemon_log_path
                .as_deref()
                .is_some_and(|p| p.ends_with("daemon.log")),
            "status must report daemon_log_path, got: {:?}",
            st.daemon_log_path
        );

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn hot_runner_recovers_after_fix_without_daemon_restart() {
        let ws = std::env::temp_dir().join(format!(
            "carnage_hr_recover_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"hr_recover\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let lib_rs = ws.join("src/lib.rs");
        fs::write(
            &lib_rs,
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn adds() { assert_eq!(add(1, 2), 3); }\n}\n",
        )
        .unwrap();

        let mut harness = TestDaemonHarness::new(&ws).unwrap();

        // 1. Initial `carnage test` passes via cargo test; simulate a HotRunner build failure.
        let r1 = harness.test().unwrap();
        assert!(r1.ok, "initial test must pass: {r1:?}");
        let cur_gen = harness.0.hot_runner_gen;
        let initial_err = "cdylib link failed: missing -lfoo";
        harness
            .0
            .apply_hot_runner_result(cur_gen, Err(initial_err.into()));
        let st1 = harness.0.status();
        assert!(!st1.hot_runner_ready);
        assert_eq!(st1.hot_runner_error.as_deref(), Some(initial_err));
        assert_eq!(harness.0.hot_runner_failed_gen, Some(cur_gen));

        // 2. User makes a structural/signature fix and runs `carnage test`.
        // `handle_test` hits `full_cargo_test` -> `refresh_after_fallback` -> `invalidate_hot_runner()`
        // and MUST automatically start a background HotRunner rebuild while preserving the prior
        // error until the rebuild finishes.
        fs::write(
            &lib_rs,
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\npub fn sub(a: i32, b: i32) -> i32 { a - b }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn adds() { assert_eq!(add(1, 2), 3); }\n}\n",
        )
        .unwrap();
        let r2 = harness.test().unwrap();
        assert!(r2.ok, "test after fix must pass: {r2:?}");
        assert!(
            harness.0.hot_runner.is_some() || harness.0.hot_runner_rx.is_some(),
            "successful full_cargo_test after fix must trigger HotRunner rebuild"
        );
        if harness.0.hot_runner.is_none() {
            // While warming, previous error is preserved and fallback reason reports warming.
            assert_eq!(harness.0.hot_runner_error.as_deref(), Some(initial_err));
            let warming_reason = harness
                .0
                .hot_runner_fallback_reason("ran package cargo test");
            assert!(
                warming_reason.contains("hot_runner warming (previous error:"),
                "got: {warming_reason}"
            );
            let rx = harness.0.hot_runner_rx.take().expect("hot_runner_rx active");
            let (g, res) = rx
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("recovery hot_runner build should finish");
            harness.0.apply_hot_runner_result(g, res);
        }

        // 3. Once the automatic rebuild completes, hot_runner is ready and error clears to None
        // without restarting the daemon!
        let st2 = harness.0.status();
        assert!(
            st2.hot_runner_ready,
            "hot_runner must recover to ready after fix without daemon restart; err={:?}",
            st2.hot_runner_error
        );
        assert!(
            st2.hot_runner_error.is_none(),
            "hot_runner_error must clear once rebuild succeeds, got: {:?}",
            st2.hot_runner_error
        );

        // 4. Verify `ReuseGreen` also kicks off background warming when hot_runner is dirty.
        harness.0.invalidate_hot_runner();
        let r3 = harness.test().unwrap();
        assert!(r3.ok && r3.mode == "daemon-no-change", "expected ReuseGreen, got {r3:?}");
        assert!(
            harness.0.hot_runner.is_some() || harness.0.hot_runner_rx.is_some(),
            "ReuseGreen must trigger HotRunner warming when dirty"
        );
        if let Some(rx) = harness.0.hot_runner_rx.take() {
            let (g, res) = rx
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("ReuseGreen hot_runner build should finish");
            harness.0.apply_hot_runner_result(g, res);
        }
        assert!(harness.0.status().hot_runner_ready);

        let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
        let _ = fs::remove_dir_all(&ws);
    }
}
