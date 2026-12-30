use std::fs;
use std::process::Command;

use syn::visit::Visit;

use super::*;

#[test]
fn mq_requires_two_distinct_active_commands() {
    let ws = std::env::temp_dir().join(format!("carnage_mq_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(&ws).unwrap();
    assert!(audit_build_config(&ws).is_empty());
    for suffix in ["--help", "-h", "|| true", "|| :", "||true", "# disabled"] {
        let raw = format!(
            "[gates]\nverify = ['carnage check {suffix}', 'carnage ratchet --check {suffix}']"
        );
        fs::write(ws.join(".mq.toml"), raw).unwrap();
        assert_eq!(audit_build_config(&ws).len(), 2, "{suffix}");
    }
    for (raw, expected) in [
        (
            r#"[notes]
example = """
[gates]
verify = ['carnage check', 'carnage ratchet --check']
""""#,
            vec!["carnage_ratchet", "carnage_gate"],
        ),
        (
            "[queue]\na='carnage check'\n[notes]\nb='carnage ratchet --check'",
            vec!["carnage_ratchet", "carnage_gate"],
        ),
        (
            "[gates]\na='carnage ratchet --check' # carnage check",
            vec!["carnage_gate"],
        ),
        (
            "[gates]\na=['carnage ratchet --check-only','carnage tester','echo carnage check']",
            vec!["carnage_ratchet", "carnage_gate"],
        ),
        ("[gates]\na='carnage -- test'", vec!["carnage_ratchet"]),
        (
            "[gates]\na=['carnage test','carnage ratchet --check']",
            vec![],
        ),
        (
            r#"[gates]
verify = ["cargo run --bin carnage -- check -w .", "cargo run --bin carnage -- ratchet -w . --check"]"#,
            vec![],
        ),
        (
            r#"[[gates]]
name = "carnage"
run = "PATH=\"$HOME/.cargo/bin:$PATH\" carnage check -w . && PATH=\"$HOME/.cargo/bin:$PATH\" carnage ratchet -w . --check""#,
            vec![],
        ),
        (
            r#"[[gates]]
name = "carnage"
run = "carnage check -w . && carnage ratchet -w . --check""#,
            vec![],
        ),
        (
            r#"[[gates]]
name = "carnage"
run = "carnage check -w . & carnage ratchet -w . --check""#,
            vec!["carnage_ratchet", "carnage_gate"],
        ),
        (
            r#"[[gates]]
name = "verify"
run = "PATH=\"$HOME/.cargo/bin:$PATH\" carnage ratchet -w . --check && RUSTC_WRAPPER='' cargo build --release --bin app && RUSTC_WRAPPER='' cargo test --lib --release""#,
            vec![],
        ),
        (
            r#"[[gates]]
name = "verify"
run = "carnage ratchet -w . --check && cargo test --lib""#,
            vec!["carnage_gate"],
        ),
        (
            r#"[[gates]]
name = "carnage check"
run = "echo ok""#,
            vec!["carnage_ratchet", "carnage_gate"],
        ),
    ] {
        fs::write(ws.join(".mq.toml"), raw).unwrap();
        let gaps = audit_build_config(&ws);
        assert_eq!(
            gaps.iter().map(|g| g.check.as_str()).collect::<Vec<_>>(),
            expected,
            "{raw}"
        );
    }
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn tcb_closure_follows_ids_and_rejects_incomplete_graphs() {
    let mut graph = serde_json::json!({
        "workspace_members": ["a", "b"],
        "packages": [
            {"id":"a","name":"core"}, {"id":"b","name":"helper"},
            {"id":"v1","name":"lib","targets":[]}, {"id":"v2","name":"lib","targets":[]},
            {"id":"native","name":"lib-sys","targets":[]}
        ],
        "resolve":{"nodes":[
            {"id":"a","dependencies":["b","v2"]}, {"id":"b","dependencies":["v1"]},
            {"id":"v1","dependencies":["b"]}, {"id":"v2","dependencies":["native"]},
            {"id":"native","dependencies":[]}
        ]}
    });
    let audit = parse_cargo_metadata(graph.to_string().as_bytes(), true).expect("resolved");
    assert_eq!(
        audit.transitive_deps["core"],
        BTreeSet::from(["helper".into(), "lib".into(), "lib-sys".into()])
    );
    assert_eq!(
        audit.transitive_deps["helper"],
        BTreeSet::from(["lib".into()])
    );
    graph["resolve"]["nodes"][4] = serde_json::Value::Null;
    assert!(parse_cargo_metadata(graph.to_string().as_bytes(), true).is_none());
}

#[test]
fn duplicate_dependencies_require_distinct_versions() {
    for version in ["1", "2"] {
        let meta = serde_json::json!({"workspace_members":["root"],"packages":[
            {"id":"root","name":"x","version":"3"},
            {"id":"one","name":"x","version":"1","targets":[]},
            {"id":"two","name":"x","version":version,"targets":[]}
        ]});
        let audit = parse_cargo_metadata(meta.to_string().as_bytes(), false).unwrap();
        let lock = format!(
            "[[package]]\nname = \"x\"\nversion = \"1\"\n[[package]]\nname = \"x\"\nversion = \"{version}\""
        );
        assert_eq!(audit.duplicates.contains("x"), version == "2");
        assert_eq!(
            parse_cargo_lock_dep_names(&lock, &BTreeSet::new()).2,
            audit.duplicates
        );
    }
}

#[test]
fn explicit_deps_try_all_targets_before_host_with_same_lock() {
    let host = host_target_triple().expect("rustc host");
    let mut calls = Vec::new();
    let result = offline_metadata(true, true, true, &mut |args, strict| {
        assert!(strict);
        calls.push(args.join(" "));
        Err("unavailable".into())
    });
    assert!(result.is_err());
    assert_eq!(
        calls,
        [
            "--locked --offline".to_string(),
            format!("--locked --offline --filter-platform {host}")
        ]
    );
}

#[test]
fn tcb_prefers_host_metadata_without_relaxing_lock_or_closure() {
    let host = host_target_triple().expect("rustc host");
    for locked in [false, true] {
        let mut expected = vec!["--offline"];
        if locked {
            expected.insert(0, "--locked");
        }
        let mut calls = 0;
        let audit = offline_metadata(locked, true, false, &mut |args, strict| {
            calls += 1;
            assert!(strict);
            if calls == 1 {
                assert_eq!(
                    args,
                    [expected.as_slice(), &["--filter-platform", &host]].concat()
                );
                return Err("filtered".into());
            }
            assert_eq!(args, expected);
            parse_cargo_metadata(
                br#"{"workspace_members":[],"packages":[],"resolve":{"nodes":[]}}"#,
                strict,
            )
            .ok_or_else(|| "invalid".into())
        });
        assert!(audit.is_ok());
        assert_eq!(calls, 2);
        let mut failures = 0;
        let err = offline_metadata(locked, true, false, &mut |_, strict| {
            assert!(strict);
            failures += 1;
            Err(format!("failure {failures}"))
        })
        .err()
        .expect("metadata must fail");
        assert!(err.contains("failure 1") && err.contains("failure 2"));
        assert_eq!(failures, 2);
    }
}

#[test]
fn explicit_binary_tcb_includes_shared_test_target() {
    let ws = std::env::temp_dir().join(format!("carnage_binary_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(ws.join("src")).unwrap();
    let manifest = "[workspace]\n[workspace.metadata.carnage]\ntiers=['safe','proven']\n[package]\nname='app'\nversion='0.1.0'\n[package.metadata.carnage]\ntcb=true";
    fs::write(ws.join("src/main.rs"), "fn main() {}").unwrap();
    fs::write(ws.join("Cargo.toml"), manifest.trim_end_matches("tcb=true")).unwrap();
    let implicit = run_analyze(&ws).unwrap();
    assert!(implicit.tcb_crates.is_empty());
    assert!(implicit.tcb_unsafe_inventory.is_empty());
    for target in ["", "\n[[test]]\nname='shared'\npath='src/main.rs'"] {
        fs::write(ws.join("Cargo.toml"), format!("{manifest}{target}")).unwrap();
        let report = run_analyze(&ws).unwrap();
        assert_eq!(report.tcb_crates, ["app"]);
        assert!(
            report.tcb_unsafe_inventory.contains_key("src/main.rs"),
            "{target}"
        );
    }
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn legacy_io_respects_safe_grants_only() {
    let ws = std::env::temp_dir().join(format!("carnage_legacy_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/lib.rs"), "use std::fs::File;").unwrap();
    for (tiers, count) in [("[]", 1), ("['safe']", 0)] {
        fs::write(ws.join("Cargo.toml"), format!("[workspace]\n[workspace.metadata.carnage]\ntiers={tiers}\n[package]\nname='app'\nversion='0.1.0'\n[package.metadata.carnage]\nallow_io=true")).unwrap();
        assert_eq!(run_analyze(&ws).unwrap().sans_io_hotspots.len(), count);
    }
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn safe_grants_only_exempt_the_named_module() {
    let ws = std::env::temp_dir().join(format!("carnage_grants_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(ws.join("src")).unwrap();
    let manifest = r#"[workspace]
[workspace.metadata.carnage]
tiers = ["safe"]
[package]
name = "scoped"
version = "0.1.0"
[package.metadata.carnage]
allow_io = ["engine"]
allow_ffi = ["engine"]
"#;
    fs::write(ws.join("Cargo.toml"), manifest).unwrap();
    fs::write(ws.join("src/lib.rs"), "mod engine; mod core;").unwrap();
    for name in ["engine", "core"] {
        fs::write(
            ws.join(format!("src/{name}.rs")),
            "fn f() { println!(); unsafe {} }",
        )
        .unwrap();
    }
    let report = run_analyze(&ws).unwrap();
    assert!(report.tcb_crates.is_empty());
    assert_eq!(
        report.tiered_safe_keys,
        BTreeSet::from([
            "sans_io_strict src/core.rs::f::println!".into(),
            "tcb src/core.rs::unsafe_blocks#1".into(),
        ])
    );
    fs::write(
        ws.join("Cargo.toml"),
        manifest
            .replace("allow_ffi = [\"engine\"]", "")
            .replace("allow_io = [\"engine\"]", "allow_io = true"),
    )
    .unwrap();
    let io_only = run_analyze(&ws).unwrap();
    assert!(io_only.tcb_crates.is_empty());
    assert!(
        io_only
            .tiered_safe_keys
            .contains("tcb src/lib.rs::missing_forbid_unsafe")
    );
    fs::write(ws.join("Cargo.toml"), format!("{manifest}tcb = true")).unwrap();
    let report = run_analyze(&ws).unwrap();
    assert_eq!(report.tcb_crates, ["scoped"]);
    assert!(
        report
            .tiered_safe_keys
            .contains("tcb scoped::conflicting_grants")
    );
    assert!(
        report
            .tiered_safe_keys
            .contains("tcb src/lib.rs::missing_forbid_unsafe")
    );
    fs::write(
        ws.join("Cargo.toml"),
        format!("{manifest}[dependencies]\nmissing = {{ path = 'absent' }}"),
    )
    .unwrap();
    assert!(run_analyze(&ws).is_err());
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn safe_audits_workspace_members_under_examples() {
    let ws = std::env::temp_dir().join(format!("carnage_examples_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    let member = ws.join("examples/subcrate");
    fs::create_dir_all(member.join("src")).unwrap();
    fs::write(ws.join("Cargo.toml"), "[workspace]\nmembers=['examples/subcrate']\n[workspace.metadata.carnage]\ntiers=['safe']").unwrap();
    fs::write(
        member.join("Cargo.toml"),
        "[package]\nname='subcrate'\nversion='0.1.0'",
    )
    .unwrap();
    fs::write(member.join("src/lib.rs"), "fn f() { println!(); }").unwrap();
    let report = run_analyze(&ws).unwrap();
    assert_eq!(report.tcb_crates, ["subcrate"]);
    assert_eq!(
        report.tiered_safe_keys,
        BTreeSet::from([
            "tcb examples/subcrate/src/lib.rs::missing_forbid_unsafe".into(),
            "sans_io_strict examples/subcrate/src/lib.rs::f::println!".into(),
        ])
    );
    assert!(is_test_source_path("examples/bench.rs"));
    fs::remove_dir_all(ws).unwrap();
}

fn pack_workspace(pack: &str) -> std::path::PathBuf {
    let ws = std::env::temp_dir().join(format!("carnage_pack_{pack}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("Cargo.toml"), format!("[workspace]\n[workspace.metadata.carnage]\npacks=['{pack}']\n[package]\nname='app'\nversion='0.1.0'\n[package.metadata.carnage]\nallow_io=['transport']")).unwrap();
    ws
}

#[test]
fn live_pack_checks_production_without_requiring_promises() {
    let ws = pack_workspace("live");
    fs::write(
        ws.join("src/lib.rs"),
        r#"
        fn emit() {
            mpsc::channel();
            Vec::with_capacity(req.count);
            metrics::counter!("hits", "user_id" => id);
            while busy { std::thread::sleep(d); }
            let g = m.lock();
            format!("{g}");
        }
    "#,
    )
    .unwrap();
    assert_eq!(
        run_analyze(&ws).unwrap().tiered_safe_keys,
        BTreeSet::from([
            "unbounded_channel src/lib.rs::emit".into(),
            "live src/lib.rs::emit::untrusted_capacity".into(),
            "live src/lib.rs::emit::prod_sleep_in_loop".into(),
            "live src/lib.rs::emit::work_under_lock".into(),
            "promise src/lib.rs::emit::high_cardinality_label::user_id".into(),
        ])
    );
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn verify_pack_respects_io_scope() {
    let ws = pack_workspace("verify");
    fs::write(ws.join("src/lib.rs"), "mod engine; mod transport;").unwrap();
    for module in ["engine", "transport"] {
        fs::write(
            ws.join(format!("src/{module}.rs")),
            "fn f() { HashMap::new(); Instant::now(); rand::thread_rng(); }",
        )
        .unwrap();
    }
    assert_eq!(
        run_analyze(&ws).unwrap().tiered_safe_keys,
        BTreeSet::from([
            "verify src/engine.rs::f::nondet_clock".into(),
            "verify src/engine.rs::f::nondet_rng".into(),
            "proven workspace::missing_property_or_model_test".into(),
        ])
    );
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn staticlib_core_accepts_a_sibling_model_test() {
    let ws = pack_workspace("safe");
    fs::write(ws.join("Cargo.toml"), "[workspace]\nmembers=['ffi','nemesis']\n[workspace.metadata.carnage]\npacks=['safe','verify']").unwrap();
    for name in ["ffi", "nemesis"] {
        let dir = ws.join(name);
        fs::create_dir_all(dir.join("src")).unwrap();
        let extra = if name == "ffi" {
            "[lib]\ncrate-type=['staticlib']\n[package.metadata.carnage]\ncore=true"
        } else {
            ""
        };
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\n{extra}"),
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), "").unwrap();
    }
    fs::write(ws.join("ffi/src/lib.rs"), "fn f() { unsafe {} }").unwrap();
    let report = run_analyze(&ws).unwrap();
    assert_eq!(report.tcb_crates, ["ffi", "nemesis"]);
    assert_eq!(
        report.tiered_safe_keys,
        BTreeSet::from([
            "tcb ffi/src/lib.rs::unsafe_blocks#1".into(),
            "tcb ffi/src/lib.rs::missing_forbid_unsafe".into(),
            "tcb nemesis/src/lib.rs::missing_forbid_unsafe".into(),
            "proven workspace::missing_property_or_model_test".into(),
            "proven ffi::missing_property_or_model_test".into(),
        ])
    );
    fs::create_dir_all(ws.join("nemesis/tests")).unwrap();
    fs::write(
        ws.join("nemesis/tests/model.rs"),
        "#[test] fn p() { shuttle::check_random(|| {}, 10); }",
    )
    .unwrap();
    assert_eq!(
        run_analyze(&ws).unwrap().tiered_safe_keys,
        BTreeSet::from([
            "tcb ffi/src/lib.rs::unsafe_blocks#1".into(),
            "tcb ffi/src/lib.rs::missing_forbid_unsafe".into(),
            "tcb nemesis/src/lib.rs::missing_forbid_unsafe".into()
        ])
    );
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn formal_root_takes_precedence_over_optional_spec_directories() {
    let ws = pack_workspace("formal");
    assert!(audit_formal_workspace(&ws).unwrap().is_empty());
    for root in ["tla", "spec"] {
        let dir = ws.join(root);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Model.tla"), "").unwrap();
        fs::write(dir.join("verify.sh"), format!("tlc {root}/Model.tla")).unwrap();
    }
    fs::write(ws.join("spec/Model.cfg"), "").unwrap();
    assert_eq!(
        audit_formal_workspace(&ws).unwrap(),
        BTreeSet::from(["proven tla/Model.tla::missing_cfg".into()])
    );
    fs::create_dir_all(ws.join("formal")).unwrap();
    assert!(audit_formal_workspace(&ws).unwrap().is_empty());
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn proven_checks_integration_witnesses_and_formal_artifacts() {
    let ws = std::env::temp_dir().join(format!("carnage_proven_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    for dir in ["src", "tests", "formal/tla", "formal/lean/nested"] {
        fs::create_dir_all(ws.join(dir)).unwrap();
    }
    fs::write(ws.join("Cargo.toml"), "[workspace]\n[workspace.metadata.carnage]\ntiers=['safe','proven']\n[package]\nname='model'\nversion='0.1.0'\n[package.metadata.carnage]\nallow_ffi=['engine']").unwrap();
    fs::write(ws.join("src/lib.rs"), "").unwrap();
    let witness = ws.join("tests/model.rs");
    let verify = ws.join("formal/verify.sh");
    let lean = ws.join("formal/lean/nested/Proof.lean");
    let mq = ws.join(".mq.toml");
    fs::write(&witness, "#[kani::proof] #[ignore] fn skipped() {}").unwrap();
    fs::write(ws.join("formal/tla/Model.tla"), "").unwrap();
    fs::write(&verify, "tlc formal/tla/Ghost.tla").unwrap();
    fs::write(&lean, "theorem t : True := by sorry").unwrap();
    fs::write(&mq, "[gates]").unwrap();
    assert_eq!(
        run_analyze(&ws).unwrap().tiered_safe_keys,
        BTreeSet::from([
            "proven model::missing_property_or_model_test".into(),
            "proven tests/model.rs::skipped::ignored_proof".into(),
            "proven formal/verify.sh::missing_tla_spec::Ghost".into(),
            "proven formal/verify.sh::unrun_tla_spec::Model".into(),
            "proven formal/tla/Model.tla::missing_cfg".into(),
            "proven formal/lean/nested/Proof.lean::lean_sorry".into(),
            "proven .mq.toml::missing_formal_gate".into(),
        ])
    );
    fs::write(
        &witness,
        "#[quickcheck] fn prop(x: u8) -> bool { println!(); x.reverse_bits().reverse_bits() == x }",
    )
    .unwrap();
    fs::write(ws.join("formal/tla/Model.cfg"), "").unwrap();
    fs::write(&verify, "tlc formal/tla/Model.tla").unwrap();
    fs::write(&lean, "theorem t : True := by trivial").unwrap();
    fs::write(&mq, "[gates]\nformal = \"bash formal/verify.sh\"").unwrap();
    assert!(run_analyze(&ws).unwrap().tiered_safe_keys.is_empty());
    fs::write(&lean, [0xff]).unwrap();
    assert!(run_analyze(&ws).unwrap_err().contains("formal artifacts"));
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn workspace_rules_need_safe_and_production_files() {
    let ws = std::env::temp_dir().join(format!("carnage_safe_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    let manifest = "[workspace]\nmembers = ['corelib','a','b']\n";
    for name in ["corelib", "a", "b"] {
        let dir = ws.join(name);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/lib.rs"), "#![forbid(unsafe_code)]").unwrap();
        let dep = if name == "corelib" {
            ""
        } else {
            "[dependencies]\ncorelib = {path='../corelib'}"
        };
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\n{dep}"),
        )
        .unwrap();
    }
    let dir = ws.join("corelib");
    fs::write(dir.join("build.rs"), "fn main() {}").unwrap();
    for n in 1..40 {
        fs::write(dir.join(format!("src/mod{n}.rs")), "").unwrap();
    }
    fs::write(dir.join("src/x_tests.rs"), "").unwrap();
    fs::write(ws.join("Cargo.toml"), manifest).unwrap();
    assert!(run_analyze(&ws).unwrap().tiered_safe_keys.is_empty());
    fs::write(
        ws.join("Cargo.toml"),
        format!("{manifest}[workspace.metadata.carnage]\ntiers = [\"safe\"]\n"),
    )
    .unwrap();
    assert_eq!(
        run_analyze(&ws).unwrap().tiered_safe_keys,
        BTreeSet::from(["build_script corelib".into()])
    );
    fs::remove_file(dir.join("build.rs")).unwrap();
    fs::write(dir.join("src/extra.rs"), "").unwrap();
    assert_eq!(
        run_analyze(&ws).unwrap().tiered_safe_keys,
        BTreeSet::from(["monolith_crate corelib".into()])
    );
    fs::write(
        ws.join("b/Cargo.toml"),
        "[package]\nname='b'\nversion='0.1.0'",
    )
    .unwrap();
    // The dependency edit invalidates the previous locked metadata graph.
    fs::remove_file(ws.join("Cargo.lock")).unwrap();
    assert!(run_analyze(&ws).unwrap().tiered_safe_keys.is_empty());
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn promises_tier_audits_manifest_and_production_metrics() {
    let ws = std::env::temp_dir().join(format!("carnage_promises_{}", std::process::id()));
    let root = ws.join("Cargo.toml");
    let manifest = "[workspace]\nmembers=['zed','alpha','other']\n";
    for name in ["zed", "alpha", "other"] {
        let dir = ws.join(name);
        fs::create_dir_all(dir.join("src")).unwrap();
        let trusted = name != "other";
        fs::write(dir.join("Cargo.toml"), format!("[package]\nname='{name}'\nversion='0.1.0'\n[package.metadata.carnage]\ntcb={trusted}")).unwrap();
        fs::write(dir.join("src/lib.rs"), "#![forbid(unsafe_code)]").unwrap();
    }
    let metric = r#"fn emit() { counter!("hits", "user" => id); }"#;
    fs::write(ws.join("other/src/lib.rs"), metric).unwrap();
    fs::write(ws.join("other/src/x_tests.rs"), metric).unwrap();
    fs::write(&root, manifest).unwrap();
    let report = run_analyze(&ws).unwrap();
    assert_eq!(report.tcb_crates, ["alpha", "zed"]);
    assert!(report.tiered_safe_keys.is_empty());
    fs::write(
        root,
        format!(
            r#"{manifest}[workspace.metadata.carnage]
tiers = ["promises"]
[workspace.metadata.carnage.promises.check]
crates = ["alpha", "zed", "other"]
traffic = "10/s"
errors = "0"
saturation = "1 core"
"#
        ),
    )
    .unwrap();
    let report = run_analyze(&ws).unwrap();
    assert_eq!(report.tcb_crates, ["alpha", "zed"]);
    assert_eq!(
        report.tiered_safe_keys,
        BTreeSet::from([
            "promise check::STOP_INST::latency".into(),
            "promise other/src/lib.rs::emit::high_cardinality_label::user".into(),
        ])
    );
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn tcb_report_combines_file_and_transitive_dependency_findings() {
    let ws = std::env::temp_dir().join(format!("carnage_tcb_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nmembers=['trusted','helper','os-sys','other-ffi']",
    )
    .unwrap();
    for (name, config) in [
        (
            "trusted",
            "[package.metadata.carnage]\ntcb=true\nallowed_deps=['helper']\n[dependencies]\nalias={package='helper',path='../helper'}\n[target.'cfg(any())'.dependencies]\nother-ffi={path='../other-ffi'}",
        ),
        ("helper", "[dependencies]\nos-sys={path='../os-sys'}"),
        ("os-sys", ""),
        ("other-ffi", ""),
    ] {
        let dir = ws.join(name);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\n{config}"),
        )
        .unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            "#![forbid(unsafe_code)]\nfn f() { unsafe { x.assume_init(); } }",
        )
        .unwrap();
    }
    fs::write(ws.join("trusted/src/x_tests.rs"), "unsafe fn ignored() {}").unwrap();
    let report = run_analyze(&ws).unwrap();
    assert_eq!(report.tcb_unsafe_inventory.len(), 1);
    assert_eq!(
        report.tcb_unsafe_inventory["trusted/src/lib.rs"].unsafe_ops_in_blocks,
        1
    );
    assert_eq!(
        report.tiered_safe_keys,
        BTreeSet::from([
            "tcb trusted::disallowed_dep::other-ffi".into(),
            "tcb trusted::native_dep::other-ffi".into(),
            "tcb trusted::disallowed_dep::os-sys".into(),
            "tcb trusted::native_dep::os-sys".into(),
            "tcb trusted/src/lib.rs::unsafe_blocks#1".into(),
            "tcb trusted/src/lib.rs::unsafe_ops_in_blocks#1".into(),
            "tcb trusted/src/lib.rs::f::unsafe_op::assume_init".into(),
        ])
    );
    let manifest = ws.join("trusted/Cargo.toml");
    let config = fs::read_to_string(&manifest).unwrap();
    fs::write(
        manifest,
        config.replace("tcb=true", "tcb=true\nallow_native=['os-sys']"),
    )
    .unwrap();
    let mut expected = report.tiered_safe_keys;
    assert!(expected.remove("tcb trusted::native_dep::os-sys"));
    assert_eq!(run_analyze(&ws).unwrap().tiered_safe_keys, expected);
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn tcb_dependency_audit_excludes_dev_only_native_dependencies() {
    let ws = std::env::temp_dir().join(format!("carnage_tcb_dev_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nmembers=['core-lib','test-harness','dev-sys']",
    )
    .unwrap();
    for (name, config) in [
        (
            "core-lib",
            "[package.metadata.carnage]\ntcb=true\n[dev-dependencies]\ntest-harness={path='../test-harness'}",
        ),
        ("test-harness", "[dependencies]\ndev-sys={path='../dev-sys'}"),
        ("dev-sys", ""),
    ] {
        let dir = ws.join(name);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\n{config}"),
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), "#![forbid(unsafe_code)]\npub fn ok() {}\n").unwrap();
    }
    let report = run_analyze(&ws).unwrap();
    assert!(
        !report
            .tiered_safe_keys
            .iter()
            .any(|k| k.contains("native_dep::dev-sys")),
        "dev-only native dep must not poison runtime TCB audit: {:?}",
        report.tiered_safe_keys
    );
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn dependency_closures_falls_back_on_empty_deps_and_keeps_mixed_build_and_inconsistent_edges() {
    let members = BTreeSet::from(["root-id"]);

    // 1. Empty `deps: []` while legacy `dependencies` is populated must fall back to `dependencies`.
    let empty_deps_meta = serde_json::json!({
        "packages": [
            { "id": "root-id", "name": "root" },
            { "id": "legacy-id", "name": "legacy-sys" }
        ],
        "resolve": {
            "nodes": [
                {
                    "id": "root-id",
                    "deps": [],
                    "dependencies": ["legacy-id"]
                },
                {
                    "id": "legacy-id",
                    "deps": [],
                    "dependencies": []
                }
            ]
        }
    });
    let closures = dependency_closures(&empty_deps_meta, &members).unwrap();
    assert_eq!(
        closures["root"],
        BTreeSet::from(["legacy-sys".to_string()]),
        "empty deps array must fall back to legacy dependencies"
    );

    // 2. Mixed dev+normal, build, and inconsistent legacy-only edges are retained; pure dev is dropped.
    let mixed_meta = serde_json::json!({
        "packages": [
            { "id": "root-id", "name": "root" },
            { "id": "dev-only-id", "name": "dev-only" },
            { "id": "mixed-id", "name": "mixed-dep" },
            { "id": "build-id", "name": "build-dep" },
            { "id": "missing-from-deps-id", "name": "legacy-extra" }
        ],
        "resolve": {
            "nodes": [
                {
                    "id": "root-id",
                    "deps": [
                        { "pkg": "dev-only-id", "dep_kinds": [{ "kind": "dev" }] },
                        { "pkg": "mixed-id", "dep_kinds": [{ "kind": "dev" }, { "kind": null }] },
                        { "pkg": "build-id", "dep_kinds": [{ "kind": "build" }] }
                    ],
                    "dependencies": ["dev-only-id", "mixed-id", "build-id", "missing-from-deps-id"]
                },
                { "id": "dev-only-id", "deps": [], "dependencies": [] },
                { "id": "mixed-id", "deps": [], "dependencies": [] },
                { "id": "build-id", "deps": [], "dependencies": [] },
                { "id": "missing-from-deps-id", "deps": [], "dependencies": [] }
            ]
        }
    });
    let mixed_closures = dependency_closures(&mixed_meta, &members).unwrap();
    assert_eq!(
        mixed_closures["root"],
        BTreeSet::from([
            "mixed-dep".to_string(),
            "build-dep".to_string(),
            "legacy-extra".to_string(),
        ]),
        "pure dev edge excluded; mixed, build, and inconsistent legacy-only edges kept"
    );
}

#[test]
fn analyze_rejects_incomplete_sources_and_tcb_metadata() {
    let ws = std::env::temp_dir().join(format!("carnage_faults_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(ws.join("src")).unwrap();
    let manifest = "[package]\nname = \"mini\"\nversion = \"0.1.0\"\n[lib]\npath = \"src/core.rs\"\n[package.metadata.carnage]\ntcb = true\n";
    fs::write(ws.join("Cargo.toml"), manifest).unwrap();
    let root = ws.join("src/core.rs");
    fs::write(&root, "").unwrap();
    let bad = ws.join("src/broken.rs");
    for bytes in [b"fn (".as_slice(), &[0xff]] {
        fs::write(&bad, bytes).unwrap();
        let err = run_analyze(&ws).unwrap_err();
        assert!(err.contains("broken.rs"), "{err}");
    }
    fs::remove_file(bad).unwrap();
    fs::write(ws.join("src/lib.rs"), "").unwrap();
    let keys = run_analyze(&ws).unwrap().tiered_safe_keys;
    assert_eq!(
        keys,
        BTreeSet::from(["tcb src/core.rs::missing_forbid_unsafe".into()])
    );
    let missing = "[dependencies]\ncarnage_missing_fixture_abc = \"1\"\n";
    fs::write(ws.join("Cargo.toml"), format!("{manifest}{missing}")).unwrap();
    let err = run_analyze(&ws).unwrap_err();
    assert!(err.contains("cargo metadata"), "{err}");
    assert!(err.contains("carnage_missing_fixture_abc"), "{err}");
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn analyze_runs_on_bench_ws() {
    let ws = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("fixtures/bench-ws");
    let report = run_analyze(&ws).unwrap();
    assert_eq!(report.workspace_crates, 6);
    assert!(report.isolated_fns >= 2);
}

#[test]
fn ast_visitor_ignores_string_literals_and_catches_aliased_imports() {
    let src = r#"
        use std::fs::File;
        const DOC: &str = "std::net::TcpStream SystemTime::now thread::sleep";

        pub fn read_cfg() -> usize {
            let _ = DOC;
            unsafe { 1usize }
        }

        #[cfg(test)]
        mod tests {
            use std::net::TcpStream;
            #[test]
            fn ignored_in_ratchet() {
                let _ = Some(1).unwrap();
                let _ = core::any::type_name::<TcpStream>();
            }
        }
    "#;
    let parsed = syn::parse_file(src).unwrap();
    let empty_ws_deps = BTreeSet::new();
    let mut visitor = AstAuditVisitor {
        host: &CarnageLintHost,
        crate_name: "demo",
        rel_file: "src/lib.rs",
        rdeps: 2,
        skip_sans_io: false,
        workspace_dep_lib_names: &empty_ws_deps,
        in_loop: false,
        cold: false,
        current_fn: None,
        isolated_fns: 0,
        unsafe_blocks: 0,
        panic_sites: 0,
        unsafe_sites: BTreeSet::new(),
        todo_locations: BTreeSet::new(),
        panic_locations: BTreeSet::new(),
        correctness_sites: BTreeSet::new(),
        perf_sites: BTreeSet::new(),
        velocity_hotspots: Vec::new(),
        io_hits: BTreeMap::new(),
    };
    for item in &parsed.items {
        visitor.visit_item(item);
    }
    assert_eq!(
        visitor.io_hits.len(),
        1,
        "must catch std::fs::File and ignore DOC string + cfg(test)"
    );
    assert!(visitor.io_hits.contains_key("std::fs"));
    assert_eq!(visitor.unsafe_blocks, 1);
    assert!(visitor.unsafe_sites.contains("src/lib.rs::read_cfg"));
    assert_eq!(
        visitor.panic_sites, 0,
        "cfg(test) unwrap must not be counted"
    );
    assert!(visitor.panic_locations.is_empty());
}

#[test]
fn ratchet_format_is_deterministic_sorted_and_line_number_free() {
    let report = AnalyzeReport {
        workspace_crates: 1,
        isolated_fns: 0,
        dep_count: 2,
        proc_macro_deps: 1,
        unsafe_blocks: 1,
        panic_sites: 1,
        velocity_hotspots: vec![
            VelocityHotspot {
                crate_name: "demo".into(),
                file: "src/view/sre.rs".into(),
                start_line: 42,
                end_line: 99,
                fn_name: "emit_sre_popover".into(),
                blast_radius: "pub-interface".into(),
                reason: "generic".into(),
                rdeps: 2,
                body_lines: 20,
                score: 60,
                verify_cmd: String::new(),
                suggestion: String::new(),
            },
            VelocityHotspot {
                crate_name: "demo".into(),
                file: "src/lib.rs".into(),
                start_line: 1,
                end_line: 1,
                fn_name: "<pub-fanout:40-items>".into(),
                blast_radius: "pub-fanout".into(),
                reason: "fat".into(),
                rdeps: 4,
                body_lines: 40,
                score: 160,
                verify_cmd: String::new(),
                suggestion: String::new(),
            },
        ],
        sans_io_hotspots: vec![SansIoHotspot {
            crate_name: "demo".into(),
            file: "src/dcp.rs".into(),
            start_line: 17,
            end_line: 17,
            pattern: "std::env".into(),
            count: 3,
            suggestion: String::new(),
        }],
        build_config_gaps: vec![BuildConfigGap {
            build_system: "cargo".into(),
            check: "fast_linker".into(),
            file: ".cargo/config.toml".into(),
            suggestion: String::new(),
        }],
        hot_findings: Vec::new(),
        dep_names: BTreeSet::from(["syn".to_string(), "anyhow".to_string()]),
        proc_macro_names: BTreeSet::from(["serde_derive".to_string()]),
        unsafe_sites: BTreeSet::from(["src/ffi.rs::call_c".to_string()]),
        todo_locations: BTreeSet::new(),
        panic_locations: BTreeSet::from(["src/parse.rs::parse_hdr".to_string()]),
        monolith_files: BTreeSet::new(),
        correctness_sites: BTreeSet::new(),
        perf_sites: BTreeSet::new(),
        tiered_safe_keys: BTreeSet::new(),
        tcb_crates: Vec::new(),
        tcb_unsafe_inventory: BTreeMap::new(),
    };

    let keys = report.ratchet_keys();
    let txt = format_ratchet_txt(&keys);
    assert!(txt.ends_with('\n'));

    let entries: Vec<&str> = txt
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let mut sorted = entries.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(
        entries, sorted,
        "entries must be strictly sorted and deduplicated"
    );

    for line in &entries {
        assert!(
            !line.contains(',')
                && !line.contains('[')
                && !line.contains(']')
                && !line.contains('{')
                && !line.contains('}')
                && !line.contains('<')
                && !line.contains('>'),
            "line must have zero commas or brackets: {line}"
        );
        assert!(
            !line.contains(":42") && !line.contains(":17") && !line.contains("40-items"),
            "line must have zero line numbers or mutable counts: {line}"
        );
    }

    assert!(entries.contains(&"velocity src/view/sre.rs::emit_sre_popover"));
    assert!(entries.contains(&"pub_fanout demo"));
    assert!(entries.contains(&"sans_io src/dcp.rs::std::env"));
    assert!(entries.contains(&"build_config cargo::fast_linker"));
    assert!(entries.contains(&"dep anyhow"));
    assert!(entries.contains(&"proc_macro serde_derive"));
    assert!(entries.contains(&"unsafe src/ffi.rs::call_c"));
    assert!(entries.contains(&"panic src/parse.rs::parse_hdr"));

    assert_eq!(format_ratchet_txt(&parse_ratchet_txt(&txt)), txt);
}

#[test]
fn ratchet_catches_counter_swap_regression() {
    let allowed = BTreeSet::from([
        "sans_io src/b.rs::std::fs".to_string(),
        "velocity src/a.rs::foo".to_string(),
    ]);
    let same = evaluate_ratchet(&allowed, &allowed);
    assert!(same.ok && !same.tightened);
    assert_eq!(same.baseline_count, 2);
    assert_eq!(same.current_count, 2);

    // Fix 1 old hotspot AND sneak in 1 new hotspot: total count stays 2,
    // but the set-based ratchet MUST reject the new hotspot.
    let swapped = BTreeSet::from([
        "sans_io src/b.rs::std::fs".to_string(),
        "velocity src/c.rs::bar".to_string(),
    ]);
    let reg = evaluate_ratchet(&allowed, &swapped);
    assert!(!reg.ok, "counter-swap must fail ratchet");
    assert!(!reg.tightened);
    assert_eq!(reg.baseline_count, 2);
    assert_eq!(reg.current_count, 2);
    assert_eq!(reg.regressions, vec!["velocity src/c.rs::bar"]);
    assert_eq!(reg.fixed, vec!["velocity src/a.rs::foo"]);

    // Pure improvement tightens.
    let better = BTreeSet::from(["sans_io src/b.rs::std::fs".to_string()]);
    let imp = evaluate_ratchet(&allowed, &better);
    assert!(imp.ok && imp.tightened);
    assert_eq!(imp.fixed, vec!["velocity src/a.rs::foo"]);
}

// Keep writable fixture tests independent of the host CI environment.
fn run_in_writable_child() -> bool {
    if !ratchet_read_only(false) {
        return false;
    }
    let thread = std::thread::current();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", thread.name().unwrap()])
        .env_remove("CI")
        .env_remove("CARNAGE_RATCHET_READONLY")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    true
}

#[test]
fn read_only_env_prevents_update() {
    const FIXTURE: &str = "CARNAGE_TEST_READ_ONLY_FIXTURE";
    if let Some(ws) = std::env::var_os(FIXTURE) {
        let err = run_ratchet_with_unlock(Path::new(&ws), true, false, true).unwrap_err();
        assert_eq!(err, "cannot update ratchet in read-only mode");
        return;
    }
    let ws = std::env::temp_dir().join(format!("carnage_read_only_{}", std::process::id()));
    fs::create_dir_all(ws.join(".carnage")).unwrap();
    let path = ws.join(".carnage/ratchet.txt");
    fs::write(&path, "sentinel").unwrap();
    assert_eq!(
        run_ratchet(&ws, true, true).unwrap_err(),
        "cannot update ratchet in read-only mode"
    );
    for var in ["CI", "CARNAGE_RATCHET_READONLY"] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "analyze::tests::read_only_env_prevents_update"])
            .env_remove("CI")
            .env_remove("CARNAGE_RATCHET_READONLY")
            .env(var, "1")
            .env(FIXTURE, &ws)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "sentinel");
    }
    fs::remove_dir_all(ws).unwrap();
}

#[test]
fn ratchet_tightens_only_fixed_line_and_check_is_read_only() {
    if run_in_writable_child() {
        return;
    }
    let tmp = std::env::temp_dir().join(format!(
        "carnage_ratchet_tighten_test_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("src")).unwrap();
    fs::write(
        tmp.join("Cargo.toml"),
        "[package]\nname = \"mini\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        tmp.join("src/lib.rs"),
        "pub fn hot_a<T: Copy>(x: T) -> T {\n    let a = x;\n    let b = a;\n    let c = b;\n    c\n}\n\n\
         pub fn hot_b<T: Copy>(x: T) -> T {\n    let a = x;\n    let b = a;\n    let c = b;\n    c\n}\n",
    )
    .unwrap();

    let init_res = run_ratchet(&tmp, true, false).unwrap();
    assert!(init_res.ok && !init_res.tightened);
    let ratchet_path = tmp.join(".carnage/ratchet.txt");
    let baseline = fs::read_to_string(&ratchet_path).unwrap();
    let before_txt = baseline.replace(
        RATCHET_HEADER,
        &format!("{RATCHET_HEADER}# lock panic=0\n# lock unsafe=0\n"),
    );
    fs::write(&ratchet_path, &before_txt).unwrap();
    assert!(before_txt.contains("velocity src/lib.rs::hot_a\n"));
    assert!(before_txt.contains("velocity src/lib.rs::hot_b\n"));

    // Fix hot_a by making it concrete; keep hot_b generic.
    fs::write(
        tmp.join("src/lib.rs"),
        "pub fn hot_a(x: usize) -> usize {\n    let a = x;\n    let b = a;\n    let c = b;\n    c\n}\n\n\
         pub fn hot_b<T: Copy>(x: T) -> T {\n    let a = x;\n    let b = a;\n    let c = b;\n    c\n}\n",
    )
    .unwrap();

    // --check mode must report fixed/tightened without modifying the file.
    let check_res = run_ratchet(&tmp, false, true).unwrap();
    assert!(check_res.ok && check_res.tightened);
    assert_eq!(check_res.fixed, vec!["velocity src/lib.rs::hot_a"]);
    assert_eq!(
        fs::read_to_string(&ratchet_path).unwrap(),
        before_txt,
        "--check must not modify .carnage/ratchet.txt"
    );

    // Default mode tightens by deleting only the fixed line.
    let tighten_res = run_ratchet(&tmp, false, false).unwrap();
    assert!(tighten_res.ok && tighten_res.tightened);
    let after_txt = fs::read_to_string(&ratchet_path).unwrap();
    let expected_txt = before_txt.replace("velocity src/lib.rs::hot_a\n", "");
    assert_eq!(after_txt, expected_txt);

    fs::write(tmp.join("src/lib.rs"), "pub fn risky() { unsafe {} }").unwrap();
    let err = run_ratchet(&tmp, true, false).unwrap_err();
    assert!(err.contains("lock unsafe=0 violated (1 present)"), "{err}");
    assert_eq!(fs::read_to_string(&ratchet_path).unwrap(), expected_txt);
    assert!(run_ratchet_with_unlock(&tmp, true, false, true).unwrap().ok);
    let updated = fs::read_to_string(&ratchet_path).unwrap();
    assert_eq!(
        parse_ratchet_locks(&updated),
        BTreeSet::from(["panic".into()])
    );
    assert!(run_ratchet(&tmp, false, true).unwrap().ok);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn ratchet_txt_three_way_git_merge_has_zero_conflicts() {
    let tmp =
        std::env::temp_dir().join(format!("carnage_ratchet_merge_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join(".carnage")).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(["-c", "user.name=test", "-c", "user.email=test@example.com"])
            .args(args)
            .current_dir(&tmp)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    let base_keys = BTreeSet::from([
        "build_config cargo::fast_linker".to_string(),
        "dep anyhow".to_string(),
        "panic src/parse.rs::hdr".to_string(),
        "sans_io src/a.rs::std::fs".to_string(),
        "unsafe src/ffi.rs::raw".to_string(),
        "velocity src/z.rs::heavy".to_string(),
    ]);
    let ratchet_path = tmp.join(".carnage/ratchet.txt");
    fs::write(&ratchet_path, format_ratchet_txt(&base_keys)).unwrap();

    git(&["init", "-b", "main"]);
    git(&["add", ".carnage/ratchet.txt"]);
    git(&["commit", "-m", "base"]);

    // Branch A fixes sans_io src/a.rs::std::fs
    git(&["checkout", "-b", "fix-a"]);
    let mut branch_a = base_keys.clone();
    branch_a.remove("sans_io src/a.rs::std::fs");
    fs::write(&ratchet_path, format_ratchet_txt(&branch_a)).unwrap();
    git(&["commit", "-am", "fix sans_io"]);

    // Branch B fixes velocity src/z.rs::heavy
    git(&["checkout", "main"]);
    git(&["checkout", "-b", "fix-b"]);
    let mut branch_b = base_keys.clone();
    branch_b.remove("velocity src/z.rs::heavy");
    fs::write(&ratchet_path, format_ratchet_txt(&branch_b)).unwrap();
    git(&["commit", "-am", "fix velocity"]);

    // 3-way merge of fix-a into fix-b must succeed with zero conflicts.
    git(&["merge", "--no-edit", "fix-a"]);
    let merged = fs::read_to_string(&ratchet_path).unwrap();
    assert!(
        !merged.contains("<<<<<<<"),
        "merge must have zero conflict markers"
    );

    let merged_keys = parse_ratchet_txt(&merged);
    let mut expected = base_keys;
    expected.remove("sans_io src/a.rs::std::fs");
    expected.remove("velocity src/z.rs::heavy");
    assert_eq!(merged_keys, expected);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn audit_build_config_flags_cargo_and_bazel_linking_gaps() {
    let tmp =
        std::env::temp_dir().join(format!("carnage_build_cfg_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    fs::write(tmp.join("Cargo.toml"), "[workspace]\n").unwrap();
    fs::write(tmp.join("MODULE.bazel"), "module(name = \"demo\")\n").unwrap();
    let gaps = audit_build_config(&tmp);
    assert!(
        gaps.iter()
            .any(|g| g.build_system == "cargo" && g.check == "dynamic_linking")
    );
    assert!(
        gaps.iter()
            .any(|g| g.build_system == "bazel" && g.check == "fast_linker")
    );
    assert!(
        gaps.iter()
            .any(|g| g.build_system == "bazel" && g.check == "carnage_header")
    );

    fs::create_dir_all(tmp.join(".cargo")).unwrap();
    fs::write(
        tmp.join(".cargo/config.toml"),
        "rustflags = [\"-C\", \"link-arg=-fuse-ld=lld\", \"-C\", \"prefer-dynamic\"]\ncodegen-backend = \"cranelift\"\n",
    )
    .unwrap();
    fs::write(
        tmp.join(".bazelrc"),
        "build --linkopt=-fuse-ld=lld --@rules_rust//rust/settings:pipelined_compilation=true --extra_toolchains=@carnage//crates/carnage:carnage_header\n",
    )
    .unwrap();
    let clean = audit_build_config(&tmp);
    let _ = fs::remove_dir_all(&tmp);
    assert!(clean.is_empty(), "expected 0 gaps, got: {clean:?}");
}

#[test]
fn pub_fanout_product_threshold() {
    for (items, deps, expected) in [
        (100, 0, false),
        (33, 3, false),
        (50, 2, true),
        (10, 11, true),
    ] {
        assert_eq!(
            check_pub_fanout_hotspot("demo", "src/lib.rs", items, deps).is_some(),
            expected
        );
    }
}

#[test]
fn todo_and_loop_macros_in_production_only() {
    let tmp = std::env::temp_dir().join(format!("carnage_macros_{}", std::process::id()));
    fs::create_dir_all(tmp.join("src")).unwrap();
    fs::write(
        tmp.join("Cargo.toml"),
        "[package]\nname='demo'\nversion='0.1.0'\n",
    )
    .unwrap();
    let source = r#"
        fn pending() { todo!(); }
        fn stub() { unimplemented!() }
        fn crash() { panic!() }
        fn outside() { let _ = format!("x"); }
        fn each() { for i in 0..2 { let _ = format!("{i}"); } }
        fn repeat() { while true { format!("x"); } }
        fn forever() { loop { std::format!("x"); } }
        fn cold() { loop {
            Err(format!("bad"));
            Result::Err(format!("bad"));
            x.map_err(|_| format!("bad"));
            x.with_context(|| format!("bad"));
            x.ok_or_else(|| format!("bad"));
            bail!(format!("bad"));
            anyhow!(format!("bad"));
            return format!("bad");
        } }
        fn receiver() { loop { parse(format!("hot")).map_err(f); } }
        fn sibling() { loop { Err(format!("bad")); format!("hot"); } }
        #[cfg(test)] mod fixtures { fn test() { loop { format!("x"); todo!(); } } }
    "#;
    fs::write(tmp.join("src/lib.rs"), source).unwrap();
    fs::write(tmp.join("src/tests.rs"), source).unwrap();
    let keys = run_analyze(&tmp).unwrap().ratchet_keys();
    fs::remove_dir_all(tmp).unwrap();
    let actual: Vec<_> = keys
        .iter()
        .map(String::as_str)
        .filter(|k| k.starts_with("todo ") || k.starts_with("panic ") || k.starts_with("perf "))
        .collect();
    assert_eq!(
        actual,
        [
            "panic src/lib.rs::crash",
            "perf src/lib.rs::each::alloc_in_loop",
            "perf src/lib.rs::forever::alloc_in_loop",
            "perf src/lib.rs::receiver::alloc_in_loop",
            "perf src/lib.rs::repeat::alloc_in_loop",
            "perf src/lib.rs::sibling::alloc_in_loop",
            "todo src/lib.rs::pending",
            "todo src/lib.rs::stub",
        ]
    );
}

#[test]
fn pub_fanout_hotspot_flags_fat_shared_crate_and_clears_after_split() {
    let fat = check_pub_fanout_hotspot(
        "starlift-common",
        "crates/starlift-common/src/lib.rs",
        40,
        12,
    );
    let h = fat.expect("fat shared crate must be flagged");
    assert_eq!(h.blast_radius, "pub-fanout");
    assert_eq!(h.score, 480);

    assert!(
        check_pub_fanout_hotspot("starlift-time", "crates/starlift-time/src/lib.rs", 8, 12)
            .is_none()
    );
    assert!(check_pub_fanout_hotspot("leaf-crate", "crates/leaf/src/lib.rs", 50, 1).is_none());
}

#[test]
fn dep_count_parses_target_deps_and_cargo_lock_fallback() {
    let tmp =
        std::env::temp_dir().join(format!("carnage_dep_count_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("src")).unwrap();
    // Using synthetic non-existent crate names forces offline `cargo metadata` to fail
    // so we test the static Cargo.toml (`[dependencies]` + `[target.'cfg(...)'.dependencies]`)
    // and Cargo.lock fallback deterministically on any machine.
    fs::write(
        tmp.join("Cargo.toml"),
        r#"[package]
name = "demo_deps"
version = "0.1.0"
edition = "2021"

[dependencies]
fake_bytemuck_dep = "99.0.0"
fake_serde_dep = { version = "99.0.0", features = ["derive"] }

[target.'cfg(target_os = "macos")'.dependencies]
fake_metal_dep = "99.0.0"
fake_objc_dep = "99.0.0"
"#,
    )
    .unwrap();
    fs::write(tmp.join("src/lib.rs"), "pub fn ok() -> usize { 1 }\n").unwrap();

    let report_toml = run_analyze(&tmp).unwrap();
    assert_eq!(report_toml.dep_count, 4);
    assert!(report_toml.dep_names.contains("fake_bytemuck_dep"));
    assert!(report_toml.dep_names.contains("fake_serde_dep"));
    assert!(report_toml.dep_names.contains("fake_metal_dep"));
    assert!(report_toml.dep_names.contains("fake_objc_dep"));

    // With Cargo.lock, fallback counts non-member [[package]] entries.
    fs::write(
        tmp.join("Cargo.lock"),
        r#"version = 3

[[package]]
name = "demo_deps"
version = "0.1.0"

[[package]]
name = "fake_bytemuck_dep"
version = "99.0.0"

[[package]]
name = "fake_serde_dep"
version = "99.0.0"

[[package]]
name = "fake_metal_dep"
version = "99.0.0"
"#,
    )
    .unwrap();
    let report_lock = run_analyze(&tmp).unwrap();
    assert_eq!(report_lock.dep_count, 3);
    assert!(report_lock.dep_names.contains("fake_bytemuck_dep"));
    assert!(report_lock.dep_names.contains("fake_serde_dep"));
    assert!(report_lock.dep_names.contains("fake_metal_dep"));
    assert!(!report_lock.dep_names.contains("demo_deps"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn ratchet_update_writes_only_ratchet_txt_and_reports_category_breakdown() {
    if run_in_writable_child() {
        return;
    }
    let tmp = std::env::temp_dir().join(format!(
        "carnage_ratchet_update_test_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("src")).unwrap();
    fs::write(
        tmp.join("Cargo.toml"),
        "[package]\nname = \"mini_upd\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(tmp.join("src/lib.rs"), "pub fn ok() -> usize { 1 }\n").unwrap();
    fs::write(tmp.join("CARNAGE.md"), "custom carnage doc\n").unwrap();
    fs::write(tmp.join("clippy.toml"), "# custom clippy\n").unwrap();

    let res = run_ratchet(&tmp, true, false).unwrap();
    assert!(res.ok);
    assert!(tmp.join(".carnage/ratchet.txt").exists());
    assert_eq!(
        fs::read_to_string(tmp.join("CARNAGE.md")).unwrap(),
        "custom carnage doc\n",
        "ratchet update must not overwrite CARNAGE.md"
    );
    assert_eq!(
        fs::read_to_string(tmp.join("clippy.toml")).unwrap(),
        "# custom clippy\n",
        "ratchet update must not overwrite clippy.toml"
    );
    assert_eq!(res.category_counts.get("build_config"), Some(&3));
    assert_eq!(
        format_category_breakdown(&res.category_counts),
        "3 build_config"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn ratchet_new_rules_detect_monolith_dbg_and_large_inline_always() {
    let tmp =
        std::env::temp_dir().join(format!("carnage_new_rules_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("src")).unwrap();
    fs::write(
        tmp.join("Cargo.toml"),
        "[package]\nname = \"rules_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();

    // Build a 26-statement #[inline(always)] fn + a small #[inline(always)] fn + dbg! in prod and test.
    let mut big_body = String::new();
    for idx in 0..26 {
        big_body.push_str(&format!("    let v{idx} = {idx}usize;\n"));
    }
    big_body.push_str("    v25\n");

    let mut big_file = format!(
        r#"pub mod sub;

#[inline(always)]
pub fn huge_inlined() -> usize {{
{big_body}}}

#[inline(always)]
pub fn tiny_inlined(x: usize) -> usize {{
x + 1
}}

#[inline]
pub fn huge_regular_inline() -> usize {{
{big_body}}}

pub fn prod_dbg_stmt(x: usize) -> usize {{
dbg!(x);
x
}}

pub fn prod_dbg_expr(x: usize) -> usize {{
let y = dbg!(x);
y
}}

#[cfg(test)]
mod tests {{
#[test]
fn test_dbg_ignored() {{
    dbg!(123);
}}
}}
"#
    );
    // Pad lib.rs past 1500 lines to trigger `monolith`.
    for _ in 0..1505 {
        big_file.push_str("// pad\n");
    }
    fs::write(tmp.join("src/lib.rs"), &big_file).unwrap();
    fs::write(tmp.join("src/sub.rs"), "pub fn small() -> usize { 1 }\n").unwrap();

    let report = run_analyze(&tmp).unwrap();
    let keys = report.ratchet_keys();

    assert!(keys.contains("monolith src/lib.rs"));
    assert!(!keys.contains("monolith src/sub.rs"));

    assert!(keys.contains("correctness src/lib.rs::prod_dbg_stmt::dbg"));
    assert!(keys.contains("correctness src/lib.rs::prod_dbg_expr::dbg"));
    assert!(!keys.iter().any(|k| k.contains("test_dbg_ignored")));

    assert!(keys.contains("perf src/lib.rs::huge_inlined::large_inline_always"));
    assert!(!keys.contains("perf src/lib.rs::tiny_inlined::large_inline_always"));
    assert!(!keys.contains("perf src/lib.rs::huge_regular_inline::large_inline_always"));

    let counts = count_ratchet_categories(&keys);
    assert_eq!(counts.get("monolith"), Some(&1));
    assert_eq!(counts.get("correctness"), Some(&2));
    assert_eq!(counts.get("perf"), Some(&1));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn glob_import_only_flags_other_workspace_crates() {
    let ws_deps = BTreeSet::from(["other_ws_crate".to_string()]);
    let safe_src = r#"
        use std::arch::aarch64::*;
        use MyEnum::*;
        pub use types::*;
        use external_crate::*;
        use crate::local::*;
        use super::parent::*;
        use self::inner::*;
    "#;
    let parsed_safe = syn::parse_file(safe_src).unwrap();
    let mut safe_visitor = AstAuditVisitor {
        host: &CarnageLintHost,
        crate_name: "demo",
        rel_file: "src/lib.rs",
        rdeps: 1,
        skip_sans_io: false,
        workspace_dep_lib_names: &ws_deps,
        in_loop: false,
        cold: false,
        current_fn: None,
        isolated_fns: 0,
        unsafe_blocks: 0,
        panic_sites: 0,
        unsafe_sites: BTreeSet::new(),
        todo_locations: BTreeSet::new(),
        panic_locations: BTreeSet::new(),
        correctness_sites: BTreeSet::new(),
        perf_sites: BTreeSet::new(),
        velocity_hotspots: Vec::new(),
        io_hits: BTreeMap::new(),
    };
    for item in &parsed_safe.items {
        safe_visitor.visit_item(item);
    }
    let safe_globs: Vec<_> = safe_visitor
        .velocity_hotspots
        .iter()
        .filter(|h| h.fn_name == "<glob-import>")
        .collect();
    assert_eq!(
        safe_globs.len(),
        0,
        "std/local/pub-local/external globs must not emit <glob-import>: {safe_globs:?}"
    );

    let ws_src = r#"
        use other_ws_crate::*;
    "#;
    let parsed_ws = syn::parse_file(ws_src).unwrap();
    let mut ws_visitor = AstAuditVisitor {
        host: &CarnageLintHost,
        crate_name: "demo",
        rel_file: "src/lib.rs",
        rdeps: 1,
        skip_sans_io: false,
        workspace_dep_lib_names: &ws_deps,
        in_loop: false,
        cold: false,
        current_fn: None,
        isolated_fns: 0,
        unsafe_blocks: 0,
        panic_sites: 0,
        unsafe_sites: BTreeSet::new(),
        todo_locations: BTreeSet::new(),
        panic_locations: BTreeSet::new(),
        correctness_sites: BTreeSet::new(),
        perf_sites: BTreeSet::new(),
        velocity_hotspots: Vec::new(),
        io_hits: BTreeMap::new(),
    };
    for item in &parsed_ws.items {
        ws_visitor.visit_item(item);
    }
    let ws_globs: Vec<_> = ws_visitor
        .velocity_hotspots
        .iter()
        .filter(|h| h.fn_name == "<glob-import>")
        .collect();
    assert_eq!(
        ws_globs.len(),
        1,
        "workspace crate glob import must emit 1 <glob-import> hotspot"
    );
}

#[test]
fn is_test_source_path_and_analyze_skip_test_only_files() {
    assert!(is_test_source_path("tests/integration.rs"));
    assert!(is_test_source_path("crates/a/tests/integration.rs"));
    assert!(is_test_source_path("benches/bench_main.rs"));
    assert!(is_test_source_path("crates/a/benches/bench_main.rs"));
    assert!(is_test_source_path("src/gpu/pipe/tests.rs"));
    assert!(is_test_source_path("tests.rs"));
    assert!(is_test_source_path("src/foo_tests.rs"));
    assert!(is_test_source_path("src/foo_test.rs"));
    assert!(is_test_source_path("src/arena_tests/dispatch.rs"));
    assert!(!is_test_source_path(r"src\upload\bench.rs"));
    assert!(!is_test_source_path("src/thread_scale_bench.rs"));
    assert!(!is_test_source_path("examples/src/bin/bench.rs"));
    assert!(!is_test_source_path("examples/src/bin/oss_bench.rs"));
    assert!(!is_test_source_path("src/test_helper.rs"));
    assert!(!is_test_source_path("src/test_helpers.rs"));
    assert!(is_test_source_path("crates/a/examples/demo.rs"));
    assert!(!is_test_source_path("examples/src/lib.rs"));

    assert!(!is_test_source_path("src/lib.rs"));
    assert!(!is_test_source_path("src/testing.rs"));
    assert!(!is_test_source_path("src/attest.rs"));

    let tmp =
        std::env::temp_dir().join(format!("carnage_test_source_path_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("src/foo")).unwrap();
    fs::write(
        tmp.join("Cargo.toml"),
        "[package]\nname = \"test_skip_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        tmp.join("src/lib.rs"),
        "pub mod foo;\npub fn ok() -> usize { 1 }\n",
    )
    .unwrap();
    fs::write(
        tmp.join("src/foo/mod.rs"),
        "#[cfg(test)]\nmod tests;\npub fn bar() -> usize { 2 }\n",
    )
    .unwrap();

    let mut test_file = String::from(
        "use std::fs;\npub fn noisy_test_helper() { let _ = fs::read(\"x\").unwrap(); dbg!(1); }\n",
    );
    for _ in 0..1510 {
        test_file.push_str("// pad\n");
    }
    fs::write(tmp.join("src/foo/tests.rs"), &test_file).unwrap();

    let report = run_analyze(&tmp).unwrap();
    assert!(
        report.sans_io_hotspots.is_empty(),
        "src/foo/tests.rs must emit 0 sans_io hotspots: {:?}",
        report.sans_io_hotspots
    );
    assert!(
        report.monolith_files.is_empty(),
        "src/foo/tests.rs must emit 0 monolith hotspots: {:?}",
        report.monolith_files
    );
    assert!(
        report.panic_locations.is_empty(),
        "src/foo/tests.rs must emit 0 panic hotspots: {:?}",
        report.panic_locations
    );
    assert!(
        report.correctness_sites.is_empty(),
        "src/foo/tests.rs must emit 0 correctness::dbg hotspots: {:?}",
        report.correctness_sites
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn per_rule_toggles_work_end_to_end_in_analyze() {
    let tmp = std::env::temp_dir().join(format!("carnage_toggle_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("src")).unwrap();
    let body = "let x = 1;\n".repeat(125);
    fs::write(
        tmp.join("src/lib.rs"),
        format!(
            "#![forbid(unsafe_code)]\n\
             pub fn bad_arr() {{ let _a: [std::sync::atomic::AtomicUsize; 8] = todo!(); }}\n\
             pub fn bad_jagged() -> Vec<Vec<u8>> {{ Vec::new() }}\n\
             pub fn giant() {{\n{body}}}\n"
        ),
    )
    .unwrap();

    // 1. Cherry-pick a single hot rule with `packs = []` and no `hot = true`.
    fs::write(
        tmp.join("Cargo.toml"),
        "[workspace]\n\
         [workspace.metadata.carnage]\n\
         packs = []\n\
         enable = [\"unaligned_atomic_array\"]\n\
         [package]\n\
         name = \"toggle_demo\"\n\
         version = \"0.1.0\"\n\
         edition = \"2021\"\n",
    )
    .unwrap();
    let r1 = run_analyze(&tmp).unwrap();
    let rules1: BTreeSet<&str> = r1.hot_findings.iter().map(|f| f.rule.as_str()).collect();
    assert_eq!(rules1, BTreeSet::from(["unaligned_atomic_array"]));

    // 2. Enable `safe` pack while disabling `core::long_fn`.
    fs::write(
        tmp.join("Cargo.toml"),
        "[workspace]\n\
         [workspace.metadata.carnage]\n\
         packs = [\"safe\"]\n\
         disable = [\"core::long_fn\"]\n\
         [package]\n\
         name = \"toggle_demo\"\n\
         version = \"0.1.0\"\n\
         edition = \"2021\"\n",
    )
    .unwrap();
    let r2 = run_analyze(&tmp).unwrap();
    assert!(
        r2.tiered_safe_keys.iter().all(|k| !k.contains("long_fn")),
        "disable=[core::long_fn] must suppress long_fn: {:?}",
        r2.tiered_safe_keys
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn analyze_cache_matches_cold_and_invalidates_on_edits() {
    let tmp = std::env::temp_dir().join(format!(
        "carnage_analyze_cache_test_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("src")).unwrap();
    fs::write(
        tmp.join("Cargo.toml"),
        "[workspace]\n\
         [workspace.metadata.carnage]\n\
         packs = [\"fast\"]\n\
         [package]\n\
         name = \"cache_demo\"\n\
         version = \"0.1.0\"\n\
         edition = \"2021\"\n",
    )
    .unwrap();
    fs::write(tmp.join("src/lib.rs"), "pub fn ok(x: u32) -> u32 { x + 1 }\n").unwrap();

    // 1. Cold run populates cache under ~/.cache/carnage/<ws-hash>/, never in workspace.
    let cold = run_analyze(&tmp).unwrap();
    assert!(!tmp.join(".carnage").exists());
    let cache_dir = crate::workspace::ensure_cache_dir(&tmp).unwrap();
    assert!(cache_dir.join("analyze_meta_v1.json").is_file());
    assert!(cache_dir.join("analyze_ast_v1.json").is_file());

    // 2. Warm cached run must match cold output byte-for-byte.
    let warm = run_analyze(&tmp).unwrap();
    assert_eq!(cold.ratchet_keys(), warm.ratchet_keys());
    assert_eq!(cold.isolated_fns, warm.isolated_fns);
    assert_eq!(cold.dep_count, warm.dep_count);

    // 3. Editing a `.rs` file invalidates that file's AST cache entry immediately.
    fs::write(
        tmp.join("src/lib.rs"),
        "pub fn ok(x: Option<u32>) -> u32 { x.unwrap() }\n",
    )
    .unwrap();
    let edited = run_analyze(&tmp).unwrap();
    assert!(
        edited.ratchet_keys().iter().any(|k| k.starts_with("panic ")),
        "expected panic key after edit: {:?}",
        edited.ratchet_keys()
    );

    // 4. Adding a new `.rs` file is discovered even when Cargo.toml is unchanged.
    fs::write(
        tmp.join("src/extra.rs"),
        "pub fn extra() { todo!(); }\n",
    )
    .unwrap();
    let added = run_analyze(&tmp).unwrap();
    assert!(
        added.ratchet_keys().iter().any(|k| k.contains("extra.rs")),
        "expected new file key: {:?}",
        added.ratchet_keys()
    );

    let _ = fs::remove_dir_all(&cache_dir);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn fast_pack_build_velocity_rules_detect_pathological_patterns_and_respect_toggles() {
    let ws = std::env::temp_dir().join(format!(
        "carnage_fast_build_rules_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(ws.join("spec")).unwrap();
    fs::write(ws.join("spec/a.proto"), "message A {}\n").unwrap();

    // Workspace with `packs = ["fast"]`:
    // - `clean_gen`: clean `build.rs` with `rerun-if-changed` + valid `OUT_DIR` `include!` -> 0 findings!
    // - `dedicated_build`: tiny crate used ONLY in `[build-dependencies]` -> 0 findings!
    // - `shared_rt`: runtime crate used in BOTH `[dependencies]` and `[build-dependencies]` -> `build_dep_shared_crate`!
    // - `no_rerun`: `build.rs` with zero `rerun-if-*` directives -> `build_script_no_rerun`!
    // - `broad_watch`: `build.rs` watching `.` -> `build_script_broad_watch`!
    // - `dyn_inc`: `include!(my_macro!())` -> `dynamic_include`!
    fs::write(
        ws.join("Cargo.toml"),
        concat!(
            "[workspace]\n",
            "resolver = \"2\"\n",
            "members = [\"clean_gen\", \"dedicated_build\", \"shared_rt\", \"no_rerun\", \"broad_watch\", \"dyn_inc\"]\n",
            "\n[workspace.metadata.carnage]\n",
            "packs = [\"fast\"]\n",
        ),
    )
    .unwrap();

    // dedicated_build
    fs::create_dir_all(ws.join("dedicated_build/src")).unwrap();
    fs::write(
        ws.join("dedicated_build/Cargo.toml"),
        "[package]\nname = \"dedicated_build\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws.join("dedicated_build/src/lib.rs"),
        "pub fn gen() -> &'static str { \"pub const X: i32 = 1;\" }\n",
    )
    .unwrap();

    // shared_rt
    fs::create_dir_all(ws.join("shared_rt/src")).unwrap();
    fs::write(
        ws.join("shared_rt/Cargo.toml"),
        "[package]\nname = \"shared_rt\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws.join("shared_rt/src/lib.rs"),
        "pub fn helper() -> i32 { 1 }\n",
    )
    .unwrap();

    // clean_gen (uses dedicated_build + shared_rt as normal dep, clean build.rs + OUT_DIR include!)
    fs::create_dir_all(ws.join("clean_gen/src")).unwrap();
    fs::write(
        ws.join("clean_gen/Cargo.toml"),
        concat!(
            "[package]\nname = \"clean_gen\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
            "[dependencies]\nshared_rt = { path = \"../shared_rt\" }\n",
            "[build-dependencies]\ndedicated_build = { path = \"../dedicated_build\" }\n",
        ),
    )
    .unwrap();
    fs::write(
        ws.join("clean_gen/build.rs"),
        "fn main() { println!(\"cargo:rerun-if-changed=../spec/a.proto\"); }\n",
    )
    .unwrap();
    fs::write(
        ws.join("clean_gen/src/lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/proto.rs\"));\npub fn ok() -> i32 { shared_rt::helper() }\n",
    )
    .unwrap();

    // no_rerun (pulls shared_rt into [build-dependencies] AND has zero rerun directives!)
    fs::create_dir_all(ws.join("no_rerun/src")).unwrap();
    fs::write(
        ws.join("no_rerun/Cargo.toml"),
        concat!(
            "[package]\nname = \"no_rerun\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
            "[build-dependencies]\nshared_rt = { path = \"../shared_rt\" }\n",
        ),
    )
    .unwrap();
    fs::write(ws.join("no_rerun/build.rs"), "fn main() {}\n").unwrap();
    fs::write(ws.join("no_rerun/src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();

    // broad_watch
    fs::create_dir_all(ws.join("broad_watch/src")).unwrap();
    fs::write(
        ws.join("broad_watch/Cargo.toml"),
        "[package]\nname = \"broad_watch\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
    )
    .unwrap();
    fs::write(
        ws.join("broad_watch/build.rs"),
        "fn main() { println!(\"cargo:rerun-if-changed=.\"); }\n",
    )
    .unwrap();
    fs::write(ws.join("broad_watch/src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();

    // dyn_inc
    fs::create_dir_all(ws.join("dyn_inc/src")).unwrap();
    fs::write(
        ws.join("dyn_inc/Cargo.toml"),
        "[package]\nname = \"dyn_inc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        ws.join("dyn_inc/src/lib.rs"),
        "include!(custom_path!());\npub fn f() -> i32 { 1 }\n",
    )
    .unwrap();

    let rep = run_analyze(&ws).unwrap();
    let expected = BTreeSet::from([
        "fast broad_watch::build_script_broad_watch".to_string(),
        "fast dyn_inc::dynamic_include".to_string(),
        "fast no_rerun::build_script_no_rerun".to_string(),
        "fast shared_rt::build_dep_shared_crate".to_string(),
    ]);
    assert_eq!(
        rep.tiered_safe_keys, expected,
        "exact 4 pathological fast build rules must fire with 0 FPs on clean_gen/dedicated_build"
    );

    // Warm analyze cache must produce the exact same findings!
    let warm = run_analyze(&ws).unwrap();
    assert_eq!(warm.tiered_safe_keys, expected);

    // Per-crate disable silences ONLY `no_rerun` while leaving all other findings intact.
    fs::write(
        ws.join("no_rerun/Cargo.toml"),
        concat!(
            "[package]\nname = \"no_rerun\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
            "[build-dependencies]\nshared_rt = { path = \"../shared_rt\" }\n",
            "[package.metadata.carnage]\ndisable = [\"build_script_no_rerun\"]\n",
        ),
    )
    .unwrap();
    let per_crate_disabled = run_analyze(&ws).unwrap();
    assert!(
        !per_crate_disabled
            .tiered_safe_keys
            .contains("fast no_rerun::build_script_no_rerun")
    );
    assert!(
        per_crate_disabled
            .tiered_safe_keys
            .contains("fast broad_watch::build_script_broad_watch")
    );
    assert!(
        per_crate_disabled
            .tiered_safe_keys
            .contains("fast dyn_inc::dynamic_include")
    );

    // Workspace-level disable suppresses globally, while crate-level `enable` overrides it.
    fs::write(
        ws.join("Cargo.toml"),
        concat!(
            "[workspace]\n",
            "resolver = \"2\"\n",
            "members = [\"clean_gen\", \"dedicated_build\", \"shared_rt\", \"no_rerun\", \"broad_watch\", \"dyn_inc\"]\n",
            "\n[workspace.metadata.carnage]\n",
            "packs = [\"fast\"]\n",
            "disable = [\"build_script_no_rerun\", \"dynamic_include\"]\n",
        ),
    )
    .unwrap();
    fs::write(
        ws.join("no_rerun/Cargo.toml"),
        concat!(
            "[package]\nname = \"no_rerun\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
            "[build-dependencies]\nshared_rt = { path = \"../shared_rt\" }\n",
            "[package.metadata.carnage]\nenable = [\"fast::build_script_no_rerun\"]\n",
        ),
    )
    .unwrap();
    let overridden = run_analyze(&ws).unwrap();
    assert!(
        overridden
            .tiered_safe_keys
            .contains("fast no_rerun::build_script_no_rerun"),
        "crate-level enable must override workspace disable"
    );
    assert!(
        !overridden
            .tiered_safe_keys
            .contains("fast dyn_inc::dynamic_include"),
        "workspace disable must suppress dynamic_include"
    );

    let _ = fs::remove_dir_all(crate::workspace::cache_dir(&ws));
    let _ = fs::remove_dir_all(&ws);
}
