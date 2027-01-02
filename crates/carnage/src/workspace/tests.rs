use super::*;

#[test]
fn discover_structure_includes_ffi_libraries() {
    let root = std::env::temp_dir().join(format!("carnage-ffi-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = ['ffi', 'dynamic']",
    )
    .unwrap();
    for (name, kind) in [("ffi", "staticlib"), ("dynamic", "cdylib")] {
        let dir = root.join(name);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!(
                "[package]\nname = '{name}'\nversion = '0.1.0'\n[lib]\ncrate-type = ['{kind}']"
            ),
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), "").unwrap();
    }
    let state = WorkspaceState::discover_structure(&root);
    fs::remove_dir_all(&root).unwrap();
    let state = state.unwrap();
    for name in ["ffi", "dynamic"] {
        let info = &state.crates[name];
        assert!(!info.is_bin_only);
        assert_eq!(info.src_root, state.root.join(name).join("src/lib.rs"));
        assert!(info.rs_files.contains(&info.src_root));
    }
}

#[test]
fn source_walk_reports_failed_entry() {
    let mut entries = std::iter::once(Err(std::io::Error::other("entry failed")));
    let error = collect_rs_entries(Path::new("src"), &mut entries, &mut Vec::new()).unwrap_err();
    assert_eq!(error, "read entry in src: entry failed");
}

#[test]
fn source_walk_reports_unreadable_directory() {
    assert!(collect_rs_files(Path::new(file!()), &mut Vec::new()).is_err());
}

#[test]
fn captured_rustc_for_matches_bin_crate_via_cargo_pkg_name() {
    let mut env = BTreeMap::new();
    env.insert("CARGO_PKG_NAME".into(), "cli".into());
    env.insert("CARGO_PKG_VERSION".into(), "0.1.0".into());

    let mut rustc_invocations = BTreeMap::new();
    rustc_invocations.insert(
        "bazel_rs".into(),
        CapturedRustc {
            rustc: "rustc".into(),
            args: vec!["--crate-name".into(), "bazel_rs".into()],
            env,
            cwd: PathBuf::from("."),
        },
    );

    let state = WorkspaceState {
        root: PathBuf::from("."),
        target_dir: PathBuf::from("target"),
        crates: BTreeMap::new(),
        file_to_crate: BTreeMap::new(),
        fingerprints: BTreeMap::new(),
        stamps: BTreeMap::new(),
        build_inputs: crate::build_inputs::BuildInputSnapshot::default(),
        rustc_invocations,
    };

    let cinfo = CrateInfo {
        name: "cli".into(),
        lib_name: "cli".into(),
        edition: "2021".into(),
        manifest_dir: PathBuf::from("crates/cli"),
        src_root: PathBuf::from("crates/cli/src/main.rs"),
        is_bin_only: true,
        deps: Vec::new(),
        rdeps: Vec::new(),
        rs_files: Vec::new(),
        integration_test_files: Vec::new(),
        shared_target_files: BTreeSet::new(),
        has_unresolved_refs: false,
        build_deps: Vec::new(),
        build_script_paths: Vec::new(),
        renamed_deps: Vec::new(),
    };

    let cap = state
        .captured_rustc_for(&cinfo)
        .expect("should match via CARGO_PKG_NAME");
    assert_eq!(
        cap.env.get("CARGO_PKG_VERSION").map(String::as_str),
        Some("0.1.0")
    );
}

#[test]
fn captured_rustc_for_edited_files_scopes_lib_edits_and_fails_closed() {
    let mut env = BTreeMap::new();
    env.insert("CARGO_PKG_NAME".into(), "demo".into());

    let mut rustc_invocations = BTreeMap::new();
    rustc_invocations.insert(
        "demo".into(),
        CapturedRustc {
            rustc: "rustc".into(),
            args: vec!["--crate-name".into(), "demo".into(), "src/lib.rs".into()],
            env: env.clone(),
            cwd: PathBuf::from("/ws/demo"),
        },
    );
    rustc_invocations.insert(
        "tool".into(),
        CapturedRustc {
            rustc: "rustc".into(),
            args: vec![
                "--crate-name".into(),
                "tool".into(),
                "src/bin/tool.rs".into(),
            ],
            env,
            cwd: PathBuf::from("/ws/demo"),
        },
    );

    let state = WorkspaceState {
        root: PathBuf::from("/ws"),
        target_dir: PathBuf::from("/ws/target"),
        crates: BTreeMap::new(),
        file_to_crate: BTreeMap::new(),
        fingerprints: BTreeMap::new(),
        stamps: BTreeMap::new(),
        build_inputs: crate::build_inputs::BuildInputSnapshot::default(),
        rustc_invocations,
    };

    let mut cinfo = CrateInfo {
        name: "demo".into(),
        lib_name: "demo".into(),
        edition: "2024".into(),
        manifest_dir: PathBuf::from("/ws/demo"),
        src_root: PathBuf::from("/ws/demo/src/lib.rs"),
        is_bin_only: false,
        deps: Vec::new(),
        rdeps: Vec::new(),
        rs_files: Vec::new(),
        integration_test_files: Vec::new(),
        shared_target_files: BTreeSet::new(),
        has_unresolved_refs: false,
        build_deps: Vec::new(),
        build_script_paths: Vec::new(),
        renamed_deps: Vec::new(),
    };

    // Lib body edit checks only the lib target, skipping src/bin/tool.rs.
    let lib_caps = state.captured_rustc_for_edited_files(
        &cinfo,
        &[PathBuf::from("/ws/demo/src/incremental.rs")],
    );
    assert_eq!(lib_caps.len(), 1);
    assert!(lib_caps[0].args.iter().any(|a| a == "src/lib.rs"));

    // Shared #[path]/include! file fails closed to all targets.
    cinfo
        .shared_target_files
        .insert(PathBuf::from("/ws/demo/src/incremental.rs"));
    let shared_caps = state.captured_rustc_for_edited_files(
        &cinfo,
        &[PathBuf::from("/ws/demo/src/incremental.rs")],
    );
    assert_eq!(shared_caps.len(), 2);

    // Unresolved dynamic include!/#[path] fails closed to all targets.
    cinfo.shared_target_files.clear();
    cinfo.has_unresolved_refs = true;
    let unresolved_caps = state.captured_rustc_for_edited_files(
        &cinfo,
        &[PathBuf::from("/ws/demo/src/incremental.rs")],
    );
    assert_eq!(unresolved_caps.len(), 2);
}

#[test]
fn resolve_cache_base_dir_precedence() {
    let tmp = PathBuf::from("/tmp/fallback");
    assert_eq!(
        resolve_cache_base_dir(Some("/custom"), Some("/xdg"), Some("/home/u"), tmp.clone()),
        PathBuf::from("/custom")
    );
    assert_eq!(
        resolve_cache_base_dir(Some(""), Some("/xdg"), Some("/home/u"), tmp.clone()),
        PathBuf::from("/xdg/carnage")
    );
    assert_eq!(
        resolve_cache_base_dir(None, Some(""), Some("/home/u"), tmp.clone()),
        PathBuf::from("/home/u/.cache/carnage")
    );
    assert_eq!(
        resolve_cache_base_dir(None, None, Some(""), tmp.clone()),
        PathBuf::from("/tmp/fallback/carnage")
    );
    assert_eq!(
        resolve_cache_base_dir(None, None, None, tmp),
        PathBuf::from("/tmp/fallback/carnage")
    );
}

#[allow(clippy::disallowed_types)]
fn tmp_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "carnage-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn write_pkg(dir: &Path, name: &str) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
    )
    .unwrap();
}

#[test]
fn ensure_cache_dir_creates_markers_and_matches_socket_hash() {
    let root = tmp_dir("cache-marker-test");
    let base = root.join("cache-base");
    let ws = root.join("ws");
    fs::create_dir_all(&ws).unwrap();

    let ws_cache = ensure_cache_dir_in_base(&base, &ws).unwrap();
    assert!(ws_cache.is_dir());
    assert_eq!(
        fs::read_to_string(base.join("CACHEDIR.TAG")).unwrap(),
        CACHEDIR_TAG_CONTENT
    );
    assert_eq!(fs::read(base.join(".metadata_never_index")).unwrap(), b"");

    let hash = workspace_hash(&ws);
    assert_eq!(hash.len(), 16);
    assert_eq!(
        ws_cache.file_name().and_then(|s| s.to_str()),
        Some(hash.as_str())
    );
    let sock = crate::daemon::socket_path(&ws);
    assert_eq!(
        sock.file_name().and_then(|s| s.to_str()),
        Some(format!("carnage-{hash}.sock").as_str())
    );

    let real_ws_cache = ensure_cache_dir(&ws).unwrap();
    assert!(real_ws_cache.is_dir());
    let real_base = real_ws_cache.parent().unwrap();
    assert!(real_base.join("CACHEDIR.TAG").is_file());
    assert!(real_base.join(".metadata_never_index").is_file());
    if std::env::var_os("CARNAGE_CACHE_DIR").is_none() {
        assert_ne!(
            real_base,
            cache_base_dir(),
            "temp workspace cache must not leak into ~/.cache/carnage"
        );
    }
    assert!(!ws.join(".carnage").exists());
    assert!(ws_cache.join(WS_ROOT_FILE).is_file());
    assert!(ws_cache.join(LAST_USED_FILE).is_file());
    assert!(base.join(LAST_PRUNE_FILE).is_file());

    let _ = fs::remove_dir_all(&real_ws_cache);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn prune_stale_cache_dirs_removes_expired_and_deleted_worktrees_only() {
    let root = tmp_dir("cache-prune-test");
    let base = root.join("cache-base");
    let active_ws = root.join("active-ws");
    let live_ws = root.join("live-ws");
    let gone_ws = root.join("gone-ws");
    fs::create_dir_all(&base).unwrap();
    fs::create_dir_all(&active_ws).unwrap();
    fs::create_dir_all(&live_ws).unwrap();

    // Non-hash sibling dirs and markers must never be removed.
    let named_cgr1 = base.join("cgr1");
    let named_oss = base.join("oss");
    fs::create_dir_all(&named_cgr1).unwrap();
    fs::create_dir_all(&named_oss).unwrap();
    fs::write(base.join("CACHEDIR.TAG"), CACHEDIR_TAG_CONTENT).unwrap();

    // 1. Active workspace hash dir (must survive even if now_secs >> mtime).
    let active_hash = workspace_hash(&active_ws);
    let active_dir = base.join(&active_hash);
    fs::create_dir_all(&active_dir).unwrap();

    // 2. Live worktree hash dir (fresh: must survive when within TTL).
    let live_hash = workspace_hash(&live_ws);
    let live_dir = base.join(&live_hash);
    fs::create_dir_all(&live_dir).unwrap();
    fs::write(live_dir.join(WS_ROOT_FILE), live_ws.to_string_lossy().as_bytes()).unwrap();

    // 3. Deleted worktree hash dir (must be pruned immediately even when within TTL).
    let gone_hash = workspace_hash(&gone_ws);
    let gone_dir = base.join(&gone_hash);
    fs::create_dir_all(&gone_dir).unwrap();
    fs::write(gone_dir.join(WS_ROOT_FILE), gone_ws.to_string_lossy().as_bytes()).unwrap();

    // 4. Legacy hash dir without `.ws_root` (pruned once TTL elapses).
    let legacy_dir = base.join("0123456789abcdef");
    fs::create_dir_all(&legacy_dir).unwrap();
    fs::write(legacy_dir.join("analyze_ast_v1.json"), b"{}").unwrap();

    let now = path_mtime_secs(&active_dir).unwrap();
    // TTL disabled (0) must remove nothing.
    assert_eq!(prune_stale_cache_dirs_in_base(&base, &active_hash, now + 999_999, 0, 64), 0);
    assert!(gone_dir.is_dir());
    assert!(legacy_dir.is_dir());

    // Fresh sweep (within TTL): deletes only `gone_dir`, preserves live/legacy/active/named.
    let removed_fresh = prune_stale_cache_dirs_in_base(&base, &active_hash, now, 3600, 64);
    assert_eq!(removed_fresh, 1);
    assert!(!gone_dir.exists(), "deleted worktree cache must be pruned immediately");
    assert!(live_dir.is_dir(), "live worktree within TTL must stay");
    assert!(legacy_dir.is_dir(), "legacy dir within TTL must stay");
    assert!(active_dir.is_dir());
    assert!(named_cgr1.is_dir());
    assert!(named_oss.is_dir());

    // Expired sweep (now + 8 days > 7 day TTL): prunes `live_dir` and `legacy_dir`,
    // preserves `active_dir` and all non-hash dirs/files.
    let future = now + DEFAULT_CACHE_TTL_SECS + 60;
    let removed_capped = prune_stale_cache_dirs_in_base(&base, &active_hash, future, DEFAULT_CACHE_TTL_SECS, 1);
    assert_eq!(removed_capped, 1, "max_removals cap must bound work per sweep");
    let removed_rest = prune_stale_cache_dirs_in_base(&base, &active_hash, future, DEFAULT_CACHE_TTL_SECS, 64);
    assert_eq!(removed_rest, 1);
    assert!(!live_dir.exists());
    assert!(!legacy_dir.exists());
    assert!(active_dir.is_dir(), "active workspace cache must never be pruned");
    assert!(named_cgr1.is_dir(), "named cgr1 cache must never be pruned");
    assert!(named_oss.is_dir(), "named oss cache must never be pruned");
    assert!(base.join("CACHEDIR.TAG").is_file());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn workspace_state_save_is_atomic_and_leaves_no_tmp_files() {
    let ws = tmp_dir("atomic-save-test");
    fs::create_dir_all(&ws).unwrap();
    let state = WorkspaceState {
        root: ws.clone(),
        target_dir: ws.join("target"),
        crates: BTreeMap::new(),
        file_to_crate: BTreeMap::new(),
        fingerprints: BTreeMap::new(),
        stamps: BTreeMap::new(),
        build_inputs: crate::build_inputs::BuildInputSnapshot::default(),
        rustc_invocations: BTreeMap::new(),
    };
    state.save().unwrap();
    let dir = cache_dir(&ws);
    assert!(dir.join("state.json").is_file());
    assert!(!ws.join(".carnage").exists());
    let leftovers: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "leftover tmp files: {leftovers:?}");
    assert_eq!(WorkspaceState::load_cached(&ws).unwrap().root, ws);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn discover_tracks_non_rs_include_files_and_stamps() {
    let ws = tmp_dir("inc-track");
    write_pkg(&ws, "inc_track");
    fs::write(
        ws.join("src/lib.rs"),
        "#[cfg(test)]\nmod tests { include!(\"case.inc\"); }\n",
    )
    .unwrap();
    let inc_path = ws.join("src/case.inc");
    fs::write(&inc_path, "#[test]\nfn ok() { assert_eq!(1, 1); }\n").unwrap();

    let state = WorkspaceState::discover(&ws).unwrap();
    let canon_inc = fs::canonicalize(&inc_path).unwrap();
    assert_eq!(
        state.file_to_crate.get(&canon_inc).map(String::as_str),
        Some("inc_track")
    );
    assert!(state.stamps.contains_key(&canon_inc));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn discover_tracks_external_path_attr_shared_includes_and_dynamic_includes() {
    let ws = tmp_dir("extras-track");
    fs::create_dir_all(ws.join("fixtures")).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"a\", \"b\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    write_pkg(&ws.join("a"), "a");
    write_pkg(&ws.join("b"), "b");
    let ext_case = ws.join("fixtures/case.rs");
    fs::write(&ext_case, "#[test]\nfn ext_ok() { assert_eq!(1, 1); }\n").unwrap();
    let shared_inc = ws.join("fixtures/shared.inc");
    fs::write(&shared_inc, "#[test]\nfn shared_ok() { assert_eq!(2, 2); }\n").unwrap();

    fs::write(
        ws.join("a/src/lib.rs"),
        "#[cfg(test)]\n#[path = \"../../fixtures/case.rs\"]\nmod ext;\n#[cfg(test)]\nmod sh { include!(\"../../fixtures/shared.inc\"); }\n",
    )
    .unwrap();
    fs::write(
        ws.join("b/src/lib.rs"),
        "#[cfg(test)]\nmod sh { include!(\"../../fixtures/shared.inc\"); }\n#[cfg(test)]\nmod dyn_inc { include!(concat!(\"../../fixtures/\", \"shared.inc\")); }\n",
    )
    .unwrap();

    let state = WorkspaceState::discover(&ws).unwrap();
    let canon_ext = fs::canonicalize(&ext_case).unwrap();
    let canon_shared = fs::canonicalize(&shared_inc).unwrap();
    assert!(state.file_to_crate.contains_key(&canon_ext));
    assert!(state.stamps.contains_key(&canon_ext));

    let extras = state.collect_extras();
    assert_eq!(
        extras.file_to_crates.get(&canon_shared),
        Some(&BTreeSet::from(["a".to_string(), "b".to_string()])),
    );
    assert!(extras.path_attr_files.contains(&canon_ext));
    assert!(extras.dynamic_include_crates.contains("b"));
    assert!(!extras.dynamic_include_crates.contains("a"));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn two_explicit_test_targets_sharing_source_marks_crate_ambiguous() {
    let ws = tmp_dir("shared-test-target");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("tests")).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"shared_tests\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[[test]]\nname = \"alpha\"\npath = \"tests/shared.rs\"\n[[test]]\nname = \"beta\"\npath = \"tests/shared.rs\"\n",
    )
    .unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn f() -> u64 { 1 }\n").unwrap();
    let shared = ws.join("tests/shared.rs");
    fs::write(&shared, "#[test]\nfn works() { assert_eq!(shared_tests::f(), 1); }\n").unwrap();

    let state = WorkspaceState::discover(&ws).unwrap();
    let cinfo = &state.crates["shared_tests"];
    assert!(cinfo.has_ambiguous_integration_test_targets());
    assert_eq!(cinfo.integration_test_targets_for_file(&shared).len(), 2);
    assert!(cinfo.integration_test_target_and_prefix(&shared).is_none());
    assert!(
        state
            .collect_extras()
            .ambiguous_test_target_crates
            .contains("shared_tests")
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn expression_and_macro_arg_include_marks_crate_dynamic_include() {
    let ws = tmp_dir("expr-include");
    write_pkg(&ws.join("a"), "a");
    write_pkg(&ws.join("b"), "b");
    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"a\", \"b\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    fs::write(ws.join("a/src/n.inc"), "1u64\n").unwrap();
    fs::write(
        ws.join("a/src/lib.rs"),
        "#[test]\nfn check() { assert_eq!(include!(\"n.inc\"), 1); }\n",
    )
    .unwrap();
    fs::write(ws.join("b/src/v.inc"), "1u64\n").unwrap();
    fs::write(
        ws.join("b/src/lib.rs"),
        "pub fn val() -> u64 { include!(\"v.inc\") }\n",
    )
    .unwrap();

    let extras = WorkspaceState::discover(&ws).unwrap().collect_extras();
    assert!(extras.dynamic_include_crates.contains("a"));
    assert!(extras.dynamic_include_crates.contains("b"));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn inline_mod_with_external_path_dir_tracks_and_stamps_child_mod() {
    let ws = tmp_dir("path-dir-mod");
    write_pkg(&ws, "path_dir");
    fs::create_dir_all(ws.join("fixtures")).unwrap();
    fs::write(
        ws.join("src/lib.rs"),
        "#[cfg(test)]\n#[path = \"../fixtures\"]\nmod suite { mod case; }\n",
    )
    .unwrap();
    let child = ws.join("fixtures/case.rs");
    fs::write(&child, "#[test]\nfn child_case() { assert_eq!(1, 1); }\n").unwrap();

    let state = WorkspaceState::discover(&ws).unwrap();
    let canon_child = fs::canonicalize(&child).unwrap();
    assert!(state.file_to_crate.contains_key(&canon_child));
    assert!(state.stamps.contains_key(&canon_child));
    let extras = state.collect_extras();
    assert!(extras.path_attr_files.contains(&canon_child));
    assert!(!extras.unresolved_path_crates.contains("path_dir"));
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn toml_escaped_test_target_path_triggers_ambiguous_test_targets() {
    assert_eq!(
        parse_toml_string_value(r#""tests/\u0073hared.rs""#).as_deref(),
        Some("tests/shared.rs")
    );
    assert_eq!(
        parse_toml_string_value(r#"'tests/\u0073hared.rs'"#).as_deref(),
        Some(r"tests/\u0073hared.rs")
    );
    assert_eq!(
        parse_toml_string_value(r#""\U00000073\\\"\n\r\t\b\f""#).as_deref(),
        Some("s\\\"\n\r\t\u{0008}\u{000C}")
    );

    let ws = tmp_dir("toml-escape-test-target");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("tests")).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"esc_tests\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[[test]]\nname = \"alpha\"\npath = \"tests/shared.rs\"\n[[test]]\nname = \"beta\"\npath = \"tests/\\u0073hared.rs\"\n",
    )
    .unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn f() -> u64 { 1 }\n").unwrap();
    let shared = ws.join("tests/shared.rs");
    fs::write(&shared, "#[test]\nfn works() { assert_eq!(esc_tests::f(), 1); }\n").unwrap();

    let state = WorkspaceState::discover(&ws).unwrap();
    assert!(state.crates["esc_tests"].has_ambiguous_integration_test_targets());
    assert!(
        state
            .collect_extras()
            .ambiguous_test_target_crates
            .contains("esc_tests")
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn aliased_std_include_marks_crate_dynamic_include() {
    let ws = tmp_dir("aliased-include");
    write_pkg(&ws, "alias_inc");
    fs::write(ws.join("src/n.inc"), "pub fn hidden() -> u64 { 1 }\n").unwrap();
    fs::write(
        ws.join("src/lib.rs"),
        "use std::include as inc;\ninc!(\"n.inc\");\n",
    )
    .unwrap();
    assert!(
        WorkspaceState::discover(&ws)
            .unwrap()
            .collect_extras()
            .dynamic_include_crates
            .contains("alias_inc")
    );

    // Also catch block-scoped `use core::include as inc;` inside a function body.
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn f() -> u64 { { use core::include as inc; inc!(\"n.inc\") } }\n",
    )
    .unwrap();
    assert!(
        WorkspaceState::discover(&ws)
            .unwrap()
            .collect_extras()
            .dynamic_include_crates
            .contains("alias_inc")
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn cfg_attr_all_path_dir_tracks_child_mod_and_dynamic_fails_closed() {
    let ws = tmp_dir("cfg-attr-path");
    write_pkg(&ws, "cfg_path");
    fs::create_dir_all(ws.join("fixtures")).unwrap();
    let child = ws.join("fixtures/case.rs");
    fs::write(&child, "#[test]\nfn child_case() { assert_eq!(1, 1); }\n").unwrap();
    fs::write(
        ws.join("src/lib.rs"),
        "#[cfg_attr(all(), path = \"../fixtures\")]\nmod suite { mod case; }\n",
    )
    .unwrap();

    let state = WorkspaceState::discover(&ws).unwrap();
    let canon_child = fs::canonicalize(&child).unwrap();
    assert!(state.file_to_crate.contains_key(&canon_child));
    let extras = state.collect_extras();
    assert!(extras.path_attr_files.contains(&canon_child));
    assert!(!extras.unresolved_path_crates.contains("cfg_path"));

    // Dynamic path inside cfg_attr(all(), ...) must fail closed.
    fs::write(
        ws.join("src/lib.rs"),
        "#[cfg_attr(all(), path = concat!(\"../\", \"fixtures\"))]\nmod suite { mod case; }\n",
    )
    .unwrap();
    assert!(
        WorkspaceState::discover(&ws)
            .unwrap()
            .collect_extras()
            .unresolved_path_crates
            .contains("cfg_path")
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn parse_out_dir_include_suffix_requires_leading_separator_and_std_macros() {
    let valid: proc_macro2::TokenStream =
        "concat!(env!(\"OUT_DIR\"), \"/proto.rs\")".parse().unwrap();
    assert_eq!(
        parse_out_dir_include_suffix(valid).as_deref(),
        Some("proto.rs")
    );

    let std_path: proc_macro2::TokenStream =
        "std::concat!(core::env!(\"OUT_DIR\"), \"/gen/types.rs\")"
            .parse()
            .unwrap();
    assert_eq!(
        parse_out_dir_include_suffix(std_path).as_deref(),
        Some("gen/types.rs")
    );

    // Missing leading `/` targets `<OUT_DIR>proto.rs`, NOT `<OUT_DIR>/proto.rs` -> must reject.
    let missing_sep: proc_macro2::TokenStream =
        "concat!(env!(\"OUT_DIR\"), \"proto.rs\")".parse().unwrap();
    assert_eq!(parse_out_dir_include_suffix(missing_sep), None);

    // Custom/shadowed macro path -> must reject.
    let shadowed: proc_macro2::TokenStream =
        "my_mod::concat!(env!(\"OUT_DIR\"), \"/proto.rs\")"
            .parse()
            .unwrap();
    assert_eq!(parse_out_dir_include_suffix(shadowed), None);

    // Traversal -> must reject.
    let traversal: proc_macro2::TokenStream =
        "concat!(env!(\"OUT_DIR\"), \"/../secret.rs\")"
            .parse()
            .unwrap();
    assert_eq!(parse_out_dir_include_suffix(traversal), None);
}

#[test]
fn parse_build_script_rerun_entries_tracks_dirs_and_rejects_symlinks() {
    let ws = tmp_dir("rerun-dir-symlink");
    let spec_dir = ws.join("spec");
    fs::create_dir_all(spec_dir.join("sub")).unwrap();
    let p1 = spec_dir.join("a.proto");
    let p2 = spec_dir.join("sub/b.proto");
    fs::write(&p1, "a").unwrap();
    fs::write(&p2, "b").unwrap();

    let entries = parse_build_script_rerun_entries("cargo:rerun-if-changed=spec\n", &ws)
        .expect("directory rerun-if-changed should resolve recursively");
    assert_eq!(entries.files.len(), 2);
    assert_eq!(entries.dirs.len(), 2);
    // File-only helper remains strict on directories.
    assert!(parse_build_script_rerun_files("cargo:rerun-if-changed=spec\n", &ws).is_none());

    #[cfg(unix)]
    {
        let link = ws.join("link.proto");
        std::os::unix::fs::symlink(&p1, &link).unwrap();
        assert!(
            parse_build_script_rerun_entries("cargo:rerun-if-changed=link.proto\n", &ws).is_none(),
            "symlinked rerun-if-changed target must fail closed"
        );
    }

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn captured_rustc_disambiguates_same_named_bins_across_packages() {
    let mut env_a = BTreeMap::new();
    env_a.insert("CARGO_PKG_NAME".into(), "pkg-a".into());
    env_a.insert("CARGO_BIN_NAME".into(), "cli".into());

    let mut env_b = BTreeMap::new();
    env_b.insert("CARGO_PKG_NAME".into(), "pkg-b".into());
    env_b.insert("CARGO_BIN_NAME".into(), "cli".into());

    let mut rustc_invocations = BTreeMap::new();
    rustc_invocations.insert(
        "pkg-a__cli__bin".into(),
        CapturedRustc {
            rustc: "rustc".into(),
            args: vec![
                "--crate-name".into(),
                "cli".into(),
                "crates/a/src/main.rs".into(),
            ],
            env: env_a,
            cwd: PathBuf::from("/ws"),
        },
    );
    rustc_invocations.insert(
        "pkg-b__cli__bin".into(),
        CapturedRustc {
            rustc: "rustc".into(),
            args: vec![
                "--crate-name".into(),
                "cli".into(),
                "crates/b/src/main.rs".into(),
            ],
            env: env_b,
            cwd: PathBuf::from("/ws"),
        },
    );

    let a_all = find_all_captured_rustc_for_pkg(&rustc_invocations, "pkg-a", "cli");
    let b_all = find_all_captured_rustc_for_pkg(&rustc_invocations, "pkg-b", "cli");
    assert_eq!(a_all.len(), 1);
    assert_eq!(b_all.len(), 1);
    assert_eq!(a_all[0].args[2], "crates/a/src/main.rs");
    assert_eq!(b_all[0].args[2], "crates/b/src/main.rs");
    assert_eq!(
        find_captured_rustc_for_pkg(&rustc_invocations, "pkg-a", "cli")
            .unwrap()
            .args[2],
        "crates/a/src/main.rs"
    );
    assert_eq!(
        find_captured_rustc_for_pkg(&rustc_invocations, "pkg-b", "cli")
            .unwrap()
            .args[2],
        "crates/b/src/main.rs"
    );
}
