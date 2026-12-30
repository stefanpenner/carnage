use super::*;
use std::time::{Duration, UNIX_EPOCH};

fn set_mtime_secs(path: &Path, secs: u64) {
    #[allow(clippy::disallowed_types)]
    let f = fs::OpenOptions::new().write(true).open(path).unwrap();
    let times = fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(secs));
    f.set_times(times).unwrap();
}

#[test]
fn parse_lock_allowlists_only_immutable_registry_and_git_crates() {
    let lock = r#"
version = 4

[[package]]
name = "my-app"
version = "0.1.0"
dependencies = ["serde", "local-dep", "dual-crate"]

[[package]]
name = "local-dep"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "git-dep"
version = "0.2.0"
source = "git+https://github.com/example/git-dep#deadbeef"

[[package]]
name = "dual-crate"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "dual-crate"
version = "0.2.0"
"#;
    let sets = parse_lock_packages(lock);
    assert!(sets.immutable.contains("serde"));
    assert!(sets.immutable.contains("git-dep"));
    assert!(!sets.immutable.contains("my-app"));
    assert!(!sets.immutable.contains("local-dep"));
    assert!(!sets.immutable.contains("dual-crate"));
    assert!(sets.mutable.contains("dual-crate"));
    assert!(sets.mutable.contains("my-app"));
    assert!(sets.mutable.contains("local-dep"));
}

#[test]
fn artifact_allowlist_matches_normalized_names_and_rejects_local() {
    let allow = normalized_allowlist(&LockPackageSets {
        immutable: BTreeSet::from([
            "proc-macro2".to_string(),
            "serde_json".to_string(),
            "libc".to_string(),
            "libbz2-rs-sys".to_string(),
            "Inflector".to_string(),
        ]),
        mutable: BTreeSet::new(),
    });
    assert!(artifact_matches_allowlist(
        "libproc_macro2-0123456789abcdef.rlib",
        &allow
    ));
    assert!(artifact_matches_allowlist(
        "proc-macro2-0123456789abcdef",
        &allow
    ));
    assert!(artifact_matches_allowlist(
        "libserde_json-abcdef0123456789.rmeta",
        &allow
    ));
    // Regression tests for crates whose own name starts with `lib` or uses mixed case:
    assert!(artifact_matches_allowlist("libc-0123456789abcdef", &allow));
    assert!(artifact_matches_allowlist(
        "liblibc-0123456789abcdef.rlib",
        &allow
    ));
    assert!(artifact_matches_allowlist(
        "libbz2-rs-sys-0123456789abcdef",
        &allow
    ));
    assert!(artifact_matches_allowlist(
        "liblibbz2_rs_sys-0123456789abcdef.rmeta",
        &allow
    ));
    assert!(artifact_matches_allowlist(
        "libinflector-0123456789abcdef.rlib",
        &allow
    ));
    assert!(artifact_matches_allowlist(
        "Inflector-0123456789abcdef",
        &allow
    ));
    assert!(!artifact_matches_allowlist(
        "libmy_app-0123456789abcdef.rlib",
        &allow
    ));
    assert!(!artifact_matches_allowlist("my-app", &allow));
}

#[test]
fn clone_tree_never_shares_inodes_and_isolates_mutations() {
    let base = env::temp_dir().join(format!("carnage_seed_iso_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let src = base.join("src");
    let dst = base.join("dst");
    fs::create_dir_all(src.join("debug/build/serde/abc")).unwrap();
    let src_file = src.join("debug/build/serde/abc/out.rlib");
    fs::write(&src_file, b"original-immutable-bytes").unwrap();
    set_mtime_secs(&src_file, 1_700_000_000);
    let expected_mtime = fs::metadata(&src_file).unwrap().modified().unwrap();

    let (method, files) = clone_tree(&src, &dst).unwrap();
    assert_eq!(files, 1);
    #[cfg(target_os = "macos")]
    assert_eq!(method, CloneMethod::ApfsClonefile);
    #[cfg(target_os = "linux")]
    assert!(matches!(
        method,
        CloneMethod::LinuxFiclone | CloneMethod::KernelCopy
    ));
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = method;

    let dst_file = dst.join("debug/build/serde/abc/out.rlib");
    assert_eq!(fs::read(&dst_file).unwrap(), b"original-immutable-bytes");
    assert_eq!(
        fs::metadata(&dst_file).unwrap().modified().unwrap(),
        expected_mtime,
        "clone_tree must preserve file mtime so Cargo fingerprints stay fresh"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_ne!(
            fs::metadata(&src_file).unwrap().ino(),
            fs::metadata(&dst_file).unwrap().ino(),
            "clone_tree must never create hardlinks"
        );
    }

    fs::write(&dst_file, b"mutated-worktree-bytes").unwrap();
    assert_eq!(fs::read(&src_file).unwrap(), b"original-immutable-bytes");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn sanitize_seed_strips_workspace_and_incremental_keeps_registry() {
    let base = env::temp_dir().join(format!("carnage_seed_san_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let t = base.join("target");
    fs::create_dir_all(t.join("debug/build/serde/0123456789abcdef")).unwrap();
    fs::create_dir_all(t.join("debug/build/my-app/fedcba9876543210")).unwrap();
    fs::create_dir_all(t.join("debug/incremental/my-app-123")).unwrap();
    fs::create_dir_all(t.join("tmp/ws-scratch")).unwrap();
    fs::write(t.join("tmp/ws-scratch/stale.txt"), b"stale").unwrap();
    fs::write(t.join("debug/build/serde/0123456789abcdef/lib.rlib"), b"ok").unwrap();
    fs::write(t.join("debug/build/my-app/fedcba9876543210/lib.rlib"), b"ws").unwrap();
    fs::write(t.join("debug/incremental/my-app-123/s.bin"), b"inc").unwrap();
    fs::write(t.join("debug/.cargo-lock"), b"").unwrap();
    fs::write(t.join("debug/my-app"), b"bin").unwrap();

    let pkgs = LockPackageSets {
        immutable: BTreeSet::from(["serde".to_string()]),
        mutable: BTreeSet::from(["my-app".to_string()]),
    };
    let (kept, stripped, _bytes, files) = sanitize_seed_dir(&t, "debug", &pkgs).unwrap();
    assert_eq!(kept, 1);
    assert_eq!(stripped, 1);
    assert_eq!(files, 1);
    assert!(t.join("debug/build/serde/0123456789abcdef/lib.rlib").exists());
    assert!(!t.join("debug/build/my-app").exists());
    assert!(!t.join("debug/incremental").exists());
    assert!(!t.join("debug/.cargo-lock").exists());
    assert!(!t.join("debug/my-app").exists());
    assert!(!t.join("tmp").exists());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn seed_nemesis_catches_older_broken_worktree_and_vendored_path_dep() {
    let base = env::temp_dir().join(format!("carnage_seed_nem_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let wt1 = base.join("wt1");
    let wt_bad_app = base.join("wt_bad_app");
    let wt_bad_vend = base.join("wt_bad_vend");

    for (wt, app_src, vend_src) in [
        (
            &wt1,
            "pub fn f() -> i32 { vend::v() + 1 }\n",
            "pub fn v() -> i32 { 41 }\n",
        ),
        (
            &wt_bad_app,
            "pub fn f() -> i32 { \"OLDER_BROKEN_APP\" }\n",
            "pub fn v() -> i32 { 41 }\n",
        ),
        (
            &wt_bad_vend,
            "pub fn f() -> i32 { vend::v() + 1 }\n",
            "pub fn v() -> i32 { \"OLDER_BROKEN_VEND\" }\n",
        ),
    ] {
        fs::create_dir_all(wt.join("src")).unwrap();
        fs::create_dir_all(wt.join("third_party/vend/src")).unwrap();
        fs::write(
            wt.join("Cargo.toml"),
            "[workspace]\nmembers = [\".\"]\nexclude = [\"third_party\"]\n\n\
             [package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nvend = { path = \"third_party/vend\" }\n",
        )
        .unwrap();
        fs::write(
            wt.join("third_party/vend/Cargo.toml"),
            "[package]\nname = \"vend\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(wt.join("src/lib.rs"), app_src).unwrap();
        fs::write(wt.join("third_party/vend/src/lib.rs"), vend_src).unwrap();
    }
    set_mtime_secs(&wt_bad_app.join("src/lib.rs"), 1_700_000_000);
    set_mtime_secs(&wt_bad_vend.join("third_party/vend/src/lib.rs"), 1_700_000_000);

    let st1 = Command::new("cargo")
        .args(["check", "--offline"])
        .current_dir(&wt1)
        .env("RUSTC_WRAPPER", "")
        .env("CARGO_BUILD_RUSTC_WRAPPER", "")
        .output()
        .unwrap();
    assert!(st1.status.success());

    let lock_str = fs::read_to_string(wt1.join("Cargo.lock")).unwrap();
    fs::write(wt_bad_app.join("Cargo.lock"), &lock_str).unwrap();
    fs::write(wt_bad_vend.join("Cargo.lock"), &lock_str).unwrap();
    let pkgs = parse_lock_packages(&lock_str);

    let seed_dir = base.join("seed");
    clone_tree(&wt1.join("target"), &seed_dir).unwrap();
    sanitize_seed_dir(&seed_dir, "debug", &pkgs).unwrap();

    for (label, wt) in [("older broken app", &wt_bad_app), ("older broken vend", &wt_bad_vend)] {
        clone_tree(&seed_dir, &wt.join("target")).unwrap();
        let st = Command::new("cargo")
            .args(["check", "--offline"])
            .current_dir(wt)
            .env("RUSTC_WRAPPER", "")
            .env("CARGO_BUILD_RUSTC_WRAPPER", "")
            .output()
            .unwrap();
        assert!(!st.status.success(), "SOUNDNESS FAILURE: {label} returned rc=0!");
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn auto_populate_skips_workspaces_below_immutable_crate_threshold() {
    let base = env::temp_dir().join(format!("carnage_seed_thresh_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("target/debug")).unwrap();
    fs::write(
        base.join("Cargo.toml"),
        "[package]\nname = \"tiny\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        base.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"tiny\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.219\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .unwrap();
    assert!(try_populate_seed_from_target(&base, &base.join("target"), "debug").is_none());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn normalized_allowlist_excludes_hyphen_underscore_mutable_collision() {
    let sets = LockPackageSets {
        immutable: BTreeSet::from(["foo-bar".to_string(), "serde".to_string()]),
        mutable: BTreeSet::from(["foo_bar".to_string()]),
    };
    let allow = normalized_allowlist(&sets);
    assert!(allow.contains("serde"));
    assert!(!allow.contains("foo_bar"));
}

#[test]
fn auto_populate_succeeds_at_15_immutable_crate_boundary() {
    let base = env::temp_dir().join(format!("carnage_seed_15_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("target/debug/deps")).unwrap();
    fs::write(
        base.join("target/debug/deps/libdep_0-0123456789abcdef.rlib"),
        b"ok",
    )
    .unwrap();
    fs::write(
        base.join("Cargo.toml"),
        "[package]\nname = \"app15\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let mut lock = format!(
        "version = 4\n\n[[package]]\nname = \"app15-{}\"\nversion = \"0.1.0\"\n",
        std::process::id()
    );
    for i in 0..MIN_AUTO_SEED_IMMUTABLE_CRATES {
        lock.push_str(&format!(
            "\n[[package]]\nname = \"dep-{i}\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        ));
    }
    fs::write(base.join("Cargo.lock"), &lock).unwrap();

    let report = try_populate_seed_from_target(&base, &base.join("target"), "debug")
        .expect("15 immutable crates must meet auto-populate threshold");
    assert!(report.ok);
    assert!(report.seed_dir.is_dir());
    let _ = fs::remove_dir_all(&report.seed_dir);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn save_and_restore_seed_roundtrip_preserves_other_profiles_and_strips_workspace() {
    let base = env::temp_dir().join(format!("carnage_seed_sr_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("target/debug/deps")).unwrap();
    fs::write(
        base.join("target/debug/deps/libserde-0123456789abcdef.rlib"),
        b"registry-dep",
    )
    .unwrap();
    fs::write(
        base.join("target/debug/deps/libapp_sr-fedcba9876543210.rlib"),
        b"workspace-crate",
    )
    .unwrap();
    fs::write(
        base.join("Cargo.toml"),
        "[package]\nname = \"app-sr\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let lock = format!(
        "version = 4\n\n[[package]]\nname = \"app-sr-{}\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.219\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        std::process::id()
    );
    fs::write(base.join("Cargo.lock"), &lock).unwrap();

    // 1. Restore before save is a clean miss (ok=true, seed_hit=false).
    let fresh_target = base.join("fresh-target");
    let miss = restore_seed(&base, Some(&fresh_target), "debug").unwrap();
    assert!(miss.ok);
    assert!(!miss.seed_hit);
    assert!(!fresh_target.exists());

    // 2. Save sanitizes target/debug into dep-seed/<key>/.
    let saved = save_seed(&base, None, "debug").unwrap();
    assert!(saved.ok);
    assert!(saved.seed_dir.is_dir());

    // 3. Restore into a target dir that already has another profile preserves that profile.
    fs::create_dir_all(fresh_target.join("release")).unwrap();
    fs::write(fresh_target.join("release/keep.txt"), b"keep-release").unwrap();
    let hit = restore_seed(&base, Some(&fresh_target), "debug").unwrap();
    assert!(hit.ok);
    assert!(hit.seed_hit);
    assert_eq!(
        fs::read(fresh_target.join("release/keep.txt")).unwrap(),
        b"keep-release"
    );
    assert!(
        fresh_target
            .join("debug/deps/libserde-0123456789abcdef.rlib")
            .exists()
    );
    assert!(
        !fresh_target
            .join("debug/deps/libapp_sr-fedcba9876543210.rlib")
            .exists()
    );

    let _ = fs::remove_dir_all(&saved.seed_dir);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn seed_key_ignores_workspace_version_bump_and_tracks_external_dep_bump() {
    let lock_v1 = r#"
version = 4

[[package]]
name = "carnage"
version = "0.2.0"

[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
    let lock_ws_bump = lock_v1.replace("0.2.0", "0.2.1");
    let lock_dep_bump = lock_v1.replace("1.0.219", "1.0.220");

    let k1 = compute_seed_key(lock_v1.as_bytes(), "rustc 1.101.0", "debug", "", "");
    let k_ws = compute_seed_key(lock_ws_bump.as_bytes(), "rustc 1.101.0", "debug", "", "");
    let k_dep = compute_seed_key(lock_dep_bump.as_bytes(), "rustc 1.101.0", "debug", "", "");

    assert_eq!(k1, k_ws, "workspace version bump must keep exact seed key");
    assert_ne!(k1, k_dep, "external crate bump must produce new seed key");
}

#[test]
fn env_key_ignores_added_or_renamed_workspace_members() {
    let base = env::temp_dir().join(format!("carnage_seed_env_ws_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let lock_one = r#"version = 4

[[package]]
name = "alpha"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
    let lock_two = format!(
        "{lock_one}\n[[package]]\nname = \"beta\"\nversion = \"0.1.0\"\n"
    );
    fs::write(base.join("Cargo.lock"), lock_one).unwrap();
    let (env_one, deps_one) = resolve_seed_keys_with_rustflags(&base, "debug", "");
    fs::write(base.join("Cargo.lock"), lock_two).unwrap();
    let (env_two, deps_two) = resolve_seed_keys_with_rustflags(&base, "debug", "");

    assert_eq!(env_one, env_two, "adding a workspace member must not change env_key");
    assert_eq!(deps_one, deps_two, "adding a workspace member must not change deps_hash");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn partial_seed_restore_reuses_same_repo_seed_resanitizes_and_prunes_stale_on_save() {
    let base = env::temp_dir().join(format!("carnage_seed_partial_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("target/debug/deps")).unwrap();
    fs::write(
        base.join("target/debug/deps/libserde-0123456789abcdef.rlib"),
        b"serde-ok",
    )
    .unwrap();
    fs::write(
        base.join("target/debug/deps/libold_dep-1111111122222222.rlib"),
        b"old-dep",
    )
    .unwrap();
    let app_name = format!("app-partial-{}", std::process::id());
    fs::write(
        base.join("Cargo.toml"),
        format!("[package]\nname = \"{app_name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
    )
    .unwrap();

    let lock_v1 = format!(
        "version = 4\n\n\
         [[package]]\nname = \"{app_name}\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"serde\"\nversion = \"1.0.219\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
         [[package]]\nname = \"old-dep\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
    );
    fs::write(base.join("Cargo.lock"), &lock_v1).unwrap();
    let saved_v1 = save_seed(&base, None, "debug").unwrap();
    assert!(saved_v1.seed_dir.is_dir());

    // Lockfile v2 drops `old-dep` and bumps `serde` version; partial restore must still hit
    // the v1 seed for the same repo, keep `serde`, and re-sanitize out dropped `old-dep`.
    let lock_v2 = format!(
        "version = 4\n\n\
         [[package]]\nname = \"{app_name}\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"serde\"\nversion = \"1.0.220\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
    );
    fs::write(base.join("Cargo.lock"), &lock_v2).unwrap();

    let fresh_target = base.join("fresh-target");
    let partial = restore_seed(&base, Some(&fresh_target), "debug").unwrap();
    assert!(partial.ok && partial.seed_hit, "expected partial seed hit");
    assert!(
        fresh_target
            .join("debug/deps/libserde-0123456789abcdef.rlib")
            .exists()
    );
    assert!(
        !fresh_target
            .join("debug/deps/libold_dep-1111111122222222.rlib")
            .exists(),
        "partial restore must re-sanitize dropped crates against current Cargo.lock"
    );

    // Saving v2 must prune the stale v1 seed for the same repo env_key.
    let saved_v2 = save_seed(&base, Some(&fresh_target), "debug").unwrap();
    assert_ne!(saved_v1.seed_key, saved_v2.seed_key);
    assert!(saved_v2.seed_dir.is_dir());
    assert!(
        !saved_v1.seed_dir.exists(),
        "saving v2 must prune stale v1 seed for the same repo env"
    );

    let _ = fs::remove_dir_all(&saved_v2.seed_dir);
    let _ = fs::remove_dir_all(&base);
}
