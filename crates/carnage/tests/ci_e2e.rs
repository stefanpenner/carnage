#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use carnage::ci::{
    CiOptions, CiScopeMode, build_ci_plan, classify_ci_diff, merge_rustflags, run_ci,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf()
}

fn carnage_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_carnage"))
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn commit_file(dir: &Path, rel: &str, body: &str, msg: &str) -> String {
    let path = dir.join(rel);
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, body).unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-q", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"])
}

fn make_workspace(tag: &str, other_enables_extra: bool) -> (PathBuf, String) {
    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
    let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("carnage_ci_e2e_{tag}_{}_{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    for d in ["docs", "crates/core/src", "crates/app/src", "crates/app/tests", "crates/other/src"] {
        fs::create_dir_all(dir.join(d)).unwrap();
    }

    fs::write(dir.join(".gitignore"), "/target\n").unwrap();
    fs::write(dir.join("README.md"), "# Demo\n").unwrap();
    fs::write(dir.join("docs/guide.md"), "Guide v1\n").unwrap();
    fs::write(dir.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/core\", \"crates/app\", \"crates/other\"]\nresolver = \"2\"\n").unwrap();

    fs::write(dir.join("crates/core/Cargo.toml"), "[package]\nname = \"core_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[features]\nextra = []\n").unwrap();
    fs::write(
        dir.join("crates/core/src/lib.rs"),
        "/// ```\n/// assert_eq!(core_demo::add(2, 3), 5);\n/// ```\npub fn add(a: i32, b: i32) -> i32 { a + b }\n\
         #[cfg(feature = \"extra\")]\npub fn extra_val() -> i32 { 42 }\n\
         #[cfg(test)]\nmod tests {\n    #[test]\n    fn adds() { assert_eq!(super::add(1, 2), 3); }\n}\n",
    ).unwrap();

    fs::write(dir.join("crates/app/Cargo.toml"), "[package]\nname = \"app_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_demo = { path = \"../core\" }\n").unwrap();
    fs::write(dir.join("crates/app/src/lib.rs"), "pub fn double_add(a: i32, b: i32) -> i32 { core_demo::add(a, b) * 2 }\n").unwrap();
    fs::write(dir.join("crates/app/tests/integration.rs"), "#[test]\nfn app_uses_core() { assert_eq!(app_demo::double_add(2, 3), 10); }\n").unwrap();

    let extra_dep = if other_enables_extra { "[dependencies]\ncore_demo = { path = \"../core\", features = [\"extra\"] }\n" } else { "" };
    fs::write(dir.join("crates/other/Cargo.toml"), format!("[package]\nname = \"other_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n{extra_dep}")).unwrap();
    fs::write(dir.join("crates/other/src/lib.rs"), "pub fn ping() -> &'static str { \"pong\" }\n#[cfg(test)]\nmod tests { #[test] fn pings() { assert_eq!(super::ping(), \"pong\"); } }\n").unwrap();

    let lock_out = Command::new("cargo")
        .arg("generate-lockfile")
        .current_dir(&dir)
        .env_remove("RUSTFLAGS")
        .output()
        .unwrap();
    assert!(
        lock_out.status.success(),
        "cargo generate-lockfile failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&lock_out.stdout),
        String::from_utf8_lossy(&lock_out.stderr),
    );
    git(&dir, &["init", "-q"]);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "base"]);
    let base = git(&dir, &["rev-parse", "HEAD"]);
    (dir, base)
}

#[test]
fn docs_only_pr_skips_unless_non_pr_dirty_missing_base_or_outside_docs() {
    let (dir, base) = make_workspace("docs_only", false);

    // Empty diff fails closed.
    assert!(matches!(classify_ci_diff(&dir, "pull_request", Some(&base), "HEAD", false), CiScopeMode::Full { .. }));

    // README.md + docs/guide.md -> DocsOnly.
    fs::write(dir.join("README.md"), "# Demo v2\n").unwrap();
    commit_file(&dir, "docs/guide.md", "Guide v2\n", "docs edit");
    assert!(matches!(classify_ci_diff(&dir, "pull_request", Some(&base), "HEAD", false), CiScopeMode::DocsOnly { ref files } if files.len() == 2));

    // Push, --full, missing base, unreachable base all stay Full.
    assert!(matches!(classify_ci_diff(&dir, "push", Some(&base), "HEAD", false), CiScopeMode::Full { .. }));
    assert!(matches!(classify_ci_diff(&dir, "pull_request", Some(&base), "HEAD", true), CiScopeMode::Full { .. }));
    assert!(matches!(classify_ci_diff(&dir, "pull_request", None, "HEAD", false), CiScopeMode::Full { .. }));
    assert!(matches!(classify_ci_diff(&dir, "pull_request", Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"), "HEAD", false), CiScopeMode::Full { .. }));

    // Dirty working tree fails closed.
    fs::write(dir.join("untracked.rs"), "fn oops() {}\n").unwrap();
    assert!(matches!(classify_ci_diff(&dir, "pull_request", Some(&base), "HEAD", false), CiScopeMode::Full { .. }));
    fs::remove_file(dir.join("untracked.rs")).unwrap();

    // Markdown outside README.md/docs/ is NOT docs-only.
    commit_file(&dir, "crates/other/NOTES.md", "notes\n", "crate md");
    assert!(matches!(classify_ci_diff(&dir, "pull_request", Some(&base), "HEAD", false), CiScopeMode::Full { .. }));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn doc_includes_nested_computed_deleted_and_non_doc_files_fail_closed() {
    let (dir, _) = make_workspace("doc_include", false);

    // 1. Direct #[doc = include_str!(...)] and include_str!(...) of docs/guide.md.
    let base = commit_file(
        &dir,
        "crates/other/src/lib.rs",
        "#![doc = include_str!(\"../../../README.md\")]\npub fn g() -> &'static str { include_str!(\"../../../docs/guide.md\") }\n",
        "add doc includes",
    );
    commit_file(&dir, "README.md", "# Broken\n", "edit included readme");
    assert!(matches!(classify_ci_diff(&dir, "pull_request", Some(&base), "HEAD", false), CiScopeMode::Full { ref reason } if reason.contains("include_str")));

    // 2. Deleting an included doc file fails closed (even across macOS /var -> /private/var symlink).
    git(&dir, &["reset", "--hard", &base]);
    fs::remove_file(dir.join("docs/guide.md")).unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-q", "-m", "delete included guide"]);
    assert!(matches!(classify_ci_diff(&dir, "pull_request", Some(&base), "HEAD", false), CiScopeMode::Full { ref reason } if reason.contains("include_str")));

    // 3. Nested assert_eq!(include_str!(...), ...) fails closed.
    git(&dir, &["reset", "--hard", &base]);
    let base_nested = commit_file(
        &dir,
        "crates/other/src/lib.rs",
        "#[test]\nfn t() { assert_eq!(include_str!(\"../../../README.md\"), \"x\"); }\n",
        "nested include_str",
    );
    commit_file(&dir, "README.md", "# Nested\n", "edit nested");
    assert!(matches!(classify_ci_diff(&dir, "pull_request", Some(&base_nested), "HEAD", false), CiScopeMode::Full { .. }));

    // 4. Computed concat!(env!("CARGO_MANIFEST_DIR"), ...) fails closed.
    git(&dir, &["reset", "--hard", &base]);
    let base_comp = commit_file(
        &dir,
        "crates/other/src/lib.rs",
        "#![doc = include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../README.md\"))]\n",
        "computed include_str",
    );
    commit_file(&dir, "README.md", "# Computed\n", "edit computed");
    assert!(matches!(classify_ci_diff(&dir, "pull_request", Some(&base_comp), "HEAD", false), CiScopeMode::Full { .. }));

    // 5. Runtime data under docs/ (docs/schema.json) is NOT docs-only.
    git(&dir, &["reset", "--hard", &base]);
    commit_file(&dir, "docs/schema.json", "{\"v\":1}\n", "schema");
    assert!(matches!(classify_ci_diff(&dir, "pull_request", Some(&base), "HEAD", false), CiScopeMode::Full { .. }));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scoped_crates_computes_rdeps_and_catches_rdep_and_doctest_only_failures() {
    let (dir, base) = make_workspace("scoped_rdeps", false);
    let opts = CiOptions {
        workspace_dir: dir.clone(),
        event: "pull_request".into(),
        base_sha: Some(base.clone()),
        skip_clippy: true,
        skip_ratchet: true,
        quiet: true,
        ..CiOptions::default()
    };

    // 1. Leaf crate edit -> only `other_demo` runs and passes.
    commit_file(&dir, "crates/other/src/lib.rs", "pub fn ping() -> &'static str { \"pong\" }\n#[cfg(test)]\nmod tests { #[test] fn pings() { assert_eq!(super::ping(), \"pong\"); } }\n// edit\n", "edit other");
    assert_eq!(
        classify_ci_diff(&dir, "pull_request", Some(&base), "HEAD", false),
        CiScopeMode::ScopedCrates {
            packages: vec!["other_demo".into()],
            skipped_packages: vec!["app_demo".into(), "core_demo".into()],
            changed_files: vec!["crates/other/src/lib.rs".into()],
        }
    );
    assert!(run_ci(&opts).unwrap().ok);

    // 2. Core edit breaking rdep integration test -> closure is [app_demo, core_demo] and fails.
    git(&dir, &["reset", "--hard", &base]);
    commit_file(&dir, "crates/core/src/lib.rs", "pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }\n", "break core");
    assert_eq!(
        classify_ci_diff(&dir, "pull_request", Some(&base), "HEAD", false),
        CiScopeMode::ScopedCrates {
            packages: vec!["app_demo".into(), "core_demo".into()],
            skipped_packages: vec!["other_demo".into()],
            changed_files: vec!["crates/core/src/lib.rs".into()],
        }
    );
    assert!(!run_ci(&opts).unwrap().ok);

    // 3. Dedicated doctest-ONLY failure (unit + integration tests pass, only doctest fails).
    git(&dir, &["reset", "--hard", &base]);
    commit_file(
        &dir,
        "crates/core/src/lib.rs",
        "/// ```\n/// assert_eq!(core_demo::add(2, 3), 999);\n/// ```\npub fn add(a: i32, b: i32) -> i32 { a + b }\n\
         #[cfg(test)]\nmod tests { #[test] fn adds() { assert_eq!(super::add(1, 2), 3); } }\n",
        "break doctest only",
    );
    assert!(!run_ci(&opts).unwrap().ok);

    // 4. Added file and Cargo.toml edits fail closed to Full.
    git(&dir, &["reset", "--hard", &base]);
    commit_file(&dir, "crates/other/src/new_mod.rs", "pub fn x() {}\n", "add file");
    assert!(matches!(classify_ci_diff(&dir, "pull_request", Some(&base), "HEAD", false), CiScopeMode::Full { ref reason } if reason.contains("addition/deletion")));

    git(&dir, &["reset", "--hard", &base]);
    commit_file(&dir, "crates/other/Cargo.toml", "[package]\nname = \"other_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n# comment\n", "manifest");
    assert!(matches!(classify_ci_diff(&dir, "pull_request", Some(&base), "HEAD", false), CiScopeMode::Full { ref reason } if reason.contains("non-Rust")));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn feature_unification_root_defaults_cross_crate_path_and_head_mismatch_fail_closed() {
    // 1. Skipped crate `other_demo` enables `core_demo/extra` while editing `app_demo`.
    let (dir_uni, base_uni) = make_workspace("feat_unify", true);
    commit_file(&dir_uni, "crates/app/src/lib.rs", "pub fn double_add(a: i32, b: i32) -> i32 { core_demo::add(a, b) * 2 }\n// edit\n", "edit app");
    assert!(matches!(classify_ci_diff(&dir_uni, "pull_request", Some(&base_uni), "HEAD", false), CiScopeMode::Full { ref reason } if reason.contains("feature unification")));
    let _ = fs::remove_dir_all(&dir_uni);

    // 2. Workspace root default features: `core_demo` enables `default = ["extra"]`, `app_demo` uses `default-features = false`.
    let (dir_def, _) = make_workspace("root_defaults", false);
    fs::write(dir_def.join("crates/core/Cargo.toml"), "[package]\nname = \"core_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[features]\ndefault = [\"extra\"]\nextra = []\n").unwrap();
    let base_def = commit_file(&dir_def, "crates/app/Cargo.toml", "[package]\nname = \"app_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_demo = { path = \"../core\", default-features = false }\n", "defaults");
    commit_file(&dir_def, "crates/app/src/lib.rs", "pub fn double_add(a: i32, b: i32) -> i32 { core_demo::add(a, b) * 2 }\n// edit\n", "edit app");
    assert!(matches!(classify_ci_diff(&dir_def, "pull_request", Some(&base_def), "HEAD", false), CiScopeMode::Full { ref reason } if reason.contains("feature unification")));
    let _ = fs::remove_dir_all(&dir_def);

    // 3. Cross-crate #[path = ...] and requested --head mismatch both fail closed.
    let (dir_path, _) = make_workspace("cross_path", false);
    let base_path = commit_file(&dir_path, "crates/other/src/lib.rs", "#[path = \"../../core/src/lib.rs\"]\nmod borrowed;\npub fn p() -> i32 { borrowed::add(1, 2) }\n", "add path");
    commit_file(&dir_path, "crates/core/src/lib.rs", "pub fn add(a: i32, b: i32) -> i32 { a + b }\n// edit\n", "edit core");
    assert!(matches!(classify_ci_diff(&dir_path, "pull_request", Some(&base_path), "HEAD", false), CiScopeMode::Full { ref reason } if reason.contains("#[path]")));

    let docs_sha = commit_file(&dir_path, "README.md", "# Docs\n", "docs");
    commit_file(&dir_path, "crates/other/src/lib.rs", "pub fn later() {}\n", "later code");
    assert!(matches!(classify_ci_diff(&dir_path, "pull_request", Some(&base_path), &docs_sha, false), CiScopeMode::Full { ref reason } if reason.contains("HEAD")));
    let _ = fs::remove_dir_all(&dir_path);
}

#[test]
fn cli_plan_restore_json_missing_lockfile_and_flag_merge() {
    assert_eq!(merge_rustflags(Some("--cfg testing"), Some("--cfg test"), ""), "--cfg testing --cfg test");
    assert_eq!(merge_rustflags(Some("-D warnings -C link-arg=-fuse-ld=lld"), Some("-D warnings"), "-C link-arg=-fuse-ld=lld"), "-D warnings -C link-arg=-fuse-ld=lld");

    let (dir, base) = make_workspace("cli_plan", false);
    commit_file(&dir, "README.md", "# Updated\n", "docs");

    let (gh_out, gh_sum) = (dir.join("gh_out.txt"), dir.join("gh_sum.md"));
    let out = Command::new(carnage_bin())
        .args(["ci", "plan", "-w", dir.to_str().unwrap(), "--event", "pull_request", "--base", &base])
        .env("GITHUB_OUTPUT", &gh_out)
        .env("GITHUB_STEP_SUMMARY", &gh_sum)
        .env_remove("GITHUB_ENV")
        .env_remove("CARNAGE_CI_FORCE_FULL")
        .env_remove("CARNAGE_CI_DOGFOOD_CHECK")
        .env_remove("CARNAGE_CI_RUSTFLAGS")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(fs::read_to_string(&gh_out).unwrap().contains("skip=true\n"));
    assert!(fs::read_to_string(&gh_sum).unwrap().contains("docs-only"));

    let plan = build_ci_plan(&CiOptions { workspace_dir: dir.clone(), event: "push".into(), base_sha: Some(base.clone()), ..CiOptions::default() }).unwrap();
    assert!(!plan.skip && plan.cache_key.starts_with(&plan.restore_key) && plan.env_key.len() == 16 && plan.deps_hash.len() == 16);
    assert!(plan.ws_cache_key.starts_with(&plan.ws_restore_key) && plan.ws_cache_key.len() > plan.ws_restore_key.len());

    let base_tree = String::from_utf8(
        Command::new("git")
            .args(["rev-parse", &format!("{base}^{{tree}}")])
            .current_dir(&dir)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let base_tree = base_tree.trim();
    let pr_plan = build_ci_plan(&CiOptions { workspace_dir: dir.clone(), event: "pull_request".into(), base_sha: Some(base.clone()), force_full: true, ..CiOptions::default() }).unwrap();
    assert!(pr_plan.ws_cache_key.ends_with(base_tree), "PR ws_cache_key must key on base tree_sha ({base_tree}): {}", pr_plan.ws_cache_key);

    // SSOT check: action.yml never duplicates Cargo.toml's package version and separates registry cache.
    let action_yml = fs::read_to_string(repo_root().join("action.yml")).unwrap();
    assert!(!action_yml.contains("--version "), "action.yml must read version from Cargo.toml SSOT instead of hardcoding --version");
    assert!(action_yml.contains("carnage-registry-v1-"), "action.yml must cache ~/.cargo/registry separately on deps_hash");

    // Pre-cache `carnage ci plan` on code diff emits CARGO_INCREMENTAL=0 on GitHub Actions
    // without calling full crates.io network metadata.
    let gh_env = dir.join("gh_env.txt");
    let code_out = Command::new(carnage_bin())
        .args(["ci", "plan", "-w", dir.to_str().unwrap(), "--event", "push"])
        .env("GITHUB_ACTIONS", "true")
        .env("GITHUB_ENV", &gh_env)
        .env_remove("GITHUB_OUTPUT")
        .env_remove("CARGO_INCREMENTAL")
        .env_remove("CARNAGE_CI_FORCE_FULL")
        .env_remove("CARNAGE_CI_RUSTFLAGS")
        .output()
        .unwrap();
    assert!(code_out.status.success(), "{}", String::from_utf8_lossy(&code_out.stderr));
    assert!(fs::read_to_string(&gh_env).unwrap().contains("CARGO_INCREMENTAL=0\n"));

    // Missing Cargo.lock returns clean JSON on stdout from `carnage ci run --json` (no log contamination).
    fs::remove_file(dir.join("Cargo.lock")).unwrap();
    let res = Command::new(carnage_bin())
        .args(["ci", "run", "-w", dir.to_str().unwrap(), "--skip-clippy", "--skip-ratchet", "--json"])
        .env_remove("CARNAGE_CI_DOGFOOD_CHECK")
        .env_remove("CARNAGE_CI_RUSTFLAGS")
        .env_remove("CARNAGE_CI_FORCE_FULL")
        .env_remove("GITHUB_EVENT_NAME")
        .output()
        .unwrap();
    assert!(res.status.success(), "{}", String::from_utf8_lossy(&res.stderr));
    let json: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
    assert_eq!(json["ok"], true);
    assert_eq!(json["plan"]["deps_hash"], "nolock");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bootstrap_script_verifies_sha256_tarball_and_cached_binary() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("carnage_boot_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let (server_dir, stage_dir, cache_dir) = (dir.join("release"), dir.join("stage"), dir.join("tool-cache"));
    fs::create_dir_all(&server_dir).unwrap();
    fs::create_dir_all(&stage_dir).unwrap();

    let uname = |flag| String::from_utf8_lossy(&Command::new("uname").arg(flag).output().unwrap().stdout).trim().to_string();
    let target = match (uname("-s").as_str(), uname("-m").as_str()) {
        ("Linux", "x86_64") => "x86_64-unknown-linux-gnu",
        ("Linux", "aarch64" | "arm64") => "aarch64-unknown-linux-gnu",
        ("Darwin", "arm64" | "aarch64") => "aarch64-apple-darwin",
        ("Darwin", "x86_64") => "x86_64-apple-darwin",
        other => panic!("unsupported {other:?}"),
    };

    let (version, asset) = ("v9.9.9-test", format!("carnage-v9.9.9-test-{target}.tar.gz"));
    let fake_bin = stage_dir.join("carnage");
    fs::write(&fake_bin, "#!/bin/sh\necho carnage-verified-ok\n").unwrap();
    fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let tar_path = server_dir.join(&asset);
    let tar_out = Command::new("tar")
        .args(["-czf", tar_path.to_str().unwrap(), "-C", stage_dir.to_str().unwrap(), "carnage"])
        .output()
        .unwrap();
    assert!(
        tar_out.status.success(),
        "tar failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&tar_out.stdout),
        String::from_utf8_lossy(&tar_out.stderr),
    );

    let sha_out = Command::new("sha256sum").arg(&tar_path).output().unwrap_or_else(|_| Command::new("shasum").args(["-a", "256"]).arg(&tar_path).output().unwrap());
    let good_sha = String::from_utf8_lossy(&sha_out.stdout).split_whitespace().next().unwrap().to_string();
    fs::write(server_dir.join("SHA256SUMS"), format!("{good_sha}  {asset}\n")).unwrap();

    let pinned_file = dir.join("release-checksums.txt");
    fs::write(&pinned_file, format!("{good_sha}  {asset}\n")).unwrap();

    let script = repo_root().join("scripts/bootstrap-carnage.sh");
    let base_url = format!("file://{}", server_dir.display());
    let run_boot = |cache: &Path, extra: &[&str]| {
        Command::new(&script)
            .args(["--version", version, "--base-url", &base_url, "--tool-cache", cache.to_str().unwrap()])
            .args(extra)
            .output()
            .unwrap()
    };

    // 1. Git-pinned fast path verifies locally without any remote SHA256SUMS file!
    fs::remove_file(server_dir.join("SHA256SUMS")).unwrap();
    let pinned_ok = run_boot(&cache_dir, &["--action-ref", version, "--checksums-file", pinned_file.to_str().unwrap()]);
    assert!(pinned_ok.status.success(), "{}", String::from_utf8_lossy(&pinned_ok.stderr));
    let installed = cache_dir.join("carnage").join(version).join(target).join("carnage");
    assert_eq!(String::from_utf8_lossy(&Command::new(&installed).output().unwrap().stdout).trim(), "carnage-verified-ok");

    // 2. Commit-SHA --action-ref falls back to baked --version and reuses verified cached binary.
    fs::remove_file(&tar_path).unwrap();
    assert!(run_boot(&cache_dir, &["--action-ref", "0123456789abcdef0123456789abcdef01234567", "--checksums-file", pinned_file.to_str().unwrap()]).status.success());

    // 3. Tampering with cached binary invalidates cache hit and fails closed.
    fs::write(&installed, "#!/bin/sh\necho PWNED\n").unwrap();
    assert!(!run_boot(&cache_dir, &["--checksums-file", pinned_file.to_str().unwrap()]).status.success());

    // 4. Tampered tarball fails before extraction, and missing pinned checksum fails closed.
    let cache_bad = dir.join("tool-cache-bad");
    fs::write(&tar_path, b"corrupted").unwrap();
    let bad_pinned = run_boot(&cache_bad, &["--checksums-file", pinned_file.to_str().unwrap()]);
    assert!(!bad_pinned.status.success() && String::from_utf8_lossy(&bad_pinned.stderr).contains("SHA-256 verification failed"));
    assert!(!cache_bad.join("carnage").join(version).join(target).join("carnage").exists());

    let missing_pin = run_boot(&cache_bad, &["--checksums-file", dir.join("nonexistent.txt").to_str().unwrap()]);
    assert!(!missing_pin.status.success());

    // 5. SSOT: omitting --version with a commit-SHA --action-ref resolves version from Cargo.toml.
    let ssot_ver = format!("v{}", env!("CARGO_PKG_VERSION"));
    let ssot_out = Command::new(&script)
        .args([
            "--action-ref",
            "0123456789abcdef0123456789abcdef01234567",
            "--checksums-file",
            pinned_file.to_str().unwrap(),
            "--tool-cache",
            cache_bad.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let ssot_err = String::from_utf8_lossy(&ssot_out.stderr);
    assert!(
        !ssot_out.status.success() && ssot_err.contains(&format!("carnage-{ssot_ver}-{target}.tar.gz")),
        "expected Cargo.toml SSOT version {ssot_ver} in error, got: {ssot_err}"
    );

    // 6. Verify scripts/release.sh has valid bash syntax and rejects unknown subcommands cleanly.
    let rel_script = repo_root().join("scripts/release.sh");
    assert!(Command::new("bash").args(["-n", rel_script.to_str().unwrap()]).status().unwrap().success());
    let bad_rel = Command::new(&rel_script).arg("unknown").current_dir(repo_root()).output().unwrap();
    assert_eq!(bad_rel.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}
