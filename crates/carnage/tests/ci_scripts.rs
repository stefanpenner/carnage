#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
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
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn run_classify(event: &str, base_sha: &str, repo: &Path) -> String {
    let script = repo_root().join(".github/scripts/classify-docs-only.sh");
    let out = Command::new(&script)
        .args([event, base_sha, repo.to_str().unwrap()])
        .env_remove("GITHUB_OUTPUT")
        .env_remove("GITHUB_STEP_SUMMARY")
        .output()
        .expect("run classify-docs-only.sh");
    assert!(
        out.status.success(),
        "classify-docs-only.sh failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn write_exec(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn classify_docs_only_script_handles_docs_code_non_pr_empty_and_missing_base() {
    let dir = std::env::temp_dir().join(format!("carnage_ci_classify_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("docs")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();

    git(&dir, &["init", "-q"]);
    fs::write(dir.join("README.md"), "v1\n").unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn a() {}\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "base"]);
    let base_sha = git(&dir, &["rev-parse", "HEAD"]);

    // 1. Empty diff fails closed.
    assert_eq!(run_classify("pull_request", &base_sha, &dir), "docs_only=false");

    // 2. Docs-only PR diff returns docs_only=true and writes GITHUB_OUTPUT + GITHUB_STEP_SUMMARY.
    fs::write(dir.join("README.md"), "v2\n").unwrap();
    fs::write(dir.join("docs/guide.md"), "hi\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "docs"]);
    assert_eq!(run_classify("pull_request", &base_sha, &dir), "docs_only=true");

    let gh_out = dir.join("gh_output.txt");
    let gh_sum = dir.join("gh_summary.md");
    let script = repo_root().join(".github/scripts/classify-docs-only.sh");
    let st = Command::new(&script)
        .args(["pull_request", &base_sha, dir.to_str().unwrap()])
        .env("GITHUB_OUTPUT", &gh_out)
        .env("GITHUB_STEP_SUMMARY", &gh_sum)
        .output()
        .expect("run classify with GITHUB_OUTPUT");
    assert!(st.status.success());
    assert_eq!(fs::read_to_string(&gh_out).unwrap().trim(), "docs_only=true");
    assert!(fs::read_to_string(&gh_sum).unwrap().contains("Docs-only diff"));

    // 3. Non-PR event always returns docs_only=false even on a docs-only diff.
    assert_eq!(run_classify("push", &base_sha, &dir), "docs_only=false");

    // 4. Unreachable base SHA fails closed (no remote origin to fetch).
    assert_eq!(
        run_classify("pull_request", "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef", &dir),
        "docs_only=false"
    );

    // 5. Markdown outside README.md and docs/ returns docs_only=false.
    fs::write(dir.join("src/notes.md"), "note\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "md-outside-docs"]);
    assert_eq!(run_classify("pull_request", &base_sha, &dir), "docs_only=false");

    // 6. Mixed docs + Rust code diff returns docs_only=false.
    fs::write(dir.join("src/lib.rs"), "pub fn a() { let _ = 1; }\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "code"]);
    assert_eq!(run_classify("pull_request", &base_sha, &dir), "docs_only=false");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn restore_and_save_seed_scripts_handle_missing_bin_multi_ws_and_summary() {
    let restore = repo_root().join(".github/scripts/restore-seed.sh");
    let save = repo_root().join(".github/scripts/save-seed.sh");
    let dir = std::env::temp_dir().join(format!("carnage_ci_seed_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Missing binary is a clean exit-0 no-op with informative message.
    let missing = dir.join("missing-carnage");
    let st = Command::new(&restore)
        .args(["debug", "."])
        .env("CARNAGE_CI_BIN", &missing)
        .env_remove("GITHUB_STEP_SUMMARY")
        .output()
        .expect("run restore-seed.sh with missing bin");
    assert!(st.status.success());
    assert!(String::from_utf8_lossy(&st.stdout).contains("no cached carnage binary"));

    // 2. Restore forwards `-w <ws1> -w <ws2> --profile <profile>` and writes step summary.
    let fake = dir.join("fake-carnage");
    write_exec(&fake, "#!/usr/bin/env bash\nprintf 'ARGS: %s\\n' \"$*\"\n");
    let summary = dir.join("summary.md");

    let out = Command::new(&restore)
        .args(["release", ".", "benchmarks/blood/1brc"])
        .env("CARNAGE_CI_BIN", &fake)
        .env("GITHUB_STEP_SUMMARY", &summary)
        .output()
        .expect("run restore-seed.sh with fake bin");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("::group::Restore Registry-Only CoW Seed (release)"));
    assert!(stdout.contains("ARGS: seed restore -w . -w benchmarks/blood/1brc --profile release"));
    assert!(stdout.contains("::endgroup::"));
    assert!(fs::read_to_string(&summary).unwrap().contains("Registry-Only CoW Seed (Restore)"));

    // 3. Save installs carnage into CARNAGE_CI_BIN and forwards `seed save`.
    let cached_bin = dir.join("ci-bin/carnage");
    let out = Command::new(&save)
        .args(["debug", fake.to_str().unwrap(), "."])
        .env("CARNAGE_CI_BIN", &cached_bin)
        .env("CARNAGE_SKIP_PRECHECK", "1")
        .env("GITHUB_STEP_SUMMARY", &summary)
        .output()
        .expect("run save-seed.sh with fake bin");
    assert!(out.status.success());
    assert!(cached_bin.is_file());
    let save_out = String::from_utf8_lossy(&out.stdout);
    assert!(save_out.contains("ARGS: seed save -w . --profile debug"));
    assert!(fs::read_to_string(&summary).unwrap().contains("Registry-Only CoW Seed (Saved)"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_script_emits_groups_summary_and_error_annotation_on_failure() {
    let verify = repo_root().join(".github/scripts/verify.sh");
    let dir = std::env::temp_dir().join(format!("carnage_ci_verify_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let ok_cargo = dir.join("fake-cargo-ok");
    let ok_carnage = dir.join("fake-carnage-ok");
    write_exec(&ok_cargo, "#!/usr/bin/env bash\necho \"cargo $*\"\n");
    write_exec(&ok_carnage, "#!/usr/bin/env bash\necho \"carnage $*\"\n");

    let summary_ok = dir.join("summary-ok.md");
    let out = Command::new(&verify)
        .env("CARNAGE_CARGO_BIN", &ok_cargo)
        .env("CARNAGE_VERIFY_BIN", &ok_carnage)
        .env("CARNAGE_SEED_CACHE_HIT", "true")
        .env("GITHUB_STEP_SUMMARY", &summary_ok)
        .output()
        .expect("run verify.sh success path");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("::group::Workspace tests"));
    assert!(stdout.contains("::group::Dogfood carnage ratchet"));
    assert!(stdout.contains("✓ All verification stages passed"));
    let sum = fs::read_to_string(&summary_ok).unwrap();
    assert!(sum.contains("| Workspace tests | Passed |"));
    assert!(sum.contains("| Dogfood carnage ratchet | Passed |"));

    // Empty CARNAGE_SEED_CACHE_HIT (actions/cache miss) MUST invoke save-seed.sh.
    let miss_bin = dir.join("ci-bin-miss/carnage");
    let out_miss = Command::new(&verify)
        .env("CARNAGE_CARGO_BIN", &ok_cargo)
        .env("CARNAGE_VERIFY_BIN", &ok_carnage)
        .env("CARNAGE_SEED_CACHE_HIT", "")
        .env("CARNAGE_CI_BIN", &miss_bin)
        .env("CARNAGE_SKIP_PRECHECK", "1")
        .env_remove("GITHUB_STEP_SUMMARY")
        .output()
        .expect("run verify.sh cache-miss path");
    assert!(out_miss.status.success());
    assert!(miss_bin.is_file(), "empty cache-hit must save cached carnage bin");
    assert!(
        String::from_utf8_lossy(&out_miss.stdout).contains("Save Registry-Only CoW Seed (debug)"),
        "empty cache-hit must invoke save-seed.sh"
    );

    // Failure path emits ::error and records Failed row in GITHUB_STEP_SUMMARY.
    let fail_cargo = dir.join("fake-cargo-fail");
    write_exec(
        &fail_cargo,
        "#!/usr/bin/env bash\nif [ \"$1\" = \"clippy\" ]; then exit 42; fi\n",
    );
    let summary_fail = dir.join("summary-fail.md");
    let out = Command::new(&verify)
        .env("CARNAGE_CARGO_BIN", &fail_cargo)
        .env("CARNAGE_VERIFY_BIN", &ok_carnage)
        .env("CARNAGE_SEED_CACHE_HIT", "true")
        .env("GITHUB_STEP_SUMMARY", &summary_fail)
        .output()
        .expect("run verify.sh failure path");
    assert_eq!(out.status.code(), Some(42));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("::error title=Clippy (-D warnings) failed::"));
    let sum_fail = fs::read_to_string(&summary_fail).unwrap();
    assert!(sum_fail.contains("| Clippy (-D warnings) | Failed (exit 42) |"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn setup_rust_env_uses_preinstalled_toolchain_and_emits_hash_and_lld_rustflags() {
    let script = repo_root().join(".github/scripts/setup-rust-env.sh");
    let dir = std::env::temp_dir().join(format!("carnage_ci_setup_rust_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let sysroot = dir.join("sysroot");
    let gcc_ld = sysroot.join("lib/rustlib/aarch64-unknown-linux-gnu/bin/gcc-ld");
    fs::create_dir_all(&gcc_ld).unwrap();
    write_exec(&gcc_ld.join("ld.lld"), "#!/usr/bin/env bash\nexit 0\n");

    let fake_rustc = dir.join("fake-rustc");
    write_exec(
        &fake_rustc,
        &format!(
            "#!/usr/bin/env bash\ncase \"$1\" in\n  --version) echo 'rustc 1.101.0 (abc 2026-12-22)' ;;\n  --print) echo '{}' ;;\n  -vV) printf 'rustc 1.101.0\\nhost: aarch64-unknown-linux-gnu\\n' ;;\nesac\n",
            sysroot.display()
        ),
    );
    let fake_cargo = dir.join("fake-cargo");
    write_exec(
        &fake_cargo,
        "#!/usr/bin/env bash\necho 'clippy 0.1.101'\n",
    );

    let lock_v1 = dir.join("Cargo.lock");
    fs::write(
        &lock_v1,
        "version = 4\n\n[[package]]\nname = \"carnage\"\nversion = \"0.2.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.219\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .unwrap();
    let lock_ws_bump = dir.join("Cargo.ws-bump.lock");
    fs::write(
        &lock_ws_bump,
        "version = 4\n\n[[package]]\nname = \"carnage\"\nversion = \"0.2.1\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.219\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .unwrap();
    let lock_dep_bump = dir.join("Cargo.dep-bump.lock");
    fs::write(
        &lock_dep_bump,
        "version = 4\n\n[[package]]\nname = \"carnage\"\nversion = \"0.2.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.220\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .unwrap();

    let run_setup = |lock: &Path, out_file: &Path, env_file: &Path| {
        let out = Command::new(&script)
            .args(["clippy", lock.to_str().unwrap()])
            .env("CARNAGE_RUSTC_BIN", &fake_rustc)
            .env("CARNAGE_CARGO_BIN", &fake_cargo)
            .env("CARNAGE_OS_OVERRIDE", "Linux")
            .env("PATH", "/usr/bin:/bin")
            .env("RUSTFLAGS", "-D warnings")
            .env("GITHUB_OUTPUT", out_file)
            .env("GITHUB_ENV", env_file)
            .output()
            .expect("run setup-rust-env.sh");
        assert!(
            out.status.success(),
            "setup-rust-env.sh failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    let gh_out = dir.join("gh_out.txt");
    let gh_env = dir.join("gh_env.txt");
    run_setup(&lock_v1, &gh_out, &gh_env);
    let out_txt = fs::read_to_string(&gh_out).unwrap();
    assert!(out_txt.contains("hash="));
    assert!(out_txt.contains("deps_hash="));
    let env_txt = fs::read_to_string(&gh_env).unwrap();
    assert!(env_txt.contains("RUSTFLAGS=-D warnings "));
    assert!(env_txt.contains("-fuse-ld=lld"));

    let gh_out_ws = dir.join("gh_out_ws.txt");
    let gh_out_dep = dir.join("gh_out_dep.txt");
    run_setup(&lock_ws_bump, &gh_out_ws, &dir.join("gh_env_ws.txt"));
    run_setup(&lock_dep_bump, &gh_out_dep, &dir.join("gh_env_dep.txt"));
    assert_eq!(
        fs::read_to_string(&gh_out).unwrap(),
        fs::read_to_string(&gh_out_ws).unwrap(),
        "workspace version bump must keep exact deps_hash"
    );
    assert_ne!(
        fs::read_to_string(&gh_out).unwrap(),
        fs::read_to_string(&gh_out_dep).unwrap(),
        "external dep bump must change deps_hash"
    );

    let _ = fs::remove_dir_all(&dir);
}
