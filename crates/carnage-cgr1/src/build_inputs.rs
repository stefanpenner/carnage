//! Pure sans-IO build-input snapshot and fail-closed diffing.
//!
//! Attribution: adapted from `t3dotgg/lust-lang` (§1.1 full build-input graph key,
//! <https://github.com/t3dotgg/lust-lang/blob/next/docs/ARCH.md>).
//! Warm checks and resident daemons must fail closed when manifests, lockfiles,
//! Cargo config chains, toolchain pins, build scripts, auto-discovered target
//! directories (`tests/`, `src/bin/`), or build-affecting environment variables
//! change—even when no previously tracked `.rs` file was modified.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use carnage_core::scope::FileStamp;

/// Snapshot of non-source build inputs that affect `rustc` / Cargo outputs.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildInputSnapshot {
    /// Tracked config/manifest/toolchain/build-script paths and their stamps.
    /// `None` means the file did not exist when captured, so creating it later
    /// (`None -> Some`) triggers a fail-closed fallback.
    #[serde(default)]
    pub files: BTreeMap<PathBuf, Option<FileStamp>>,
    /// Content hashes (BLAKE3) for dep-info tracked non-source/external files
    /// (`include_bytes!`, `include_str!`, `include!` outside `src/`, proc-macro tracked files).
    /// `None` means the file did not exist when captured.
    #[serde(default)]
    pub dep_file_hashes: BTreeMap<PathBuf, Option<[u8; 32]>>,
    /// Sorted direct entries of auto-discovered Cargo target directories
    /// (`<manifest_dir>/tests` and `<manifest_dir>/src/bin`).
    #[serde(default)]
    pub target_dirs: BTreeMap<PathBuf, Vec<String>>,
    /// Sorted direct entries of directories watched via `cargo:rerun-if-changed=<dir>`
    /// (including their subdirectories) so file creation/deletion inside watched dirs fails closed.
    #[serde(default)]
    pub watched_dirs: BTreeMap<PathBuf, Vec<String>>,
    /// Exact values (or `None` if unset) of environment variables declared via
    /// `cargo:rerun-if-env-changed=<VAR>` in workspace build scripts or `# env-dep:`
    /// directives in rustc `.d` dep-info files.
    #[serde(default)]
    pub watched_env: BTreeMap<String, Option<String>>,
    /// Build-affecting environment variables observed at capture time.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Fail-closed marker set when any captured workspace target's `.d` dep-info file
    /// was missing or unparseable during snapshot capture.
    #[serde(default)]
    pub dep_info_error: Option<String>,
}

impl BuildInputSnapshot {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
            && self.dep_file_hashes.is_empty()
            && self.target_dirs.is_empty()
            && self.watched_dirs.is_empty()
            && self.watched_env.is_empty()
            && self.env.is_empty()
            && self.dep_info_error.is_none()
    }
}

/// Parsed contents of a `rustc` `.d` (Makefile dep-info) file.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ParsedDepInfo {
    /// Deduplicated dependency file paths (raw, relative to `rustc`'s `cwd` or absolute).
    pub files: Vec<PathBuf>,
    /// Environment variable dependencies from `# env-dep:KEY=VAL` (`Some(val)`)
    /// and `# env-dep:KEY` (`None` when unset).
    pub env_deps: BTreeMap<String, Option<String>>,
}

/// Pure, sans-IO parser for `rustc` `.d` dep-info files.
/// Handles Makefile escaped spaces (`\ `), multi-line `\` continuations, phony targets,
/// `# env-dep:KEY=VAL` (including empty `Some("")`), and `# env-dep:KEY` (`None`).
/// Fails closed (`Err`) on empty or malformed input.
pub fn parse_dep_info(text: &str) -> Result<ParsedDepInfo, String> {
    let mut files = Vec::new();
    let mut seen_files = std::collections::BTreeSet::new();
    let mut env_deps = BTreeMap::new();
    let mut saw_rule = false;

    let mut logical = String::new();
    let mut in_continuation = false;

    let flush_rule = |rule: &str,
                      files: &mut Vec<PathBuf>,
                      seen_files: &mut std::collections::BTreeSet<PathBuf>,
                      saw_rule: &mut bool|
     -> Result<(), String> {
        let Some(colon_idx) = find_dep_info_colon(rule) else {
            return Err(format!("malformed dep-info line (missing ':'): {rule}"));
        };
        let target = rule[..colon_idx].trim();
        if target.is_empty() {
            return Err(format!("malformed dep-info line (empty target): {rule}"));
        }
        *saw_rule = true;
        let deps_part = &rule[colon_idx + 1..];
        for token in split_makefile_dep_tokens(deps_part)? {
            let path = PathBuf::from(token);
            if seen_files.insert(path.clone()) {
                files.push(path);
            }
        }
        Ok(())
    };

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if !in_continuation {
            if line.trim().is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("# env-dep:") {
                if let Some((key, val)) = rest.split_once('=') {
                    if key.is_empty() {
                        return Err("malformed env-dep directive: empty key".to_string());
                    }
                    env_deps.insert(key.to_string(), Some(val.to_string()));
                } else {
                    if rest.is_empty() {
                        return Err("malformed env-dep directive: empty key".to_string());
                    }
                    env_deps.insert(rest.to_string(), None);
                }
                continue;
            }
            if line.trim_start().starts_with('#') {
                continue;
            }
        }

        if has_unescaped_trailing_backslash(line) {
            logical.push_str(&line[..line.len() - 1]);
            logical.push(' ');
            in_continuation = true;
            continue;
        }

        if in_continuation {
            logical.push_str(line);
            in_continuation = false;
            flush_rule(&logical, &mut files, &mut seen_files, &mut saw_rule)?;
            logical.clear();
        } else {
            flush_rule(line, &mut files, &mut seen_files, &mut saw_rule)?;
        }
    }

    if in_continuation {
        return Err("unterminated line continuation in dep-info".to_string());
    }
    if !saw_rule {
        return Err("empty dep-info file (no rules)".to_string());
    }
    Ok(ParsedDepInfo { files, env_deps })
}

fn has_unescaped_trailing_backslash(line: &str) -> bool {
    let mut backslashes = 0usize;
    for b in line.bytes().rev() {
        if b == b'\\' {
            backslashes += 1;
        } else {
            break;
        }
    }
    backslashes % 2 == 1
}

/// Find the unescaped `:` separating a Makefile target from its prerequisites.
/// Skips drive-letter colons (e.g. `C:\foo`) by requiring `:` to be followed by
/// whitespace or end-of-line.
fn find_dep_info_colon(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b':' {
            let next = bytes.get(i + 1).copied();
            if next.is_none() || matches!(next, Some(b' ' | b'\t')) {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn split_makefile_dep_tokens(deps: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = deps.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            ' ' | '\t' => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            '\\' => match chars.next() {
                Some(' ') => cur.push(' '),
                Some('\\') => cur.push('\\'),
                Some('#') => cur.push('#'),
                Some(':') => cur.push(':'),
                Some(other) => {
                    cur.push('\\');
                    cur.push(other);
                }
                None => return Err("dangling trailing backslash in dep-info".to_string()),
            },
            '$' => {
                if chars.peek() == Some(&'$') {
                    chars.next();
                }
                cur.push('$');
            }
            other => cur.push(other),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

/// Pure, sans-IO derivation of the `.d` dep-info file path emitted by a captured `rustc`
/// invocation. Returns `None` if the invocation does not emit dep-info or lacks required flags.
pub fn dep_info_path_from_rustc_args(args: &[String], cwd: &Path) -> Option<PathBuf> {
    let mut emits_dep_info = false;
    let mut explicit_dep_info: Option<PathBuf> = None;
    let mut crate_name: Option<&str> = None;
    let mut out_dir: Option<&str> = None;
    let mut extra_filename: &str = "";

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(val) = a.strip_prefix("--emit=") {
            parse_emit_spec(val, &mut emits_dep_info, &mut explicit_dep_info);
        } else if a == "--emit"
            && let Some(val) = args.get(i + 1)
        {
            parse_emit_spec(val, &mut emits_dep_info, &mut explicit_dep_info);
            i += 1;
        } else if let Some(val) = a.strip_prefix("--crate-name=") {
            crate_name = Some(val);
        } else if a == "--crate-name"
            && let Some(val) = args.get(i + 1)
        {
            crate_name = Some(val.as_str());
            i += 1;
        } else if let Some(val) = a.strip_prefix("--out-dir=") {
            out_dir = Some(val);
        } else if a == "--out-dir"
            && let Some(val) = args.get(i + 1)
        {
            out_dir = Some(val.as_str());
            i += 1;
        } else if let Some(val) = a.strip_prefix("-Cextra-filename=") {
            extra_filename = val;
        } else if a == "-C"
            && let Some(val) = args.get(i + 1)
        {
            if let Some(ef) = val.strip_prefix("extra-filename=") {
                extra_filename = ef;
            }
            i += 1;
        }
        i += 1;
    }

    if let Some(p) = explicit_dep_info {
        return Some(if p.is_absolute() { p } else { cwd.join(p) });
    }
    if !emits_dep_info {
        return None;
    }
    let cname = crate_name?;
    let dir = Path::new(out_dir?);
    let resolved_dir = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        cwd.join(dir)
    };
    Some(resolved_dir.join(format!("{cname}{extra_filename}.d")))
}

fn parse_emit_spec(
    spec: &str,
    emits_dep_info: &mut bool,
    explicit_dep_info: &mut Option<PathBuf>,
) {
    for part in spec.split(',') {
        if part == "dep-info" {
            *emits_dep_info = true;
        } else if let Some(path) = part.strip_prefix("dep-info=")
            && !path.is_empty()
        {
            *emits_dep_info = true;
            *explicit_dep_info = Some(PathBuf::from(path));
        }
    }
}

/// Pure enumeration of all manifest, lockfile, Cargo config chain, toolchain
/// pin, and `build.rs` paths that govern a workspace's build.
pub fn tracked_file_paths(
    root: &Path,
    manifest_dirs: &[PathBuf],
    cargo_home: Option<&Path>,
) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    push_unique(&mut paths, root.join("Cargo.toml"));
    push_unique(&mut paths, root.join("Cargo.lock"));

    for ancestor in root.ancestors() {
        push_unique(&mut paths, ancestor.join(".cargo").join("config.toml"));
        push_unique(&mut paths, ancestor.join(".cargo").join("config"));
        push_unique(&mut paths, ancestor.join("rust-toolchain.toml"));
        push_unique(&mut paths, ancestor.join("rust-toolchain"));
    }

    if let Some(home) = cargo_home {
        push_unique(&mut paths, home.join("config.toml"));
        push_unique(&mut paths, home.join("config"));
    }

    for dir in manifest_dirs {
        push_unique(&mut paths, dir.join("Cargo.toml"));
        push_unique(&mut paths, dir.join("build.rs"));
    }

    paths
}

/// Pure enumeration of auto-discovered Cargo target directories (`tests/` and
/// `src/bin/`) where adding a new `.rs` file creates a target without editing
/// any existing tracked `.rs` file.
pub fn tracked_target_dirs(manifest_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for dir in manifest_dirs {
        push_unique(&mut dirs, dir.join("tests"));
        push_unique(&mut dirs, dir.join("src").join("bin"));
    }
    dirs
}

/// Returns `true` when an environment variable can change `rustc` flags,
/// target selection, toolchain, or dev-profile semantics.
pub(crate) fn is_build_env_key(key: &str) -> bool {
    matches!(
        key,
        "RUSTFLAGS"
            | "CARGO_ENCODED_RUSTFLAGS"
            | "RUSTC"
            | "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "RUSTUP_TOOLCHAIN"
            | "CARGO_BUILD_TARGET"
            | "CARGO_BUILD_RUSTFLAGS"
    ) || key.starts_with("CARGO_PROFILE_DEV_")
        || (key.starts_with("CARGO_TARGET_") && key.ends_with("_RUSTFLAGS"))
}

/// Filter an iterator of `(key, value)` environment pairs down to the sorted
/// build-affecting subset.
pub fn filter_build_env<I>(pairs: I) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut out = BTreeMap::new();
    for (k, v) in pairs {
        if is_build_env_key(&k) {
            out.insert(k, v);
        }
    }
    out
}

/// Result of reading and parsing a single `.d` dep-info file (or driver dep-info response)
/// emitted during a direct `rustc` or `carnage-driver` check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedDepInfo {
    pub cwd: PathBuf,
    pub parsed: Result<ParsedDepInfo, String>,
}

/// Compare a previously captured snapshot against the current snapshot.
/// Returns `Some(reason)` on the first detected drift so callers fail closed.
pub fn diff_build_inputs(
    prev: &BuildInputSnapshot,
    curr: &BuildInputSnapshot,
) -> Option<String> {
    if prev.is_empty() {
        return Some("cached state missing build-input snapshot".to_string());
    }

    if let Some(err) = &prev.dep_info_error {
        return Some(format!("dep-info unavailable (fail closed): {err}"));
    }

    if let Some(err) = &curr.dep_info_error {
        return Some(format!("dep-info unavailable (fail closed): {err}"));
    }

    if let Some(path) = first_map_diff(&prev.files, &curr.files) {
        return Some(format!("build input changed: {}", path.display()));
    }

    if let Some(path) = first_map_diff(&prev.dep_file_hashes, &curr.dep_file_hashes) {
        return Some(format!("dep-info file content changed: {}", path.display()));
    }

    if let Some(dir) = first_map_diff(&prev.target_dirs, &curr.target_dirs) {
        return Some(format!("target directory entries changed: {}", dir.display()));
    }

    if let Some(dir) = first_map_diff(&prev.watched_dirs, &curr.watched_dirs) {
        return Some(format!("watched directory entries changed: {}", dir.display()));
    }

    if let Some(var) = first_map_diff(&prev.watched_env, &curr.watched_env) {
        return Some(format!("watched environment variable changed: {var}"));
    }

    if let Some(var) = first_map_diff(&prev.env, &curr.env) {
        return Some(format!("build environment variable changed: {var}"));
    }

    None
}

fn push_unique(out: &mut Vec<PathBuf>, path: PathBuf) {
    if !out.contains(&path) {
        out.push(path);
    }
}

fn first_map_diff<'a, K: Ord, V: PartialEq>(
    prev: &'a BTreeMap<K, V>,
    curr: &'a BTreeMap<K, V>,
) -> Option<&'a K> {
    for (k, v) in prev {
        if curr.get(k) != Some(v) {
            return Some(k);
        }
    }
    curr.keys().find(|&k| !prev.contains_key(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(secs: u64, len: u64) -> FileStamp {
        FileStamp {
            mtime_secs: secs,
            mtime_nanos: 0,
            len,
        }
    }

    #[test]
    fn tracked_paths_include_manifests_configs_toolchain_and_build_rs() {
        let root = Path::new("/ws/app");
        let members = vec![PathBuf::from("/ws/app/crates/a")];
        let paths = tracked_file_paths(root, &members, Some(Path::new("/home/u/.cargo")));

        assert!(paths.contains(&PathBuf::from("/ws/app/Cargo.toml")));
        assert!(paths.contains(&PathBuf::from("/ws/app/Cargo.lock")));
        assert!(paths.contains(&PathBuf::from("/ws/app/.cargo/config.toml")));
        assert!(paths.contains(&PathBuf::from("/ws/.cargo/config.toml")));
        assert!(paths.contains(&PathBuf::from("/ws/app/rust-toolchain.toml")));
        assert!(paths.contains(&PathBuf::from("/home/u/.cargo/config.toml")));
        assert!(paths.contains(&PathBuf::from("/ws/app/crates/a/Cargo.toml")));
        assert!(paths.contains(&PathBuf::from("/ws/app/crates/a/build.rs")));
    }

    #[test]
    fn diff_detects_manifest_creation_edit_target_dir_and_env_changes() {
        let mut base = BuildInputSnapshot::default();
        base.files
            .insert(PathBuf::from("/ws/Cargo.toml"), Some(stamp(10, 100)));
        base.files
            .insert(PathBuf::from("/ws/.cargo/config.toml"), None);
        base.target_dirs
            .insert(PathBuf::from("/ws/tests"), vec!["a.rs".into()]);

        assert_eq!(diff_build_inputs(&base, &base), None);

        let mut edited = base.clone();
        edited
            .files
            .insert(PathBuf::from("/ws/Cargo.toml"), Some(stamp(11, 105)));
        let reason = diff_build_inputs(&base, &edited).expect("manifest edit must trigger");
        assert!(reason.contains("Cargo.toml"), "unexpected reason: {reason}");

        let mut created = base.clone();
        created
            .files
            .insert(PathBuf::from("/ws/.cargo/config.toml"), Some(stamp(12, 42)));
        let reason = diff_build_inputs(&base, &created).expect("config creation must trigger");
        assert!(reason.contains("config.toml"), "unexpected reason: {reason}");

        let mut new_test = base.clone();
        new_test
            .target_dirs
            .insert(PathBuf::from("/ws/tests"), vec!["a.rs".into(), "b.rs".into()]);
        let reason = diff_build_inputs(&base, &new_test).expect("new test file must trigger");
        assert!(reason.contains("tests"), "unexpected reason: {reason}");

        let mut new_env = base.clone();
        new_env
            .env
            .insert("RUSTFLAGS".into(), "-D warnings".into());
        let reason = diff_build_inputs(&base, &new_env).expect("RUSTFLAGS change must trigger");
        assert!(reason.contains("RUSTFLAGS"), "unexpected reason: {reason}");

        let mut base_wenv = base.clone();
        base_wenv.watched_env.insert("DEVELOPER_DIR".into(), None);
        assert_eq!(diff_build_inputs(&base_wenv, &base_wenv), None);
        let mut changed_wenv = base_wenv.clone();
        changed_wenv
            .watched_env
            .insert("DEVELOPER_DIR".into(), Some("/Xcode".into()));
        let reason = diff_build_inputs(&base_wenv, &changed_wenv)
            .expect("watched_env change must trigger");
        assert!(
            reason.contains("DEVELOPER_DIR"),
            "unexpected reason: {reason}"
        );
    }

    #[test]
    fn empty_prev_snapshot_fails_closed() {
        let prev = BuildInputSnapshot::default();
        let mut curr = BuildInputSnapshot::default();
        curr.files
            .insert(PathBuf::from("/ws/Cargo.toml"), Some(stamp(1, 10)));
        assert!(diff_build_inputs(&prev, &curr).is_some());
    }

    #[test]
    fn env_filter_keeps_only_build_affecting_keys() {
        let filtered = filter_build_env(vec![
            ("PATH".into(), "/usr/bin".into()),
            ("HOME".into(), "/Users/dev".into()),
            ("RUSTFLAGS".into(), "-C target-cpu=native".into()),
            ("CARGO_PROFILE_DEV_PANIC".into(), "abort".into()),
            (
                "CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS".into(),
                "-Clink-arg=-fuse-ld=lld".into(),
            ),
        ]);
        assert_eq!(filtered.len(), 3);
        assert!(filtered.contains_key("RUSTFLAGS"));
        assert!(filtered.contains_key("CARGO_PROFILE_DEV_PANIC"));
        assert!(filtered.contains_key("CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS"));
    }

    #[test]
    fn parse_dep_info_handles_escaped_spaces_multiline_and_env_deps() {
        let sample = "\
/tmp/out/probe_d-abc.d: src/lib.rs \\\n\
  src/../foo\\ bar.txt src/dollar$$.txt\n\
\n\
/tmp/out/libprobe_d-abc.rmeta: src/lib.rs src/../foo\\ bar.txt\n\
\n\
src/lib.rs:\n\
src/../foo\\ bar.txt:\n\
\n\
# env-dep:EMPTY_VAR=\n\
# env-dep:SET_VAR=abc=123\n\
# env-dep:SPACE_VAR=a b\n\
# env-dep:UNSET_VAR\n\
";
        let parsed = parse_dep_info(sample).expect("valid dep-info must parse");
        assert_eq!(
            parsed.files,
            vec![
                PathBuf::from("src/lib.rs"),
                PathBuf::from("src/../foo bar.txt"),
                PathBuf::from("src/dollar$.txt"),
            ]
        );
        assert_eq!(parsed.env_deps.get("EMPTY_VAR"), Some(&Some(String::new())));
        assert_eq!(
            parsed.env_deps.get("SET_VAR"),
            Some(&Some("abc=123".to_string()))
        );
        assert_eq!(
            parsed.env_deps.get("SPACE_VAR"),
            Some(&Some("a b".to_string()))
        );
        assert_eq!(parsed.env_deps.get("UNSET_VAR"), Some(&None));
    }

    #[test]
    fn parse_dep_info_handles_windows_drive_colon() {
        let sample = "C:\\ws\\out.d: C:\\ws\\src\\lib.rs C:\\ws\\my\\ data.bin\n";
        let parsed = parse_dep_info(sample).expect("windows paths must parse");
        assert_eq!(
            parsed.files,
            vec![
                PathBuf::from("C:\\ws\\src\\lib.rs"),
                PathBuf::from("C:\\ws\\my data.bin"),
            ]
        );
    }

    #[test]
    fn parse_dep_info_fails_closed_on_malformed_inputs() {
        assert!(parse_dep_info("").is_err(), "empty file must fail closed");
        assert!(
            parse_dep_info("# only comments\n").is_err(),
            "comments-only must fail closed"
        );
        assert!(
            parse_dep_info("missing_colon_line\n").is_err(),
            "missing colon must fail closed"
        );
        assert!(
            parse_dep_info(": src/lib.rs\n").is_err(),
            "empty target must fail closed"
        );
        assert!(
            parse_dep_info("out.d: src/lib.rs\n# env-dep:\n").is_err(),
            "empty env-dep key must fail closed"
        );
        assert!(
            parse_dep_info("out.d: src/lib.rs\n# env-dep:=val\n").is_err(),
            "empty env-dep key with '=' must fail closed"
        );
        assert!(
            parse_dep_info("out.d: src/lib.rs \\").is_err(),
            "unterminated continuation must fail closed"
        );
    }

    #[test]
    fn dep_info_path_derivation_handles_standard_and_explicit_emit() {
        let cwd = Path::new("/ws");
        let std_args: Vec<String> = [
            "--crate-name",
            "demo",
            "--emit=dep-info,metadata",
            "-C",
            "extra-filename=-a1b2c3",
            "--out-dir",
            "/cache/deps",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert_eq!(
            dep_info_path_from_rustc_args(&std_args, cwd),
            Some(PathBuf::from("/cache/deps/demo-a1b2c3.d"))
        );

        let explicit_args: Vec<String> = ["--emit=dep-info=out/custom.d,metadata"]
            .into_iter()
            .map(str::to_string)
            .collect();
        assert_eq!(
            dep_info_path_from_rustc_args(&explicit_args, cwd),
            Some(PathBuf::from("/ws/out/custom.d"))
        );

        let no_dep_args: Vec<String> = [
            "--crate-name",
            "demo",
            "--emit=metadata",
            "--out-dir",
            "/cache/deps",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert_eq!(dep_info_path_from_rustc_args(&no_dep_args, cwd), None);
    }

    #[test]
    fn diff_fails_closed_on_dep_info_error_and_same_stamp_content_hash_drift() {
        let mut base = BuildInputSnapshot::default();
        base.files
            .insert(PathBuf::from("/ws/data.bin"), Some(stamp(10, 2)));
        base.dep_file_hashes
            .insert(PathBuf::from("/ws/data.bin"), Some([1u8; 32]));
        assert_eq!(diff_build_inputs(&base, &base), None);

        // Same FileStamp (same mtime + same len), different BLAKE3 content hash -> MUST drift!
        let mut hash_drifted = base.clone();
        hash_drifted
            .dep_file_hashes
            .insert(PathBuf::from("/ws/data.bin"), Some([2u8; 32]));
        let reason = diff_build_inputs(&base, &hash_drifted)
            .expect("content hash change with identical stamp must trigger");
        assert!(reason.contains("data.bin"), "unexpected reason: {reason}");

        // dep_info_error set -> MUST fail closed even when prev == curr!
        let mut err_snap = base.clone();
        err_snap.dep_info_error = Some("missing .d".into());
        let reason = diff_build_inputs(&err_snap, &err_snap)
            .expect("dep_info_error must always fail closed");
        assert!(reason.contains("missing .d"), "unexpected reason: {reason}");
    }
}
