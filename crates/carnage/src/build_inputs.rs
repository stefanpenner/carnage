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

use crate::workspace::FileStamp;

/// Snapshot of non-source build inputs that affect `rustc` / Cargo outputs.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildInputSnapshot {
    /// Tracked config/manifest/toolchain/build-script paths and their stamps.
    /// `None` means the file did not exist when captured, so creating it later
    /// (`None -> Some`) triggers a fail-closed fallback.
    #[serde(default)]
    pub files: BTreeMap<PathBuf, Option<FileStamp>>,
    /// Sorted direct entries of auto-discovered Cargo target directories
    /// (`<manifest_dir>/tests` and `<manifest_dir>/src/bin`).
    #[serde(default)]
    pub target_dirs: BTreeMap<PathBuf, Vec<String>>,
    /// Sorted direct entries of directories watched via `cargo:rerun-if-changed=<dir>`
    /// (including their subdirectories) so file creation/deletion inside watched dirs fails closed.
    #[serde(default)]
    pub watched_dirs: BTreeMap<PathBuf, Vec<String>>,
    /// Exact values (or `None` if unset) of environment variables declared via
    /// `cargo:rerun-if-env-changed=<VAR>` in workspace build scripts.
    #[serde(default)]
    pub watched_env: BTreeMap<String, Option<String>>,
    /// Build-affecting environment variables observed at capture time.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

impl BuildInputSnapshot {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
            && self.target_dirs.is_empty()
            && self.watched_dirs.is_empty()
            && self.watched_env.is_empty()
            && self.env.is_empty()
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
pub fn is_build_env_key(key: &str) -> bool {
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

/// Compare a previously captured snapshot against the current snapshot.
/// Returns `Some(reason)` on the first detected drift so callers fail closed.
pub fn diff_build_inputs(
    prev: &BuildInputSnapshot,
    curr: &BuildInputSnapshot,
) -> Option<String> {
    if prev.is_empty() {
        return Some("cached state missing build-input snapshot".to_string());
    }

    if let Some(path) = first_map_diff(&prev.files, &curr.files) {
        return Some(format!("build input changed: {}", path.display()));
    }

    if let Some(dir) = first_map_diff(&prev.target_dirs, &curr.target_dirs) {
        return Some(format!("target directory entries changed: {}", dir.display()));
    }

    if let Some(dir) = first_map_diff(&prev.watched_dirs, &curr.watched_dirs) {
        return Some(format!("watched directory entries changed: {}", dir.display()));
    }

    if let Some(var) = first_map_diff(&prev.watched_env, &curr.watched_env) {
        return Some(format!("build-script environment variable changed: {var}"));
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
}
