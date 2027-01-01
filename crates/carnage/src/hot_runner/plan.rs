use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{cargo_config_defines_rustflags, workspace_dev_codegen_is_non_llvm, workspace_dev_panic_is_abort};
use crate::workspace::WorkspaceState;

/// Non-LTO dev `RUSTFLAGS` for shadow hot-runner builds. Always uses LLVM (never
/// `rustc_codegen_cranelift`, which aborts on `std::panic::catch_unwind`):
/// - `-C embed-bitcode=no` skips LLVM bitcode serialization on dev `.rlib`s
/// - `--cap-lints=allow` lets generated trampolines compile under `#![forbid(unsafe_code)]`,
///   `[workspace.lints.*]`, and `RUSTFLAGS="-D warnings"` while preserving real compiler errors.
pub(super) fn hot_runner_rustflags() -> &'static str {
    "-C embed-bitcode=no --cap-lints=allow"
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ShadowRustflags {
    Rustflags(String),
    EncodedRustflags(String),
}

pub(super) fn flag_conflicts_with_shadow(flag: &str) -> bool {
    let f = flag.trim();
    let cg = f
        .strip_prefix("--codegen=")
        .or_else(|| f.strip_prefix("-C"))
        .unwrap_or(f);
    cg == "embed-bitcode=yes"
        || cg == "panic=abort"
        || cg == "lto"
        || cg.starts_with("lto=")
        || f.starts_with("codegen-backend=")
        || f.starts_with("-Zcodegen-backend=")
        || f.starts_with("codegen_backend=")
        || f.starts_with("-Zcodegen_backend=")
        || f == "--cap-lints"
        || f.starts_with("--cap-lints=")
}

pub(super) fn build_shadow_rustflags(
    existing_rustflags: Option<&str>,
    existing_encoded: Option<&str>,
) -> Result<ShadowRustflags, String> {
    let extra_parts: &[&str] = &["-C", "embed-bitcode=no", "--cap-lints=allow"];
    if let Some(enc) = existing_encoded
        && !enc.is_empty()
    {
        if enc.split('\x1f').any(flag_conflicts_with_shadow) {
            return Err(
                "CARGO_ENCODED_RUSTFLAGS conflicts with hot-runner shadow build flags".into(),
            );
        }
        let mut combined = enc.to_string();
        for part in extra_parts {
            combined.push('\x1f');
            combined.push_str(part);
        }
        return Ok(ShadowRustflags::EncodedRustflags(combined));
    }
    if let Some(rf) = existing_rustflags {
        let trimmed = rf.trim();
        if !trimmed.is_empty() {
            if trimmed.split_whitespace().any(flag_conflicts_with_shadow) {
                return Err("RUSTFLAGS conflicts with hot-runner shadow build flags".into());
            }
            return Ok(ShadowRustflags::Rustflags(format!(
                "{trimmed} {}",
                hot_runner_rustflags()
            )));
        }
    }
    Ok(ShadowRustflags::Rustflags(
        hot_runner_rustflags().to_string(),
    ))
}

pub(super) fn shadow_rustflags_to_encoded(
    flags: ShadowRustflags,
    target_libdir: &Path,
    extra_args: &[String],
) -> String {
    let rpath_arg = format!("-Wl,-rpath,{}", target_libdir.display());
    let mut parts: Vec<String> = match flags {
        ShadowRustflags::Rustflags(s) => s.split_whitespace().map(str::to_string).collect(),
        ShadowRustflags::EncodedRustflags(s) => s.split('\x1f').map(str::to_string).collect(),
    };
    parts.push("-C".into());
    parts.push("prefer-dynamic".into());
    parts.push("-C".into());
    parts.push(format!("link-arg={rpath_arg}"));
    parts.extend(extra_args.iter().cloned());
    parts.join("\x1f")
}

pub(super) fn find_cargo_config_rustflags(workspace_root: &Path) -> Option<PathBuf> {
    let start = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    for dir in start.ancestors() {
        for rel in [".cargo/config.toml", ".cargo/config"] {
            let candidate = dir.join(rel);
            if let Ok(contents) = fs::read_to_string(&candidate)
                && cargo_config_defines_rustflags(&contents)
            {
                return Some(candidate);
            }
        }
    }
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")));
    if let Some(ch) = cargo_home {
        for rel in ["config.toml", "config"] {
            let candidate = ch.join(rel);
            if let Ok(contents) = fs::read_to_string(&candidate)
                && cargo_config_defines_rustflags(&contents)
            {
                return Some(candidate);
            }
        }
    }
    None
}

pub(super) fn ensure_no_cargo_config_rustflags(workspace_root: &Path) -> Result<(), String> {
    if let Some(cfg_path) = find_cargo_config_rustflags(workspace_root) {
        return Err(format!(
            "cargo config rustflags in {} disable hot-runner shadow builds; falling back to cargo test",
            cfg_path.display()
        ));
    }
    if std::env::vars_os().any(|(k, v)| {
        !v.is_empty()
            && k.to_str().is_some_and(|s| {
                s == "CARGO_BUILD_RUSTFLAGS"
                    || (s.starts_with("CARGO_TARGET_") && s.ends_with("_RUSTFLAGS"))
            })
    }) {
        return Err(
            "CARGO_*_RUSTFLAGS env overrides disable hot-runner shadow builds; falling back to cargo test"
                .into(),
        );
    }
    Ok(())
}

/// Immutable workspace toolchain resolved once in `state.root` so `rustc_target_libdir`,
/// shadow `cargo build`, and direct `rustc` patches can never disagree on compiler or `libstd`.
#[derive(Debug, Clone)]
pub(super) struct ResolvedToolchain {
    pub(super) cargo: PathBuf,
    pub(super) rustc: PathBuf,
    #[allow(dead_code)]
    pub(super) sysroot: PathBuf,
    pub(super) target_libdir: PathBuf,
    #[allow(dead_code)]
    pub(super) rustc_vv: String,
    pub(super) identity: [u8; 32],
    pub(super) rustup_toolchain: Option<String>,
}

impl ResolvedToolchain {
    pub(super) fn resolve(workspace_root: &Path) -> Result<Self, String> {
        let mut rustup_toolchain = std::env::var("RUSTUP_TOOLCHAIN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let rustup_rustc = Command::new("rustup")
            .args(["which", "rustc"])
            .current_dir(workspace_root)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
            .filter(|p| p.is_file());

        let rustup_cargo = Command::new("rustup")
            .args(["which", "cargo"])
            .current_dir(workspace_root)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
            .filter(|p| p.is_file());

        if rustup_toolchain.is_none() && rustup_rustc.is_some() {
            rustup_toolchain = Command::new("rustup")
                .args(["show", "active-toolchain"])
                .current_dir(workspace_root)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .split_whitespace()
                        .next()
                        .map(str::to_string)
                })
                .filter(|s| !s.is_empty());
        }

        let explicit_rustc = std::env::var_os("RUSTC")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let rustc = rustup_rustc
            .or(explicit_rustc)
            .unwrap_or_else(|| PathBuf::from("rustc"));
        let cargo = rustup_cargo.unwrap_or_else(|| PathBuf::from("cargo"));

        let mut vv_cmd = Command::new(&rustc);
        vv_cmd.arg("-vV").current_dir(workspace_root);
        if let Some(tc) = &rustup_toolchain {
            vv_cmd.env("RUSTUP_TOOLCHAIN", tc);
        }
        let vv_out = vv_cmd
            .output()
            .map_err(|e| format!("probe {} -vV: {e}", rustc.display()))?;
        if !vv_out.status.success() {
            return Err(format!(
                "rustc -vV failed for {}: {}",
                rustc.display(),
                String::from_utf8_lossy(&vv_out.stderr).trim()
            ));
        }
        let rustc_vv = String::from_utf8_lossy(&vv_out.stdout).into_owned();

        let mut sys_cmd = Command::new(&rustc);
        sys_cmd
            .args(["--print", "sysroot"])
            .current_dir(workspace_root);
        if let Some(tc) = &rustup_toolchain {
            sys_cmd.env("RUSTUP_TOOLCHAIN", tc);
        }
        let sys_out = sys_cmd
            .output()
            .map_err(|e| format!("probe {} --print sysroot: {e}", rustc.display()))?;
        if !sys_out.status.success() {
            return Err(format!(
                "rustc --print sysroot failed for {}",
                rustc.display()
            ));
        }
        let sysroot = PathBuf::from(String::from_utf8_lossy(&sys_out.stdout).trim());

        let mut lib_cmd = Command::new(&rustc);
        lib_cmd
            .args(["--print", "target-libdir"])
            .current_dir(workspace_root);
        if let Some(tc) = &rustup_toolchain {
            lib_cmd.env("RUSTUP_TOOLCHAIN", tc);
        }
        let lib_out = lib_cmd
            .output()
            .map_err(|e| format!("probe {} --print target-libdir: {e}", rustc.display()))?;
        if !lib_out.status.success() {
            return Err(format!(
                "rustc --print target-libdir failed for {}",
                rustc.display()
            ));
        }
        let target_libdir = PathBuf::from(String::from_utf8_lossy(&lib_out.stdout).trim());
        if !target_libdir.is_dir() {
            return Err(format!(
                "missing rustc target-libdir {}; failing closed to cargo test",
                target_libdir.display()
            ));
        }
        let ext = if cfg!(target_os = "macos") {
            "dylib"
        } else {
            "so"
        };
        let has_shared_std = fs::read_dir(&target_libdir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                name.starts_with("libstd-") && name.ends_with(&format!(".{ext}"))
            });
        if !has_shared_std {
            return Err(format!(
                "cannot locate shared dynamic libstd in {}; failing closed to cargo test",
                target_libdir.display()
            ));
        }

        let mut hasher = blake3::Hasher::new();
        hasher.update(rustc.to_string_lossy().as_bytes());
        hasher.update(b"\0");
        hasher.update(rustc_vv.as_bytes());
        hasher.update(b"\0");
        hasher.update(target_libdir.to_string_lossy().as_bytes());
        let identity = *hasher.finalize().as_bytes();

        Ok(Self {
            cargo,
            rustc,
            sysroot,
            target_libdir,
            rustc_vv,
            identity,
            rustup_toolchain,
        })
    }
}

pub(super) const SHADOW_GENERATED_DIR: &str = ".carnage-generated";

/// Single owner for shadow workspace toolchain, mirrored layout, flags, build key, and Cargo
/// command construction.
#[derive(Debug, Clone)]
pub(super) struct ShadowPlan {
    pub(super) workspace_root: PathBuf,
    pub(super) canon_workspace_root: PathBuf,
    #[allow(dead_code)]
    pub(super) shadow_root: PathBuf,
    pub(super) shadow_ws_root: PathBuf,
    pub(super) shadow_target: PathBuf,
    pub(super) toolchain: ResolvedToolchain,
    pub(super) encoded_rustflags: String,
    pub(super) build_key: String,
    pub(super) capture_dir: PathBuf,
    pub(super) patch_inc_dir: PathBuf,
}

impl ShadowPlan {
    pub(super) fn resolve(state: &WorkspaceState, shadow_root: PathBuf) -> Result<Self, String> {
        ensure_no_cargo_config_rustflags(&state.root)?;
        if workspace_dev_panic_is_abort(&state.root) {
            return Err(
                "workspace uses panic = \"abort\" in dev/test profile; HotRunner fails closed to cargo test"
                    .into(),
            );
        }
        if workspace_dev_codegen_is_non_llvm(&state.root) {
            return Err(
                "workspace sets non-LLVM codegen-backend in dev/test profile; HotRunner fails closed to cargo test"
                    .into(),
            );
        }
        let toolchain = ResolvedToolchain::resolve(&state.root)?;
        let shadow_ws_root = shadow_root.join("ws");
        let canon_workspace_root =
            fs::canonicalize(&state.root).unwrap_or_else(|_| state.root.clone());
        let remap_args = shadow_remap_args(&state.root, &canon_workspace_root, &shadow_ws_root);
        let existing_rf = std::env::var("RUSTFLAGS").ok();
        let existing_enc = std::env::var("CARGO_ENCODED_RUSTFLAGS").ok();
        let base_flags = build_shadow_rustflags(existing_rf.as_deref(), existing_enc.as_deref())?;
        let encoded_rustflags =
            shadow_rustflags_to_encoded(base_flags, &toolchain.target_libdir, &remap_args);

        let mut hasher = blake3::Hasher::new();
        hasher.update(&toolchain.identity);
        hasher.update(b"\0");
        hasher.update(encoded_rustflags.as_bytes());
        hasher.update(b"\0");
        hasher.update(shadow_ws_root.to_string_lossy().as_bytes());
        let build_key = hasher.finalize().to_hex()[..16].to_string();

        let shadow_target = shadow_root.join("target");
        let capture_dir = shadow_root.join(format!("captures_{build_key}"));
        let patch_inc_dir = shadow_target.join(format!("patch_inc_{build_key}"));
        Ok(Self {
            workspace_root: state.root.clone(),
            canon_workspace_root,
            shadow_root,
            shadow_ws_root,
            shadow_target,
            toolchain,
            encoded_rustflags,
            build_key,
            capture_dir,
            patch_inc_dir,
        })
    }

    /// Map a real crate `manifest_dir` to its workspace-relative directory inside `shadow_ws_root`.
    /// Root packages map to `""`, in-tree members map to their original relative path (e.g. `crates/a`),
    /// and out-of-tree members map to `.carnage-generated/ext/<crate_name>`.
    pub(super) fn crate_rel_dir(&self, manifest_dir: &Path, crate_name: &str) -> PathBuf {
        let canon_manifest =
            fs::canonicalize(manifest_dir).unwrap_or_else(|_| manifest_dir.to_path_buf());
        if let Ok(rel) = canon_manifest
            .strip_prefix(&self.canon_workspace_root)
            .or_else(|_| manifest_dir.strip_prefix(&self.workspace_root))
        {
            rel.to_path_buf()
        } else {
            PathBuf::from(SHADOW_GENERATED_DIR)
                .join("ext")
                .join(crate_name)
        }
    }

    pub(super) fn crate_shadow_dir(&self, manifest_dir: &Path, crate_name: &str) -> PathBuf {
        let rel = self.crate_rel_dir(manifest_dir, crate_name);
        if rel.as_os_str().is_empty() {
            self.shadow_ws_root.clone()
        } else {
            self.shadow_ws_root.join(rel)
        }
    }

    /// Path from `.carnage-generated/<harness_or_patch>/` to a crate at `rel`.
    pub(super) fn path_from_generated_crate(rel: &Path) -> String {
        if rel.as_os_str().is_empty() {
            "../..".to_string()
        } else {
            format!("../../{}", rel.to_string_lossy().replace('\\', "/"))
        }
    }

    pub(super) fn sync_target_stamp(&self) {
        let stamp_path = self.shadow_target.join(".carnage-build-key");
        let matches = fs::read_to_string(&stamp_path)
            .ok()
            .is_some_and(|s| s.trim() == self.build_key);
        if !matches && self.shadow_target.exists() {
            let _ = fs::remove_dir_all(&self.shadow_target);
            let _ = fs::remove_dir_all(&self.capture_dir);
        }
    }

    pub(super) fn write_target_stamp(&self) {
        let _ = fs::create_dir_all(&self.shadow_target);
        let _ = fs::write(self.shadow_target.join(".carnage-build-key"), &self.build_key);
    }

    pub(super) fn seed_env(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        env.insert(
            "RUSTC".to_string(),
            self.toolchain.rustc.to_string_lossy().into_owned(),
        );
        env.insert(
            "CARGO_ENCODED_RUSTFLAGS".to_string(),
            self.encoded_rustflags.clone(),
        );
        if let Some(tc) = &self.toolchain.rustup_toolchain {
            env.insert("RUSTUP_TOOLCHAIN".to_string(), tc.clone());
        }
        env
    }

    pub(super) fn cargo_build_cmd(
        &self,
        pkg: &str,
        extra_args: &[&str],
        capture_dir: Option<&Path>,
        wrapper_exe: Option<&Path>,
    ) -> Command {
        let mut cmd = Command::new(&self.toolchain.cargo);
        cmd.current_dir(&self.workspace_root)
            .arg("build")
            .arg("--manifest-path")
            .arg(self.shadow_ws_root.join("Cargo.toml"))
            .args(["-p", pkg])
            .args(extra_args);
        for flag in crate::check::cargo_lock_offline_flags(&self.workspace_root) {
            if flag != "--locked" {
                cmd.arg(flag);
            }
        }
        // On macOS, default CC to /usr/bin/clang when unset so non-Apple cc wrappers (e.g. zig cc)
        // do not inject `___ubsan_handle_add_overflow` into C deps during cdylib linking.
        if cfg!(target_os = "macos")
            && std::env::var_os("CC").is_none()
            && Path::new("/usr/bin/clang").exists()
        {
            cmd.env("CC", "/usr/bin/clang");
        }
        crate::check::apply_cached_macos_sdkroot(&mut cmd);
        cmd.env("RUSTC", &self.toolchain.rustc)
            .env("CARGO_TARGET_DIR", &self.shadow_target)
            .env("CARGO_ENCODED_RUSTFLAGS", &self.encoded_rustflags)
            .env("RUSTC_WRAPPER", "")
            .env("CARGO_BUILD_RUSTC_WRAPPER", "")
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_PROFILE_DEV_LTO")
            .env_remove("CARGO_PROFILE_DEV_CODEGEN_BACKEND")
            .env_remove("CARGO_PROFILE_TEST_CODEGEN_BACKEND");
        if let Some(tc) = &self.toolchain.rustup_toolchain {
            cmd.env("RUSTUP_TOOLCHAIN", tc);
        }
        if let Some(exe) = wrapper_exe {
            cmd.env("RUSTC_WORKSPACE_WRAPPER", exe)
                .env("CARNAGE_SHADOW_CFG_TEST", "1")
                .env("CARNAGE_SHADOW_EXPECTED_RUSTC", &self.toolchain.rustc);
            if let Some(cap_dir) = capture_dir {
                cmd.env("CARNAGE_SHADOW_CAPTURE_DIR", cap_dir);
            } else {
                cmd.env_remove("CARNAGE_SHADOW_CAPTURE_DIR");
            }
        } else {
            cmd.env_remove("RUSTC_WORKSPACE_WRAPPER")
                .env_remove("CARNAGE_SHADOW_CFG_TEST")
                .env_remove("CARNAGE_SHADOW_EXPECTED_RUSTC")
                .env_remove("CARNAGE_SHADOW_CAPTURE_DIR");
        }
        cmd
    }
}

pub(super) fn push_remap_arg(args: &mut Vec<String>, buf: &mut String, from: &str, to: &str) {
    buf.clear();
    let _ = write!(buf, "--remap-path-prefix={from}={to}");
    args.push(buf.clone());
}

pub(super) fn shadow_remap_args(
    workspace_root: &Path,
    canon_workspace_root: &Path,
    shadow_ws_root: &Path,
) -> Vec<String> {
    let mut args = Vec::with_capacity(2);
    let mut buf = String::with_capacity(128);
    push_remap_arg(
        &mut args,
        &mut buf,
        &shadow_ws_root.display().to_string(),
        &workspace_root.display().to_string(),
    );
    let canon_shadow_ws =
        fs::canonicalize(shadow_ws_root).unwrap_or_else(|_| shadow_ws_root.to_path_buf());
    if canon_shadow_ws != shadow_ws_root {
        push_remap_arg(
            &mut args,
            &mut buf,
            &canon_shadow_ws.display().to_string(),
            &canon_workspace_root.display().to_string(),
        );
    }
    args
}

/// Locate the `carnage` binary to use as `RUSTC_WORKSPACE_WRAPPER` for shadow `--cfg test`
/// builds. Returns `None` under `cargo test` if no sibling `carnage` binary exists.
pub(super) fn resolve_shadow_wrapper_exe() -> Option<PathBuf> {
    if let Some(bin) = std::env::var_os("CARGO_BIN_EXE_carnage") {
        let p = PathBuf::from(bin);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if stem == "carnage" {
            return Some(exe);
        }
        // Walk up ancestors to handle both classic `target/debug/deps/<test>` and
        // Cargo's `target/debug/build/<pkg>/<hash>/out/<test>` layout.
        for dir in exe.ancestors().skip(1).take(6) {
            let candidate = dir.join("carnage");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

