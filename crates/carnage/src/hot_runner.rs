use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use quote::ToTokens;
use syn::ItemFn;

mod bridge;
use bridge::{
    SlotAbi, apply_byte_edits, build_patch_bridge_edits, instrument_crate_tree,
    resolve_patch_fn_chain,
};
mod manifest;
use manifest::{
    add_patch_member_to_workspace_toml, build_shadow_root_manifest, cargo_config_defines_rustflags,
    manifest_is_proc_macro_or_non_rust_lib, rewrite_member_dep_paths_toml,
    sanitize_member_manifest_with_dev_deps, toml_sets_dev_codegen_non_llvm,
    toml_sets_dev_panic_abort,
};
mod worker;
use worker::HotWorkerClient;
pub use worker::{BatchOutcome, TestRunResult, maybe_run_hot_worker};

use crate::test_purity::CratePurityGraph;
use crate::workspace::{CapturedRustc, WorkspaceState};

/// Process-global monotonic counter so rebuilt `HotRunner` instances never overwrite or reuse
/// a previously `dlopen`ed patch dylib filename.
static GLOBAL_PATCH_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

mod patch;
mod plan;
use patch::*;
use plan::*;

/// Warm isolated test runner backed by a single-threaded `carnage __hot-worker` process that
/// executes every test batch inside a fresh CoW `fork()` child under a kill-on-violation OS sandbox.
pub struct HotRunner {
    worker: std::sync::Mutex<HotWorkerClient>,
    plan: ShadowPlan,
    shadow_captures: BTreeMap<String, CapturedRustc>,
    crate_upstream_impure: BTreeMap<String, BTreeSet<String>>,
    patchable_abis: BTreeMap<String, SlotAbi>,
    active_patched_fns: std::sync::Mutex<BTreeSet<String>>,
    active_path_b_fn: std::sync::Mutex<Option<String>>,
    pub patchable_fns: BTreeSet<String>,
    pub registered_tests: BTreeSet<String>,
}

fn remove_path_any(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
        let _ = fs::remove_dir_all(path);
    } else {
        let _ = fs::remove_file(path);
    }
}

fn is_skipped_mirror_entry(name: &str, is_root: bool) -> bool {
    matches!(
        name,
        "target" | ".git" | ".carnage" | ".brs" | SHADOW_GENERATED_DIR
    ) || (is_root && (name == "local" || name.starts_with("bazel-")))
}

/// Mirror untouched workspace directories and non-source assets into `shadow_dir` at the exact
/// original relative paths:
/// - Directories in `owned_dirs` are created as real directories and traversed recursively so
///   HotRunner never writes instrumented sources or manifests through a symlink into the real repo.
/// - Untouched sibling directories (e.g. `assets/`, `templates/`, `third_party/`, `shared/`) are
///   CoW-cloned in O(1) via APFS `clonefile` on macOS, or symlinked in O(1) on non-CoW filesystems
///   such as Linux `ext4` (zero byte copies).
/// - Regular files outside `owned_files` (e.g. `README.md`, `build.rs`, `src/flags.json`) are
///   synced with byte comparison to preserve incremental mtimes.
/// - Stale entries that disappeared from `real_dir` are pruned.
fn mirror_workspace_assets(
    real_dir: &Path,
    shadow_dir: &Path,
    owned_dirs: &BTreeSet<PathBuf>,
    owned_files: &BTreeSet<PathBuf>,
    is_root: bool,
) {
    let _ = fs::create_dir_all(shadow_dir);
    let Ok(entries) = fs::read_dir(real_dir) else {
        return;
    };

    let mut present_names: BTreeSet<std::ffi::OsString> = BTreeSet::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if is_skipped_mirror_entry(&name_str, is_root) {
            continue;
        }
        present_names.insert(name.clone());

        let real_path = entry.path();
        let canon_real = fs::canonicalize(&real_path).unwrap_or_else(|_| real_path.clone());
        let shadow_path = shadow_dir.join(&name);
        let Ok(ft) = entry.file_type() else {
            continue;
        };

        if ft.is_dir() {
            if owned_dirs.contains(&canon_real) {
                // Ensure `shadow_path` is a real directory (not a stale symlink from an earlier layout).
                if fs::symlink_metadata(&shadow_path)
                    .is_ok_and(|m| m.file_type().is_symlink() || !m.file_type().is_dir())
                {
                    remove_path_any(&shadow_path);
                }
                mirror_workspace_assets(&real_path, &shadow_path, owned_dirs, owned_files, false);
            } else {
                // Untouched asset/data directory: refresh O(1) CoW clone (macOS APFS) or symlink (ext4).
                remove_path_any(&shadow_path);
                if !crate::seed::try_cow_clone_dir(&real_path, &shadow_path) {
                    #[cfg(unix)]
                    {
                        let _ = std::os::unix::fs::symlink(&real_path, &shadow_path);
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = crate::seed::os::clone_tree(&real_path, &shadow_path);
                    }
                }
            }
        } else if ft.is_file() || ft.is_symlink() {
            if owned_files.contains(&canon_real) {
                continue;
            }
            if is_root && matches!(name_str.as_ref(), "Cargo.toml" | "Cargo.lock") {
                continue;
            }
            if name_str == "Cargo.toml" && owned_dirs.contains(&fs::canonicalize(real_dir).unwrap_or_else(|_| real_dir.to_path_buf())) {
                continue;
            }
            if let Ok(bytes) = fs::read(&real_path) {
                let unchanged = fs::read(&shadow_path).ok().as_deref() == Some(bytes.as_slice());
                if !unchanged {
                    remove_path_any(&shadow_path);
                    let _ = fs::write(&shadow_path, bytes);
                }
            }
        }
    }

    // Prune stale mirrored entries that no longer exist in `real_dir`.
    if let Ok(shadow_entries) = fs::read_dir(shadow_dir) {
        for entry in shadow_entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str == SHADOW_GENERATED_DIR
                || (is_root && matches!(name_str.as_ref(), "Cargo.toml" | "Cargo.lock"))
            {
                continue;
            }
            if !present_names.contains(&name) {
                remove_path_any(&entry.path());
            }
        }
    }
}

#[cfg(test)]
fn sanitize_member_manifest(raw: &str) -> String {
    sanitize_member_manifest_with_dev_deps(raw, &BTreeSet::new()).unwrap()
}

/// Rewrite ONLY external relative `path = "..."` entries that escape `workspace_root` (or when
/// a member itself was placed out-of-tree under `.carnage-generated/ext/`). In-tree relative paths
/// stay intact because the shadow workspace preserves the real workspace topology 1:1.
fn rewrite_external_dep_paths(
    raw: &str,
    manifest_dir: &Path,
    plan: &ShadowPlan,
    state: &WorkspaceState,
) -> Result<String, String> {
    let member_dirs: Vec<(PathBuf, PathBuf)> = state
        .crates
        .iter()
        .map(|(name, info)| {
            let canon = fs::canonicalize(&info.manifest_dir)
                .unwrap_or_else(|_| info.manifest_dir.clone());
            let shadow = plan.crate_shadow_dir(&info.manifest_dir, name);
            (canon, shadow)
        })
        .collect();
    let in_tree_member = fs::canonicalize(manifest_dir)
        .unwrap_or_else(|_| manifest_dir.to_path_buf())
        .starts_with(&plan.canon_workspace_root);

    rewrite_member_dep_paths_toml(raw, &|rel_path| {
        if Path::new(rel_path).is_absolute() {
            return None;
        }
        let resolved = fs::canonicalize(manifest_dir.join(rel_path))
            .unwrap_or_else(|_| manifest_dir.join(rel_path));
        if in_tree_member && resolved.starts_with(&plan.canon_workspace_root) {
            // Same relative topology inside `shadow_ws_root`: no rewrite needed.
            return None;
        }
        if let Some((_, shadow_target)) = member_dirs.iter().find(|(dir, _)| *dir == resolved) {
            Some(shadow_target.to_string_lossy().into_owned())
        } else {
            Some(resolved.to_string_lossy().into_owned())
        }
    })
}

fn workspace_dev_panic_is_abort(root: &Path) -> bool {
    for var in ["CARGO_PROFILE_DEV_PANIC", "CARGO_PROFILE_TEST_PANIC"] {
        if std::env::var(var).is_ok_and(|v| v.trim().eq_ignore_ascii_case("abort")) {
            return true;
        }
    }
    let mut candidates = vec![
        root.join("Cargo.toml"),
        root.join(".cargo").join("config.toml"),
        root.join(".cargo").join("config"),
    ];
    if let Some(cargo_home) = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")))
    {
        candidates.push(cargo_home.join("config.toml"));
        candidates.push(cargo_home.join("config"));
    }
    for path in candidates {
        if let Ok(raw) = fs::read_to_string(&path)
            && toml_sets_dev_panic_abort(&raw)
        {
            return true;
        }
    }
    false
}

fn workspace_dev_codegen_is_non_llvm(root: &Path) -> bool {
    for var in [
        "CARGO_PROFILE_DEV_CODEGEN_BACKEND",
        "CARGO_PROFILE_TEST_CODEGEN_BACKEND",
    ] {
        if let Ok(v) = std::env::var(var) {
            let t = v.trim();
            if !t.is_empty() && !t.eq_ignore_ascii_case("llvm") {
                return true;
            }
        }
    }
    let mut candidates = vec![
        root.join("Cargo.toml"),
        root.join(".cargo").join("config.toml"),
        root.join(".cargo").join("config"),
    ];
    if let Some(cargo_home) = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")))
    {
        candidates.push(cargo_home.join("config.toml"));
        candidates.push(cargo_home.join("config"));
    }
    for path in candidates {
        if let Ok(raw) = fs::read_to_string(&path)
            && toml_sets_dev_codegen_non_llvm(&raw)
        {
            return true;
        }
    }
    false
}

impl HotRunner {
    /// Build (once per interface hash) and dlopen the shadow hot-runner dylib inside `<cache_dir>/hot_runner/`.
    pub fn build_and_load(state: &WorkspaceState) -> Result<Self, String> {
        let shadow_root = crate::workspace::ensure_cache_dir(&state.root)?.join("hot_runner");
        let plan = ShadowPlan::resolve(state, shadow_root.clone())?;
        let shadow_ws = &plan.shadow_ws_root;
        let generated_dir = shadow_ws.join(SHADOW_GENERATED_DIR);
        fs::create_dir_all(&generated_dir).map_err(|e| format!("create shadow generated dir: {e}"))?;

        let mut member_rel_paths: Vec<String> = Vec::new();
        let mut harness_deps = Vec::new();
        let mut harness_patch_dispatches = Vec::new();
        let mut harness_has_patch_dispatches = Vec::new();
        let mut harness_test_dispatches = Vec::new();
        let mut harness_has_test_dispatches = Vec::new();
        let mut harness_expect_panic_dispatches = Vec::new();
        let mut patchable_fns = BTreeSet::new();
        let mut patchable_abis = BTreeMap::new();
        let mut registered_tests = BTreeSet::new();

        // Collect every directory and file owned by HotRunner (manifests + instrumented `.rs` files)
        // so `mirror_workspace_assets` creates real directories along every ancestor path and never
        // writes through a symlink into the real workspace.
        let mut owned_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        let mut owned_files: BTreeSet<PathBuf> = BTreeSet::new();
        owned_dirs.insert(plan.canon_workspace_root.clone());
        let mut mark_owned_dir = |dir: &Path| {
            let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
            let mut cur = canon.as_path();
            while cur.starts_with(&plan.canon_workspace_root) {
                if !owned_dirs.insert(cur.to_path_buf()) {
                    break;
                }
                let Some(p) = cur.parent() else {
                    break;
                };
                cur = p;
            }
        };
        for cinfo in state.crates.values() {
            if cinfo.is_bin_only {
                continue;
            }
            mark_owned_dir(&cinfo.manifest_dir);
            if let Some(p) = cinfo.src_root.parent() {
                mark_owned_dir(p);
            }
            for rs in &cinfo.rs_files {
                if !cinfo.is_integration_test_file(rs) {
                    if let Some(p) = rs.parent() {
                        mark_owned_dir(p);
                    }
                    owned_files.insert(fs::canonicalize(rs).unwrap_or_else(|_| rs.clone()));
                }
            }
            let manifest_file = cinfo.manifest_dir.join("Cargo.toml");
            owned_files
                .insert(fs::canonicalize(&manifest_file).unwrap_or(manifest_file));
        }

        // Mirror untouched workspace directories (CoW on APFS, symlink on ext4) and sibling assets
        // BEFORE writing instrumented sources and sanitized manifests.
        mirror_workspace_assets(
            &state.root,
            shadow_ws,
            &owned_dirs,
            &owned_files,
            true,
        );

        // Compute workspace crate purity graphs in topological order (deps before dependents)
        // so upstream workspace impure symbols propagate soundly across crate boundaries.
        let ordered_crates = topo_order_crates(state);
        let mut crate_purities: BTreeMap<String, CratePurityGraph> = BTreeMap::new();
        let mut crate_upstream_impure: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut root_pkg_sanitized: Option<String> = None;

        for crate_name in &ordered_crates {
            let Some(cinfo) = state.crates.get(crate_name) else {
                continue;
            };
            if cinfo.is_bin_only {
                continue;
            }
            let rel_crate_dir = plan.crate_rel_dir(&cinfo.manifest_dir, crate_name);
            let is_root_pkg = rel_crate_dir.as_os_str().is_empty();
            let dst_crate_dir = plan.crate_shadow_dir(&cinfo.manifest_dir, crate_name);
            let dst_src_dir = dst_crate_dir.join("src");
            fs::create_dir_all(&dst_src_dir).map_err(|e| format!("create shadow src: {e}"))?;

            // Sanitize Cargo.toml (strip non-lib targets, merge non-cyclic dev-dependencies).
            let mut cyclic_deps = BTreeSet::new();
            cyclic_deps.insert(crate_name.clone());
            let mut stack = vec![crate_name.clone()];
            while let Some(cur) = stack.pop() {
                for (other_name, other_info) in &state.crates {
                    if other_info.deps.contains(&cur) && cyclic_deps.insert(other_name.clone()) {
                        stack.push(other_name.clone());
                    }
                }
            }
            let src_toml = cinfo.manifest_dir.join("Cargo.toml");
            let raw_toml = fs::read_to_string(&src_toml)
                .map_err(|e| format!("read {}: {e}", src_toml.display()))?;
            let sanitized = sanitize_member_manifest_with_dev_deps(&raw_toml, &cyclic_deps)?;
            let rewritten = rewrite_external_dep_paths(&sanitized, &cinfo.manifest_dir, &plan, state)?;
            if is_root_pkg {
                root_pkg_sanitized = Some(rewritten);
            } else {
                write_if_changed(&dst_crate_dir.join("Cargo.toml"), &rewritten)?;
            }

            // Copy build script(s) for any out-of-tree crate not covered by workspace mirroring.
            if !fs::canonicalize(&cinfo.manifest_dir)
                .unwrap_or_else(|_| cinfo.manifest_dir.clone())
                .starts_with(&plan.canon_workspace_root)
            {
                let src_build_rs = cinfo.manifest_dir.join("build.rs");
                if src_build_rs.is_file() {
                    let _ = fs::copy(&src_build_rs, dst_crate_dir.join("build.rs"));
                }
                for bs in &cinfo.build_script_paths {
                    if let Ok(rel) = bs.strip_prefix(&cinfo.manifest_dir) {
                        let dst_bs = dst_crate_dir.join(rel);
                        if let Some(parent) = dst_bs.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        let _ = fs::copy(bs, dst_bs);
                    }
                }
            }

            let is_non_linkable_lib = manifest_is_proc_macro_or_non_rust_lib(&raw_toml);

            let lib_rel = cinfo
                .src_root
                .strip_prefix(&cinfo.manifest_dir)
                .unwrap_or_else(|_| Path::new("src/lib.rs"));
            let dst_lib_path = dst_crate_dir.join(lib_rel);
            if let Some(parent) = dst_lib_path.parent() {
                let _ = fs::create_dir_all(parent);
            }

            let mut upstream_impure = BTreeSet::new();
            for dep in &cinfo.deps {
                if let Some(dep_g) = crate_purities.get(dep) {
                    upstream_impure.extend(dep_g.impure_symbols().iter().cloned());
                }
            }
            crate_upstream_impure.insert(crate_name.clone(), upstream_impure.clone());
            let parsed_files = load_and_parse_crate_files(cinfo)?;
            let parsed_refs: Vec<(PathBuf, &syn::File)> = parsed_files
                .iter()
                .map(|(p, _, f)| (p.clone(), f))
                .collect();
            let purity = CratePurityGraph::analyze(&parsed_refs, &upstream_impure);

            if is_non_linkable_lib {
                let lib_src = fs::read_to_string(&cinfo.src_root)
                    .map_err(|e| format!("read {}: {e}", cinfo.src_root.display()))?;
                write_if_changed(&dst_lib_path, &lib_src)?;
                for rs in &cinfo.rs_files {
                    if rs != &cinfo.src_root && !cinfo.is_integration_test_file(rs) {
                        write_shadow_rs_file(rs, &cinfo.manifest_dir, &dst_crate_dir, None)?;
                    }
                }
            } else {
                let canon_root =
                    fs::canonicalize(&cinfo.src_root).unwrap_or_else(|_| cinfo.src_root.clone());
                let instrumented = instrument_crate_tree(
                    crate_name,
                    &canon_root,
                    &parsed_files,
                    &purity,
                    &mut patchable_fns,
                    &mut patchable_abis,
                    &mut registered_tests,
                )?;
                let root_out = instrumented
                    .files
                    .get(&canon_root)
                    .ok_or_else(|| format!("missing instrumented root for {crate_name}"))?;
                write_if_changed(&dst_lib_path, root_out)?;

                for rs in &cinfo.rs_files {
                    if rs == &cinfo.src_root || cinfo.is_integration_test_file(rs) {
                        continue;
                    }
                    let canon_rs = fs::canonicalize(rs).unwrap_or_else(|_| rs.clone());
                    if let Some(transformed_sub) = instrumented.files.get(&canon_rs) {
                        write_shadow_rs_file(
                            rs,
                            &cinfo.manifest_dir,
                            &dst_crate_dir,
                            Some(transformed_sub),
                        )?;
                    } else {
                        write_shadow_rs_file(rs, &cinfo.manifest_dir, &dst_crate_dir, None)?;
                    }
                }

                let lib_ident = &cinfo.lib_name;
                if instrumented.has_patches {
                    harness_patch_dispatches.push(format!(
                        "    if name.starts_with(\"{crate_name}::\") {{ return {lib_ident}::__carnage_patch_crate(name, fn_ptr); }}"
                    ));
                    harness_has_patch_dispatches.push(format!(
                        "    if name.starts_with(\"{crate_name}::\") {{ return i32::from({lib_ident}::__carnage_has_patch_crate(name)); }}"
                    ));
                }
                if instrumented.has_tests {
                    harness_test_dispatches.push(format!(
                        "        if name.starts_with(\"{crate_name}::\") {{ return {lib_ident}::__carnage_run_crate_test(name); }}"
                    ));
                    harness_has_test_dispatches.push(format!(
                        "    if name.starts_with(\"{crate_name}::\") {{ return i32::from({lib_ident}::__carnage_has_test_crate(name)); }}"
                    ));
                    harness_expect_panic_dispatches.push(format!(
                        "    if name.starts_with(\"{crate_name}::\") {{ return {lib_ident}::__carnage_test_expect_panic_crate(name); }}"
                    ));
                }
            }
            crate_purities.insert(crate_name.clone(), purity);

            if is_root_pkg {
                member_rel_paths.push(".".to_string());
            } else {
                member_rel_paths.push(rel_crate_dir.to_string_lossy().replace('\\', "/"));
            }
            if !is_non_linkable_lib {
                let dep_path = ShadowPlan::path_from_generated_crate(&rel_crate_dir);
                harness_deps.push(format!("{crate_name} = {{ path = \"{dep_path}\" }}"));
            }
        }

        // Write __carnage_harness cdylib crate under `.carnage-generated/__carnage_harness`.
        let harness_rel = format!("{SHADOW_GENERATED_DIR}/__carnage_harness");
        let harness_dir = shadow_ws.join(&harness_rel);
        let harness_src = harness_dir.join("src");
        fs::create_dir_all(&harness_src).map_err(|e| format!("create harness src: {e}"))?;
        member_rel_paths.push(harness_rel);

        let harness_toml = format!(
            "[package]\nname = \"__carnage_harness\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[lints]\n\n[dependencies]\n{}\n",
            harness_deps.join("\n")
        );
        write_if_changed(&harness_dir.join("Cargo.toml"), &harness_toml)?;

        let harness_lib = format!(
            r#"use std::cell::Cell;
use std::panic::PanicHookInfo;
use std::sync::Mutex;

type BoxedPanicHook = Box<dyn Fn(&PanicHookInfo<'_>) + Sync + Send + 'static>;

static PREV_PANIC_HOOK: Mutex<Option<BoxedPanicHook>> = Mutex::new(None);

std::thread_local! {{
    static SUPPRESS_PANIC_PRINT: Cell<bool> = const {{ Cell::new(false) }};
}}

struct SuppressPanicHookGuard;

impl SuppressPanicHookGuard {{
    fn enter() -> Self {{
        let prev = std::panic::take_hook();
        *PREV_PANIC_HOOK.lock().unwrap_or_else(|e| e.into_inner()) = Some(prev);
        SUPPRESS_PANIC_PRINT.with(|flag| flag.set(true));
        std::panic::set_hook(Box::new(|info| {{
            if !SUPPRESS_PANIC_PRINT.with(|flag| flag.get()) {{
                if let Ok(guard) = PREV_PANIC_HOOK.lock() {{
                    if let Some(ref hook) = *guard {{
                        hook(info);
                    }}
                }}
            }}
        }}));
        Self
    }}
}}

impl Drop for SuppressPanicHookGuard {{
    fn drop(&mut self) {{
        SUPPRESS_PANIC_PRINT.with(|flag| flag.set(false));
        let prev = PREV_PANIC_HOOK
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(hook) = prev {{
            std::panic::set_hook(hook);
        }}
    }}
}}

#[no_mangle]
pub extern "C" fn carnage_patch_slot(name_ptr: *const u8, name_len: usize, fn_ptr: usize) -> i32 {{
    let name = unsafe {{ std::str::from_utf8_unchecked(std::slice::from_raw_parts(name_ptr, name_len)) }};
    let _ = (name, fn_ptr);
{patch_dispatches}
    -1
}}

#[no_mangle]
pub extern "C" fn carnage_has_patch(name_ptr: *const u8, name_len: usize) -> i32 {{
    let name = unsafe {{ std::str::from_utf8_unchecked(std::slice::from_raw_parts(name_ptr, name_len)) }};
    let _ = name;
{has_patch_dispatches}
    0
}}

#[no_mangle]
pub extern "C" fn carnage_has_test(name_ptr: *const u8, name_len: usize) -> i32 {{
    let name = unsafe {{ std::str::from_utf8_unchecked(std::slice::from_raw_parts(name_ptr, name_len)) }};
    let _ = name;
{has_test_dispatches}
    0
}}

fn expected_panic_for(name: &str) -> Option<Option<&'static str>> {{
    let _ = name;
{expect_panic_dispatches}
    None
}}

#[no_mangle]
pub extern "C" fn carnage_unwind_canary() -> i32 {{
    let _suppress = SuppressPanicHookGuard::enter();
    match std::panic::catch_unwind(|| {{
        panic!("__carnage_unwind_canary__");
    }}) {{
        Ok(()) => 1,
        Err(payload) => {{
            let ok = payload
                .downcast_ref::<&str>()
                .is_some_and(|s| *s == "__carnage_unwind_canary__");
            if ok {{ 0 }} else {{ 2 }}
        }}
    }}
}}

#[no_mangle]
pub extern "C" fn carnage_run_test(name_ptr: *const u8, name_len: usize) -> i32 {{
    let name = unsafe {{ std::str::from_utf8_unchecked(std::slice::from_raw_parts(name_ptr, name_len)) }};
    let expected_panic = expected_panic_for(name);
    let _suppress = SuppressPanicHookGuard::enter();
    let res = std::panic::catch_unwind(|| {{
        let _ = name;
{test_dispatches}
        -1
    }});
    match (expected_panic, res) {{
        (None, Ok(code)) => code,
        (None, Err(_)) => 1,
        (Some(_), Ok(-1)) => -1,
        (Some(_), Ok(_)) => 1,
        (Some(None), Err(_)) => 0,
        (Some(Some(substr)), Err(payload)) => {{
            let msg = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str));
            if msg.is_some_and(|m| m.contains(substr)) {{ 0 }} else {{ 1 }}
        }}
    }}
}}
"#,
            patch_dispatches = harness_patch_dispatches.join("\n"),
            has_patch_dispatches = harness_has_patch_dispatches.join("\n"),
            has_test_dispatches = harness_has_test_dispatches.join("\n"),
            expect_panic_dispatches = harness_expect_panic_dispatches.join("\n"),
            test_dispatches = harness_test_dispatches.join("\n"),
        );
        write_if_changed(&harness_src.join("lib.rs"), &harness_lib)?;

        let real_root_raw = fs::read_to_string(state.root.join("Cargo.toml")).unwrap_or_default();
        let ws_toml = build_shadow_root_manifest(
            &real_root_raw,
            root_pkg_sanitized.as_deref(),
            &member_rel_paths,
            &|rel_path| {
                if Path::new(rel_path).is_absolute() {
                    return None;
                }
                let resolved = fs::canonicalize(state.root.join(rel_path))
                    .unwrap_or_else(|_| state.root.join(rel_path));
                if resolved.starts_with(&plan.canon_workspace_root) {
                    None
                } else {
                    Some(resolved.to_string_lossy().into_owned())
                }
            },
        )?;
        write_if_changed(&shadow_ws.join("Cargo.toml"), &ws_toml)?;

        // Preserve Cargo.lock if present so dependency versions match the real workspace.
        let root_lock = state.root.join("Cargo.lock");
        if root_lock.exists() {
            let _ = fs::copy(&root_lock, shadow_ws.join("Cargo.lock"));
        }

        let wrapper_exe = resolve_shadow_wrapper_exe();
        plan.sync_target_stamp();
        let run_harness_build = || {
            if !plan.shadow_target.exists() {
                let _ = fs::remove_dir_all(&plan.capture_dir);
                let seed_env = plan.seed_env();
                let _ = crate::seed::try_seed_if_empty_with_env(
                    &plan.workspace_root,
                    &plan.shadow_target,
                    "debug",
                    Some(&seed_env),
                );
            }
            let mut build_cmd = plan.cargo_build_cmd(
                "__carnage_harness",
                &[],
                Some(&plan.capture_dir),
                wrapper_exe.as_deref(),
            );
            build_cmd
                .output()
                .map_err(|e| format!("build hot_runner: {e}"))
        };
        let mut out = run_harness_build()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("no such file or directory") && stderr.contains(".rlib") {
                // Recover from a stale/interrupted shadow target/debug/deps directory.
                let _ = fs::remove_dir_all(&plan.shadow_target);
                let _ = fs::remove_dir_all(&plan.capture_dir);
                out = run_harness_build()?;
            }
        }
        if !out.status.success() {
            return Err(format!(
                "hot_runner build failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        plan.write_target_stamp();

        let ext = if cfg!(target_os = "macos") {
            "dylib"
        } else {
            "so"
        };
        let dylib_path = plan
            .shadow_target
            .join("debug")
            .join(format!("lib__carnage_harness.{ext}"));
        if !dylib_path.exists() {
            return Err(format!("missing hot_runner dylib: {}", dylib_path.display()));
        }

        let worker_exe = wrapper_exe.ok_or_else(|| {
            "hot_runner requires the carnage worker binary for sandboxed CoW execution; failing closed"
                .to_string()
        })?;
        let mut worker = HotWorkerClient::spawn(&worker_exe, &dylib_path)?;
        let (verified_patches, verified_tests) = worker.query_symbols(
            patchable_fns.iter().cloned().collect(),
            registered_tests.iter().cloned().collect(),
        )?;

        let shadow_captures = load_shadow_captures(&plan.capture_dir);

        // Retain ONLY symbols that `rustc` actually compiled into the dylib under active `#[cfg]`s.
        patchable_fns = verified_patches.into_iter().collect();
        patchable_abis.retain(|k, _| patchable_fns.contains(k));
        registered_tests = verified_tests.into_iter().collect();

        Ok(Self {
            worker: std::sync::Mutex::new(worker),
            plan,
            shadow_captures,
            crate_upstream_impure,
            patchable_abis,
            active_patched_fns: std::sync::Mutex::new(BTreeSet::new()),
            active_path_b_fn: std::sync::Mutex::new(None),
            patchable_fns,
            registered_tests,
        })
    }

    /// Tier 2 (Path B): Compile an arbitrary concrete function (e.g. `&str`, `Result`, structs,
    /// or private submodule functions) with real `rustc` into a single-crate patch dylib and
    /// return its path on disk (without loading it into the parent daemon process).
    pub fn compile_rustc_patch_dylib(
        &mut self,
        state: &WorkspaceState,
        crate_name: &str,
        qual_fn: &str,
    ) -> Result<PathBuf, String> {
        // Soundness guard (P0): a Path B cdylib compiles an un-instrumented crate and links
        // pre-edit dependency `.rlib`s with zeroed slots. If a DIFFERENT function is already
        // hot-patched in memory, fail closed to `cargo test` so callees are never stale.
        {
            let active = self
                .active_patched_fns
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if active.iter().any(|f| f != qual_fn) {
                return Err(format!(
                    "cannot combine Path B patch for {qual_fn} with another active hot-patched function; failing closed to cargo test"
                ));
            }
        }
        let expected_slot_abi = self.patchable_abis.get(qual_fn).cloned().ok_or_else(|| {
            format!("function {qual_fn} has no recorded trampoline slot ABI; failing closed")
        })?;

        let cinfo = state
            .crates
            .get(crate_name)
            .ok_or_else(|| format!("unknown crate {crate_name}"))?;
        let parsed_files = load_and_parse_crate_files(cinfo)?;
        let empty_upstream = BTreeSet::new();
        let upstream_impure = self
            .crate_upstream_impure
            .get(crate_name)
            .unwrap_or(&empty_upstream);
        let parsed_refs: Vec<(PathBuf, &syn::File)> = parsed_files
            .iter()
            .map(|(p, _, f)| (p.clone(), f))
            .collect();
        let purity = CratePurityGraph::analyze(&parsed_refs, upstream_impure);

        let canon_root =
            fs::canonicalize(&cinfo.src_root).unwrap_or_else(|_| cinfo.src_root.clone());
        let resolved = resolve_patch_fn_chain(crate_name, &canon_root, &parsed_files, qual_fn)?;
        if !purity.patch_fn_is_pure(&resolved.scope_files, &resolved.item_fn) {
            return Err(format!(
                "patched fn {qual_fn} has host effect; failing closed to cargo test"
            ));
        }

        let target_parsed = parsed_files
            .iter()
            .find(|(p, _, _)| p == &resolved.target_file)
            .map(|(_, _, f)| f)
            .ok_or_else(|| format!("missing parsed file for {qual_fn}"))?;
        let shadows_scalar = crate::test_purity::file_shadows_scalar_primitives(target_parsed)
            || crate::test_purity::block_shadows_scalar_primitives(&resolved.item_fn.block);

        let rel_crate_dir = self.plan.crate_rel_dir(&cinfo.manifest_dir, crate_name);
        let dst_crate_dir = self.plan.crate_shadow_dir(&cinfo.manifest_dir, crate_name);
        let dst_src_dir = dst_crate_dir.join("src");
        fs::create_dir_all(&dst_src_dir).map_err(|e| format!("create patch src: {e}"))?;

        let seq = GLOBAL_PATCH_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Fixed symbol and bridge names preserve incremental HIR/MIR across edits to the same
        // function; each patch outputs a process-unique dylib filename loaded with RTLD_LOCAL.
        let sym_name = "__carnage_patch_addr";
        let bridge_mod = "__carnage_patch_bridge";
        let no_mangle_attr = if cinfo.edition.parse::<u32>().unwrap_or(2021) >= 2024 {
            "#[unsafe(no_mangle)]"
        } else {
            "#[no_mangle]"
        };

        let leaf_fn_ident = resolved.item_fn.sig.ident.to_string();
        let leaf_getter_body = match &expected_slot_abi {
            SlotAbi::CUnwindScalar {
                params: expected_params,
                ret: expected_ret,
            } => {
                if shadows_scalar {
                    return Err(format!(
                        "edited fn {qual_fn} now shadows scalar primitives, mismatching C-unwind slot ABI"
                    ));
                }
                let Some((param_names, param_types, ret_ty)) = scalar_fn_sig(&resolved.item_fn)
                else {
                    return Err(format!(
                        "edited fn {qual_fn} no longer matches C-unwind scalar slot ABI"
                    ));
                };
                if param_types.len() != expected_params.len()
                    || !param_types
                        .iter()
                        .zip(expected_params.iter())
                        .all(|(a, b)| a == b)
                    || ret_ty != expected_ret
                {
                    return Err(format!(
                        "edited fn {qual_fn} signature changed, mismatching C-unwind slot ABI"
                    ));
                }
                let params_decl: Vec<String> = param_names
                    .iter()
                    .zip(param_types.iter())
                    .map(|(n, t)| format!("{n}: {t}"))
                    .collect();
                let call_args = param_names.join(", ");
                format!(
                    "#[doc(hidden)] #[allow(unsafe_code, missing_docs, non_snake_case, dead_code, unused)] extern \"C-unwind\" fn __carnage_patch_c_shim({}) -> {ret_ty} {{ super::{leaf_fn_ident}({call_args}) }} #[doc(hidden)] #[allow(unsafe_code, missing_docs, non_snake_case, dead_code, unused)] pub(crate) fn get() -> usize {{ __carnage_patch_c_shim as *const () as usize }}",
                    params_decl.join(", ")
                )
            }
            SlotAbi::NativeRust => format!(
                "#[doc(hidden)] #[allow(unsafe_code, missing_docs, non_snake_case, dead_code, unused)] pub(crate) fn get() -> usize {{ super::{leaf_fn_ident} as *const () as usize }}"
            ),
        };

        let (mut per_file_edits, mut per_file_append) = build_patch_bridge_edits(
            &canon_root,
            &resolved.steps,
            bridge_mod,
            sym_name,
            no_mangle_attr,
            &leaf_getter_body,
        );

        let lib_rel = cinfo
            .src_root
            .strip_prefix(&cinfo.manifest_dir)
            .unwrap_or_else(|_| Path::new("src/lib.rs"));
        let dst_lib_path = dst_crate_dir.join(lib_rel);
        if let Some(parent) = dst_lib_path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        // Sync `.rs` files into the shadow crate only when contents change so `rustc`
        // preserves incremental green CGUs for every unchanged submodule. Shadow builds
        // pass `--cap-lints=allow`, so `#![forbid(unsafe_code)]`, `[workspace.lints.*]`,
        // `missing_docs`, and unused test-item lints never block compilation.
        for (canon_path, raw_src, _parsed) in &parsed_files {
            let edits = per_file_edits.remove(canon_path).unwrap_or_default();
            let mut patched = apply_byte_edits(raw_src, edits)
                .map_err(|e| format!("splice patch {}: {e}", canon_path.display()))?;
            if let Some(extra) = per_file_append.remove(canon_path) {
                patched.push_str(&extra);
            }
            if *canon_path == canon_root {
                write_if_changed(&dst_lib_path, &patched)?;
            } else {
                write_shadow_rs_file(canon_path, &cinfo.manifest_dir, &dst_crate_dir, Some(&patched))?;
            }
        }

        let ext = if cfg!(target_os = "macos") { "dylib" } else { "so" };
        let pid = std::process::id();
        let unique_path = self
            .plan
            .shadow_target
            .join("debug")
            .join(format!("lib__carnage_patch_{pid}_{seq}.{ext}"));

        // Fast path: invoke the captured `rustc` directly as `--crate-type cdylib` with
        // `-C opt-level=0 -C debuginfo=0 -C codegen-units=256` and a plan-keyed persistent
        // incremental cache directory, bypassing Cargo startup and the `__carnage_patch` wrapper.
        let direct_ok = self
            .shadow_captures
            .get(&cinfo.lib_name)
            .is_some_and(|cap| {
                let actual_p = Path::new(&cap.rustc);
                let expected_p = &self.plan.toolchain.rustc;
                let matches_tc = actual_p == expected_p
                    || (fs::canonicalize(actual_p).ok().is_some()
                        && fs::canonicalize(actual_p).ok() == fs::canonicalize(expected_p).ok());
                matches_tc
                    && compile_direct_rustc_patch(
                        cap,
                        &self.plan.patch_inc_dir,
                        crate_name,
                        &unique_path,
                    )
                    .is_ok()
            });

        if !direct_ok {
            // Fallback when no shadow rustc capture is available (e.g. unit test without
            // sibling `carnage` wrapper binary): build via `__carnage_patch` Cargo wrapper.
            let patch_rel = format!("{SHADOW_GENERATED_DIR}/__carnage_patch");
            let patch_crate_dir = self.plan.shadow_ws_root.join(&patch_rel);
            let patch_src_dir = patch_crate_dir.join("src");
            fs::create_dir_all(&patch_src_dir)
                .map_err(|e| format!("create __carnage_patch: {e}"))?;
            let dep_path = ShadowPlan::path_from_generated_crate(&rel_crate_dir);
            let patch_toml = format!(
                "[package]\nname = \"__carnage_patch\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[lints]\n\n[dependencies]\n{crate_name} = {{ path = \"{dep_path}\" }}\n"
            );
            write_if_changed(&patch_crate_dir.join("Cargo.toml"), &patch_toml)?;
            write_if_changed(
                &patch_src_dir.join("lib.rs"),
                &format!("pub use {}::{sym_name};\n", cinfo.lib_name),
            )?;

            let ws_toml_path = self.plan.shadow_ws_root.join("Cargo.toml");
            let ws_toml = fs::read_to_string(&ws_toml_path)
                .map_err(|e| format!("read shadow Cargo.toml: {e}"))?;
            let updated = add_patch_member_to_workspace_toml(&ws_toml, &patch_rel)?;
            write_if_changed(&ws_toml_path, &updated)?;

            let wrapper_exe = resolve_shadow_wrapper_exe();
            let patch_opt0_cfg = format!("profile.dev.package.\"{crate_name}\".opt-level=0");
            let mut cmd = self.plan.cargo_build_cmd(
                "__carnage_patch",
                &["--config", &patch_opt0_cfg],
                None,
                wrapper_exe.as_deref(),
            );
            let out = cmd
                .output()
                .map_err(|e| format!("build __carnage_patch: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "__carnage_patch build failed:\n{}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            let built_path = self
                .plan
                .shadow_target
                .join("debug")
                .join(format!("lib__carnage_patch.{ext}"));
            fs::copy(&built_path, &unique_path)
                .map_err(|e| format!("copy patch dylib: {e}"))?;
        }

        Ok(unique_path)
    }

    /// Tier 2 (Path B): Load a compiled patch dylib inside the isolated worker and atomically
    /// patch `qual_fn_name`.
    pub fn patch_dylib(&self, qual_fn_name: &str, dylib_path: &Path) -> Result<(), String> {
        let mut active_path_b = self
            .active_path_b_fn
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if active_path_b
            .as_deref()
            .is_some_and(|existing| existing != qual_fn_name)
        {
            return Err(format!(
                "cannot patch {qual_fn_name} while a different Path B patch is active; failing closed"
            ));
        }
        let mut active = self
            .active_patched_fns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if active.iter().any(|f| f != qual_fn_name) {
            return Err(format!(
                "cannot activate Path B patch for {qual_fn_name} with another active hot-patched function; failing closed"
            ));
        }
        self.worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .patch_dylib(qual_fn_name, dylib_path, "__carnage_patch_addr")?;
        active.insert(qual_fn_name.to_string());
        *active_path_b = Some(qual_fn_name.to_string());
        Ok(())
    }

    /// Tier 2 convenience wrapper: compile a Path B dylib and patch it inside the worker.
    pub fn compile_and_patch_rustc(
        &mut self,
        state: &WorkspaceState,
        crate_name: &str,
        qual_fn: &str,
    ) -> Result<(), String> {
        let dylib_path = self.compile_rustc_patch_dylib(state, crate_name, qual_fn)?;
        self.patch_dylib(qual_fn, &dylib_path)
    }

    /// Tier 1 (Scalar JIT): Resolve `qual_fn` through the real crate module tree, verify its
    /// exact `extern "C-unwind"` scalar signature, compile it via Cranelift inside the worker,
    /// and atomically patch its live slot. Returns `Ok(cache_hit)`.
    pub fn patch_scalar(
        &self,
        state: &WorkspaceState,
        crate_name: &str,
        qual_fn: &str,
        body_hash: &str,
    ) -> Result<bool, String> {
        let item_fn = self.resolve_scalar_patch_fn(state, crate_name, qual_fn)?;
        let fn_source = item_fn.to_token_stream().to_string();
        let active_path_b = self
            .active_path_b_fn
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if active_path_b
            .as_deref()
            .is_some_and(|existing| existing != qual_fn)
        {
            return Err(format!(
                "cannot apply Tier-1 patch for {qual_fn} while a different Path B patch is active; failing closed"
            ));
        }
        let cache_hit = self
            .worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .patch_scalar(qual_fn, body_hash, &fn_source)?;
        self.active_patched_fns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(qual_fn.to_string());
        Ok(cache_hit)
    }

    /// Returns `true` iff `qual_fn_name` was instrumented with the `extern "C-unwind"` scalar
    /// trampoline slot ABI (safe for Tier-1 Cranelift JIT pointers).
    pub fn is_c_unwind_scalar_slot(&self, qual_fn_name: &str) -> bool {
        matches!(
            self.patchable_abis.get(qual_fn_name),
            Some(SlotAbi::CUnwindScalar { .. })
        )
    }

    /// Returns `true` iff patching `qual_fn_name` will not conflict with an already active
    /// Path B patch for a different function.
    pub fn can_accept_patch(&self, qual_fn_name: &str) -> bool {
        let active_path_b = self
            .active_path_b_fn
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        active_path_b
            .as_deref()
            .is_none_or(|existing| existing == qual_fn_name)
    }

    /// Resolve a Tier-1 scalar patch target via the real crate module tree (handling `#[path]`
    /// and repeated module names) and verify its exact scalar signature against the live
    /// `extern "C-unwind"` trampoline slot before Cranelift compiles it.
    pub fn resolve_scalar_patch_fn(
        &self,
        state: &WorkspaceState,
        crate_name: &str,
        qual_fn: &str,
    ) -> Result<ItemFn, String> {
        if !self.can_accept_patch(qual_fn) {
            return Err(format!(
                "cannot apply Tier-1 patch for {qual_fn} while a different Path B patch is active; failing closed"
            ));
        }
        let Some(SlotAbi::CUnwindScalar {
            params: expected_params,
            ret: expected_ret,
        }) = self.patchable_abis.get(qual_fn)
        else {
            return Err(format!("slot {qual_fn} does not use C-unwind scalar ABI"));
        };
        let cinfo = state
            .crates
            .get(crate_name)
            .ok_or_else(|| format!("unknown crate {crate_name}"))?;
        let parsed_files = load_and_parse_crate_files(cinfo)?;
        let canon_root =
            fs::canonicalize(&cinfo.src_root).unwrap_or_else(|_| cinfo.src_root.clone());
        let resolved = resolve_patch_fn_chain(crate_name, &canon_root, &parsed_files, qual_fn)?;
        let target_parsed = parsed_files
            .iter()
            .find(|(p, _, _)| p == &resolved.target_file)
            .map(|(_, _, f)| f)
            .ok_or_else(|| format!("missing parsed file for {qual_fn}"))?;
        if crate::test_purity::file_shadows_scalar_primitives(target_parsed)
            || crate::test_purity::block_shadows_scalar_primitives(&resolved.item_fn.block)
        {
            return Err(format!(
                "edited fn {qual_fn} shadows scalar primitives; failing closed"
            ));
        }
        let Some((_, param_types, ret_ty)) = scalar_fn_sig(&resolved.item_fn) else {
            return Err(format!(
                "edited fn {qual_fn} no longer matches C-unwind scalar slot ABI"
            ));
        };
        if param_types.len() != expected_params.len()
            || !param_types
                .iter()
                .zip(expected_params.iter())
                .all(|(a, b)| a == b)
            || ret_ty != expected_ret
        {
            return Err(format!(
                "edited fn {qual_fn} scalar signature changed; failing closed"
            ));
        }
        Ok(resolved.item_fn)
    }

    /// Execute a batch of unit tests inside ONE CoW `fork()` child under the OS sandbox.
    /// Every batch starts from clean CoW memory and any sandbox violation or crash returns
    /// `BatchOutcome::Violated` without harming the worker or daemon process.
    pub fn run_batch(&self, tests: &[String]) -> Result<BatchOutcome, String> {
        self.worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .run_batch(tests)
    }

    /// Execute a single real Rust test inside a sandboxed CoW batch child.
    /// Returns `Ok(true)` on pass, `Ok(false)` on test failure/panic, `Err` on unknown or
    /// sandbox/CoW violation.
    pub fn run_test(&self, qualified_test_name: &str) -> Result<bool, String> {
        match self.run_batch(&[qualified_test_name.to_string()])? {
            BatchOutcome::Completed(res) => match res.first().copied() {
                Some(TestRunResult::Pass) => Ok(true),
                Some(TestRunResult::Fail) => Ok(false),
                _ => Err(format!("unknown test in hot runner: {qualified_test_name}")),
            },
            BatchOutcome::Violated { reason, .. } => Err(format!(
                "sandboxed CoW batch violated for {qualified_test_name}: {reason}"
            )),
        }
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn transform_crate_lib(
    crate_name: &str,
    _lib_name: &str,
    source: &str,
    patch_arms: &mut Vec<String>,
    test_arms: &mut Vec<String>,
    patchable_fns: &mut BTreeSet<String>,
    registered_tests: &mut BTreeSet<String>,
    register_tests: bool,
) -> Result<String, String> {
    let file = syn::parse_file(source).map_err(|e| format!("parse {crate_name}: {e}"))?;
    let virtual_root = PathBuf::from("__carnage_virtual__/src/lib.rs");
    let purity = if register_tests {
        CratePurityGraph::analyze(&[(virtual_root.clone(), &file)], &BTreeSet::new())
    } else {
        // Force test rejection when caller requests `register_tests = false`.
        let mut forced = BTreeSet::new();
        forced.insert("__forced_impure__".to_string());
        CratePurityGraph::analyze(&[], &forced)
    };
    let parsed_files = vec![(virtual_root.clone(), source.to_string(), file)];
    let before_p = patchable_fns.len();
    let before_t = registered_tests.len();
    let mut local_tests = BTreeSet::new();
    let mut local_abis = BTreeMap::new();
    let res = instrument_crate_tree(
        crate_name,
        &virtual_root,
        &parsed_files,
        &purity,
        patchable_fns,
        &mut local_abis,
        if register_tests {
            registered_tests
        } else {
            &mut local_tests
        },
    )?;
    if patchable_fns.len() > before_p {
        patch_arms.push(format!("{crate_name}::__carnage_patch_crate"));
    }
    if register_tests && registered_tests.len() > before_t {
        for t in registered_tests.iter() {
            test_arms.push(t.clone());
        }
    }
    res.files
        .get(&virtual_root)
        .cloned()
        .ok_or_else(|| format!("missing transformed output for {crate_name}"))
}

#[cfg(test)]
mod tests;
