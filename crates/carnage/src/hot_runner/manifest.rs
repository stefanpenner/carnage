//! Pure, sans-IO structured TOML manifest and Cargo config transforms for `HotRunner`.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::str::FromStr;

use toml_edit::{Array, DocumentMut, InlineTable, Item, Table, TableLike, Value};

fn walk_table_for_rustflags(table: &dyn TableLike, prefix: &mut Vec<String>) -> bool {
    for (k, item) in table.iter() {
        prefix.push(k.to_string());
        let is_match = (prefix.len() == 2 && prefix[0] == "build" && prefix[1] == "rustflags")
            || (prefix.len() >= 3
                && prefix[0] == "target"
                && prefix.last().map(String::as_str) == Some("rustflags"))
            || (prefix.len() == 2
                && prefix[0] == "env"
                && matches!(
                    prefix[1].as_str(),
                    "RUSTFLAGS" | "CARGO_ENCODED_RUSTFLAGS" | "CARGO_BUILD_RUSTFLAGS"
                ));
        if is_match {
            prefix.pop();
            return true;
        }
        if let Some(sub) = item.as_table_like()
            && walk_table_for_rustflags(sub, prefix)
        {
            prefix.pop();
            return true;
        }
        prefix.pop();
    }
    false
}

pub(super) fn cargo_config_defines_rustflags(contents: &str) -> bool {
    let Ok(doc) = DocumentMut::from_str(contents) else {
        return false;
    };
    walk_table_for_rustflags(doc.as_table(), &mut Vec::new())
}

fn profile_table_matches<F: Fn(&str, &Value) -> bool>(
    table: &dyn TableLike,
    key: &str,
    pred: &F,
) -> bool {
    if let Some(val) = table.get(key).and_then(Item::as_value)
        && pred(key, val)
    {
        return true;
    }
    if let Some(pkg_tbl) = table.get("package").and_then(Item::as_table_like) {
        for (_, pkg_item) in pkg_tbl.iter() {
            if let Some(sub) = pkg_item.as_table_like()
                && let Some(val) = sub.get(key).and_then(Item::as_value)
                && pred(key, val)
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn toml_sets_dev_panic_abort(raw: &str) -> bool {
    let Ok(doc) = DocumentMut::from_str(raw) else {
        return false;
    };
    let Some(profile) = doc.get("profile").and_then(Item::as_table_like) else {
        return false;
    };
    for name in ["dev", "test"] {
        if let Some(tbl) = profile.get(name).and_then(Item::as_table_like)
            && profile_table_matches(tbl, "panic", &|_, v| v.as_str() == Some("abort"))
        {
            return true;
        }
    }
    false
}

pub(super) fn toml_sets_dev_codegen_non_llvm(raw: &str) -> bool {
    let Ok(doc) = DocumentMut::from_str(raw) else {
        return false;
    };
    let Some(profile) = doc.get("profile").and_then(Item::as_table_like) else {
        return false;
    };
    for name in ["dev", "test"] {
        if let Some(tbl) = profile.get(name).and_then(Item::as_table_like)
            && profile_table_matches(tbl, "codegen-backend", &|_, v| {
                v.as_str()
                    .is_some_and(|s| !s.trim().is_empty() && s.trim() != "llvm")
            })
        {
            return true;
        }
    }
    false
}

pub(super) fn manifest_is_proc_macro_or_non_rust_lib(raw: &str) -> bool {
    let Ok(doc) = DocumentMut::from_str(raw) else {
        return false;
    };
    let Some(lib) = doc.get("lib").and_then(Item::as_table_like) else {
        return false;
    };
    if lib
        .get("proc-macro")
        .and_then(Item::as_bool)
        .unwrap_or(false)
    {
        return true;
    }
    if let Some(crate_types) = lib.get("crate-type").and_then(Item::as_array) {
        let has_rust_lib = crate_types
            .iter()
            .filter_map(Value::as_str)
            .any(|ct| ct == "lib" || ct == "rlib");
        if !has_rust_lib {
            return true;
        }
    }
    false
}

fn item_to_inline_table(alias: &str, item: &Item) -> Result<InlineTable, String> {
    match item {
        Item::Value(Value::String(s)) => {
            let mut tbl = InlineTable::new();
            tbl.insert("version", Value::from(s.value().as_str()));
            Ok(tbl)
        }
        Item::Value(Value::InlineTable(t)) => Ok(t.clone()),
        Item::Table(t) => Ok(t.clone().into_inline_table()),
        _ => Err(format!(
            "unsupported TOML dependency representation for `{alias}`; failing closed"
        )),
    }
}

fn dep_package_name<'a>(alias: &'a str, tbl: &'a InlineTable) -> &'a str {
    tbl.get("package")
        .and_then(Value::as_str)
        .unwrap_or(alias)
}

fn merge_dep_tables(
    alias: &str,
    mut normal: InlineTable,
    dev: InlineTable,
) -> Result<InlineTable, String> {
    let normal_pkg = dep_package_name(alias, &normal).to_string();
    let dev_pkg = dep_package_name(alias, &dev).to_string();
    if normal_pkg != dev_pkg {
        return Err(format!(
            "conflicting `package` names for dependency `{alias}` (`{normal_pkg}` vs `{dev_pkg}`); failing closed"
        ));
    }

    let normal_opt = normal
        .get("optional")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let dev_opt = dev
        .get("optional")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if normal_opt && !dev_opt {
        return Err(format!(
            "optional normal dependency `{alias}` promoted by dev-dependency would alter feature resolution; failing closed"
        ));
    }

    // Fail closed if normal and dev specify conflicting source locations.
    for key in ["path", "git", "branch", "tag", "rev", "registry"] {
        if let (Some(nv), Some(dv)) = (
            normal.get(key).and_then(Value::as_str),
            dev.get(key).and_then(Value::as_str),
        ) && nv != dv
        {
            return Err(format!(
                "conflicting `{key}` for dependency `{alias}` (`{nv}` vs `{dv}`); failing closed"
            ));
        }
    }
    if (normal.contains_key("path") && dev.contains_key("git"))
        || (normal.contains_key("git") && dev.contains_key("path"))
    {
        return Err(format!(
            "conflicting path/git sources for dependency `{alias}`; failing closed"
        ));
    }

    // Deterministic union of `features`.
    let mut merged_features: Vec<String> = Vec::new();
    let mut seen_features = BTreeSet::new();
    for src in [&normal, &dev] {
        if let Some(arr) = src.get("features").and_then(Value::as_array) {
            for v in arr.iter() {
                let Some(feat) = v.as_str() else {
                    return Err(format!(
                        "non-string feature entry on dependency `{alias}`; failing closed"
                    ));
                };
                if seen_features.insert(feat.to_string()) {
                    merged_features.push(feat.to_string());
                }
            }
        }
    }
    if !merged_features.is_empty() {
        let mut arr = Array::new();
        for f in merged_features {
            arr.push(f);
        }
        normal.insert("features", Value::Array(arr));
    }

    // Merge `default-features` conservatively per Cargo semantics:
    // - explicit `default-features = true` in dev enables default features
    // - non-workspace dev entry omitting `default-features` also requests default features
    let normal_df = normal.get("default-features").and_then(Value::as_bool);
    let dev_df = dev.get("default-features").and_then(Value::as_bool);
    let dev_ws = dev
        .get("workspace")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if dev_df == Some(true) || (normal_df == Some(false) && dev_df.is_none() && !dev_ws) {
        normal.insert("default-features", Value::from(true));
    }

    normal.fmt();
    Ok(normal)
}

/// Sanitize a member `Cargo.toml` for the shadow workspace:
/// - Strip non-lib targets (`[[example]]`, `[[bench]]`, `[[bin]]`, `[[test]]`), `[workspace]`,
///   `[patch]`, and `[profile]`, and disable Cargo auto-discovery of non-lib targets.
/// - Normalize and merge non-cyclic `[dev-dependencies]` into `[dependencies]` by TOML alias key
///   (handling dotted `a.workspace = true`, `[dependencies.a]`, inline tables, string versions,
///   renamed `package = "..."`, and merging `features` / `default-features`), failing closed on
///   conflicting sources or `optional = true` promotions.
pub(super) fn sanitize_member_manifest_with_dev_deps(
    raw: &str,
    cyclic_deps: &BTreeSet<String>,
) -> Result<String, String> {
    let mut doc =
        DocumentMut::from_str(raw).map_err(|e| format!("parse member Cargo.toml: {e}"))?;

    for key in [
        "example",
        "bench",
        "bin",
        "test",
        "workspace",
        "patch",
        "profile",
    ] {
        doc.remove(key);
    }

    if let Some(pkg) = doc.get_mut("package").and_then(Item::as_table_like_mut) {
        pkg.remove("default-run");
        pkg.insert("autobins", Item::Value(Value::from(false)));
        pkg.insert("autoexamples", Item::Value(Value::from(false)));
        pkg.insert("autotests", Item::Value(Value::from(false)));
        pkg.insert("autobenches", Item::Value(Value::from(false)));
    }

    let dev_deps_item = doc.remove("dev-dependencies");
    if let Some(target_tbl) = doc.get_mut("target").and_then(Item::as_table_like_mut) {
        let target_keys: Vec<String> = target_tbl.iter().map(|(k, _)| k.to_string()).collect();
        for tk in target_keys {
            if let Some(sub) = target_tbl.get_mut(&tk).and_then(Item::as_table_like_mut) {
                sub.remove("dev-dependencies");
            }
        }
        // Remove now-empty `[target.<cfg>]` tables cleanly.
        let empty_targets: Vec<String> = target_tbl
            .iter()
            .filter(|(_, v)| v.as_table_like().is_some_and(TableLike::is_empty))
            .map(|(k, _)| k.to_string())
            .collect();
        for tk in empty_targets {
            target_tbl.remove(&tk);
        }
        if target_tbl.is_empty() {
            doc.remove("target");
        }
    }

    if let Some(dev_tbl) = dev_deps_item.as_ref().and_then(Item::as_table_like) {
        let mut to_insert: Vec<(String, Item)> = Vec::new();
        for (alias, dev_item) in dev_tbl.iter() {
            let dev_inline = item_to_inline_table(alias, dev_item)?;
            let pkg_name = dep_package_name(alias, &dev_inline);
            if cyclic_deps.contains(alias) || cyclic_deps.contains(pkg_name) {
                continue;
            }
            to_insert.push((alias.to_string(), dev_item.clone()));
        }

        if !to_insert.is_empty() {
            if !doc.contains_key("dependencies") {
                doc.insert("dependencies", Item::Table(Table::new()));
            }
            let deps = doc
                .get_mut("dependencies")
                .and_then(Item::as_table_like_mut)
                .ok_or_else(|| "[dependencies] is not a TOML table; failing closed".to_string())?;

            for (alias, dev_item) in to_insert {
                if let Some(existing) = deps.get(&alias) {
                    let normal_inline = item_to_inline_table(&alias, existing)?;
                    let dev_inline = item_to_inline_table(&alias, &dev_item)?;
                    let merged = merge_dep_tables(&alias, normal_inline, dev_inline)?;
                    deps.insert(&alias, Item::Value(Value::InlineTable(merged)));
                } else {
                    match dev_item {
                        Item::Table(t) => {
                            let mut inline = t.into_inline_table();
                            inline.fmt();
                            deps.insert(&alias, Item::Value(Value::InlineTable(inline)));
                        }
                        other => {
                            deps.insert(&alias, other);
                        }
                    }
                }
            }
        }
    }

    Ok(doc.to_string())
}

fn rewrite_dep_table_paths(tbl: &mut dyn TableLike, rewrite: &dyn Fn(&str) -> Option<String>) {
    let keys: Vec<String> = tbl.iter().map(|(k, _)| k.to_string()).collect();
    for k in keys {
        if let Some(dep_tbl) = tbl.get_mut(&k).and_then(Item::as_table_like_mut)
            && let Some(path_val) = dep_tbl.get("path").and_then(Item::as_str).map(str::to_string)
            && let Some(new_path) = rewrite(&path_val)
        {
            dep_tbl.insert("path", Item::Value(Value::from(new_path)));
        }
    }
}

pub(super) fn rewrite_member_dep_paths_toml(
    raw: &str,
    rewrite: &dyn Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let mut doc =
        DocumentMut::from_str(raw).map_err(|e| format!("parse Cargo.toml for path rewrite: {e}"))?;
    for section in ["dependencies", "build-dependencies", "dev-dependencies"] {
        if let Some(tbl) = doc.get_mut(section).and_then(Item::as_table_like_mut) {
            rewrite_dep_table_paths(tbl, rewrite);
        }
    }
    if let Some(target_tbl) = doc.get_mut("target").and_then(Item::as_table_like_mut) {
        let tkeys: Vec<String> = target_tbl.iter().map(|(k, _)| k.to_string()).collect();
        for tk in tkeys {
            if let Some(sub) = target_tbl.get_mut(&tk).and_then(Item::as_table_like_mut) {
                for section in ["dependencies", "build-dependencies", "dev-dependencies"] {
                    if let Some(tbl) = sub.get_mut(section).and_then(Item::as_table_like_mut) {
                        rewrite_dep_table_paths(tbl, rewrite);
                    }
                }
            }
        }
    }
    Ok(doc.to_string())
}

pub(super) fn extract_root_workspace_resolver_toml(raw: &str) -> &'static str {
    let Ok(doc) = DocumentMut::from_str(raw) else {
        return "2";
    };
    if let Some(res) = doc
        .get("workspace")
        .and_then(Item::as_table_like)
        .and_then(|ws| ws.get("resolver"))
        .and_then(Item::as_str)
    {
        return match res {
            "1" => "1",
            "3" => "3",
            _ => "2",
        };
    }
    if doc
        .get("package")
        .and_then(Item::as_table_like)
        .and_then(|pkg| pkg.get("edition"))
        .and_then(Item::as_str)
        == Some("2024")
    {
        return "3";
    }
    "2"
}

/// Build `shadow_ws/Cargo.toml`:
/// - If `root_pkg_sanitized` is `Some`, keeps the root `[package]` at the shadow workspace root
///   and merges `[workspace]` + inheritable workspace sections + shadow dev profiles into it.
/// - If `root_pkg_sanitized` is `None` (virtual workspace or bin-only root package), builds a
///   virtual `[workspace]` manifest with the same inheritable sections and shadow dev profiles.
pub(super) fn build_shadow_root_manifest(
    real_root_raw: &str,
    root_pkg_sanitized: Option<&str>,
    member_rel_paths: &[String],
    rewrite_path: &dyn Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let resolver = extract_root_workspace_resolver_toml(real_root_raw);
    let mut doc = if let Some(sanitized_root) = root_pkg_sanitized {
        DocumentMut::from_str(sanitized_root)
            .map_err(|e| format!("parse sanitized root Cargo.toml: {e}"))?
    } else {
        DocumentMut::new()
    };

    let mut ws_tbl = Table::new();
    ws_tbl.insert("resolver", Item::Value(Value::from(resolver)));
    let mut members_arr = Array::new();
    for m in member_rel_paths {
        members_arr.push(m.as_str());
    }
    ws_tbl.insert("members", Item::Value(Value::Array(members_arr)));

    if let Ok(src_doc) = DocumentMut::from_str(real_root_raw) {
        if let Some(src_ws) = src_doc.get("workspace").and_then(Item::as_table_like) {
            for key in ["package", "dependencies", "lints", "metadata"] {
                if let Some(item) = src_ws.get(key) {
                    let mut cloned = item.clone();
                    if key == "dependencies"
                        && let Some(tbl) = cloned.as_table_like_mut()
                    {
                        rewrite_dep_table_paths(tbl, rewrite_path);
                    }
                    ws_tbl.insert(key, cloned);
                }
            }
        }
        if let Some(patch) = src_doc.get("patch") {
            let mut cloned = patch.clone();
            if let Some(patch_tbl) = cloned.as_table_like_mut() {
                let pkeys: Vec<String> = patch_tbl.iter().map(|(k, _)| k.to_string()).collect();
                for pk in pkeys {
                    if let Some(reg_tbl) = patch_tbl.get_mut(&pk).and_then(Item::as_table_like_mut)
                    {
                        rewrite_dep_table_paths(reg_tbl, rewrite_path);
                    }
                }
            }
            doc.insert("patch", cloned);
        }
    }
    doc.insert("workspace", Item::Table(ws_tbl));

    // Apply shadow profile split: `-O1` for workspace crates, `-O2` for third-party deps.
    let mut profile_tbl = Table::new();
    profile_tbl.set_implicit(true);
    let mut dev_tbl = Table::new();
    dev_tbl.insert("opt-level", Item::Value(Value::from(1)));
    let mut pkg_tbl = Table::new();
    pkg_tbl.set_implicit(true);
    let mut star_tbl = Table::new();
    star_tbl.insert("opt-level", Item::Value(Value::from(2)));
    pkg_tbl.insert("*", Item::Table(star_tbl));
    dev_tbl.insert("package", Item::Table(pkg_tbl));
    profile_tbl.insert("dev", Item::Table(dev_tbl));
    doc.insert("profile", Item::Table(profile_tbl));

    Ok(doc.to_string())
}

/// Add `.carnage-generated/__carnage_patch` to `[workspace].members` and set
/// `[profile.dev.package.__carnage_patch] opt-level = 0` via structured TOML editing.
pub(super) fn add_patch_member_to_workspace_toml(
    raw: &str,
    patch_member_rel: &str,
) -> Result<String, String> {
    let mut doc =
        DocumentMut::from_str(raw).map_err(|e| format!("parse shadow Cargo.toml: {e}"))?;
    if let Some(members) = doc
        .get_mut("workspace")
        .and_then(Item::as_table_like_mut)
        .and_then(|ws| ws.get_mut("members"))
        .and_then(Item::as_array_mut)
    {
        let already = members
            .iter()
            .filter_map(Value::as_str)
            .any(|m| m == patch_member_rel);
        if !already {
            members.push(patch_member_rel);
        }
    }
    if let Some(dev_tbl) = doc
        .get_mut("profile")
        .and_then(Item::as_table_like_mut)
        .and_then(|p| p.get_mut("dev"))
        .and_then(Item::as_table_like_mut)
    {
        if !dev_tbl.contains_key("package") {
            let mut pkg_tbl = Table::new();
            pkg_tbl.set_implicit(true);
            dev_tbl.insert("package", Item::Table(pkg_tbl));
        }
        if let Some(pkg_tbl) = dev_tbl.get_mut("package").and_then(Item::as_table_like_mut)
            && !pkg_tbl.contains_key("__carnage_patch")
        {
            let mut patch_prof = Table::new();
            patch_prof.insert("opt-level", Item::Value(Value::from(0)));
            pkg_tbl.insert("__carnage_patch", Item::Table(patch_prof));
        }
    }
    Ok(doc.to_string())
}
