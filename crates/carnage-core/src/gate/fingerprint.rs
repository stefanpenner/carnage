use std::collections::BTreeMap;

use quote::ToTokens;
use syn::visit::Visit;
use syn::{Item, Visibility};

use super::*;

pub fn fingerprint_source(source: &str) -> Result<FileFingerprint, String> {
    let file: File = syn::parse_file(source).map_err(|e| format!("parse error: {e}"))?;

    let mut iface_hasher = blake3::Hasher::new();
    let mut private_bodies = BTreeMap::new();
    let mut private_sigs = BTreeMap::new();
    let mut test_bodies = BTreeMap::new();

    // If the file invokes `line!()` or `column!()` anywhere, whitespace or single-space column
    // shifts change runtime behavior; hash raw source bytes so even pure whitespace edits fail closed!
    if has_source_location_macro(&file) {
        iface_hasher.update(b"RAW_SOURCE_LOC:");
        iface_hasher.update(source.as_bytes());
        iface_hasher.update(b"\n");
    }

    // Hash crate-level inner attributes (#![...])
    for attr in &file.attrs {
        iface_hasher.update(b"CRATE_ATTR:");
        iface_hasher.update(attr.to_token_stream().to_string().as_bytes());
        iface_hasher.update(b"\n");
    }

    let macro_ctx = collect_file_macro_context(&file);
    let mut body_counts = BTreeMap::new();
    let mut test_counts = BTreeMap::new();
    collect_candidate_counts(
        &file.items,
        "",
        false,
        &macro_ctx,
        &mut body_counts,
        &mut test_counts,
    );

    hash_items(
        &file.items,
        "",
        false,
        &macro_ctx,
        &body_counts,
        &test_counts,
        &mut iface_hasher,
        &mut private_bodies,
        &mut private_sigs,
        &mut test_bodies,
    );

    let mut ext_hasher = ExternalRefHasher {
        hasher: blake3::Hasher::new(),
    };
    ext_hasher.visit_file(&file);

    Ok(FileFingerprint {
        interface_hash: iface_hasher.finalize().to_hex().to_string(),
        private_bodies,
        private_sigs,
        test_bodies,
        external_refs_hash: ext_hasher.hasher.finalize().to_hex().to_string(),
    })
}

fn join_qual_name(mod_prefix: &str, leaf: &str) -> String {
    if mod_prefix.is_empty() {
        leaf.to_string()
    } else {
        let mut s = String::with_capacity(mod_prefix.len() + 2 + leaf.len());
        s.push_str(mod_prefix);
        s.push_str("::");
        s.push_str(leaf);
        s
    }
}

fn join_method_qual_name(mod_prefix: &str, self_ty: &str, method: &str) -> String {
    let cap = if mod_prefix.is_empty() {
        self_ty.len() + 2 + method.len()
    } else {
        mod_prefix.len() + 2 + self_ty.len() + 2 + method.len()
    };
    let mut s = String::with_capacity(cap);
    if !mod_prefix.is_empty() {
        s.push_str(mod_prefix);
        s.push_str("::");
    }
    s.push_str(self_ty);
    s.push_str("::");
    s.push_str(method);
    s
}

fn record_impl_candidate_counts(
    item_impl: &syn::ItemImpl,
    mod_prefix: &str,
    macro_ctx: &FileMacroContext,
    body_counts: &mut BTreeMap<String, usize>,
) {
    let Some(self_ty_str) = is_eligible_inherent_impl(item_impl) else {
        return;
    };
    for ii in &item_impl.items {
        if let syn::ImplItem::Fn(m) = ii
            && m.defaultness.is_none()
            && check_sig_and_body_eligibility_with_macros(
                &m.vis,
                &m.attrs,
                &m.sig,
                &m.block,
                Some(macro_ctx),
            )
            .is_ok()
        {
            let m_ident = strip_raw_ident(&m.sig.ident);
            let qual_name = join_method_qual_name(mod_prefix, &self_ty_str, &m_ident);
            *body_counts.entry(qual_name).or_insert(0) += 1;
        }
    }
}

fn is_plain_inline_mod(m: &syn::ItemMod) -> bool {
    m.unsafety.is_none()
        && m.ident.to_string().is_ascii()
        && m.attrs.is_empty()
        && m.content.is_some()
}

fn hash_isolated_test(
    item_fn: &ItemFn,
    mod_prefix: &str,
    test_counts: &BTreeMap<String, usize>,
    iface_hasher: &mut blake3::Hasher,
    test_bodies: &mut BTreeMap<String, String>,
) {
    let qual_name = join_qual_name(mod_prefix, &item_fn.sig.ident.to_string());
    if test_counts.get(&qual_name).copied().unwrap_or(0) != 1 {
        iface_hasher.update(b"DUP_TEST_ITEM:");
        iface_hasher.update(item_fn.to_token_stream().to_string().as_bytes());
        iface_hasher.update(b"\n");
        return;
    }
    iface_hasher.update(b"ISOLATED_TEST:");
    for attr in &item_fn.attrs {
        iface_hasher.update(attr.to_token_stream().to_string().as_bytes());
    }
    iface_hasher.update(item_fn.vis.to_token_stream().to_string().as_bytes());
    iface_hasher.update(b" ");
    iface_hasher.update(item_fn.sig.to_token_stream().to_string().as_bytes());
    iface_hasher.update(b"\n");
    test_bodies.insert(qual_name, hash_block(&item_fn.block));
}

fn collect_candidate_counts(
    items: &[Item],
    mod_prefix: &str,
    in_cfg_test: bool,
    macro_ctx: &FileMacroContext,
    body_counts: &mut BTreeMap<String, usize>,
    test_counts: &mut BTreeMap<String, usize>,
) {
    if has_tait(items) {
        return;
    }
    for item in items {
        if in_cfg_test {
            match item {
                Item::Fn(item_fn)
                    if check_test_isolation_eligibility_with_macros(item_fn, Some(macro_ctx))
                        .is_ok() =>
                {
                    let qual_name = join_qual_name(mod_prefix, &item_fn.sig.ident.to_string());
                    *test_counts.entry(qual_name).or_insert(0) += 1;
                }
                Item::Mod(m)
                    if (matches!(m.vis, Visibility::Inherited) && is_plain_inline_mod(m))
                        || is_cfg_test_mod(m) =>
                {
                    let next = join_qual_name(mod_prefix, &strip_raw_ident(&m.ident));
                    if let Some((_, sub)) = &m.content {
                        collect_candidate_counts(sub, &next, true, macro_ctx, body_counts, test_counts);
                    }
                }
                _ => {}
            }
            continue;
        }

        match item {
            Item::Fn(item_fn)
                if check_test_isolation_eligibility_with_macros(item_fn, Some(macro_ctx)).is_ok() =>
            {
                let qual_name = join_qual_name(mod_prefix, &item_fn.sig.ident.to_string());
                *test_counts.entry(qual_name).or_insert(0) += 1;
            }
            Item::Fn(item_fn)
                if check_sig_and_body_eligibility_with_macros(
                    &item_fn.vis,
                    &item_fn.attrs,
                    &item_fn.sig,
                    &item_fn.block,
                    Some(macro_ctx),
                )
                .is_ok() =>
            {
                let qual_name = join_qual_name(mod_prefix, &strip_raw_ident(&item_fn.sig.ident));
                *body_counts.entry(qual_name).or_insert(0) += 1;
            }
            Item::Mod(m) if is_cfg_test_mod(m) || is_plain_inline_mod(m) => {
                let next = join_qual_name(mod_prefix, &strip_raw_ident(&m.ident));
                let cfg_t = is_cfg_test_mod(m);
                if let Some((_, sub)) = &m.content {
                    collect_candidate_counts(sub, &next, cfg_t, macro_ctx, body_counts, test_counts);
                }
            }
            Item::Impl(item_impl) => {
                record_impl_candidate_counts(item_impl, mod_prefix, macro_ctx, body_counts);
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn hash_cfg_test_item(
    item: &Item,
    mod_prefix: &str,
    macro_ctx: &FileMacroContext,
    body_counts: &BTreeMap<String, usize>,
    test_counts: &BTreeMap<String, usize>,
    iface_hasher: &mut blake3::Hasher,
    private_bodies: &mut BTreeMap<String, String>,
    private_sigs: &mut BTreeMap<String, String>,
    test_bodies: &mut BTreeMap<String, String>,
) {
    match item {
        Item::Fn(item_fn)
            if check_test_isolation_eligibility_with_macros(item_fn, Some(macro_ctx)).is_ok() =>
        {
            hash_isolated_test(item_fn, mod_prefix, test_counts, iface_hasher, test_bodies);
        }
        Item::Mod(item_mod)
            if (matches!(item_mod.vis, Visibility::Inherited) && is_plain_inline_mod(item_mod))
                || is_cfg_test_mod(item_mod) =>
        {
            iface_hasher.update(b"TEST_MOD:");
            for attr in &item_mod.attrs {
                iface_hasher.update(attr.to_token_stream().to_string().as_bytes());
            }
            iface_hasher.update(item_mod.ident.to_string().as_bytes());
            iface_hasher.update(b"{\n");
            let next = join_qual_name(mod_prefix, &strip_raw_ident(&item_mod.ident));
            if let Some((_, sub)) = &item_mod.content {
                hash_items(
                    sub,
                    &next,
                    true,
                    macro_ctx,
                    body_counts,
                    test_counts,
                    iface_hasher,
                    private_bodies,
                    private_sigs,
                    test_bodies,
                );
            }
            iface_hasher.update(b"}\n");
        }
        other => {
            iface_hasher.update(b"TEST_MOD_ITEM:");
            iface_hasher.update(other.to_token_stream().to_string().as_bytes());
            iface_hasher.update(b"\n");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn hash_inherent_impl_item(
    item_impl: &syn::ItemImpl,
    mod_prefix: &str,
    macro_ctx: &FileMacroContext,
    body_counts: &BTreeMap<String, usize>,
    iface_hasher: &mut blake3::Hasher,
    private_bodies: &mut BTreeMap<String, String>,
    private_sigs: &mut BTreeMap<String, String>,
) {
    let Some(self_ty_str) = is_eligible_inherent_impl(item_impl) else {
        iface_hasher.update(b"ITEM:");
        iface_hasher.update(item_impl.to_token_stream().to_string().as_bytes());
        iface_hasher.update(b"\n");
        return;
    };
    iface_hasher.update(b"INHERENT_IMPL:");
    for attr in &item_impl.attrs {
        iface_hasher.update(attr.to_token_stream().to_string().as_bytes());
    }
    iface_hasher.update(item_impl.generics.to_token_stream().to_string().as_bytes());
    iface_hasher.update(b" ");
    iface_hasher.update(item_impl.self_ty.to_token_stream().to_string().as_bytes());
    if let Some(wc) = &item_impl.generics.where_clause {
        iface_hasher.update(b" ");
        iface_hasher.update(wc.to_token_stream().to_string().as_bytes());
    }
    iface_hasher.update(b"{\n");
    for ii in &item_impl.items {
        match ii {
            syn::ImplItem::Fn(m)
                if m.defaultness.is_none()
                    && check_sig_and_body_eligibility_with_macros(
                        &m.vis,
                        &m.attrs,
                        &m.sig,
                        &m.block,
                        Some(macro_ctx),
                    )
                    .is_ok() =>
            {
                let m_ident = strip_raw_ident(&m.sig.ident);
                let qual_name = join_method_qual_name(mod_prefix, &self_ty_str, &m_ident);
                if body_counts.get(&qual_name).copied().unwrap_or(0) != 1 {
                    iface_hasher.update(b"DUP_IMPL_METHOD:");
                    iface_hasher.update(m.to_token_stream().to_string().as_bytes());
                    iface_hasher.update(b"\n");
                    continue;
                }
                iface_hasher.update(b"ISOLATED_METHOD:");
                for attr in &m.attrs {
                    iface_hasher.update(attr.to_token_stream().to_string().as_bytes());
                }
                iface_hasher.update(m.vis.to_token_stream().to_string().as_bytes());
                iface_hasher.update(b" ");
                let sig_str = m.sig.to_token_stream().to_string();
                iface_hasher.update(sig_str.as_bytes());
                iface_hasher.update(b"\n");

                let body_h = hash_block(&m.block);
                private_bodies.insert(qual_name.clone(), body_h);
                private_sigs.insert(qual_name, sig_str);
            }
            other => {
                iface_hasher.update(b"IMPL_ITEM:");
                iface_hasher.update(other.to_token_stream().to_string().as_bytes());
                iface_hasher.update(b"\n");
            }
        }
    }
    iface_hasher.update(b"}\n");
}

fn hash_isolated_fn_item(
    item_fn: &syn::ItemFn,
    mod_prefix: &str,
    body_counts: &BTreeMap<String, usize>,
    iface_hasher: &mut blake3::Hasher,
    private_bodies: &mut BTreeMap<String, String>,
    private_sigs: &mut BTreeMap<String, String>,
) {
    let qual_name = join_qual_name(mod_prefix, &strip_raw_ident(&item_fn.sig.ident));
    if body_counts.get(&qual_name).copied().unwrap_or(0) != 1 {
        iface_hasher.update(b"DUP_FN_ITEM:");
        iface_hasher.update(item_fn.to_token_stream().to_string().as_bytes());
        iface_hasher.update(b"\n");
        return;
    }
    iface_hasher.update(b"ISOLATED_FN:");
    for attr in &item_fn.attrs {
        iface_hasher.update(attr.to_token_stream().to_string().as_bytes());
    }
    iface_hasher.update(item_fn.vis.to_token_stream().to_string().as_bytes());
    iface_hasher.update(b" ");
    let sig_str = item_fn.sig.to_token_stream().to_string();
    iface_hasher.update(sig_str.as_bytes());
    iface_hasher.update(b"\n");

    let body_h = hash_block(&item_fn.block);
    private_bodies.insert(qual_name.clone(), body_h);
    private_sigs.insert(qual_name, sig_str);
}

#[allow(clippy::too_many_arguments)]
fn hash_prod_mod_item(
    item_mod: &syn::ItemMod,
    mod_prefix: &str,
    macro_ctx: &FileMacroContext,
    body_counts: &BTreeMap<String, usize>,
    test_counts: &BTreeMap<String, usize>,
    iface_hasher: &mut blake3::Hasher,
    private_bodies: &mut BTreeMap<String, String>,
    private_sigs: &mut BTreeMap<String, String>,
    test_bodies: &mut BTreeMap<String, String>,
) {
    let is_plain_inline = item_mod.unsafety.is_none()
        && item_mod.ident.to_string().is_ascii()
        && item_mod.attrs.is_empty()
        && item_mod.content.is_some();
    if is_cfg_test_mod(item_mod) || is_plain_inline {
        let is_test = is_cfg_test_mod(item_mod);
        if is_test {
            iface_hasher.update(b"CFG_TEST_MOD:");
            for attr in &item_mod.attrs {
                iface_hasher.update(attr.to_token_stream().to_string().as_bytes());
            }
        } else {
            iface_hasher.update(b"INLINE_MOD:");
            iface_hasher.update(item_mod.vis.to_token_stream().to_string().as_bytes());
            iface_hasher.update(b" ");
        }
        iface_hasher.update(item_mod.ident.to_string().as_bytes());
        iface_hasher.update(b"{\n");
        let next_prefix = join_qual_name(mod_prefix, &strip_raw_ident(&item_mod.ident));
        if let Some((_, sub_items)) = &item_mod.content {
            hash_items(
                sub_items,
                &next_prefix,
                is_test,
                macro_ctx,
                body_counts,
                test_counts,
                iface_hasher,
                private_bodies,
                private_sigs,
                test_bodies,
            );
        }
        iface_hasher.update(b"}\n");
    } else {
        iface_hasher.update(b"OPAQUE_MOD:");
        iface_hasher.update(item_mod.to_token_stream().to_string().as_bytes());
        iface_hasher.update(b"\n");
    }
}

#[allow(clippy::too_many_arguments)]
fn hash_items(
    items: &[Item],
    mod_prefix: &str,
    in_cfg_test: bool,
    macro_ctx: &FileMacroContext,
    body_counts: &BTreeMap<String, usize>,
    test_counts: &BTreeMap<String, usize>,
    iface_hasher: &mut blake3::Hasher,
    private_bodies: &mut BTreeMap<String, String>,
    private_sigs: &mut BTreeMap<String, String>,
    test_bodies: &mut BTreeMap<String, String>,
) {
    if has_tait(items) {
        for item in items {
            iface_hasher.update(b"TAIT_MOD_ITEM:");
            iface_hasher.update(item.to_token_stream().to_string().as_bytes());
            iface_hasher.update(b"\n");
        }
        return;
    }
    for item in items {
        if in_cfg_test {
            hash_cfg_test_item(
                item, mod_prefix, macro_ctx, body_counts, test_counts, iface_hasher,
                private_bodies, private_sigs, test_bodies,
            );
            continue;
        }
        match item {
            Item::Fn(item_fn)
                if check_test_isolation_eligibility_with_macros(item_fn, Some(macro_ctx))
                    .is_ok() =>
            {
                hash_isolated_test(item_fn, mod_prefix, test_counts, iface_hasher, test_bodies);
            }
            Item::Fn(item_fn)
                if check_sig_and_body_eligibility_with_macros(
                    &item_fn.vis, &item_fn.attrs, &item_fn.sig, &item_fn.block, Some(macro_ctx),
                )
                .is_ok() =>
            {
                hash_isolated_fn_item(
                    item_fn, mod_prefix, body_counts, iface_hasher, private_bodies, private_sigs,
                );
            }
            Item::Mod(item_mod) => {
                hash_prod_mod_item(
                    item_mod, mod_prefix, macro_ctx, body_counts, test_counts, iface_hasher,
                    private_bodies, private_sigs, test_bodies,
                );
            }
            Item::Impl(item_impl) => {
                hash_inherent_impl_item(
                    item_impl, mod_prefix, macro_ctx, body_counts, iface_hasher, private_bodies,
                    private_sigs,
                );
            }
            other => {
                iface_hasher.update(b"ITEM:");
                iface_hasher.update(other.to_token_stream().to_string().as_bytes());
                iface_hasher.update(b"\n");
            }
        }
    }
}

/// Compare previous and current fingerprints to decide whether body-only or test-only fast path is sound.
pub fn evaluate_gate(prev: &FileFingerprint, curr: &FileFingerprint) -> GateDecision {
    if prev.interface_hash != curr.interface_hash {
        return GateDecision::Fallback {
            reason: "interface hash changed (signature, pub item, RPIT, const, generic, macro, or module edit)".into(),
        };
    }
    if prev.private_bodies.len() != curr.private_bodies.len() {
        return GateDecision::Fallback {
            reason: "set of private functions changed".into(),
        };
    }
    if prev.test_bodies.len() != curr.test_bodies.len() {
        return GateDecision::Fallback {
            reason: "set of test functions changed".into(),
        };
    }
    let mut changed_fns = Vec::new();
    for (name, new_hash) in &curr.private_bodies {
        match prev.private_bodies.get(name) {
            Some(old_hash) if old_hash == new_hash => {}
            Some(_) => changed_fns.push(name.clone()),
            None => {
                return GateDecision::Fallback {
                    reason: format!("new private function added: {name}"),
                };
            }
        }
    }
    let mut changed_tests = Vec::new();
    for (name, new_hash) in &curr.test_bodies {
        match prev.test_bodies.get(name) {
            Some(old_hash) if old_hash == new_hash => {}
            Some(_) => changed_tests.push(name.clone()),
            None => {
                return GateDecision::Fallback {
                    reason: format!("new test function added: {name}"),
                };
            }
        }
    }
    match (changed_fns.is_empty(), changed_tests.is_empty()) {
        (true, true) => GateDecision::NoChange,
        (false, true) => GateDecision::BodyOnly { changed_fns },
        (true, false) => GateDecision::TestOnly { changed_tests },
        (false, false) => GateDecision::Fallback {
            reason: "both production and test bodies changed".into(),
        },
    }
}

/// Computes a deterministic 16-char lowercase hex SVH (Strict Version Hash) from the
/// interface hashes of all source files in a crate.
///
/// Sorts entries deterministically by relative path, hashes `(rel_path, fp.interface_hash)`
/// with BLAKE3, takes the first 8 bytes as `u64` (forcing `| 1` if 0 so it is always
/// non-zero), and formats as 16 lowercase hex chars.
pub fn crate_interface_svh_hex(files: &[(&str, &FileFingerprint)]) -> String {
    let mut sorted: Vec<(&str, &str)> = files
        .iter()
        .map(|(rel_path, fp)| (*rel_path, fp.interface_hash.as_str()))
        .collect();
    sorted.sort_unstable();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"carnage-crate-interface-svh-v1\n");
    for (rel_path, iface_hash) in sorted {
        hasher.update(&(rel_path.len() as u64).to_le_bytes());
        hasher.update(rel_path.as_bytes());
        hasher.update(b"\0");
        hasher.update(iface_hash.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let raw = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let svh = if raw == 0 { raw | 1 } else { raw };
    format!("{svh:016x}")
}

