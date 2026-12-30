//! Thin adapter wiring `carnage::test_purity` into `carnage_lint::rules_tiered::audit_tiered_file`.

use std::collections::BTreeSet;

pub use carnage_lint::rules_tiered::{
    CapabilityScope, CrateMeta, EffectiveToggles, HotFinding, PathOverride, TieredOptions,
    WorkspaceTiers, audit_hot_file, audit_tiered_safe_file, format_dispatch_card, glob_match,
    has_forbid_unsafe_code, parse_crate_meta, parse_workspace_tiers, rule_matches_hot,
    rule_matches_key,
};
use syn::File;

pub fn audit_tiered_file(
    crate_name: &str,
    rel_file: &str,
    parsed: &File,
    mut options: TieredOptions,
) -> (Vec<HotFinding>, BTreeSet<String>) {
    if options.impure_test_collector.is_none() {
        options.impure_test_collector = Some(crate::test_purity::collect_impure_unit_tests);
    }
    carnage_lint::rules_tiered::audit_tiered_file(crate_name, rel_file, parsed, options)
}
