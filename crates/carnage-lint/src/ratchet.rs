//! Pure ratchet policy and baseline format.
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const RATCHET_HEADER: &str =
    "# carnage ratchet allowlist (sorted, 1 entry per line, zero line numbers)\n";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RatchetResult {
    pub ok: bool,
    pub tightened: bool,
    pub baseline_count: usize,
    pub current_count: usize,
    pub regressions: Vec<String>,
    pub fixed: Vec<String>,
    pub category_counts: BTreeMap<String, usize>,
}

pub(crate) fn filter_ratchet_keys(
    keys: &BTreeSet<String>,
    categories: &BTreeSet<String>,
) -> BTreeSet<String> {
    if categories.is_empty() {
        return keys.clone();
    }
    keys.iter()
        .filter(|k| {
            k.split_whitespace()
                .next()
                .is_some_and(|cat| categories.contains(cat))
        })
        .cloned()
        .collect()
}

pub fn count_ratchet_categories(keys: &BTreeSet<String>) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for k in keys {
        if let Some(cat) = k.split_whitespace().next() {
            *counts.entry(cat.to_string()).or_insert(0) += 1;
        }
    }
    counts
}

pub fn format_category_breakdown(counts: &BTreeMap<String, usize>) -> String {
    counts
        .iter()
        .filter(|(_, count)| **count > 0)
        .map(|(cat, count)| format!("{count} {cat}"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn format_ratchet_txt(keys: &BTreeSet<String>) -> String {
    format_ratchet_txt_with_locks(keys, &BTreeSet::new())
}

pub fn parse_ratchet_locks(raw: &str) -> BTreeSet<String> {
    raw.lines()
        .filter_map(|line| {
            let category = line
                .trim()
                .strip_prefix("# lock ")?
                .strip_suffix("=0")?
                .trim();
            (!category.is_empty() && !category.contains(char::is_whitespace))
                .then(|| category.to_owned())
        })
        .collect()
}

pub fn format_ratchet_txt_with_locks(keys: &BTreeSet<String>, locks: &BTreeSet<String>) -> String {
    let mut out = String::from(RATCHET_HEADER);
    for category in locks {
        out.push_str("# lock ");
        out.push_str(category);
        out.push_str("=0\n");
    }
    for k in keys {
        out.push_str(k);
        out.push('\n');
    }
    out
}

pub fn parse_ratchet_txt(raw: &str) -> BTreeSet<String> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

pub fn evaluate_ratchet(allowed: &BTreeSet<String>, current: &BTreeSet<String>) -> RatchetResult {
    evaluate_ratchet_with_locks(allowed, &BTreeSet::new(), current)
}

pub fn evaluate_ratchet_with_locks(
    allowed: &BTreeSet<String>,
    locks: &BTreeSet<String>,
    current: &BTreeSet<String>,
) -> RatchetResult {
    let category_counts = count_ratchet_categories(current);
    let mut regressions: Vec<String> = current.difference(allowed).cloned().collect();
    for cat in locks {
        if let Some(n) = category_counts.get(cat) {
            regressions.push(format!("lock {cat}=0 violated ({n} present)"));
        }
    }
    let fixed: Vec<String> = allowed.difference(current).cloned().collect();
    let ok = regressions.is_empty();
    let tightened = ok && !fixed.is_empty();
    RatchetResult {
        ok,
        tightened,
        baseline_count: allowed.len(),
        current_count: current.len(),
        regressions,
        fixed,
        category_counts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_override_allowed_entries() {
        let current = BTreeSet::from(["unsafe a".into(), "unsafe b".into()]);
        let locks = parse_ratchet_locks("# lock unsafe=0\n# lock panic=0\n");
        let result = evaluate_ratchet_with_locks(&current, &locks, &current);
        assert!(!result.ok);
        assert_eq!(result.regressions, ["lock unsafe=0 violated (2 present)"]);
    }

    #[test]
    fn filter_ratchet_keys_scopes_to_selected_categories() {
        let keys = BTreeSet::from([
            "pub_fanout a".to_string(),
            "monolith src/lib.rs".to_string(),
            "panic src/lib.rs::f".to_string(),
        ]);
        let selected = BTreeSet::from(["pub_fanout".to_string(), "monolith".to_string()]);
        let filtered = filter_ratchet_keys(&keys, &selected);
        assert_eq!(
            filtered,
            BTreeSet::from(["pub_fanout a".to_string(), "monolith src/lib.rs".to_string()])
        );
        assert_eq!(filter_ratchet_keys(&keys, &BTreeSet::new()), keys);
    }
}
