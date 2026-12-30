//! Pure sans-IO OS profile parser (`/usr/bin/sample`, `perf script`) and `hot = true`
//! recommendation / `Cargo.toml` patcher for `carnage profile`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ProfileAction {
    AddHot,
    KeepHot,
    RemoveHot,
    Watch,
    Cold,
}

impl ProfileAction {
    pub fn applied_hot(self, prune: bool) -> Option<bool> {
        match self {
            Self::AddHot => Some(true),
            Self::RemoveHot if prune => Some(false),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::AddHot => "ADD hot=true",
            Self::KeepHot => "KEEP hot=true",
            Self::RemoveHot => "REMOVE hot=true",
            Self::Watch => "WATCH (1-5%)",
            Self::Cold => "cold",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CrateProfileHit {
    pub crate_name: String,
    pub lib_name: String,
    pub currently_hot: bool,
    pub self_samples: usize,
    pub pct: f64,
    pub action: ProfileAction,
    /// Top hot modules inferred from top symbols (second path segment, e.g. `analyze`, `gate`).
    pub hot_modules: Vec<String>,
    pub top_symbols: Vec<(String, usize)>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProfileReport {
    pub total_samples: usize,
    pub workspace_samples: usize,
    pub crates: Vec<CrateProfileHit>,
}

/// Parses macOS `/usr/bin/sample` call graph text into `(self_counts, stack_attributed_samples)`.
///
/// Each exclusive leaf sample is recorded both under its raw leaf symbol and under its full
/// call stack (leaf-to-root) so third-party / libc leaf samples can be attributed to the
/// innermost workspace crate frame that called them.
pub fn parse_macos_sample_stacks(text: &str) -> Vec<(Vec<String>, usize)> {
    let mut in_graph = false;
    // Stack of (indent_col, total_count, children_sum, symbol)
    let mut stack: Vec<(usize, usize, usize, String)> = Vec::new();
    let mut samples: Vec<(Vec<String>, usize)> = Vec::new();

    let flush_top = |stack: &mut Vec<(usize, usize, usize, String)>,
                     out: &mut Vec<(Vec<String>, usize)>| {
        if let Some((_, total, child_sum, sym)) = stack.pop() {
            let exclusive = total.saturating_sub(child_sum);
            if exclusive > 0 && !sym.is_empty() {
                let mut chain = Vec::with_capacity(stack.len() + 1);
                chain.push(sym);
                for frame in stack.iter().rev() {
                    if !frame.3.is_empty() {
                        chain.push(frame.3.clone());
                    }
                }
                out.push((chain, exclusive));
            }
            if let Some(parent) = stack.last_mut() {
                parent.2 = parent.2.saturating_add(total);
            }
        }
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "Call graph:" {
            in_graph = true;
            continue;
        }
        if !in_graph {
            continue;
        }
        if trimmed.is_empty()
            || trimmed.starts_with("Total number in stack")
            || trimmed.starts_with("Sort by top of stack")
        {
            while !stack.is_empty() {
                flush_top(&mut stack, &mut samples);
            }
            if trimmed.starts_with("Total number in stack")
                || trimmed.starts_with("Sort by top of stack")
            {
                break;
            }
            continue;
        }

        let Some(digit_pos) = line.find(|c: char| c.is_ascii_digit()) else {
            continue;
        };
        let prefix = &line[..digit_pos];
        if !prefix
            .chars()
            .all(|c| matches!(c, ' ' | '+' | '!' | ':' | '|'))
        {
            continue;
        }
        let rest = &line[digit_pos..];
        let Some((num_str, sym_part)) = rest.split_once(' ') else {
            continue;
        };
        let Ok(count) = num_str.parse::<usize>() else {
            continue;
        };

        let sym = sym_part
            .split("  (in ")
            .next()
            .unwrap_or(sym_part)
            .trim()
            .to_string();

        while stack.last().is_some_and(|top| top.0 >= digit_pos) {
            flush_top(&mut stack, &mut samples);
        }
        stack.push((digit_pos, count, 0, sym));
    }

    while !stack.is_empty() {
        flush_top(&mut stack, &mut samples);
    }
    samples
}

pub fn parse_macos_sample(text: &str) -> BTreeMap<String, usize> {
    let mut self_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (chain, count) in parse_macos_sample_stacks(text) {
        if let Some(leaf) = chain.first() {
            *self_counts.entry(leaf.clone()).or_insert(0) += count;
        }
    }
    self_counts
}

/// Parses `perf script` or collapsed-stack text (`main;crate::hot 10`) into leaf-to-root stacks.
pub fn parse_perf_or_collapsed_stacks(text: &str) -> Vec<(Vec<String>, usize)> {
    let mut out: Vec<(Vec<String>, usize)> = Vec::new();
    let mut cur_stack: Vec<String> = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !cur_stack.is_empty() {
                out.push((std::mem::take(&mut cur_stack), 1));
            }
            continue;
        }
        // Collapsed stack format: `main;crate::hot_fn 42`
        if !line.starts_with(' ')
            && !line.starts_with('\t')
            && let Some((stack_part, num_part)) = trimmed.rsplit_once(' ')
            && let Ok(n) = num_part.parse::<usize>()
            && stack_part.contains(';')
        {
            let chain: Vec<String> = stack_part
                .split(';')
                .rev()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !chain.is_empty() {
                out.push((chain, n));
            }
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            if !cur_stack.is_empty() {
                out.push((std::mem::take(&mut cur_stack), 1));
            }
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let _addr = parts.next();
        if let Some(raw_sym) = parts.next() {
            let clean = raw_sym.split('+').next().unwrap_or(raw_sym).to_string();
            if !clean.is_empty() {
                cur_stack.push(clean);
            }
        }
    }
    if !cur_stack.is_empty() {
        out.push((cur_stack, 1));
    }
    out
}

/// Auto-detects profile text format (`sample` vs `perf`/collapsed) and extracts leaf-to-root stacks.
pub fn parse_profile_stacks(text: &str) -> Vec<(Vec<String>, usize)> {
    if text.contains("Call graph:") {
        parse_macos_sample_stacks(text)
    } else {
        parse_perf_or_collapsed_stacks(text)
    }
}

/// Auto-detects profile text format (`sample` vs `perf`/collapsed) and extracts leaf self samples.
pub fn parse_profile_text(text: &str) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for (chain, n) in parse_profile_stacks(text) {
        if let Some(leaf) = chain.first() {
            *counts.entry(leaf.clone()).or_insert(0) += n;
        }
    }
    counts
}

/// Best-effort readable symbol label from Rust v0 mangled (`_R...`), legacy (`_ZN...`), or plain names.
fn readable_symbol(sym: &str) -> String {
    if !sym.starts_with("_R") && !sym.starts_with("_ZN") && !sym.starts_with("__ZN") {
        return sym.to_string();
    }
    // Extract length-prefixed ASCII identifier tokens (`<digits><ident>`).
    let bytes = sym.as_bytes();
    let mut i = 0usize;
    let mut parts: Vec<&str> = Vec::new();
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let num_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if let Ok(len) = sym[num_start..i].parse::<usize>()
                && len >= 2
                && i + len <= bytes.len()
            {
                let seg = &sym[i..i + len];
                if seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && !seg.starts_with("Cs")
                {
                    parts.push(seg);
                    i += len;
                    continue;
                }
            }
        }
        i += 1;
    }
    if parts.is_empty() {
        sym.to_string()
    } else {
        parts.join("::")
    }
}

fn match_symbol_to_crate<'a>(
    sym: &str,
    crates: &'a [(String, Vec<String>, bool)],
) -> Option<&'a (String, Vec<String>, bool)> {
    let norm = sym.trim_start_matches('_').trim_start_matches('<');
    let first_seg = norm.split("::").next().unwrap_or("");
    for c in crates {
        if first_seg == c.0 || c.1.iter().any(|t| first_seg == t) {
            return Some(c);
        }
    }
    if sym.starts_with("_R") || sym.starts_with("_ZN") || sym.starts_with("__ZN") {
        for c in crates {
            for t in &c.1 {
                let v0 = format!("_{}{}", t.len(), t);
                let leg = format!("ZN{}{}", t.len(), t);
                if sym.contains(&v0) || sym.contains(&leg) {
                    return Some(c);
                }
            }
        }
    }
    for c in crates {
        let pat_name = format!("{}::", c.0);
        if norm.contains(&pat_name) || c.1.iter().any(|t| norm.contains(&format!("{t}::"))) {
            return Some(c);
        }
    }
    None
}

/// Attributes call-stack samples to the innermost workspace crate frame on each stack,
/// so time spent inside third-party libs (`syn`, `malloc`, `std`) credits the calling workspace crate.
pub fn attribute_stacks_to_workspace_crates(
    stacks: &[(Vec<String>, usize)],
    crates: &[(String, Vec<String>, bool)],
) -> ProfileReport {
    let total_samples: usize = stacks.iter().map(|(_, n)| *n).sum();
    let mut per_crate_total: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_crate_syms: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut workspace_samples = 0usize;

    for (chain, count) in stacks {
        for frame in chain {
            if let Some((cname, _, _)) = match_symbol_to_crate(frame, crates) {
                workspace_samples += *count;
                *per_crate_total.entry(cname.clone()).or_insert(0) += *count;
                *per_crate_syms
                    .entry(cname.clone())
                    .or_default()
                    .entry(readable_symbol(frame))
                    .or_insert(0) += *count;
                break;
            }
        }
    }

    let denom = total_samples.max(1) as f64;
    let mut hits: Vec<CrateProfileHit> = crates
        .iter()
        .map(|(cname, targets, currently_hot)| {
            let lname = targets
                .first()
                .cloned()
                .unwrap_or_else(|| cname.replace('-', "_"));
            let self_s = *per_crate_total.get(cname).unwrap_or(&0);
            let pct = (self_s as f64 / denom) * 100.0;
            let action = if pct >= 5.0 {
                if *currently_hot {
                    ProfileAction::KeepHot
                } else {
                    ProfileAction::AddHot
                }
            } else if pct >= 1.0 {
                if *currently_hot {
                    ProfileAction::KeepHot
                } else {
                    ProfileAction::Watch
                }
            } else if *currently_hot && workspace_samples < 20 {
                ProfileAction::KeepHot
            } else if *currently_hot {
                ProfileAction::RemoveHot
            } else {
                ProfileAction::Cold
            };
            let mut syms: Vec<(String, usize)> = per_crate_syms
                .remove(cname)
                .unwrap_or_default()
                .into_iter()
                .collect();
            syms.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            syms.truncate(5);
            let mut hot_modules = Vec::new();
            for (sym, _) in &syms {
                // Legacy Rust hashes are not function names.
                let path = match sym.rsplit_once("::h") {
                    Some((path, hash))
                        if hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) =>
                    {
                        path
                    }
                    _ => sym,
                };
                let parts: Vec<&str> = path.split("::").collect();
                if let Some(pos) = parts
                    .iter()
                    .position(|&p| p == cname || targets.iter().any(|t| t == p))
                    && parts.get(pos + 2).is_some_and(|seg| !seg.is_empty())
                    && let Some(&mod_seg) = parts.get(pos + 1)
                    && mod_seg != "main"
                    && !mod_seg.is_empty()
                    && mod_seg
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    && !hot_modules.iter().any(|m: &String| m == mod_seg)
                {
                    hot_modules.push(mod_seg.to_string());
                }
            }
            CrateProfileHit {
                crate_name: cname.clone(),
                lib_name: lname,
                currently_hot: *currently_hot,
                self_samples: self_s,
                pct: (pct * 10.0).round() / 10.0,
                action,
                hot_modules,
                top_symbols: syms,
            }
        })
        .collect();

    hits.sort_by(|a, b| {
        b.self_samples
            .cmp(&a.self_samples)
            .then_with(|| a.crate_name.cmp(&b.crate_name))
    });

    ProfileReport {
        total_samples,
        workspace_samples,
        crates: hits,
    }
}

/// Attributes flat leaf self-time samples to workspace crates.
pub fn attribute_to_workspace_crates(
    self_samples: &BTreeMap<String, usize>,
    crates: &[(String, Vec<String>, bool)],
) -> ProfileReport {
    let stacks: Vec<(Vec<String>, usize)> = self_samples
        .iter()
        .map(|(s, &n)| (vec![s.clone()], n))
        .collect();
    attribute_stacks_to_workspace_crates(&stacks, crates)
}

/// Pure, idempotent patcher for `[package.metadata.carnage]` `hot = ...` in `Cargo.toml`.
/// When `hot_modules` is non-empty, writes scoped `hot = ["mod1", ...]` instead of whole-crate `hot = true`.
pub fn patch_cargo_toml_hot_scoped(raw: &str, hot: bool, hot_modules: &[String]) -> String {
    let hot_line = if !hot {
        None
    } else if hot_modules.is_empty() {
        Some("hot = true".to_string())
    } else {
        let joined = hot_modules
            .iter()
            .map(|m| format!("\"{m}\""))
            .collect::<Vec<_>>()
            .join(", ");
        Some(format!("hot = [{joined}]"))
    };
    let header = "[package.metadata.carnage]";
    let lines: Vec<&str> = raw.lines().collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 3);
    let mut found_section = false;
    let mut in_section = false;
    let mut wrote_hot = false;

    for line in &lines {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_section && !wrote_hot {
                if let Some(ref hl) = hot_line {
                    out.push(hl.clone());
                }
                wrote_hot = true;
            }
            in_section = trimmed == header;
            if in_section {
                found_section = true;
            }
            out.push((*line).to_string());
            continue;
        }
        if in_section
            && let Some((k, _)) = trimmed.split_once('=')
            && k.trim() == "hot"
        {
            if let Some(ref hl) = hot_line {
                out.push(hl.clone());
            }
            wrote_hot = true;
            continue;
        }
        out.push((*line).to_string());
    }

    if in_section && !wrote_hot {
        if let Some(ref hl) = hot_line {
            out.push(hl.clone());
        }
    } else if !found_section && let Some(ref hl) = hot_line {
        if out.last().is_some_and(|l| !l.trim().is_empty()) {
            out.push(String::new());
        }
        out.push(header.to_string());
        out.push(hl.clone());
    }

    let mut result = out.join("\n");
    if raw.ends_with('\n') || !result.is_empty() {
        result.push('\n');
    }
    result
}

pub fn patch_cargo_toml_hot(raw: &str, hot: bool) -> String {
    patch_cargo_toml_hot_scoped(raw, hot, &[])
}

/// Renders a `< 2 KB` profile card showing workspace crate CPU share and recommended `hot` actions.
pub fn format_profile_card(report: &ProfileReport) -> String {
    let mut out = String::new();
    let ws_pct = if report.total_samples > 0 {
        (report.workspace_samples as f64 / report.total_samples as f64) * 100.0
    } else {
        0.0
    };
    let _ = writeln!(
        out,
        "CARNAGE_PROFILE|samples:{}|workspace:{} ({ws_pct:.1}%)",
        report.total_samples, report.workspace_samples
    );
    for c in &report.crates {
        if c.self_samples == 0 && !c.currently_hot {
            continue;
        }
        let mark = if c.currently_hot {
            "hot=true"
        } else {
            "unmarked"
        };
        let mods = if c.hot_modules.is_empty() {
            String::new()
        } else {
            format!(" mods=[{}]", c.hot_modules.join(","))
        };
        let top = c
            .top_symbols
            .first()
            .map(|(s, n)| format!(" top={s} ({n})"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  {:<24} {:>5.1}%  {:<9} -> {}{}{}",
            c.crate_name,
            c.pct,
            mark,
            c.action.label(),
            mods,
            top
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modules_require_a_function_after_the_module() {
        let crates = [("app".into(), vec!["bin".into()], false)];
        let stacks = vec![
            (vec!["app::root".into()], 10),
            (vec!["_ZN3bin3foo17h0123456789abcdefE".into()], 5),
            (vec!["bin::codec::encode".into()], 5),
        ];
        let report = attribute_stacks_to_workspace_crates(&stacks, &crates);
        assert_eq!(report.crates[0].hot_modules, ["codec"]);
    }

    #[test]
    fn apply_only_removes_hot_with_prune() {
        assert_eq!(ProfileAction::RemoveHot.applied_hot(false), None);
        assert_eq!(ProfileAction::RemoveHot.applied_hot(true), Some(false));
        for prune in [false, true] {
            assert_eq!(ProfileAction::AddHot.applied_hot(prune), Some(true));
            assert_eq!(ProfileAction::KeepHot.applied_hot(prune), None);
        }
    }

    #[test]
    fn pruning_requires_twenty_samples() {
        let crates = [
            ("core".into(), vec![], true),
            ("app".into(), vec!["bin".into()], false),
        ];
        for n in 0..=20 {
            let stacks = vec![(vec!["external".into()], 100), (vec!["bin::foo".into()], n)];
            let report = attribute_stacks_to_workspace_crates(&stacks, &crates);
            assert!(report.crates.iter().all(|hit| hit.hot_modules.is_empty()));
            let cold = report
                .crates
                .iter()
                .find(|hit| hit.crate_name == "core")
                .unwrap();
            let expected = if n < 20 {
                ProfileAction::KeepHot
            } else {
                ProfileAction::RemoveHot
            };
            assert_eq!(cold.action, expected, "samples = {n}");
        }
    }

    #[test]
    fn parses_macos_sample_exclusive_self_counts_accurately() {
        let sample_txt = r#"Sampling process 1234 for 2 seconds with 1 millisecond of run time between samples
Call graph:
    100 Thread_1001
      100 start  (in dyld) + 1  [0x1]
        100 demo_app::main  (in demo_app) + 20  [0x2]
          70 core_scan::scan_loop  (in demo_app) + 88  [0x3]
          25 core_scan::helper  (in demo_app) + 12  [0x4]
            20 libsystem_malloc::malloc  (in libsystem) + 4  [0x5]
          5 ui_cli::parse_args  (in demo_app) + 10  [0x6]

Total number in stack (recursive counted multiple, when >=5):
"#;
        let counts = parse_profile_text(sample_txt);
        assert_eq!(counts.get("core_scan::scan_loop"), Some(&70));
        assert_eq!(counts.get("core_scan::helper"), Some(&5));
        assert_eq!(counts.get("libsystem_malloc::malloc"), Some(&20));
        assert_eq!(counts.get("ui_cli::parse_args"), Some(&5));
        assert_eq!(counts.get("demo_app::main"), None);

        let crates = vec![
            (
                "core-scan".to_string(),
                vec!["core_scan".to_string()],
                false,
            ),
            ("ui-cli".to_string(), vec!["ui_cli".to_string()], true),
            ("cold-cfg".to_string(), vec!["cold_cfg".to_string()], true),
        ];
        let report = attribute_to_workspace_crates(&counts, &crates);
        assert_eq!(report.total_samples, 100);
        assert_eq!(report.workspace_samples, 80);

        let scan = report
            .crates
            .iter()
            .find(|c| c.crate_name == "core-scan")
            .unwrap();
        assert_eq!(scan.self_samples, 75);
        assert_eq!(scan.action, ProfileAction::AddHot);

        let ui = report
            .crates
            .iter()
            .find(|c| c.crate_name == "ui-cli")
            .unwrap();
        assert_eq!(ui.action, ProfileAction::KeepHot);

        let cold = report
            .crates
            .iter()
            .find(|c| c.crate_name == "cold-cfg")
            .unwrap();
        assert_eq!(cold.action, ProfileAction::RemoveHot);
    }

    #[test]
    fn parses_collapsed_and_perf_script_profiles() {
        let collapsed = "main;core_scan::run 40\nmain;other::idle 10\n";
        let c = parse_profile_text(collapsed);
        assert_eq!(c.get("core_scan::run"), Some(&40));
        assert_eq!(c.get("other::idle"), Some(&10));

        let perf = "demo 1234 10.0: 1 cycles:\n\t7fff1234 core_scan::hot+0x12 (/bin/demo)\n\t7fff5678 main+0x4 (/bin/demo)\n\n";
        let p = parse_profile_text(perf);
        assert_eq!(p.get("core_scan::hot"), Some(&1));
    }

    #[test]
    fn patches_cargo_toml_hot_flag_idempotently() {
        let base = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n";
        let added = patch_cargo_toml_hot(base, true);
        assert!(added.contains("[package.metadata.carnage]\nhot = true\n"));
        assert_eq!(patch_cargo_toml_hot(&added, true), added);

        let removed = patch_cargo_toml_hot(&added, false);
        assert!(!removed.contains("hot = true"));
        assert!(removed.contains("[package.metadata.carnage]"));
    }
}
