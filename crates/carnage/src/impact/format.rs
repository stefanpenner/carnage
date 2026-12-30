//! Colorized terminal cards, `--explain` witness trees, Markdown summaries, and `git-mq` JSON v1.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use super::{BoundaryKind, ImpactMode, ImpactReport};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    Auto,
    Always,
    Never,
}

impl ColorMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            "never" => Ok(Self::Never),
            other => Err(format!("invalid --color value `{other}` (expected auto, always, never)")),
        }
    }

    pub fn resolve(self, no_color: bool, force_color: bool, is_gha: bool, is_tty: bool) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto => !no_color && (force_color || is_gha || is_tty),
        }
    }
}

struct Palette {
    bold_cyan: &'static str,
    bold_yellow: &'static str,
    bold_green: &'static str,
    dim_cyan: &'static str,
    dim: &'static str,
    reset: &'static str,
}

impl Palette {
    fn for_color(color: bool) -> Self {
        if color {
            Self {
                bold_cyan: "\x1b[1;36m",
                bold_yellow: "\x1b[1;33m",
                bold_green: "\x1b[1;32m",
                dim_cyan: "\x1b[2;36m",
                dim: "\x1b[2m",
                reset: "\x1b[0m",
            }
        } else {
            Self {
                bold_cyan: "",
                bold_yellow: "",
                bold_green: "",
                dim_cyan: "",
                dim: "",
                reset: "",
            }
        }
    }
}

fn write_file_diff_line(out: &mut String, p: &Palette, f: &super::FileDiffSummary) {
    let _ = write!(out, "  diff:        {} {}{}{} -> {}", f.status, p.dim_cyan, f.path, p.reset, f.verdict);
    if !f.changed_symbols.is_empty() {
        let _ = write!(out, " [{}]", f.changed_symbols.join(", "));
    }
    out.push('\n');
}

fn write_witness_line(out: &mut String, p: &Palette, w: &super::WitnessEntry) {
    let (badge_color, badge_text) = if w.action == "RUN" {
        (p.bold_green, "RUN ")
    } else {
        (p.dim, "SKIP")
    };
    let _ = write!(out, "  {badge_color}{badge_text}{} {:<36} ", p.reset, w.target);
    let mut first = true;
    for part in w.reason.split(" -> ") {
        if !first {
            let _ = write!(out, " {}->{} ", p.dim, p.reset);
        }
        first = false;
        out.push_str(part);
    }
    out.push('\n');
}

pub fn format_impact_card(report: &ImpactReport, color: bool, explain: bool) -> String {
    let p = Palette::for_color(color);
    let narrowed = matches!(
        report.mode,
        ImpactMode::DocsOnly
            | ImpactMode::RatchetOnly
            | ImpactMode::NoChange
            | ImpactMode::TestOnly
            | ImpactMode::BodyOnly
    );
    let mode_color = if narrowed { p.bold_cyan } else { p.bold_yellow };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Carnage Impact: {mode_color}{}{r} {dim}(fast_lane={}){r}",
        report.mode.as_str(),
        report.fast_lane,
        r = p.reset,
        dim = p.dim,
    );

    if let Some(b) = &report.boundary_hit {
        let _ = writeln!(
            out,
            "  {}FAIL-CLOSED{} {} {dim}({}){r}",
            p.bold_yellow,
            p.reset,
            b.boundary.label(),
            b.detail,
            dim = p.dim,
            r = p.reset,
        );
        let arrow = format!(" {}->{} ", p.dim, p.reset);
        let _ = writeln!(
            out,
            "  witness:     {} {dc}({}:{}){r}",
            b.chain.join(&arrow),
            b.file,
            b.line,
            dc = p.dim_cyan,
            r = p.reset,
        );
    } else if let Some(reason) = &report.reason {
        let _ = writeln!(out, "  reason:      {}{reason}{}", p.bold_yellow, p.reset);
    }

    for f in report.files.iter().take(if explain { 64 } else { 6 }) {
        write_file_diff_line(&mut out, &p, f);
    }
    if !explain && report.files.len() > 6 {
        let _ = writeln!(out, "  {}... +{} more files{}", p.dim, report.files.len() - 6, p.reset);
    }

    let target_preview = if report.targets.is_empty() {
        "none (skipped)".to_string()
    } else if report.targets.len() <= 6 || explain {
        report.targets.join(", ")
    } else {
        format!(
            "{} (+{} more)",
            report.targets[..6].join(", "),
            report.targets.len() - 6
        )
    };
    let _ = writeln!(out, "  targets:     {target_preview}");
    if !report.skipped_packages.is_empty() {
        let _ = writeln!(
            out,
            "  {}skipped:     {}{}",
            p.dim,
            report.skipped_packages.join(", "),
            p.reset
        );
    }

    if explain && !report.witnesses.is_empty() {
        let _ = writeln!(out, "\nWitnesses:");
        for w in &report.witnesses {
            write_witness_line(&mut out, &p, w);
        }
    }

    out
}

pub fn format_impact_markdown(report: &ImpactReport) -> String {
    let mut md = format!(
        "### Carnage Impact (`{}`, `fast_lane={}`)\n\n",
        report.mode.as_str(),
        report.fast_lane
    );
    if let Some(b) = &report.boundary_hit {
        let _ = writeln!(
            md,
            "- **Fail-closed:** {} (`{}` at `{}:{}`)\n- **Witness:** `{}`",
            b.boundary.label(),
            b.detail,
            b.file,
            b.line,
            b.chain.join(" -> ")
        );
    } else if let Some(r) = &report.reason {
        let _ = writeln!(md, "- **Reason:** {r}");
    }
    if !report.targets.is_empty() {
        let _ = writeln!(md, "- **Targets ({}):** `{}`", report.targets.len(), report.targets.join("`, `"));
    }
    if !report.skipped_packages.is_empty() {
        let _ = writeln!(md, "- **Skipped crates:** `{}`", report.skipped_packages.join("`, `"));
    }
    md.push('\n');
    md
}

// --- Exact `git-mq` JSON v1 impact wire types (`git-mq/src/core/impact.rs` + `engine/impact.rs`) ---

#[derive(Debug, Clone, Deserialize)]
pub struct GitMqFileChange {
    pub status: String,
    pub path: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GitMqChange {
    pub id: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub file_changes: Vec<GitMqFileChange>,
    /// Optional commit SHA for symbol-level `gate.rs` + `callgraph` diff analysis in 1 call.
    #[serde(default)]
    pub head_sha: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GitMqImpactRequest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub base_sha: String,
    #[serde(default)]
    pub changes: Vec<GitMqChange>,
}

fn default_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitMqItemImpact {
    pub mode: String,
    pub barrier_class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub affected: Vec<String>,
    pub verify: Vec<String>,
    pub fast_lane: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitMqImpactResponse {
    pub schema_version: u32,
    pub results: BTreeMap<String, GitMqItemImpact>,
}

impl GitMqItemImpact {
    pub fn from_report(rep: &ImpactReport) -> Self {
        let is_barrier = rep.mode == ImpactMode::Full;
        let barrier_class = if !is_barrier {
            "none"
        } else if let Some(b) = &rep.boundary_hit {
            match b.boundary {
                BoundaryKind::HiddenSyntax | BoundaryKind::NonTestTarget => "structural",
                BoundaryKind::ImplicitDispatch | BoundaryKind::ImplicitEntry => "structural",
            }
        } else {
            "structural"
        };
        let reason = rep
            .boundary_hit
            .as_ref()
            .map(|b| format!("{}: {} ({}:{})", b.boundary.label(), b.detail, b.file, b.line))
            .or_else(|| rep.reason.clone());
        let verify = if is_barrier {
            Vec::new()
        } else {
            rep.targets.clone()
        };
        Self {
            mode: if is_barrier { "barrier" } else { "scoped" }.into(),
            barrier_class: barrier_class.into(),
            reason,
            affected: rep.affected.clone(),
            verify,
            fast_lane: rep.fast_lane && !is_barrier,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::impact::{BoundaryWitness, FileDiffSummary, WitnessEntry};

    fn sample_body_report() -> ImpactReport {
        ImpactReport {
            mode: ImpactMode::BodyOnly,
            fast_lane: true,
            targets: vec![
                "clippy:carnage:lib".into(),
                "test:carnage:lib::seed::key_roundtrip".into(),
                "doc:carnage".into(),
            ],
            affected: vec!["carnage".into()],
            packages: vec!["carnage".into()],
            skipped_packages: vec!["blood-examples".into()],
            files: vec![FileDiffSummary {
                status: "M".into(),
                path: "crates/carnage/src/seed.rs".into(),
                verdict: "BodyOnly".into(),
                changed_symbols: vec!["parse_seed_key".into()],
            }],
            boundary_hit: None,
            witnesses: vec![
                WitnessEntry {
                    action: "RUN".into(),
                    target: "test:carnage:lib::seed::key_roundtrip".into(),
                    reason: "via parse_seed_key -> key_roundtrip".into(),
                },
                WitnessEntry {
                    action: "SKIP".into(),
                    target: "blood-examples".into(),
                    reason: "BodyOnly does not impact reverse-dep clippy".into(),
                },
            ],
            reason: None,
        }
    }

    #[test]
    fn formats_plain_and_colored_explain_cards() {
        let rep = sample_body_report();
        let plain = format_impact_card(&rep, false, true);
        assert!(!plain.contains('\x1b'));
        assert!(plain.contains("Carnage Impact: body-only (fast_lane=true)"));
        assert!(plain.contains("RUN  test:carnage:lib::seed::key_roundtrip"));
        assert!(plain.contains("SKIP blood-examples"));

        let colored = format_impact_card(&rep, true, true);
        assert!(colored.contains("\x1b[1;36mbody-only\x1b[0m"));
        assert!(colored.contains("\x1b[1;32mRUN \x1b[0m"));
    }

    #[test]
    fn formats_fail_closed_witness_and_git_mq_v1() {
        let mut rep = sample_body_report();
        rep.mode = ImpactMode::ScopedCrates;
        rep.fast_lane = false;
        rep.boundary_hit = Some(BoundaryWitness {
            boundary: BoundaryKind::ImplicitDispatch,
            symbol: "fmt".into(),
            file: "src/fmt.rs".into(),
            line: 42,
            chain: vec!["helper".into(), "fmt (src/fmt.rs:42)".into()],
            detail: "impl Display for Foo::fmt".into(),
        });
        let text = format_impact_card(&rep, false, false);
        assert!(text.contains("FAIL-CLOSED Boundary 2 (impl Trait dispatch)"));
        assert!(text.contains("src/fmt.rs:42"));

        let mq = GitMqItemImpact::from_report(&rep);
        assert_eq!(mq.mode, "scoped");
        assert!(!mq.fast_lane);
        assert!(mq.reason.as_deref().unwrap_or("").contains("Boundary 2"));
    }
}
