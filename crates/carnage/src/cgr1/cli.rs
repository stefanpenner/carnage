//! CLI dispatch for `carnage _link` and `carnage cgr1 build|inspect|query`.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use crate::cgr1::eval::{
    Cgr1Decision, Cgr1DiffEntry, Cgr1EditSummary, Cgr1EvalRequest, Cgr1EvalResult, evaluate_cgr1,
};
use crate::cgr1::linker::run_link_capture;
use crate::cgr1::producer::{
    Cgr1BuildOptions, build_cgr1_archive, compute_cgr1_build_digest,
};
use crate::cgr1::wire::{Cgr1Archive, Cgr1ByteSource};
use crate::ci::scope::read_pr_diff_entries;
use crate::gate::{GateDecision, evaluate_gate, fingerprint_source};

struct Cgr1FileSource {
    path: PathBuf,
    len: u64,
}

impl Cgr1FileSource {
    fn open(path: &Path) -> Result<Self, String> {
        let len = fs::metadata(path)
            .map_err(|e| format!("stat CGR1 {}: {e}", path.display()))?
            .len();
        Ok(Self {
            path: path.to_path_buf(),
            len,
        })
    }
}

impl Cgr1ByteSource for Cgr1FileSource {
    fn total_len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let end = offset
            .checked_add(len as u64)
            .ok_or("CGR1 file offset overflow")?;
        if end > self.len {
            return Err(format!("CGR1 file read out of bounds ({end} > {})", self.len));
        }
        let mut handle = fs::OpenOptions::new()
            .read(true)
            .open(&self.path)
            .map_err(|e| format!("open CGR1 {}: {e}", self.path.display()))?;
        handle
            .seek(SeekFrom::Start(offset))
            .map_err(|e| format!("seek CGR1 to {offset}: {e}"))?;
        let mut buf = vec![0u8; len];
        handle
            .read_exact(&mut buf)
            .map_err(|e| format!("read CGR1 {len}B at {offset}: {e}"))?;
        Ok(buf)
    }
}

/// Opens an on-disk `CGR1` archive with seek-only lazy I/O (reads ONLY Header + Directory on open).
pub fn open_cgr1_file(path: &Path) -> Result<Cgr1Archive, String> {
    let src = Cgr1FileSource::open(path)?;
    Cgr1Archive::from_source(Box::new(src))
}

fn git_show_text(root: &Path, rev: &str, rel: &str) -> Option<String> {
    let out = Command::new("git")
        .args(["show", &format!("{rev}:{rel}")])
        .current_dir(root)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn qualified_symbol_for_file(rel: &str, crate_name: &str, fn_name: &str) -> String {
    let crate_ident = crate_name.replace('-', "_");
    let after_src = rel
        .split_once("/src/")
        .map(|(_, r)| r)
        .or_else(|| rel.strip_prefix("src/"));
    let Some(sub) = after_src else {
        return format!("{crate_ident}::{fn_name}");
    };
    let comps: Vec<&str> = sub.split('/').filter(|c| !c.is_empty()).collect();
    let mut parts: Vec<&str> = vec![crate_ident.as_str()];
    for (i, c) in comps.iter().enumerate() {
        if i + 1 == comps.len() {
            let stem = c.strip_suffix(".rs").unwrap_or(c);
            if stem != "mod" && !(comps.len() == 1 && (stem == "lib" || stem == "main")) {
                parts.push(stem);
            }
        } else {
            parts.push(c);
        }
    }
    parts.push(fn_name);
    parts.join("::")
}

fn classify_pr_diff_for_cgr1(
    archive: &Cgr1Archive,
    root: &Path,
    base_sha: &str,
    head_sha: &str,
    pr_entries: &[(String, String)],
) -> Cgr1EditSummary {
    let mut all_body_only = true;
    let mut all_test_only = true;
    let mut has_opaque_macro_edit = false;
    let mut edited_symbols = Vec::new();
    let mut edited_tests = Vec::new();

    for (status, rel) in pr_entries {
        if status != "M" || !rel.ends_with(".rs") {
            all_body_only = false;
            all_test_only = false;
            break;
        }
        let (Some(old_src), Some(new_src)) = (
            git_show_text(root, base_sha, rel),
            git_show_text(root, head_sha, rel),
        ) else {
            all_body_only = false;
            all_test_only = false;
            break;
        };
        let (Ok(old_fp), Ok(new_fp)) = (fingerprint_source(&old_src), fingerprint_source(&new_src))
        else {
            all_body_only = false;
            all_test_only = false;
            break;
        };
        if old_fp.external_refs_hash != new_fp.external_refs_hash {
            has_opaque_macro_edit = true;
        }
        let owner_crates: BTreeSet<String> = archive
            .dir
            .find_input_units(rel)
            .map(|uids| {
                uids.iter()
                    .map(|&u| archive.dir.units[u as usize].crate_name.clone())
                    .collect()
            })
            .unwrap_or_default();

        match evaluate_gate(&old_fp, &new_fp) {
            GateDecision::BodyOnly { changed_fns } => {
                all_test_only = false;
                for f in changed_fns {
                    if owner_crates.is_empty() {
                        edited_symbols.push(f);
                    } else {
                        for c in &owner_crates {
                            edited_symbols.push(qualified_symbol_for_file(rel, c, &f));
                        }
                    }
                }
            }
            GateDecision::TestOnly { changed_tests } => {
                all_body_only = false;
                for t in changed_tests {
                    if owner_crates.is_empty() {
                        edited_symbols.push(t.clone());
                        edited_tests.push((String::new(), t));
                    } else {
                        for c in &owner_crates {
                            edited_symbols.push(qualified_symbol_for_file(rel, c, &t));
                            edited_tests.push((c.clone(), t.clone()));
                        }
                    }
                }
            }
            GateDecision::NoChange => {}
            GateDecision::Fallback { .. } => {
                all_body_only = false;
                all_test_only = false;
                break;
            }
        }
    }

    Cgr1EditSummary {
        body_only_verified: all_body_only && !edited_symbols.is_empty(),
        test_only_verified: all_test_only && !edited_tests.is_empty(),
        edited_symbols,
        edited_tests,
        has_opaque_macro_edit,
    }
}

/// Evaluates a Git diff (`base_sha..head_sha`) against an on-disk `CGR1` archive with ZERO
/// `cargo metadata` calls and ZERO untouched-file parsing.
pub fn query_cgr1_for_diff(
    archive_path: &Path,
    ws_root: &Path,
    base_sha: &str,
    head_sha: &str,
    profile: &str,
    rustflags: &str,
) -> Result<Cgr1EvalResult, String> {
    let root = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
    let mut archive = open_cgr1_file(archive_path)?;

    let drift_changes = if archive.header.baseline_sha != base_sha {
        read_pr_diff_entries(&root, &archive.header.baseline_sha, base_sha)
            .unwrap_or_else(|_| vec![("A".into(), "Cargo.toml".into())])
            .into_iter()
            .map(|(status, path)| Cgr1DiffEntry { status, path })
            .collect()
    } else {
        Vec::new()
    };

    let pr_raw = read_pr_diff_entries(&root, base_sha, head_sha)?;
    let edit_summary = classify_pr_diff_for_cgr1(&archive, &root, base_sha, head_sha, &pr_raw);
    let pr_changes = pr_raw
        .into_iter()
        .map(|(status, path)| Cgr1DiffEntry { status, path })
        .collect();

    let req = Cgr1EvalRequest {
        expected_baseline_sha: base_sha.to_string(),
        expected_build_digest: compute_cgr1_build_digest(&root, profile, rustflags),
        drift_changes,
        pr_changes,
        edit_summary,
    };
    Ok(evaluate_cgr1(&mut archive, &req))
}

/// Dispatches `carnage _link ...` and `carnage cgr1 ...` before standard CLI parsing.
pub fn maybe_run_cgr1_cli() -> Option<ExitCode> {
    let mut args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("carnage") {
        args.remove(1);
    }
    match args.get(1).map(String::as_str) {
        Some("_link") => Some(run_link_capture(&args[2..])),
        Some("cgr1") => Some(run_cgr1_subcommand(&args[2..])),
        _ => None,
    }
}

fn run_cgr1_subcommand(args: &[String]) -> ExitCode {
    let sub = args.first().map(String::as_str).unwrap_or("help");
    match sub {
        "build" => run_cgr1_build_cli(&args[1..]),
        "inspect" => run_cgr1_inspect_cli(&args[1..]),
        "query" => run_cgr1_query_cli(&args[1..]),
        _ => {
            eprintln!(
                "Usage:\n  carnage cgr1 build -w <ws> [--out <path>] [--profile debug|release] [--publish-mq]\n  carnage cgr1 inspect <archive> [--units] [--explain-file <rel>]\n  carnage cgr1 query <archive> -w <ws> --base <sha> --head <sha>"
            );
            ExitCode::from(2)
        }
    }
}

fn run_cgr1_build_cli(args: &[String]) -> ExitCode {
    let mut ws = PathBuf::from(".");
    let mut opts = Cgr1BuildOptions::default();
    let mut json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-w" | "--workspace" if i + 1 < args.len() => {
                ws = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                opts.out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                opts.profile = args[i + 1].clone();
                i += 2;
            }
            "--publish-mq" => {
                opts.publish_mq = true;
                i += 1;
            }
            "--json" => {
                json = true;
                opts.quiet = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    match build_cgr1_archive(&ws, &opts) {
        Ok(rep) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "CGR1 built: {} ({} bytes, {} units, {} nodes, {} edges, {} listed tests, {} incomplete) in {:.1} ms",
                    rep.archive_path.display(),
                    rep.archive_bytes,
                    rep.units,
                    rep.total_nodes,
                    rep.total_edges,
                    rep.total_listed_tests,
                    rep.incomplete_units,
                    rep.elapsed_ms
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("carnage cgr1 build error: {e}");
            ExitCode::from(1)
        }
    }
}

fn run_cgr1_inspect_cli(args: &[String]) -> ExitCode {
    let Some(path_str) = args.first() else {
        eprintln!("carnage cgr1 inspect: missing archive path");
        return ExitCode::from(2);
    };
    let mut explain_file: Option<String> = None;
    let mut list_units = false;
    let mut i = 1usize;
    while i < args.len() {
        if args[i] == "--explain-file" && i + 1 < args.len() {
            explain_file = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--units" {
            list_units = true;
            i += 1;
        } else {
            i += 1;
        }
    }
    let archive = match open_cgr1_file(Path::new(path_str)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("invalid CGR1: {e}");
            return ExitCode::from(1);
        }
    };
    println!(
        "CGR1 v{} baseline={} units={} inputs={} bin_consumers={} dir_len={}B crc=0x{:08x}",
        archive.header.version,
        archive.header.baseline_sha,
        archive.header.unit_count,
        archive.dir.all_inputs.len(),
        archive.dir.bin_to_consumers.len(),
        archive.header.dir_len,
        archive.header.header_dir_crc
    );
    if list_units {
        for (idx, u) in archive.dir.units.iter().enumerate() {
            println!(
                "  [{idx:2}] {:40} kind={:?} flags=0x{:02x} inputs={} shard={}B",
                u.unit_key,
                u.target_kind,
                u.flags,
                u.inputs.len(),
                u.shard_len
            );
        }
    }
    if let Some(f) = explain_file {
        match archive.dir.find_input_units(&f) {
            Some(uids) => {
                let names: Vec<&str> = uids
                    .iter()
                    .map(|&u| archive.dir.units[u as usize].unit_key.as_str())
                    .collect();
                println!("owners({f}): {}", names.join(", "));
            }
            None => println!("owners({f}): <unindexed -> FailClosed Full>"),
        }
    }
    ExitCode::SUCCESS
}

fn run_cgr1_query_cli(args: &[String]) -> ExitCode {
    let Some(path_str) = args.first() else {
        eprintln!("carnage cgr1 query: missing archive path");
        return ExitCode::from(2);
    };
    let mut ws = PathBuf::from(".");
    let mut base = String::from("HEAD~1");
    let mut head = String::from("HEAD");
    let mut profile = String::from("debug");
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-w" | "--workspace" if i + 1 < args.len() => {
                ws = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--base" if i + 1 < args.len() => {
                base = args[i + 1].clone();
                i += 2;
            }
            "--head" if i + 1 < args.len() => {
                head = args[i + 1].clone();
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                profile = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }
    match query_cgr1_for_diff(Path::new(path_str), &ws, &base, &head, &profile, "") {
        Ok(res) => {
            match res.decision {
                Cgr1Decision::NoTargets => println!("CGR1: no-targets (shards_loaded=0)"),
                Cgr1Decision::Narrow {
                    targets,
                    widened_units,
                    shards_loaded,
                    ..
                } => {
                    println!(
                        "CGR1: narrow (shards_loaded={shards_loaded}, widened={}) targets={}",
                        widened_units.len(),
                        targets.join(", ")
                    );
                }
                Cgr1Decision::ScopedUnits {
                    targets,
                    reason,
                    shards_loaded,
                    ..
                } => {
                    println!(
                        "CGR1: scoped-units (shards_loaded={shards_loaded}, reason={reason}) targets={}",
                        targets.join(", ")
                    );
                }
                Cgr1Decision::Full { reason } => {
                    println!("CGR1: full (reason={reason})");
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("carnage cgr1 query error: {e}");
            ExitCode::from(1)
        }
    }
}
