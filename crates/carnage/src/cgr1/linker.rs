//! Linker-capture wrapper (`carnage _link`) and response-file expansion for `CGR1`.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use serde::{Deserialize, Serialize};

use crate::cgr1::obj_reloc::{ObjParseOutcome, ObjRelocGraph, parse_object_or_archive};
use crate::cgr1::producer::write_bytes_atomic;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct LinkCaptureRecord {
    pub output_exe: String,
    #[serde(default)]
    pub exe_blake3: Option<String>,
    pub complete: bool,
    pub had_shared_section: bool,
    pub defined_symbols: BTreeMap<String, u32>,
    pub reverse_edges: BTreeMap<String, Vec<String>>,
}

#[derive(Default)]
pub(crate) struct CapturesIndex {
    pub by_path: BTreeMap<PathBuf, LinkCaptureRecord>,
    pub by_blake3: BTreeMap<String, LinkCaptureRecord>,
}

fn write_exec_script_atomic(shim: &Path, script: &str) -> Result<(), String> {
    if fs::read_to_string(shim).ok().as_deref() == Some(script) {
        return Ok(());
    }
    if let Some(parent) = shim.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create shim dir: {e}"))?;
    }
    let tmp = shim.with_extension(format!("sh.tmp.{}", std::process::id()));
    fs::write(&tmp, script).map_err(|e| format!("write shim tmp: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod shim tmp: {e}"))?;
    }
    fs::rename(&tmp, shim).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename shim: {e}")
    })
}

pub(crate) fn write_linker_shim(dir: &Path, carnage_bin: Option<&Path>) -> Result<PathBuf, String> {
    let exe = match carnage_bin {
        Some(p) => p.to_path_buf(),
        None => env::current_exe().map_err(|e| format!("current_exe: {e}"))?,
    };
    let shim = dir.join("carnage-link.sh");
    let script = format!("#!/bin/sh\nexec '{}' _link \"$@\"\n", exe.display());
    write_exec_script_atomic(&shim, &script)?;
    Ok(shim)
}

pub(crate) fn write_rustc_wrapper_shim(
    dir: &Path,
    carnage_bin: Option<&Path>,
) -> Result<PathBuf, String> {
    let exe = match carnage_bin {
        Some(p) => p.to_path_buf(),
        None => env::current_exe().map_err(|e| format!("current_exe: {e}"))?,
    };
    let shim = dir.join("carnage-rustc.sh");
    let script = format!("#!/bin/sh\nexec '{}' _rustc \"$@\"\n", exe.display());
    write_exec_script_atomic(&shim, &script)?;
    Ok(shim)
}

fn is_workspace_linked_rustc_invocation(rustc_args: &[String]) -> bool {
    let mut is_linked = false;
    let mut i = 0usize;
    while i < rustc_args.len() {
        let a = rustc_args[i].as_str();
        if a == "-vV" || a == "--version" || a == "--print" || a.starts_with("--print=") {
            return false;
        }
        if a == "--test" || a == "--crate-type=bin" {
            is_linked = true;
        } else if a == "--crate-type" && rustc_args.get(i + 1).map(String::as_str) == Some("bin") {
            is_linked = true;
            i += 1;
        }
        i += 1;
    }
    is_linked
}

/// Workspace-only `RUSTC_WORKSPACE_WRAPPER` (`carnage _rustc <rustc> <args...>`).
/// Injects `-C linker=<CARNAGE_LINK_SHIM>` ONLY on workspace `--test` and `--crate-type bin`
/// links (leaving all third-party crates, proc-macros, and `.rlib`s 100% untouched for pure `dep-seed`).
pub(crate) fn run_rustc_wrapper(args: &[String]) -> ExitCode {
    let Some((rustc, rustc_args)) = args.split_first() else {
        eprintln!("carnage _rustc: missing rustc executable");
        return ExitCode::from(2);
    };
    let mut cmd = Command::new(rustc);
    if let Ok(link_shim) = env::var("CARNAGE_LINK_SHIM")
        && !link_shim.is_empty()
        && is_workspace_linked_rustc_invocation(rustc_args)
    {
        let mut forwarded = Vec::with_capacity(rustc_args.len() + 2);
        let mut real_linker: Option<String> = None;
        let mut i = 0usize;
        while i < rustc_args.len() {
            let a = &rustc_args[i];
            if a == "-C" && i + 1 < rustc_args.len() {
                if let Some(orig) = rustc_args[i + 1].strip_prefix("linker=") {
                    real_linker = Some(orig.to_string());
                    i += 2;
                    continue;
                }
            } else if let Some(orig) = a.strip_prefix("-Clinker=") {
                real_linker = Some(orig.to_string());
                i += 1;
                continue;
            }
            forwarded.push(a.clone());
            i += 1;
        }
        forwarded.push("-C".into());
        forwarded.push(format!("linker={link_shim}"));
        cmd.args(&forwarded);
        if let Some(orig) = real_linker {
            cmd.env("CARNAGE_REAL_LINKER", orig);
        }
    } else {
        cmd.args(rustc_args);
    }
    match cmd.status() {
        Ok(st) => ExitCode::from(st.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("carnage _rustc: failed spawning `{rustc}`: {e}");
            ExitCode::from(1)
        }
    }
}

pub(crate) fn load_captures_map(cap_dir: &Path) -> CapturesIndex {
    let mut idx = CapturesIndex::default();
    let Ok(rd) = fs::read_dir(cap_dir) else {
        return idx;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(bytes) = fs::read(&p)
            && let Ok(rec) = serde_json::from_slice::<LinkCaptureRecord>(&bytes)
        {
            if let Some(b3) = &rec.exe_blake3 {
                idx.by_blake3.insert(b3.clone(), rec.clone());
            }
            let key = fs::canonicalize(&rec.output_exe)
                .unwrap_or_else(|_| PathBuf::from(&rec.output_exe));
            idx.by_path.insert(key, rec);
        }
    }
    idx
}

fn split_response_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c == '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            None if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn expand_linker_args_inner(args: &[String], depth: u8, out: &mut Vec<String>) -> bool {
    if depth > 8 {
        return false;
    }
    let mut ok = true;
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if let Some(resp_path) = a.strip_prefix('@').or_else(|| a.strip_prefix("-Wl,@")) {
            match fs::read_to_string(resp_path) {
                Ok(text) => {
                    let toks = split_response_tokens(&text);
                    ok &= expand_linker_args_inner(&toks, depth + 1, out);
                }
                Err(_) => ok = false,
            }
            i += 1;
            continue;
        }
        if let Some(flist) = a.strip_prefix("-Wl,-filelist,") {
            match fs::read_to_string(flist) {
                Ok(text) => {
                    for line in text.lines() {
                        let t = line.trim();
                        if !t.is_empty() {
                            out.push(t.to_string());
                        }
                    }
                }
                Err(_) => ok = false,
            }
            i += 1;
            continue;
        }
        if (a == "-filelist" || a == "-Wl,-filelist") && i + 1 < args.len() {
            match fs::read_to_string(&args[i + 1]) {
                Ok(text) => {
                    for line in text.lines() {
                        let t = line.trim();
                        if !t.is_empty() {
                            out.push(t.to_string());
                        }
                    }
                }
                Err(_) => ok = false,
            }
            i += 2;
            continue;
        }
        if let Some(fload) = a.strip_prefix("-Wl,-force_load,") {
            out.push(fload.to_string());
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    ok
}

enum LinkInputKind {
    Parse,
    Skip,
    MarkIncomplete,
}

fn classify_link_input(path: &Path, target_prefix: &str) -> LinkInputKind {
    if !path.is_file() {
        return LinkInputKind::Skip;
    }
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    if ext == "o" {
        let s = path.to_string_lossy();
        if s.starts_with("/usr/lib") || s.starts_with("/Library/") || s.starts_with("/System/") {
            return LinkInputKind::Skip;
        }
        return LinkInputKind::Parse;
    }
    if ext == "a" && !target_prefix.is_empty() {
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if canon.to_string_lossy().starts_with(target_prefix) {
            return LinkInputKind::MarkIncomplete;
        }
    }
    LinkInputKind::Skip
}

/// Linker wrapper invoked by `rustc`. Captures `.o` relocation graphs before `rustc` deletes
/// temp `.rcgu.o` files, invokes the real linker, then records `exe_blake3` of the linked binary.
pub(crate) fn run_link_capture(args: &[String]) -> ExitCode {
    let real_linker = env::var("CARNAGE_REAL_LINKER").unwrap_or_else(|_| "cc".into());
    let mut pending_capture: Option<(String, PathBuf, PathBuf, LinkCaptureRecord)> = None;

    if let Ok(cap_dir) = env::var("CARNAGE_LINK_CAPTURE_DIR") {
        let target_prefix = env::var("CARNAGE_LINK_TARGET_PREFIX").unwrap_or_default();
        let mut expanded = Vec::with_capacity(args.len());
        let mut complete = expand_linker_args_inner(args, 0, &mut expanded);
        let mut out_exe = String::new();
        let mut i = 0usize;
        while i < expanded.len() {
            if expanded[i] == "-o" && i + 1 < expanded.len() {
                out_exe = expanded[i + 1].clone();
                i += 2;
                continue;
            }
            if let Some(v) = expanded[i].strip_prefix("-o")
                && !v.is_empty()
            {
                out_exe = v.to_string();
            }
            i += 1;
        }
        if !out_exe.is_empty() {
            let out_abs = {
                let p = Path::new(&out_exe);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    env::current_dir().unwrap_or_default().join(p)
                }
            };
            let out_canon = out_abs.parent().and_then(|d| fs::canonicalize(d).ok()).map_or(
                out_abs.clone(),
                |d| match out_abs.file_name() {
                    Some(n) => d.join(n),
                    None => out_abs.clone(),
                },
            );
            let out_key = out_canon.to_string_lossy().into_owned();
            let mut merged = ObjRelocGraph::default();
            let mut saw_any = false;
            for tok in &expanded {
                let p = Path::new(tok);
                match classify_link_input(p, &target_prefix) {
                    LinkInputKind::Skip => continue,
                    LinkInputKind::MarkIncomplete => {
                        saw_any = true;
                        complete = false;
                    }
                    LinkInputKind::Parse => {
                        saw_any = true;
                        match fs::read(p) {
                            Ok(bytes) => match parse_object_or_archive(&bytes) {
                                ObjParseOutcome::Complete(g) => merged.merge(g),
                                ObjParseOutcome::Incomplete(_) => complete = false,
                            },
                            Err(_) => complete = false,
                        }
                    }
                }
            }
            if saw_any {
                let rec = LinkCaptureRecord {
                    output_exe: out_key.clone(),
                    exe_blake3: None,
                    complete,
                    had_shared_section: merged.had_shared_section,
                    defined_symbols: merged.defined_symbols,
                    reverse_edges: merged
                        .reverse_edges
                        .into_iter()
                        .map(|(k, v)| (k, v.into_iter().collect()))
                        .collect(),
                };
                pending_capture = Some((out_key, out_canon, PathBuf::from(cap_dir), rec));
            }
        }
    }

    let status = match Command::new(&real_linker).args(args).status() {
        Ok(st) => st,
        Err(e) => {
            eprintln!("carnage _link: failed spawning `{real_linker}`: {e}");
            return ExitCode::from(1);
        }
    };

    if status.success()
        && let Some((out_key, out_canon, cap_dir, mut rec)) = pending_capture
    {
        if let Ok(exe_bytes) = fs::read(&out_canon) {
            rec.exe_blake3 = Some(blake3::hash(&exe_bytes).to_hex().to_string());
        }
        if let Ok(json) = serde_json::to_vec(&rec) {
            let h = blake3::hash(out_key.as_bytes()).to_hex();
            let dst = cap_dir.join(format!("{}.json", &h[..16]));
            let _ = write_bytes_atomic(&dst, &json);
        }
    }

    ExitCode::from(status.code().unwrap_or(1) as u8)
}
