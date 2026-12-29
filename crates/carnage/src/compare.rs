use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use carnage::{check, daemon, daemon::DaemonRequest, workspace};

struct FileRestoreGuard {
    path: PathBuf,
    orig: String,
    restored: bool,
}

impl FileRestoreGuard {
    fn new(path: PathBuf, orig: String) -> Self {
        Self {
            path,
            orig,
            restored: false,
        }
    }

    fn restore(mut self) -> Result<(), String> {
        std::fs::write(&self.path, &self.orig)
            .map_err(|e| format!("restore {}: {e}", self.path.display()))?;
        self.restored = true;
        Ok(())
    }
}

impl Drop for FileRestoreGuard {
    fn drop(&mut self) {
        if !self.restored {
            let _ = std::fs::write(&self.path, &self.orig);
        }
    }
}

fn run_compare_daemon_check(
    ws_dir: &Path,
    req: &DaemonRequest,
    label: &str,
) -> Result<(check::CheckReport, f64), String> {
    let t0 = std::time::Instant::now();
    let resp = daemon::send_request(ws_dir, req)
        .map_err(|e| format!("daemon {label} request failed: {e}"))?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (report, _) = resp.into_check().map_err(|opt| {
        format!(
            "daemon {label} check failed: {}",
            opt.unwrap_or_else(|| "unexpected daemon response".into())
        )
    })?;
    Ok((report, elapsed_ms))
}

fn run_compare_cargo_check(
    ws_dir: &Path,
    pkg: Option<&str>,
    label: &str,
) -> Result<(bool, String, f64), String> {
    let t0 = std::time::Instant::now();
    let mut cmd = Command::new("cargo");
    cmd.arg("check").current_dir(ws_dir);
    if let Some(p) = pkg {
        cmd.arg("-p").arg(p);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("cargo {label} check failed to execute: {e}"))?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        elapsed_ms,
    ))
}

struct CompareMetrics {
    cargo_nochange_ms: f64,
    carnage_nochange_ms: f64,
    cargo_body_ms: Option<f64>,
    carnage_body_ms: Option<f64>,
    cargo_err_ms: Option<f64>,
    carnage_err_ms: Option<f64>,
    err_caught: Option<bool>,
    cargo_unused_sig_ms: Option<f64>,
    carnage_unused_sig_ms: Option<f64>,
    cargo_used_sig_ms: Option<f64>,
    carnage_used_sig_ms: Option<f64>,
}

fn find_eligible_compare_target(
    state: &workspace::WorkspaceState,
    pkg: Option<&str>,
) -> Option<(PathBuf, String, String)> {
    for (cname, cinfo) in &state.crates {
        if let Some(p) = pkg
            && cname != p
        {
            continue;
        }
        for fpath in &cinfo.rs_files {
            let Ok(orig) = std::fs::read_to_string(fpath) else {
                continue;
            };
            let search_region = orig.split("#[cfg(test)]").next().unwrap_or(&orig);
            if let Some(fn_pos) = search_region.find("pub fn ")
                && let Some(rel_brace) = search_region[fn_pos..].find("{\n")
            {
                let pos = fn_pos + rel_brace;
                let mut edited = String::with_capacity(orig.len() + 16);
                edited.push_str(&orig[..pos + 2]);
                edited.push_str("    let _ = 0;\n");
                edited.push_str(&orig[pos + 2..]);
                if let (Ok(fp1), Ok(fp2)) = (
                    carnage::gate::fingerprint_source(&orig),
                    carnage::gate::fingerprint_source(&edited),
                ) && matches!(
                    carnage::gate::evaluate_gate(&fp1, &fp2),
                    carnage::gate::GateDecision::BodyOnly { .. }
                ) {
                    return Some((fpath.clone(), orig, edited));
                }
            }
        }
    }
    None
}

fn run_edit_scenarios(
    ws_dir: &Path,
    pkg: Option<&str>,
    req: &DaemonRequest,
    fpath: &Path,
    orig: &str,
    edited: &str,
) -> Result<CompareMetrics, String> {
    let write_src = |content: &str, label: &str| -> Result<(), String> {
        std::fs::write(fpath, content)
            .map_err(|e| format!("write {label} to {}: {e}", fpath.display()))
    };

    // Scenario 2: 1-line fn-body edit
    write_src(edited, "body-edit")?;
    let (cr_body_rep, cr_ms) = run_compare_daemon_check(ws_dir, req, "body-edit")?;
    if !cr_body_rep.ok {
        return Err(format!(
            "daemon body-edit check unexpectedly failed:\n{}",
            cr_body_rep.stderr
        ));
    }
    write_src(edited, "body-edit cargo")?;
    let (cg_body_ok, cg_body_err, cg_ms) = run_compare_cargo_check(ws_dir, pkg, "body-edit")?;
    if !cg_body_ok {
        return Err(format!(
            "cargo body-edit check unexpectedly failed:\n{cg_body_err}"
        ));
    }

    // Scenario 3: Real type error (E0308) inside the same concrete fn body.
    let err_src = edited.replacen(
        "    let _ = 0;\n",
        "    let _: usize = \"carnage_type_error\";\n",
        1,
    );
    write_src(&err_src, "type-error cargo")?;
    let (cg_err_ok, _, cg_err_ms) = run_compare_cargo_check(ws_dir, pkg, "type-error")?;
    if cg_err_ok {
        return Err("cargo check unexpectedly passed on injected E0308 type error".into());
    }
    write_src(&err_src, "type-error daemon")?;
    let (cr_err_rep, cr_err_ms) = run_compare_daemon_check(ws_dir, req, "type-error")?;
    let caught = !cr_err_rep.ok;

    // Scenario 4: Unused pub fn signature edit (cutoff helps: skips unrelated rdeps).
    let unused_sig_src = format!(
        "{orig}\n#[allow(dead_code)]\npub fn __carnage_cmp_unused(x: i32) -> i32 {{ x + 1 }}\n"
    );
    write_src(&unused_sig_src, "unused-sig daemon")?;
    let (cr_unused_rep, cr_unused_ms) = run_compare_daemon_check(ws_dir, req, "unused-sig")?;
    if !cr_unused_rep.ok {
        return Err(format!(
            "daemon unused-sig check unexpectedly failed:\n{}",
            cr_unused_rep.stderr
        ));
    }
    write_src(&unused_sig_src, "unused-sig cargo")?;
    let (cg_unused_ok, cg_unused_err, cg_unused_ms) =
        run_compare_cargo_check(ws_dir, pkg, "unused-sig")?;
    if !cg_unused_ok {
        return Err(format!(
            "cargo unused-sig check unexpectedly failed:\n{cg_unused_err}"
        ));
    }

    // Scenario 5: Used pub fn signature edit (cutoff fails closed -> full check).
    let used_sig_src = orig.replacen("pub fn ", "#[inline]\npub fn ", 1);
    write_src(&used_sig_src, "used-sig daemon")?;
    let (cr_used_rep, cr_used_ms) = run_compare_daemon_check(ws_dir, req, "used-sig")?;
    if !cr_used_rep.ok {
        return Err(format!(
            "daemon used-sig check unexpectedly failed:\n{}",
            cr_used_rep.stderr
        ));
    }
    write_src(&used_sig_src, "used-sig cargo")?;
    let (cg_used_ok, cg_used_err, cg_used_ms) = run_compare_cargo_check(ws_dir, pkg, "used-sig")?;
    if !cg_used_ok {
        return Err(format!(
            "cargo used-sig check unexpectedly failed:\n{cg_used_err}"
        ));
    }

    Ok(CompareMetrics {
        cargo_nochange_ms: 0.0,
        carnage_nochange_ms: 0.0,
        cargo_body_ms: Some(cg_ms),
        carnage_body_ms: Some(cr_ms),
        cargo_err_ms: Some(cg_err_ms),
        carnage_err_ms: Some(cr_err_ms),
        err_caught: Some(caught),
        cargo_unused_sig_ms: Some(cg_unused_ms),
        carnage_unused_sig_ms: Some(cr_unused_ms),
        cargo_used_sig_ms: Some(cg_used_ms),
        carnage_used_sig_ms: Some(cr_used_ms),
    })
}

fn print_compare_report(ws_dir: &Path, m: &CompareMetrics, json_out: bool) {
    if json_out {
        println!(
            "{{\"no_change\":{{\"cargo_ms\":{:.2},\"carnage_ms\":{:.2},\"speedup\":{:.2}}},\"body_edit\":{{\"cargo_ms\":{},\"carnage_ms\":{}}},\"type_error\":{{\"cargo_ms\":{},\"carnage_ms\":{},\"caught\":{}}},\"unused_pub_sig\":{{\"cargo_ms\":{},\"carnage_ms\":{}}},\"used_pub_sig\":{{\"cargo_ms\":{},\"carnage_ms\":{}}}}}",
            m.cargo_nochange_ms,
            m.carnage_nochange_ms,
            m.cargo_nochange_ms / m.carnage_nochange_ms.max(0.01),
            m.cargo_body_ms
                .map(|v| format!("{v:.2}"))
                .unwrap_or_else(|| "null".into()),
            m.carnage_body_ms
                .map(|v| format!("{v:.2}"))
                .unwrap_or_else(|| "null".into()),
            m.cargo_err_ms
                .map(|v| format!("{v:.2}"))
                .unwrap_or_else(|| "null".into()),
            m.carnage_err_ms
                .map(|v| format!("{v:.2}"))
                .unwrap_or_else(|| "null".into()),
            m.err_caught
                .map(|b| b.to_string())
                .unwrap_or_else(|| "null".into()),
            m.cargo_unused_sig_ms
                .map(|v| format!("{v:.2}"))
                .unwrap_or_else(|| "null".into()),
            m.carnage_unused_sig_ms
                .map(|v| format!("{v:.2}"))
                .unwrap_or_else(|| "null".into()),
            m.cargo_used_sig_ms
                .map(|v| format!("{v:.2}"))
                .unwrap_or_else(|| "null".into()),
            m.carnage_used_sig_ms
                .map(|v| format!("{v:.2}"))
                .unwrap_or_else(|| "null".into()),
        );
        return;
    }
    println!("=== carnage compare ({}) ===", ws_dir.display());
    println!("| Scenario                          | cargo check | carnage check | Speedup |");
    println!("|-----------------------------------|------------:|--------------:|--------:|");
    println!(
        "| No-change check                   | {:>8.1} ms | {:>10.1} ms | {:>6.1}x |",
        m.cargo_nochange_ms,
        m.carnage_nochange_ms,
        m.cargo_nochange_ms / m.carnage_nochange_ms.max(0.01),
    );
    if let (Some(cg), Some(cr)) = (m.cargo_body_ms, m.carnage_body_ms) {
        println!(
            "| 1-line fn-body edit               | {:>8.1} ms | {:>10.1} ms | {:>6.1}x |",
            cg,
            cr,
            cg / cr.max(0.01),
        );
    }
    if let (Some(cg), Some(cr), Some(caught)) = (m.cargo_err_ms, m.carnage_err_ms, m.err_caught) {
        let badge = if caught { "caught" } else { "MISSED" };
        println!(
            "| Type-error E0308 ({badge:<6})         | {:>8.1} ms | {:>10.1} ms | {:>6.1}x |",
            cg,
            cr,
            cg / cr.max(0.01),
        );
    }
    if let (Some(cg), Some(cr)) = (m.cargo_unused_sig_ms, m.carnage_unused_sig_ms) {
        println!(
            "| Unused pub sig (cutoff helps)     | {:>8.1} ms | {:>10.1} ms | {:>6.1}x |",
            cg,
            cr,
            cg / cr.max(0.01),
        );
    }
    if let (Some(cg), Some(cr)) = (m.cargo_used_sig_ms, m.carnage_used_sig_ms) {
        println!(
            "| Used pub sig (fails closed)       | {:>8.1} ms | {:>10.1} ms | {:>6.1}x |",
            cg,
            cr,
            cg / cr.max(0.01),
        );
    }
}

pub(crate) fn run_compare_cmd(
    ws_dir: &Path,
    pkg: Option<&str>,
    client_env: Option<&BTreeMap<String, String>>,
    json_out: bool,
    ensure_daemon_fn: fn(&Path) -> Result<(), String>,
) -> ExitCode {
    let state = match workspace::WorkspaceState::discover(ws_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("carnage compare discover error: {e}");
            return ExitCode::from(1);
        }
    };
    match run_compare_cargo_check(ws_dir, pkg, "warmup") {
        Ok((true, _, _)) => {}
        Ok((false, stderr, _)) => {
            eprintln!("carnage compare error: initial `cargo check` failed:\n{stderr}");
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("carnage compare error: {e}");
            return ExitCode::from(1);
        }
    }
    if let Err(e) = ensure_daemon_fn(ws_dir) {
        eprintln!("carnage compare error: failed to start daemon: {e}");
        return ExitCode::from(1);
    }

    let cargo_nochange_ms = match run_compare_cargo_check(ws_dir, pkg, "no-change") {
        Ok((true, _, ms)) => ms,
        Ok((false, stderr, _)) => {
            eprintln!("carnage compare error: cargo no-change check failed:\n{stderr}");
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("carnage compare error: {e}");
            return ExitCode::from(1);
        }
    };
    let req = match pkg {
        Some(p) => DaemonRequest::CheckScoped {
            package: p.to_string(),
            color: false,
            client_env: client_env.cloned(),
        },
        None => DaemonRequest::Check {
            color: false,
            client_env: client_env.cloned(),
        },
    };
    let carnage_nochange_ms = match run_compare_daemon_check(ws_dir, &req, "no-change") {
        Ok((rep, ms)) if rep.ok => ms,
        Ok((rep, _)) => {
            eprintln!(
                "carnage compare error: daemon no-change check failed:\n{}",
                rep.stderr
            );
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("carnage compare error: {e}");
            return ExitCode::from(1);
        }
    };

    let mut metrics = if let Some((fpath, orig, edited)) =
        find_eligible_compare_target(&state, pkg)
    {
        let guard = FileRestoreGuard::new(fpath.clone(), orig.clone());
        let res = run_edit_scenarios(ws_dir, pkg, &req, &fpath, &orig, &edited);
        if let Err(restore_err) = guard.restore() {
            eprintln!("carnage compare error: {restore_err}");
            return ExitCode::from(1);
        }
        match res {
            Ok(m) => m,
            Err(e) => {
                eprintln!("carnage compare error: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        CompareMetrics {
            cargo_nochange_ms,
            carnage_nochange_ms,
            cargo_body_ms: None,
            carnage_body_ms: None,
            cargo_err_ms: None,
            carnage_err_ms: None,
            err_caught: None,
            cargo_unused_sig_ms: None,
            carnage_unused_sig_ms: None,
            cargo_used_sig_ms: None,
            carnage_used_sig_ms: None,
        }
    };
    metrics.cargo_nochange_ms = cargo_nochange_ms;
    metrics.carnage_nochange_ms = carnage_nochange_ms;
    print_compare_report(ws_dir, &metrics, json_out);
    if metrics.err_caught == Some(false) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
