//! Shared subprocess execution, diagnostics, and file-mutation guard helpers for benchmark binaries.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output, Stdio};
use std::time::Instant;

/// Restores a mutated source file to its original contents on explicit `restore()` or `Drop`.
pub struct RestoreGuard {
    path: PathBuf,
    orig: String,
}

impl RestoreGuard {
    pub fn new(path: PathBuf) -> Result<Self, String> {
        let orig = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        Ok(Self { path, orig })
    }

    pub fn orig(&self) -> &str {
        &self.orig
    }

    pub fn write(&self, content: &str) -> Result<(), String> {
        fs::write(&self.path, content)
            .map_err(|e| format!("failed to write {}: {e}", self.path.display()))
    }

    pub fn restore(&self) -> Result<(), String> {
        self.write(&self.orig)
    }
}

impl Drop for RestoreGuard {
    fn drop(&mut self) {
        let _ = fs::write(&self.path, &self.orig);
    }
}

/// Captured subprocess run result with wall-clock elapsed milliseconds.
pub struct CmdRun {
    pub success: bool,
    pub status: ExitStatus,
    pub ms: f64,
    pub stdout: String,
    pub stderr: String,
}

pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

pub fn must_replace(orig: &str, needle: &str, replacement: &str) -> Result<String, String> {
    if !orig.contains(needle) {
        return Err(format!("mutation needle not found: {needle:?}"));
    }
    let out = orig.replacen(needle, replacement, 1);
    if out == orig {
        return Err(format!("mutation was a no-op for needle: {needle:?}"));
    }
    Ok(out)
}

pub fn format_command(cmd: &Command) -> String {
    let prog = Path::new(cmd.get_program()).display();
    let args = cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    let cwd = cmd
        .get_current_dir()
        .map(Path::to_path_buf)
        .or_else(|| env::current_dir().ok())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "<unknown>".to_string());
    if args.is_empty() {
        format!("`{prog}` (cwd={cwd})")
    } else {
        format!("`{prog} {args}` (cwd={cwd})")
    }
}

fn preview_output(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut lines: Vec<&str> = trimmed.lines().rev().take(20).collect();
    lines.reverse();
    lines.join("\n")
}

pub fn format_exit_error(cmd: &Command, out: &Output) -> String {
    let desc = format_command(cmd);
    let code = out
        .status
        .code()
        .map(|c| format!("exit code {c}"))
        .unwrap_or_else(|| format!("status {}", out.status));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let err_tail = preview_output(&stderr);
    let out_tail = preview_output(&stdout);
    match (out_tail.is_empty(), err_tail.is_empty()) {
        (true, true) => format!("command failed ({code}): {desc}"),
        (true, false) => format!("command failed ({code}): {desc}\nstderr:\n{err_tail}"),
        (false, true) => format!("command failed ({code}): {desc}\nstdout:\n{out_tail}"),
        (false, false) => {
            format!("command failed ({code}): {desc}\nstdout:\n{out_tail}\nstderr:\n{err_tail}")
        }
    }
}

pub fn run_cmd_output(cmd: &mut Command) -> Result<Output, String> {
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to spawn {}: {e}", format_command(cmd)))
}

pub fn run_checked_output(cmd: &mut Command) -> Result<Output, String> {
    let out = run_cmd_output(cmd)?;
    if !out.status.success() {
        return Err(format_exit_error(cmd, &out));
    }
    Ok(out)
}

pub fn run_status(cmd: &mut Command) -> Result<CmdRun, String> {
    let t0 = Instant::now();
    let out = run_cmd_output(cmd)?;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok(CmdRun {
        success: out.status.success(),
        status: out.status,
        ms,
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

pub fn time_cmd(cmd: &mut Command) -> Result<CmdRun, String> {
    let t0 = Instant::now();
    let out = run_checked_output(cmd)?;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok(CmdRun {
        success: out.status.success(),
        status: out.status,
        ms,
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

fn carnage_bin_name() -> &'static str {
    if cfg!(windows) {
        "carnage.exe"
    } else {
        "carnage"
    }
}

fn current_profile_dir() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    }
}

/// Resolve an existing `carnage` binary via `CARNAGE_BIN`, sibling executable, target profile dir, or `PATH`.
pub fn find_carnage() -> PathBuf {
    if let Ok(explicit) = env::var("CARNAGE_BIN")
        && !explicit.is_empty()
    {
        return PathBuf::from(explicit);
    }
    let bin_name = carnage_bin_name();
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(bin_name);
        if sibling.is_file() {
            return sibling;
        }
    }
    let primary = PathBuf::from("target")
        .join(current_profile_dir())
        .join(bin_name);
    if primary.is_file() {
        return primary;
    }
    let fallback_profile = if cfg!(debug_assertions) {
        "release"
    } else {
        "debug"
    };
    let secondary = PathBuf::from("target")
        .join(fallback_profile)
        .join(bin_name);
    if secondary.is_file() {
        return secondary;
    }
    PathBuf::from(bin_name)
}

/// Ensure a matching-profile `carnage` binary is built and return its path (respecting `CARNAGE_BIN`).
pub fn ensure_carnage() -> Result<PathBuf, String> {
    if let Ok(explicit) = env::var("CARNAGE_BIN")
        && !explicit.is_empty()
    {
        return Ok(PathBuf::from(explicit));
    }

    let mut build_cmd = Command::new("cargo");
    build_cmd.arg("build");
    if cfg!(not(debug_assertions)) {
        build_cmd.arg("--release");
    }
    build_cmd.args(["-p", "carnage", "--bin", "carnage"]);
    time_cmd(&mut build_cmd)?;

    let bin_name = carnage_bin_name();
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(bin_name);
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    let local = PathBuf::from("target")
        .join(current_profile_dir())
        .join(bin_name);
    if local.is_file() {
        return Ok(local);
    }
    Err(format!(
        "built carnage binary not found next to bench executable or at {}",
        local.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spawn_missing_binary_reports_program_args_and_cwd() {
        let cwd = env::temp_dir();
        let missing = cwd.join("__carnage_nonexistent_bench_binary_for_test__");
        let mut cmd = Command::new(&missing);
        cmd.args(["check", "-w", "."]).current_dir(&cwd);

        let err = time_cmd(&mut cmd)
            .err()
            .expect("missing binary must fail to spawn");
        let missing_s = missing.display().to_string();
        let cwd_s = cwd.display().to_string();
        assert!(
            err.contains(&missing_s),
            "spawn error must include executable path {missing_s:?}, got: {err}"
        );
        assert!(
            err.contains("check") && err.contains("-w"),
            "spawn error must include args, got: {err}"
        );
        assert!(
            err.contains(&cwd_s),
            "spawn error must include cwd {cwd_s:?}, got: {err}"
        );
    }

    #[test]
    fn nonzero_exit_reports_program_args_cwd_code_and_output() {
        let cwd = env::temp_dir();
        #[cfg(unix)]
        let (prog, err_args, out_args): (&str, &[&str], &[&str]) = (
            "sh",
            &["-c", "echo bench-stderr-boom >&2; exit 7"],
            &["-c", "echo bench-stdout-clue; exit 9"],
        );
        #[cfg(windows)]
        let (prog, err_args, out_args): (&str, &[&str], &[&str]) = (
            "cmd",
            &["/C", "echo bench-stderr-boom 1>&2 & exit /B 7"],
            &["/C", "echo bench-stdout-clue & exit /B 9"],
        );

        let mut err_cmd = Command::new(prog);
        err_cmd.args(err_args).current_dir(&cwd);
        let err = time_cmd(&mut err_cmd)
            .err()
            .expect("non-zero exit must return Err");
        let cwd_s = cwd.display().to_string();
        assert!(err.contains(prog), "missing program {prog:?} in: {err}");
        assert!(err.contains(&cwd_s), "missing cwd {cwd_s:?} in: {err}");
        assert!(err.contains("7"), "missing exit code 7 in: {err}");
        assert!(
            err.contains("bench-stderr-boom"),
            "missing stderr output in: {err}"
        );

        let mut out_cmd = Command::new(prog);
        out_cmd.args(out_args).current_dir(&cwd);
        let out_err = time_cmd(&mut out_cmd)
            .err()
            .expect("non-zero exit must return Err");
        assert!(
            out_err.contains("bench-stdout-clue"),
            "missing stdout preview in: {out_err}"
        );
        assert!(out_err.contains("9"), "missing exit code 9 in: {out_err}");
    }

    #[test]
    fn restore_guard_restores_original_content_on_drop() {
        let path = env::temp_dir().join(format!(
            "carnage_restore_guard_test_{}.txt",
            std::process::id()
        ));
        fs::write(&path, "original content").expect("write initial temp file");
        {
            let guard = RestoreGuard::new(path.clone()).expect("construct guard");
            assert_eq!(guard.orig(), "original content");
            guard.write("mutated content").expect("write mutation");
            assert_eq!(
                fs::read_to_string(&path).expect("read mutated file"),
                "mutated content"
            );
        }
        assert_eq!(
            fs::read_to_string(&path).expect("read restored file"),
            "original content"
        );
        let _ = fs::remove_file(&path);
    }
}
