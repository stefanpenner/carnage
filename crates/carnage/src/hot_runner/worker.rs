//! Single-threaded isolated `HotRunner` worker process with per-batch CoW `fork()`
//! and kernel kill-on-violation OS sandboxing (macOS Seatbelt / Linux seccomp-bpf).
//!
//! Architecture invariants (verified by `nemesis_tests::model_check_hot_worker_tiers_invariants_and_baits`):
//! 1. The worker process stays strictly single-threaded before every `fork()`.
//! 2. Every test batch executes inside a fresh CoW child that exits via `_exit(0)`, so
//!    mutated workspace or third-party global state never leaks across runs.
//! 3. Before any user instruction runs, the child redirects stdio to `/dev/null`, clears
//!    inherited environment variables, and installs a kill-on-violation kernel sandbox.
//! 4. Results are written with a trailing `DONE_BYTE` sentinel after all tests finish; any
//!    sandbox kill, crash, or early `exit(0)` returns `BatchOutcome::Violated` so the daemon
//!    fails closed to Tier 3 (`cargo test`).

use std::ffi::CString;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitCode, Stdio};

use serde::{Deserialize, Serialize};

use crate::cranelift_cache::CraneliftCache;

pub(crate) const WORKER_ARG: &str = "__hot-worker";
const DONE_BYTE: u8 = 0xD0;

type PatchSlotFn = unsafe extern "C" fn(*const u8, usize, usize) -> i32;
type RunTestFn = unsafe extern "C" fn(*const u8, usize) -> i32;
type HasSymbolFn = unsafe extern "C" fn(*const u8, usize) -> i32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestRunResult {
    Pass,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchOutcome {
    Completed(Vec<TestRunResult>),
    Violated(String),
}

#[derive(Debug, Serialize, Deserialize)]
enum WorkerRequest {
    QuerySymbols {
        patch_candidates: Vec<String>,
        test_candidates: Vec<String>,
    },
    PatchScalar {
        qual_fn: String,
        body_hash: String,
        fn_source: String,
    },
    PatchDylib {
        qual_fn: String,
        dylib_path: String,
        sym_name: String,
    },
    RunBatch {
        tests: Vec<String>,
    },
    Shutdown,
}

#[derive(Debug, Serialize, Deserialize)]
enum WorkerResponse {
    Symbols {
        patchable: Vec<String>,
        tests: Vec<String>,
    },
    Patched {
        cache_hit: bool,
    },
    BatchCompleted {
        results: Vec<u8>,
    },
    BatchViolated {
        reason: String,
    },
    Ack,
    Err(String),
}

/// Parent-side handle to a running single-threaded `carnage __hot-worker` process.
pub(super) struct HotWorkerClient {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl HotWorkerClient {
    pub(super) fn spawn(worker_exe: &Path, harness_dylib: &Path) -> Result<Self, String> {
        let mut child = Command::new(worker_exe)
            .arg(WORKER_ARG)
            .arg(harness_dylib)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn hot worker: {e}"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "hot worker missing stdin pipe".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "hot worker missing stdout pipe".to_string())?;
        let mut client = Self {
            child,
            stdin: BufWriter::new(stdin),
            stdout: BufReader::new(stdout),
        };
        // Wait for startup handshake line (`Ack` or `Err(...)`).
        match client.read_response()? {
            WorkerResponse::Ack => Ok(client),
            WorkerResponse::Err(e) => Err(format!("hot worker startup failed: {e}")),
            other => Err(format!("unexpected hot worker startup response: {other:?}")),
        }
    }

    fn send(&mut self, req: &WorkerRequest) -> Result<WorkerResponse, String> {
        serde_json::to_writer(&mut self.stdin, req)
            .map_err(|e| format!("serialize worker request: {e}"))?;
        self.stdin
            .write_all(b"\n")
            .and_then(|()| self.stdin.flush())
            .map_err(|e| format!("write worker request: {e}"))?;
        self.read_response()
    }

    fn read_response(&mut self) -> Result<WorkerResponse, String> {
        let mut line = String::new();
        let n = self
            .stdout
            .read_line(&mut line)
            .map_err(|e| format!("read worker response: {e}"))?;
        if n == 0 {
            return Err("hot worker closed connection unexpectedly".into());
        }
        serde_json::from_str(&line).map_err(|e| format!("parse worker response: {e}"))
    }

    pub(super) fn query_symbols(
        &mut self,
        patch_candidates: Vec<String>,
        test_candidates: Vec<String>,
    ) -> Result<(Vec<String>, Vec<String>), String> {
        match self.send(&WorkerRequest::QuerySymbols {
            patch_candidates,
            test_candidates,
        })? {
            WorkerResponse::Symbols { patchable, tests } => Ok((patchable, tests)),
            WorkerResponse::Err(e) => Err(e),
            other => Err(format!("unexpected QuerySymbols response: {other:?}")),
        }
    }

    pub(super) fn patch_scalar(
        &mut self,
        qual_fn: &str,
        body_hash: &str,
        fn_source: &str,
    ) -> Result<bool, String> {
        match self.send(&WorkerRequest::PatchScalar {
            qual_fn: qual_fn.to_string(),
            body_hash: body_hash.to_string(),
            fn_source: fn_source.to_string(),
        })? {
            WorkerResponse::Patched { cache_hit } => Ok(cache_hit),
            WorkerResponse::Err(e) => Err(e),
            other => Err(format!("unexpected PatchScalar response: {other:?}")),
        }
    }

    pub(super) fn patch_dylib(
        &mut self,
        qual_fn: &str,
        dylib_path: &Path,
        sym_name: &str,
    ) -> Result<(), String> {
        match self.send(&WorkerRequest::PatchDylib {
            qual_fn: qual_fn.to_string(),
            dylib_path: dylib_path.to_string_lossy().into_owned(),
            sym_name: sym_name.to_string(),
        })? {
            WorkerResponse::Patched { .. } => Ok(()),
            WorkerResponse::Err(e) => Err(e),
            other => Err(format!("unexpected PatchDylib response: {other:?}")),
        }
    }

    pub(super) fn run_batch(&mut self, tests: &[String]) -> Result<BatchOutcome, String> {
        match self.send(&WorkerRequest::RunBatch {
            tests: tests.to_vec(),
        })? {
            WorkerResponse::BatchCompleted { results } => {
                let mapped = results
                    .into_iter()
                    .map(|b| match b {
                        0 => TestRunResult::Pass,
                        1 => TestRunResult::Fail,
                        _ => TestRunResult::Unknown,
                    })
                    .collect();
                Ok(BatchOutcome::Completed(mapped))
            }
            WorkerResponse::BatchViolated { reason } => Ok(BatchOutcome::Violated(reason)),
            WorkerResponse::Err(e) => Err(e),
            other => Err(format!("unexpected RunBatch response: {other:?}")),
        }
    }
}

impl Drop for HotWorkerClient {
    fn drop(&mut self) {
        let _ = self.send(&WorkerRequest::Shutdown);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Entrypoint dispatched at the very top of `app::run()` before any daemon or worker threads
/// exist, guaranteeing a strictly single-threaded address space for safe CoW `fork()`.
pub fn maybe_run_hot_worker() -> Option<ExitCode> {
    let mut args = std::env::args_os();
    let _exe = args.next()?;
    let first = args.next()?;
    if first != WORKER_ARG {
        return None;
    }
    let Some(dylib_arg) = args.next() else {
        let _ = write_worker_response(&WorkerResponse::Err(
            "missing harness dylib path argument".into(),
        ));
        return Some(ExitCode::from(2));
    };
    Some(run_worker_loop(&PathBuf::from(dylib_arg)))
}

fn write_worker_response(resp: &WorkerResponse) -> std::io::Result<()> {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    serde_json::to_writer(&mut lock, resp)
        .map_err(|e| std::io::Error::other(format!("serialize response: {e}")))?;
    lock.write_all(b"\n")?;
    lock.flush()
}

struct WorkerState {
    handle: *mut libc::c_void,
    patch_handles: Vec<*mut libc::c_void>,
    patch_slot: PatchSlotFn,
    run_test: RunTestFn,
    has_patch: HasSymbolFn,
    has_test: HasSymbolFn,
    clif: Option<CraneliftCache>,
}

impl WorkerState {
    fn load(dylib_path: &Path) -> Result<Self, String> {
        let cpath = CString::new(dylib_path.to_string_lossy().as_bytes())
            .map_err(|e| format!("dylib path cstr: {e}"))?;
        let handle = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            let err = unsafe {
                let p = libc::dlerror();
                if p.is_null() {
                    "unknown dlopen error".to_string()
                } else {
                    std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
                }
            };
            return Err(format!("dlopen failed: {err}"));
        }
        let patch_raw = unsafe { libc::dlsym(handle, c"carnage_patch_slot".as_ptr()) };
        let test_raw = unsafe { libc::dlsym(handle, c"carnage_run_test".as_ptr()) };
        let has_patch_raw = unsafe { libc::dlsym(handle, c"carnage_has_patch".as_ptr()) };
        let has_test_raw = unsafe { libc::dlsym(handle, c"carnage_has_test".as_ptr()) };
        if patch_raw.is_null()
            || test_raw.is_null()
            || has_patch_raw.is_null()
            || has_test_raw.is_null()
        {
            unsafe { libc::dlclose(handle) };
            return Err("dlsym failed for carnage harness entrypoints".into());
        }
        Ok(Self {
            handle,
            patch_handles: Vec::new(),
            patch_slot: unsafe { std::mem::transmute::<*mut libc::c_void, PatchSlotFn>(patch_raw) },
            run_test: unsafe { std::mem::transmute::<*mut libc::c_void, RunTestFn>(test_raw) },
            has_patch: unsafe { std::mem::transmute::<*mut libc::c_void, HasSymbolFn>(has_patch_raw) },
            has_test: unsafe { std::mem::transmute::<*mut libc::c_void, HasSymbolFn>(has_test_raw) },
            clif: None,
        })
    }

    fn patch_scalar(
        &mut self,
        qual_fn: &str,
        body_hash: &str,
        fn_source: &str,
    ) -> Result<bool, String> {
        let item_fn: syn::ItemFn =
            syn::parse_str(fn_source).map_err(|e| format!("parse scalar fn: {e}"))?;
        if self.clif.is_none() {
            self.clif = Some(CraneliftCache::new()?);
        }
        let Some(clif) = self.clif.as_mut() else {
            return Err("cranelift cache unavailable".into());
        };
        let prev_hits = clif.hits;
        let outcome = clif.compile_or_get(qual_fn, body_hash, &item_fn)?;
        let cache_hit = clif.hits > prev_hits;
        let code =
            unsafe { (self.patch_slot)(qual_fn.as_ptr(), qual_fn.len(), outcome.entry.ptr) };
        if code == 0 {
            Ok(cache_hit)
        } else {
            Err(format!("unknown patch slot: {qual_fn}"))
        }
    }

    fn patch_dylib(&mut self, qual_fn: &str, dylib_path: &str, sym_name: &str) -> Result<(), String> {
        let cpath = CString::new(dylib_path.as_bytes()).map_err(|e| format!("patch cstr: {e}"))?;
        let handle = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            return Err(format!("dlopen patch dylib failed: {dylib_path}"));
        }
        self.patch_handles.push(handle);
        let csym = CString::new(sym_name).map_err(|e| format!("sym cstr: {e}"))?;
        let sym = unsafe { libc::dlsym(handle, csym.as_ptr()) };
        if sym.is_null() {
            return Err(format!("missing symbol {sym_name} in {dylib_path}"));
        }
        let getter: extern "C" fn() -> usize =
            unsafe { std::mem::transmute::<*mut libc::c_void, extern "C" fn() -> usize>(sym) };
        let ptr = getter();
        let code = unsafe { (self.patch_slot)(qual_fn.as_ptr(), qual_fn.len(), ptr) };
        if code == 0 {
            Ok(())
        } else {
            Err(format!("unknown patch slot: {qual_fn}"))
        }
    }

    fn run_batch_cow_sandboxed(&self, tests: &[String]) -> WorkerResponse {
        let mut fds = [-1i32; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return WorkerResponse::BatchViolated {
                reason: "pipe() failed before CoW batch fork".into(),
            };
        }
        let (read_fd, write_fd) = (fds[0], fds[1]);

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
            }
            return WorkerResponse::BatchViolated {
                reason: "fork() failed for CoW batch".into(),
            };
        }

        if pid == 0 {
            // === CoW Child Process ===
            unsafe {
                libc::close(read_fd);
                let fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
                if fd >= 0 {
                    let _ = libc::dup2(fd, 0);
                    let _ = libc::dup2(fd, 1);
                    let _ = libc::dup2(fd, 2);
                    if fd > 2 {
                        libc::close(fd);
                    }
                }
            }
            let keys: Vec<std::ffi::OsString> = std::env::vars_os().map(|(k, _)| k).collect();
            for k in keys {
                // Safe: single-threaded CoW child right after `fork()`.
                unsafe { std::env::remove_var(k) };
            }
            if apply_os_sandbox(write_fd).is_err() {
                unsafe { libc::_exit(98) };
            }
            let mut out = Vec::with_capacity(tests.len() + 1);
            for t in tests {
                let code = unsafe { (self.run_test)(t.as_ptr(), t.len()) };
                let b = match code {
                    0 => 0u8,
                    1 => 1u8,
                    _ => 2u8,
                };
                out.push(b);
            }
            out.push(DONE_BYTE);
            let mut written = 0usize;
            while written < out.len() {
                let n = unsafe {
                    libc::write(
                        write_fd,
                        out[written..].as_ptr().cast::<libc::c_void>(),
                        out.len() - written,
                    )
                };
                if n <= 0 {
                    unsafe { libc::_exit(97) };
                }
                written += n as usize;
            }
            unsafe {
                libc::close(write_fd);
                libc::_exit(0);
            }
        }

        // === Single-Threaded Worker Parent ===
        unsafe { libc::close(write_fd) };
        let mut buf = Vec::with_capacity(tests.len() + 1);
        let mut chunk = [0u8; 256];
        loop {
            let n = unsafe {
                libc::read(
                    read_fd,
                    chunk.as_mut_ptr().cast::<libc::c_void>(),
                    chunk.len(),
                )
            };
            if n > 0 {
                buf.extend_from_slice(&chunk[..n as usize]);
            } else if n == 0 {
                break;
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
        }
        unsafe { libc::close(read_fd) };

        let mut status: libc::c_int = 0;
        loop {
            let w = unsafe { libc::waitpid(pid, &mut status, 0) };
            if w >= 0 {
                break;
            }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return WorkerResponse::BatchViolated {
                    reason: "waitpid failed for CoW batch child".into(),
                };
            }
        }

        if libc::WIFEXITED(status)
            && libc::WEXITSTATUS(status) == 0
            && buf.len() == tests.len() + 1
            && buf.last() == Some(&DONE_BYTE)
        {
            buf.pop();
            WorkerResponse::BatchCompleted { results: buf }
        } else if libc::WIFSIGNALED(status) {
            let sig = libc::WTERMSIG(status);
            WorkerResponse::BatchViolated {
                reason: format!("CoW sandboxed batch killed by signal {sig}"),
            }
        } else if libc::WIFEXITED(status) {
            let code = libc::WEXITSTATUS(status);
            WorkerResponse::BatchViolated {
                reason: format!(
                    "CoW sandboxed batch exited early (code={code}, bytes={}/{})",
                    buf.len(),
                    tests.len() + 1
                ),
            }
        } else {
            WorkerResponse::BatchViolated {
                reason: "CoW sandboxed batch terminated abnormally".into(),
            }
        }
    }
}

impl Drop for WorkerState {
    fn drop(&mut self) {
        for h in self.patch_handles.drain(..) {
            if !h.is_null() {
                unsafe { libc::dlclose(h) };
            }
        }
        if !self.handle.is_null() {
            unsafe { libc::dlclose(self.handle) };
        }
    }
}

fn run_worker_loop(dylib_path: &Path) -> ExitCode {
    let mut state = match WorkerState::load(dylib_path) {
        Ok(s) => {
            if write_worker_response(&WorkerResponse::Ack).is_err() {
                return ExitCode::from(1);
            }
            s
        }
        Err(e) => {
            let _ = write_worker_response(&WorkerResponse::Err(e));
            return ExitCode::from(1);
        }
    };

    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut line = String::new();
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line) else {
            break;
        };
        if n == 0 {
            break;
        }
        let req: WorkerRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_worker_response(&WorkerResponse::Err(format!("bad request: {e}")));
                continue;
            }
        };
        let resp = match req {
            WorkerRequest::QuerySymbols {
                patch_candidates,
                test_candidates,
            } => {
                let patchable = patch_candidates
                    .into_iter()
                    .filter(|k| unsafe { (state.has_patch)(k.as_ptr(), k.len()) == 1 })
                    .collect();
                let tests = test_candidates
                    .into_iter()
                    .filter(|k| unsafe { (state.has_test)(k.as_ptr(), k.len()) == 1 })
                    .collect();
                WorkerResponse::Symbols { patchable, tests }
            }
            WorkerRequest::PatchScalar {
                qual_fn,
                body_hash,
                fn_source,
            } => match state.patch_scalar(&qual_fn, &body_hash, &fn_source) {
                Ok(cache_hit) => WorkerResponse::Patched { cache_hit },
                Err(e) => WorkerResponse::Err(e),
            },
            WorkerRequest::PatchDylib {
                qual_fn,
                dylib_path,
                sym_name,
            } => match state.patch_dylib(&qual_fn, &dylib_path, &sym_name) {
                Ok(()) => WorkerResponse::Patched { cache_hit: false },
                Err(e) => WorkerResponse::Err(e),
            },
            WorkerRequest::RunBatch { tests } => state.run_batch_cow_sandboxed(&tests),
            WorkerRequest::Shutdown => {
                let _ = write_worker_response(&WorkerResponse::Ack);
                break;
            }
        };
        if write_worker_response(&resp).is_err() {
            break;
        }
    }
    ExitCode::SUCCESS
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn sandbox_init(
        profile: *const libc::c_char,
        flags: u64,
        errorbuf: *mut *mut libc::c_char,
    ) -> libc::c_int;
    fn sandbox_free_error(errorbuf: *mut libc::c_char);
}

fn apply_os_sandbox(write_fd: libc::c_int) -> Result<(), ()> {
    let _ = write_fd;
    #[cfg(target_os = "macos")]
    {
        let profile = c"(version 1)
(allow default)
(deny file-read* (with send-signal SIGKILL))
(deny file-write* (with send-signal SIGKILL))
(deny file-ioctl (with send-signal SIGKILL))
(deny network* (with send-signal SIGKILL))
(deny process-exec* (with send-signal SIGKILL))
(deny process-fork (with send-signal SIGKILL))
(deny mach-lookup (with send-signal SIGKILL))
(deny ipc-posix* (with send-signal SIGKILL))
(deny ipc-sysv* (with send-signal SIGKILL))
(deny system-fsctl (with send-signal SIGKILL))
(deny system-socket (with send-signal SIGKILL))
";
        let mut err: *mut libc::c_char = std::ptr::null_mut();
        let rc = unsafe { sandbox_init(profile.as_ptr(), 0, &mut err) };
        if !err.is_null() {
            unsafe { sandbox_free_error(err) };
        }
        if rc == 0 { Ok(()) } else { Err(()) }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    {
        // Default-deny seccomp-bpf filter: every unlisted syscall (open/openat/socket/execve/
        // clone/unlink/mkdir/kill/ptrace/ioctl/etc.) terminates the child with SIGSYS.
        const BPF_LD: u16 = 0x00;
        const BPF_W: u16 = 0x00;
        const BPF_ABS: u16 = 0x20;
        const BPF_JMP: u16 = 0x05;
        const BPF_JEQ: u16 = 0x10;
        const BPF_K: u16 = 0x00;
        const BPF_RET: u16 = 0x06;
        const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
        const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

        #[cfg(target_arch = "aarch64")]
        const EXPECTED_ARCH: u32 = 0xc000_00b7;
        #[cfg(target_arch = "x86_64")]
        const EXPECTED_ARCH: u32 = 0xc000_003e;

        let stmt = |code: u16, k: u32| libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        };
        let jump = |code: u16, k: u32, jt: u8, jf: u8| libc::sock_filter { code, jt, jf, k };

        let allowed_syscalls: &[libc::c_long] = &[
            libc::SYS_close,
            libc::SYS_fstat,
            libc::SYS_lseek,
            libc::SYS_mmap,
            libc::SYS_mprotect,
            libc::SYS_munmap,
            libc::SYS_brk,
            libc::SYS_mremap,
            libc::SYS_madvise,
            libc::SYS_rt_sigaction,
            libc::SYS_rt_sigprocmask,
            libc::SYS_rt_sigreturn,
            libc::SYS_sigaltstack,
            libc::SYS_futex,
            libc::SYS_getrandom,
            libc::SYS_clock_gettime,
            libc::SYS_gettimeofday,
            libc::SYS_sched_yield,
            libc::SYS_sched_getaffinity,
            libc::SYS_getpid,
            libc::SYS_gettid,
            libc::SYS_tgkill,
            libc::SYS_exit,
            libc::SYS_exit_group,
        ];

        let mut prog: Vec<libc::sock_filter> = Vec::with_capacity(allowed_syscalls.len() * 2 + 16);
        prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, 4));
        prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_ARCH, 1, 0));
        prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
        prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, 0));
        // Allow `write` ONLY to `write_fd`, stdout (1, /dev/null), or stderr (2, /dev/null).
        prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_write as u32, 0, 8));
        prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, 20));
        prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 5));
        prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, 16));
        prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, write_fd as u32, 2, 0));
        prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 1, 1, 0));
        prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 1));
        prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
        prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, 0));
        for &nr in allowed_syscalls {
            prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr as u32, 0, 1));
            prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        }
        prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

        let fprog = libc::sock_fprog {
            len: prog.len() as u16,
            filter: prog.as_mut_ptr(),
        };
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(());
        }
        if unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &fprog as *const libc::sock_fprog,
            )
        } != 0
        {
            return Err(());
        }
        Ok(())
    }

    #[cfg(not(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "aarch64", target_arch = "x86_64")
        )
    )))]
    {
        Err(())
    }
}
