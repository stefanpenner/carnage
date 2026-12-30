//! Narrow OS platform seam isolating all Unix/Windows-specific primitives behind
//! minimal-TCB, zero-dependency wrappers.
//!
//! - Daemon IPC (`IpcListener` / `IpcStream`): Unix domain sockets on Unix; authenticated
//!   loopback TCP (`127.0.0.1:0` + atomic endpoint file) on Windows.
//! - Process RSS (`process_rss_mb`): `getrusage(2)` on Unix; `K32GetProcessMemoryInfo` on Windows.
//! - Dynamic library loading (`DynLib`): `dlopen`/`dlsym`/`dlclose` on Unix;
//!   `LoadLibraryW`/`GetProcAddress`/`FreeLibrary` on Windows.
//! - Platform naming & directory linking (`cdylib_filename`, `exe_filename`, `home_dir`,
//!   `link_or_copy_dir`).

use std::ffi::{CString, c_void};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Platform naming & environment helpers
// ---------------------------------------------------------------------------

/// Return the platform `cdylib` filename for a Rust crate name
/// (e.g. `libfoo.dylib` on macOS, `libfoo.so` on Linux, `foo.dll` on Windows).
pub fn cdylib_filename(crate_name: &str) -> String {
    cdylib_filename_for(
        crate_name,
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_EXTENSION,
    )
}

pub(crate) fn cdylib_filename_for(crate_name: &str, prefix: &str, ext: &str) -> String {
    let normalized = crate_name.replace('-', "_");
    format!("{prefix}{normalized}.{ext}")
}

/// Return the platform executable filename for a binary target name
/// (e.g. `foo` on Unix, `foo.exe` on Windows).
pub fn exe_filename(bin_name: &str) -> String {
    format!("{bin_name}{}", std::env::consts::EXE_SUFFIX)
}

/// Resolve the user's home directory across Unix (`HOME`) and Windows (`USERPROFILE`).
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

// ---------------------------------------------------------------------------
// Directory asset linking (symlink on Unix; symlink_dir -> recursive copy on Windows)
// ---------------------------------------------------------------------------

/// Link directory `src` at `dst` on Unix, or create a directory symlink on Windows with a
/// recursive directory copy fallback when symlink privileges are absent (works without
/// Windows Developer Mode / admin rights). Returns `AlreadyExists` if `dst` already exists.
pub fn link_or_copy_dir(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst)
    }
    #[cfg(windows)]
    {
        match std::os::windows::fs::symlink_dir(src, dst) {
            Ok(()) => Ok(()),
            Err(err) if should_fallback_to_copy(&err) => copy_dir_recursive(src, dst),
            Err(err) => Err(err),
        }
    }
}

#[cfg(any(windows, test))]
pub(crate) fn should_fallback_to_copy(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::AlreadyExists {
        return false;
    }
    // Windows ERROR_PRIVILEGE_NOT_HELD (1314) or permission/unsupported FS error.
    matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
    ) || err.raw_os_error() == Some(1314)
}

#[cfg(any(windows, test))]
pub(crate) fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let meta = std::fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let dst_path = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if meta.is_file() {
            std::fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Windows kernel32 FFI (zero external crates)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win_ffi {
    use std::ffi::{c_char, c_void};

    #[repr(C)]
    pub(super) struct ProcessMemoryCounters {
        pub(super) cb: u32,
        pub(super) page_fault_count: u32,
        pub(super) peak_working_set_size: usize,
        pub(super) working_set_size: usize,
        pub(super) quota_peak_paged_pool_usage: usize,
        pub(super) quota_paged_pool_usage: usize,
        pub(super) quota_peak_non_paged_pool_usage: usize,
        pub(super) quota_non_paged_pool_usage: usize,
        pub(super) pagefile_usage: usize,
        pub(super) peak_pagefile_usage: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub(super) fn GetCurrentProcess() -> *mut c_void;
        pub(super) fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            ppsmem_counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
        pub(super) fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
        pub(super) fn GetProcAddress(
            h_module: *mut c_void,
            lp_proc_name: *const c_char,
        ) -> *const c_void;
        pub(super) fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        pub(super) fn GetLastError() -> u32;
    }
}

// ---------------------------------------------------------------------------
// Process RSS
// ---------------------------------------------------------------------------

/// Current process resident set size in MiB (or `0.0` if unavailable).
pub fn process_rss_mb() -> f64 {
    process_rss_mb_impl()
}

#[cfg(unix)]
fn process_rss_mb_impl() -> f64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    if rc != 0 {
        return 0.0;
    }
    // On macOS ru_maxrss is in bytes; on Linux it is in kilobytes.
    if cfg!(target_os = "macos") {
        (usage.ru_maxrss as f64) / (1024.0 * 1024.0)
    } else {
        (usage.ru_maxrss as f64) / 1024.0
    }
}

#[cfg(windows)]
fn process_rss_mb_impl() -> f64 {
    let mut counters = win_ffi::ProcessMemoryCounters {
        cb: std::mem::size_of::<win_ffi::ProcessMemoryCounters>() as u32,
        page_fault_count: 0,
        peak_working_set_size: 0,
        working_set_size: 0,
        quota_peak_paged_pool_usage: 0,
        quota_paged_pool_usage: 0,
        quota_peak_non_paged_pool_usage: 0,
        quota_non_paged_pool_usage: 0,
        pagefile_usage: 0,
        peak_pagefile_usage: 0,
    };
    let ok = unsafe {
        win_ffi::K32GetProcessMemoryInfo(win_ffi::GetCurrentProcess(), &mut counters, counters.cb)
    };
    if ok == 0 {
        return 0.0;
    }
    (counters.working_set_size as f64) / (1024.0 * 1024.0)
}

// ---------------------------------------------------------------------------
// Dynamic library loader (RAII)
// ---------------------------------------------------------------------------

/// Safe RAII wrapper around an OS dynamic library handle (`dlopen` / `LoadLibraryW`).
pub struct DynLib {
    handle: *mut c_void,
}

// SAFETY: OS dynamic library handles are process-global opaque pointers safe to transfer
// across threads; unloading happens once when `DynLib` is dropped.
unsafe impl Send for DynLib {}

#[cfg(unix)]
impl DynLib {
    pub fn open(path: &Path) -> Result<Self, String> {
        use std::os::unix::ffi::OsStrExt;

        let cpath = CString::new(path.as_os_str().as_bytes())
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
        Ok(Self { handle })
    }

    pub fn symbol(&self, name: &str) -> Result<*const c_void, String> {
        let csym = CString::new(name).map_err(|e| format!("symbol cstr: {e}"))?;
        let ptr = unsafe { libc::dlsym(self.handle, csym.as_ptr()) };
        if ptr.is_null() {
            return Err(format!("dlsym failed for {name}"));
        }
        Ok(ptr as *const c_void)
    }
}

#[cfg(unix)]
impl Drop for DynLib {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                libc::dlclose(self.handle);
            }
        }
    }
}

#[cfg(windows)]
impl DynLib {
    pub fn open(path: &Path) -> Result<Self, String> {
        use std::os::windows::ffi::OsStrExt;

        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err("dylib path contains interior NUL".into());
        }
        wide.push(0);
        let handle = unsafe { win_ffi::LoadLibraryW(wide.as_ptr()) };
        if handle.is_null() {
            let code = unsafe { win_ffi::GetLastError() };
            return Err(format!(
                "LoadLibraryW failed (error {code}): {}",
                path.display()
            ));
        }
        Ok(Self { handle })
    }

    pub fn symbol(&self, name: &str) -> Result<*const c_void, String> {
        let csym = CString::new(name).map_err(|e| format!("symbol cstr: {e}"))?;
        let ptr = unsafe { win_ffi::GetProcAddress(self.handle, csym.as_ptr()) };
        if ptr.is_null() {
            return Err(format!("GetProcAddress failed for {name}"));
        }
        Ok(ptr)
    }
}

#[cfg(windows)]
impl Drop for DynLib {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                win_ffi::FreeLibrary(self.handle);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Daemon IPC (Unix domain sockets on Unix; authenticated loopback TCP on Windows)
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod unix_ipc {
    use std::io::{self, Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::time::Duration;

    pub struct IpcListener(UnixListener);
    pub struct IpcStream(UnixStream);

    impl IpcListener {
        pub fn bind(path: &Path) -> io::Result<Self> {
            UnixListener::bind(path).map(Self)
        }

        pub fn accept(&self) -> io::Result<IpcStream> {
            self.0.accept().map(|(stream, _)| IpcStream(stream))
        }
    }

    impl IpcStream {
        pub fn connect(path: &Path) -> io::Result<Self> {
            UnixStream::connect(path).map(Self)
        }

        pub fn try_clone(&self) -> io::Result<Self> {
            self.0.try_clone().map(Self)
        }

        pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
            self.0.set_read_timeout(dur)
        }
    }

    impl Read for IpcStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for IpcStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
}

#[cfg(any(windows, test))]
#[allow(clippy::disallowed_types)]
pub(crate) mod tcp_ipc {
    use std::collections::hash_map::RandomState;
    use std::fs;
    use std::hash::{BuildHasher, Hasher};
    use std::io::{self, Read, Write};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    const AUTH_PREFIX: &str = "CARNAGE_AUTH ";
    pub(crate) const MAX_AUTH_LINE: usize = 128;
    const AUTH_TIMEOUT: Duration = Duration::from_secs(2);
    static TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

    pub struct TcpIpcListener {
        listener: TcpListener,
        endpoint_path: PathBuf,
        endpoint_payload: String,
        expected_auth: Vec<u8>,
    }

    pub struct TcpIpcStream(TcpStream);

    fn generate_token(port: u16) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&std::process::id().to_le_bytes());
        hasher.update(&port.to_le_bytes());
        let seq = TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
        hasher.update(&seq.to_le_bytes());
        // Mix two independent OS-seeded RandomState hashes for 128 bits of per-daemon entropy.
        for _ in 0..2 {
            let mut h = RandomState::new().build_hasher();
            h.write_u64(seq);
            hasher.update(&h.finish().to_le_bytes());
        }
        let hex = hasher.finalize().to_hex();
        hex.as_str()[..32].to_string()
    }

    fn write_endpoint_atomically(path: &Path, payload: &str) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let seq = TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "carnage.sock".to_string());
        let tmp_name = format!(".{file_name}.{}.{seq}.tmp", std::process::id());
        let tmp_path = path.parent().unwrap_or_else(|| Path::new(".")).join(tmp_name);
        fs::write(&tmp_path, payload)?;
        #[cfg(unix)]
        let rename_res = fs::rename(&tmp_path, path);
        #[cfg(windows)]
        let rename_res = match fs::rename(&tmp_path, path) {
            Ok(()) => Ok(()),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
                ) =>
            {
                let _ = fs::remove_file(path);
                fs::rename(&tmp_path, path)
            }
            Err(err) => Err(err),
        };
        if let Err(err) = rename_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(())
    }

    pub(crate) fn read_auth_line_with_timeout(
        stream: &mut TcpStream,
        buf: &mut [u8; MAX_AUTH_LINE],
        timeout: Duration,
    ) -> io::Result<usize> {
        let deadline = Instant::now() + timeout;
        let mut len = 0usize;
        while len < buf.len() {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "IPC auth line timed out",
                ));
            };
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "IPC auth line timed out",
                ));
            }
            stream.set_read_timeout(Some(remaining))?;
            let n = match stream.read(&mut buf[len..len + 1]) {
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            };
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before IPC auth line",
                ));
            }
            let b = buf[len];
            len += 1;
            if b == b'\n' {
                return Ok(len);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC auth line exceeded limit",
        ))
    }

    fn read_auth_line(stream: &mut TcpStream, buf: &mut [u8; MAX_AUTH_LINE]) -> io::Result<usize> {
        read_auth_line_with_timeout(stream, buf, AUTH_TIMEOUT)
    }

    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    impl TcpIpcListener {
        pub fn bind(path: &Path) -> io::Result<Self> {
            let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
            let listener = TcpListener::bind(addr)?;
            let port = listener.local_addr()?.port();
            let token = generate_token(port);
            let endpoint_payload = format!("{port} {token}\n");
            let expected_auth = format!("{AUTH_PREFIX}{token}\n").into_bytes();
            write_endpoint_atomically(path, &endpoint_payload)?;
            Ok(Self {
                listener,
                endpoint_path: path.to_path_buf(),
                endpoint_payload,
                expected_auth,
            })
        }

        pub fn accept(&self) -> io::Result<TcpIpcStream> {
            let mut buf = [0u8; MAX_AUTH_LINE];
            loop {
                let (mut stream, _) = self.listener.accept()?;
                let _ = stream.set_nodelay(true);
                let auth_ok = match read_auth_line(&mut stream, &mut buf) {
                    Ok(n) => constant_time_eq(&buf[..n], &self.expected_auth),
                    Err(_) => false,
                };
                if auth_ok {
                    let _ = stream.set_read_timeout(None);
                    return Ok(TcpIpcStream(stream));
                }
            }
        }
    }

    impl Drop for TcpIpcListener {
        fn drop(&mut self) {
            if let Ok(current) = fs::read_to_string(&self.endpoint_path)
                && current == self.endpoint_payload
            {
                let _ = fs::remove_file(&self.endpoint_path);
            }
        }
    }

    fn parse_endpoint(raw: &str) -> io::Result<(u16, &str)> {
        let mut parts = raw.split_whitespace();
        let port_str = parts.next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing IPC endpoint port")
        })?;
        let token = parts.next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing IPC endpoint token")
        })?;
        let port: u16 = port_str.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid IPC endpoint port")
        })?;
        Ok((port, token))
    }

    impl TcpIpcStream {
        pub fn connect(path: &Path) -> io::Result<Self> {
            let raw = fs::read_to_string(path)?;
            let (port, token) = parse_endpoint(&raw)?;
            let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
            let mut stream = TcpStream::connect_timeout(&addr, AUTH_TIMEOUT)?;
            let _ = stream.set_nodelay(true);
            let auth = format!("{AUTH_PREFIX}{token}\n");
            stream.write_all(auth.as_bytes())?;
            stream.flush()?;
            Ok(Self(stream))
        }

        pub fn try_clone(&self) -> io::Result<Self> {
            self.0.try_clone().map(Self)
        }

        pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
            self.0.set_read_timeout(dur)
        }
    }

    impl Read for TcpIpcStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for TcpIpcStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
}

#[cfg(unix)]
type InnerListener = unix_ipc::IpcListener;
#[cfg(unix)]
type InnerStream = unix_ipc::IpcStream;

#[cfg(windows)]
type InnerListener = tcp_ipc::TcpIpcListener;
#[cfg(windows)]
type InnerStream = tcp_ipc::TcpIpcStream;

/// Cross-platform local daemon IPC listener.
pub struct IpcListener(InnerListener);

/// Cross-platform local daemon IPC stream.
pub struct IpcStream(InnerStream);

/// Iterator over accepted [`IpcStream`] connections.
pub struct IpcIncoming<'a> {
    listener: &'a IpcListener,
}

impl Iterator for IpcIncoming<'_> {
    type Item = io::Result<IpcStream>;

    fn next(&mut self) -> Option<Self::Item> {
        Some(self.listener.accept())
    }
}

impl IpcListener {
    pub fn bind(path: &Path) -> io::Result<Self> {
        InnerListener::bind(path).map(Self)
    }

    pub fn accept(&self) -> io::Result<IpcStream> {
        self.0.accept().map(IpcStream)
    }

    pub fn incoming(&self) -> IpcIncoming<'_> {
        IpcIncoming { listener: self }
    }
}

impl IpcStream {
    pub fn connect(path: &Path) -> io::Result<Self> {
        InnerStream::connect(path).map(Self)
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        self.0.try_clone().map(Self)
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(dur)
    }
}

impl Read for IpcStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for IpcStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_types)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_test_dir(label: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "carnage_platform_{label}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cdylib_filename_matches_platform_conventions() {
        assert_eq!(
            cdylib_filename_for("__carnage_harness", "lib", "dylib"),
            "lib__carnage_harness.dylib"
        );
        assert_eq!(
            cdylib_filename_for("__carnage_harness", "lib", "so"),
            "lib__carnage_harness.so"
        );
        assert_eq!(
            cdylib_filename_for("__carnage_harness", "", "dll"),
            "__carnage_harness.dll"
        );
        assert_eq!(
            cdylib_filename_for("my-crate", "", "dll"),
            "my_crate.dll"
        );

        let host = cdylib_filename("__carnage_patch_1");
        assert!(host.starts_with(std::env::consts::DLL_PREFIX));
        assert!(host.ends_with(std::env::consts::DLL_EXTENSION));
        assert!(host.contains("__carnage_patch_1"));
    }

    #[test]
    fn exe_filename_appends_host_suffix() {
        let expected = format!("carnage{}", std::env::consts::EXE_SUFFIX);
        assert_eq!(exe_filename("carnage"), expected);
    }

    #[test]
    fn process_rss_mb_is_non_negative_and_finite() {
        let rss = process_rss_mb();
        assert!(rss.is_finite());
        assert!(rss >= 0.0);
    }

    #[test]
    fn host_ipc_listener_and_stream_roundtrip() {
        let dir = temp_test_dir("host_ipc");
        let sock = dir.join("daemon.sock");
        let listener = IpcListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            let mut conn = listener.accept().unwrap();
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "ping\n");
            conn.write_all(b"pong\n").unwrap();
            conn.flush().unwrap();
        });

        let mut client = IpcStream::connect(&sock).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.write_all(b"ping\n").unwrap();
        client.flush().unwrap();

        let mut reader = BufReader::new(client);
        let mut resp = String::new();
        reader.read_line(&mut resp).unwrap();
        assert_eq!(resp, "pong\n");

        server.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tcp_ipc_loopback_auth_roundtrip_rejection_and_drop_cleanup() {
        let dir = temp_test_dir("tcp_ipc");
        let endpoint = dir.join("daemon.sock");

        let listener = tcp_ipc::TcpIpcListener::bind(&endpoint).unwrap();
        assert!(endpoint.is_file());
        let raw = fs::read_to_string(&endpoint).unwrap();
        let port: u16 = raw.split_whitespace().next().unwrap().parse().unwrap();
        assert!(port > 0);

        let server = std::thread::spawn(move || {
            let mut conn = listener.accept().unwrap();
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "{\"Check\":true}\n");
            conn.write_all(b"{\"Ack\":\"ok\"}\n").unwrap();
            conn.flush().unwrap();
            drop(listener);
        });

        // Rogue client with bad token must be rejected without wedging the server.
        let mut rogue = TcpStream::connect(("127.0.0.1", port)).unwrap();
        rogue.write_all(b"CARNAGE_AUTH wrongtoken\n").unwrap();
        rogue.flush().unwrap();
        drop(rogue);

        // Authorized client succeeds and preserves exact payload bytes right after auth line.
        let mut client = tcp_ipc::TcpIpcStream::connect(&endpoint).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.write_all(b"{\"Check\":true}\n").unwrap();
        client.flush().unwrap();

        let mut reader = BufReader::new(client);
        let mut resp = String::new();
        reader.read_line(&mut resp).unwrap();
        assert_eq!(resp, "{\"Ack\":\"ok\"}\n");

        server.join().unwrap();
        assert!(
            !endpoint.exists(),
            "endpoint file must be cleaned up when TcpIpcListener drops"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn link_or_copy_dir_and_copy_fallback_preserve_nested_files() {
        let dir = temp_test_dir("dir_link");
        let src = dir.join("src");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("root.txt"), "root").unwrap();
        fs::write(src.join("nested/leaf.txt"), "leaf").unwrap();

        let linked = dir.join("linked");
        link_or_copy_dir(&src, &linked).unwrap();
        assert_eq!(fs::read_to_string(linked.join("root.txt")).unwrap(), "root");
        assert_eq!(
            fs::read_to_string(linked.join("nested/leaf.txt")).unwrap(),
            "leaf"
        );

        let copied = dir.join("copied");
        copy_dir_recursive(&src, &copied).unwrap();
        assert_eq!(fs::read_to_string(copied.join("root.txt")).unwrap(), "root");
        assert_eq!(
            fs::read_to_string(copied.join("nested/leaf.txt")).unwrap(),
            "leaf"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn link_or_copy_dir_returns_already_exists_and_gates_copy_fallback() {
        let dir = temp_test_dir("dir_exists");
        let src = dir.join("src");
        let dst = dir.join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("new.txt"), "new").unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(dst.join("existing.txt"), "keep").unwrap();

        let err = link_or_copy_dir(&src, &dst).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(dst.join("existing.txt").exists());
        assert!(!dst.join("new.txt").exists());

        assert!(!should_fallback_to_copy(&io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exists"
        )));
        assert!(!should_fallback_to_copy(&io::Error::new(
            io::ErrorKind::NotFound,
            "missing"
        )));
        assert!(should_fallback_to_copy(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "denied"
        )));
        assert!(should_fallback_to_copy(&io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported"
        )));
        assert!(should_fallback_to_copy(&io::Error::from_raw_os_error(1314)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tcp_ipc_read_auth_line_enforces_total_deadline_against_slow_drip() {
        use std::net::TcpListener;
        use std::sync::mpsc::{self, RecvTimeoutError};
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();

        // Drip 1 byte every 40ms across 10 iterations (400ms total) with no newline.
        // Without a total deadline, a per-read timeout of 120ms would never trip.
        let dripper = std::thread::spawn(move || {
            let mut client = TcpStream::connect(addr).unwrap();
            let _ = client.set_nodelay(true);
            for _ in 0..10 {
                if client.write_all(b"A").is_err() {
                    break;
                }
                let _ = client.flush();
                if !matches!(
                    stop_rx.recv_timeout(Duration::from_millis(40)),
                    Err(RecvTimeoutError::Timeout)
                ) {
                    break;
                }
            }
        });

        let (mut server_stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; tcp_ipc::MAX_AUTH_LINE];
        let start = Instant::now();
        let err = tcp_ipc::read_auth_line_with_timeout(
            &mut server_stream,
            &mut buf,
            Duration::from_millis(120),
        )
        .unwrap_err();
        let elapsed = start.elapsed();

        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "expected timeout error, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_millis(320),
            "total deadline did not bound slow-drip peer (elapsed {elapsed:?})"
        );
        let _ = stop_tx.send(());
        drop(server_stream);
        let _ = dripper.join();
    }
}
