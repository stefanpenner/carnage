//! Thin cross-platform, zero-hardlink directory tree cloning adapter.
//!
//! - macOS APFS: 1-syscall `clonefile(2)` on the directory tree (separate inodes, CoW blocks).
//! - Linux Btrfs/XFS/bcachefs: per-file `ioctl(FICLONE)`, fallback to `std::fs::copy`.
//! - Windows: `CopyFileW` (`std::fs::copy`, zero Developer Mode or admin rights required).
//! - Never creates hardlinks on any OS.

use std::fs;
use std::path::Path;

use super::CloneMethod;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> libc::c_int;
}

/// Attempt a single-syscall O(1) CoW directory clone (`clonefile` on macOS APFS).
/// Returns `false` on non-CoW filesystems (such as Linux `ext4`) so callers can
/// symlink read-only asset trees in O(1) instead of byte-copying.
pub fn try_cow_clone_dir(src: &Path, dst: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_src) = CString::new(src.as_os_str().as_bytes()) else {
            return false;
        };
        let Ok(c_dst) = CString::new(dst.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `c_src` and `c_dst` are valid NUL-terminated paths; flags=0 requests APFS CoW clone.
        unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) == 0 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (src, dst);
        false
    }
}

/// Atomically clone `src` directory into `dst` (staged via sibling temp dir + rename).
pub fn clone_tree(src: &Path, dst: &Path) -> Result<(CloneMethod, usize), String> {
    if !src.is_dir() {
        return Err(format!("clone source is not a directory: {}", src.display()));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create parent {}: {e}", parent.display()))?;
    }

    let tmp_name = format!(
        ".{}.carnage-seed-tmp.{}",
        dst.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "target".to_string()),
        std::process::id()
    );
    let tmp_dst = dst.parent().unwrap_or_else(|| Path::new(".")).join(tmp_name);
    if tmp_dst.exists() {
        let _ = fs::remove_dir_all(&tmp_dst);
    }

    match clone_tree_impl(src, &tmp_dst) {
        Ok((method, files)) => {
            if dst.exists() {
                let _ = fs::remove_dir_all(dst);
            }
            fs::rename(&tmp_dst, dst).map_err(|e| {
                let _ = fs::remove_dir_all(&tmp_dst);
                format!("rename {} -> {}: {e}", tmp_dst.display(), dst.display())
            })?;
            Ok((method, files))
        }
        Err(err) => {
            let _ = fs::remove_dir_all(&tmp_dst);
            Err(err)
        }
    }
}

#[cfg(target_os = "macos")]
fn clone_tree_impl(src: &Path, dst: &Path) -> Result<(CloneMethod, usize), String> {
    use super::{measure_tree, read_seed_meta};
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_src = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| "invalid NUL in src path".to_string())?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| "invalid NUL in dst path".to_string())?;

    // SAFETY: `c_src` and `c_dst` are valid NUL-terminated paths; flags=0 requests APFS CoW clone.
    let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
    if rc == 0 {
        let files = read_seed_meta(src)
            .map(|(_, f)| f)
            .unwrap_or_else(|| measure_tree(dst).1);
        return Ok((CloneMethod::ApfsClonefile, files));
    }

    let files = copy_tree_recursive(src, dst)?;
    Ok((CloneMethod::KernelCopy, files))
}

#[cfg(target_os = "linux")]
fn clone_tree_impl(src: &Path, dst: &Path) -> Result<(CloneMethod, usize), String> {
    use std::os::unix::io::AsRawFd;

    const FICLONE: libc::c_ulong = 0x4004_9409;

    let mut used_ficlone = false;
    let mut try_ficlone = true;
    let mut files = 0usize;

    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    while let Some((s_dir, d_dir)) = stack.pop() {
        fs::create_dir_all(&d_dir)
            .map_err(|e| format!("create_dir_all {}: {e}", d_dir.display()))?;
        for entry in
            fs::read_dir(&s_dir).map_err(|e| format!("read_dir {}: {e}", s_dir.display()))?
        {
            let entry = entry.map_err(|e| format!("entry: {e}"))?;
            let s_path = entry.path();
            let d_path = d_dir.join(entry.file_name());
            let meta = fs::symlink_metadata(&s_path)
                .map_err(|e| format!("stat {}: {e}", s_path.display()))?;
            if meta.is_dir() {
                stack.push((s_path, d_path));
            } else if meta.is_file() {
                let mut cloned = false;
                #[allow(clippy::disallowed_types)]
                if try_ficlone
                    && let (Ok(sf), Ok(df)) = (fs::File::open(&s_path), fs::File::create(&d_path))
                {
                    // SAFETY: FICLONE takes src_fd as an ioctl integer arg on valid open fds.
                    let rc = unsafe { libc::ioctl(df.as_raw_fd(), FICLONE, sf.as_raw_fd()) };
                    if rc == 0 {
                        if let Ok(mtime) = meta.modified() {
                            let _ = df.set_modified(mtime);
                        }
                        let _ = fs::set_permissions(&d_path, meta.permissions());
                        used_ficlone = true;
                        cloned = true;
                    } else {
                        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                        if errno == libc::EOPNOTSUPP
                            || errno == libc::EXDEV
                            || errno == libc::EINVAL
                        {
                            try_ficlone = false;
                        }
                        let _ = fs::remove_file(&d_path);
                    }
                }
                if !cloned {
                    fs::copy(&s_path, &d_path).map_err(|e| {
                        format!("copy {} -> {}: {e}", s_path.display(), d_path.display())
                    })?;
                    preserve_mtime(&d_path, &meta);
                }
                files += 1;
            }
        }
    }

    let method = if used_ficlone {
        CloneMethod::LinuxFiclone
    } else {
        CloneMethod::KernelCopy
    };
    Ok((method, files))
}

fn preserve_mtime(dst: &Path, meta: &fs::Metadata) {
    if let Ok(mtime) = meta.modified() {
        let file = fs::OpenOptions::new()
            .write(true)
            .open(dst)
            .or_else(|_| fs::OpenOptions::new().read(true).open(dst));
        if let Ok(f) = file {
            let _ = f.set_modified(mtime);
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn clone_tree_impl(src: &Path, dst: &Path) -> Result<(CloneMethod, usize), String> {
    let files = copy_tree_recursive(src, dst)?;
    Ok((CloneMethod::KernelCopy, files))
}

#[cfg(not(target_os = "linux"))]
fn copy_tree_recursive(src: &Path, dst: &Path) -> Result<usize, String> {
    let mut files = 0usize;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    while let Some((s_dir, d_dir)) = stack.pop() {
        fs::create_dir_all(&d_dir)
            .map_err(|e| format!("create_dir_all {}: {e}", d_dir.display()))?;
        for entry in
            fs::read_dir(&s_dir).map_err(|e| format!("read_dir {}: {e}", s_dir.display()))?
        {
            let entry = entry.map_err(|e| format!("entry: {e}"))?;
            let s_path = entry.path();
            let d_path = d_dir.join(entry.file_name());
            let meta = fs::symlink_metadata(&s_path)
                .map_err(|e| format!("stat {}: {e}", s_path.display()))?;
            if meta.is_dir() {
                stack.push((s_path, d_path));
            } else if meta.is_file() {
                fs::copy(&s_path, &d_path).map_err(|e| {
                    format!("copy {} -> {}: {e}", s_path.display(), d_path.display())
                })?;
                preserve_mtime(&d_path, &meta);
                files += 1;
            }
        }
    }
    Ok(files)
}
