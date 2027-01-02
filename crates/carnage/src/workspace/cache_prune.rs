use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

pub(crate) const DEFAULT_CACHE_TTL_SECS: u64 = 7 * 24 * 3600;
const CACHE_PRUNE_INTERVAL_SECS: u64 = 3600;
const MAX_CACHE_PRUNE_PER_SWEEP: usize = 256;
pub(crate) const WS_ROOT_FILE: &str = ".ws_root";
pub(crate) const LAST_USED_FILE: &str = ".last_used";
pub(crate) const LAST_PRUNE_FILE: &str = ".last_prune";

pub(crate) fn path_mtime_secs(path: &Path) -> Option<u64> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn is_workspace_hash_dir_name(name: &str) -> bool {
    name.len() == 16
        && name
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn dir_last_active_secs(dir: &Path) -> Option<u64> {
    let mut latest = path_mtime_secs(dir);
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Some(ts) = path_mtime_secs(&entry.path()) {
                latest = Some(latest.map_or(ts, |cur| cur.max(ts)));
            }
        }
    }
    latest
}

fn recorded_ws_root_is_gone(dir: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(dir.join(WS_ROOT_FILE)) else {
        return false;
    };
    let recorded = raw.trim();
    !recorded.is_empty() && !Path::new(recorded).exists()
}

/// Prunes stale or deleted-worktree 16-hex workspace cache directories under `base`.
/// Never removes `active_hash` or non-hash entries (`cgr1`, `oss`, `CACHEDIR.TAG`, etc.).
/// Passing `ttl_secs == 0` disables pruning.
pub fn prune_stale_cache_dirs_in_base(
    base: &Path,
    active_hash: &str,
    now_secs: u64,
    ttl_secs: u64,
    max_removals: usize,
) -> usize {
    if ttl_secs == 0 || max_removals == 0 {
        return 0;
    }
    let Ok(entries) = fs::read_dir(base) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        if removed >= max_removals {
            break;
        }
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if name == active_hash || !is_workspace_hash_dir_name(name) {
            continue;
        }
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let expired = dir_last_active_secs(&path)
            .is_some_and(|last| now_secs.saturating_sub(last) >= ttl_secs);
        if (expired || recorded_ws_root_is_gone(&path)) && fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn configured_cache_ttl_secs() -> u64 {
    std::env::var("CARNAGE_CACHE_TTL_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_CACHE_TTL_SECS)
}

pub(crate) fn record_and_maybe_prune(base: &Path, dir: &Path, ws_root: &Path, active_hash: &str) {
    let ws_root_file = dir.join(WS_ROOT_FILE);
    if !ws_root_file.exists() {
        let canon = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
        let _ = fs::write(&ws_root_file, canon.to_string_lossy().as_bytes());
    }
    let last_used = dir.join(LAST_USED_FILE);
    let _ = fs::write(&last_used, b"");
    let Some(now_secs) = path_mtime_secs(&last_used) else {
        return;
    };

    let ttl_secs = configured_cache_ttl_secs();
    if ttl_secs == 0 {
        return;
    }
    let stamp = base.join(LAST_PRUNE_FILE);
    if path_mtime_secs(&stamp)
        .is_some_and(|last| now_secs.saturating_sub(last) < CACHE_PRUNE_INTERVAL_SECS)
    {
        return;
    }
    let _ = fs::write(&stamp, b"");
    let _ = prune_stale_cache_dirs_in_base(
        base,
        active_hash,
        now_secs,
        ttl_secs,
        MAX_CACHE_PRUNE_PER_SWEEP,
    );
}
