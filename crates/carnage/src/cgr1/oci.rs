//! Pure-Rust SHA-256 and GHCR OCI Distribution v2 client for `CGR1` archives (`#![forbid(unsafe_code)]`).
//!
//! Content-addresses every `CGR1` archive in GitHub Container Registry as:
//!   `ghcr.io/<owner>/<repo>/cgr1:cgr1-<digest16>-<tree_sha>`
//! Uses `curl` (zero new crate dependencies) and verifies SHA-256 + `CGR1` header CRC32 +
//! `build_digest` + `tree_sha` before admitting any downloaded archive.
#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde::Deserialize;

use crate::cgr1::producer::write_bytes_atomic;
use crate::cgr1::wire::Cgr1Archive;

const EMPTY_CONFIG_BYTES: &[u8] = b"{}";
const EMPTY_CONFIG_SHA256: &str =
    "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

static OCI_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

static SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

/// Pure FIPS 180-4 SHA-256 returning lowercase 64-char hex (zero dependencies).
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
        0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let full_blocks = data.len() / 64;
    for b in 0..full_blocks {
        sha256_compress(&mut h, &data[b * 64..(b + 1) * 64]);
    }
    let rem = &data[full_blocks * 64..];
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail = if rem.len() + 9 <= 64 { 64 } else { 128 };
    tail[total_tail - 8..total_tail].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut h, &tail[..64]);
    if total_tail == 128 {
        sha256_compress(&mut h, &tail[64..128]);
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for word in h {
        for byte in word.to_be_bytes() {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn sha256_compress(h: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for (i, slot) in w.iter_mut().enumerate().take(16) {
        let j = i * 4;
        *slot = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

#[derive(Debug, Clone)]
pub struct GhcrPullStats {
    pub path: PathBuf,
    pub tag: String,
    pub bytes: usize,
    pub elapsed_ms: f64,
    pub from_local_cache: bool,
}

#[derive(Debug, Clone)]
pub struct GhcrPushStats {
    pub tag: String,
    pub bytes: usize,
    pub elapsed_ms: f64,
    pub skipped_existing: bool,
}

/// Canonical OCI tag for `(build_digest, tree_sha)`.
pub fn cgr1_oci_tag(build_digest: &[u8; 32], tree_sha: &str) -> String {
    let d16 = &blake3::Hash::from(*build_digest).to_hex()[..16];
    format!("cgr1-{d16}-{tree_sha}")
}

/// Canonical local cache path (`~/.cache/carnage/cgr1/by-tree/<tree_sha>/<digest16>.cgr1`).
pub fn local_tree_cache_path(tree_sha: &str, build_digest: &[u8; 32]) -> PathBuf {
    let d16 = &blake3::Hash::from(*build_digest).to_hex()[..16];
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir);
    home.join(".cache/carnage/cgr1/by-tree")
        .join(tree_sha)
        .join(format!("{d16}.cgr1"))
}

/// Resolves GHCR repository (`owner/repo/cgr1`, lowercase) from env vars.
pub fn resolve_ghcr_repo() -> Option<String> {
    if let Ok(explicit) = env::var("CARNAGE_CGR1_GHCR_REPO") {
        let s = explicit.trim();
        if !s.is_empty() {
            return Some(s.to_ascii_lowercase());
        }
    }
    if let Ok(gh_repo) = env::var("GITHUB_REPOSITORY") {
        let s = gh_repo.trim();
        if !s.is_empty() {
            return Some(format!("{}/cgr1", s.to_ascii_lowercase()));
        }
    }
    None
}

/// Resolves GitHub token for GHCR authentication.
pub fn resolve_ghcr_token() -> Option<String> {
    for key in ["CARNAGE_CGR1_GHCR_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"] {
        if let Ok(v) = env::var(key) {
            let t = v.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

#[derive(Deserialize)]
struct TokenResp {
    token: String,
}

#[derive(Deserialize)]
struct OciManifest {
    #[serde(default)]
    layers: Vec<OciLayer>,
}

#[derive(Deserialize)]
struct OciLayer {
    digest: String,
}

fn fetch_ghcr_bearer_token(repo_lower: &str, scope_actions: &str, token: Option<&str>) -> Result<String, String> {
    let url = format!("https://ghcr.io/token?service=ghcr.io&scope=repository:{repo_lower}:{scope_actions}");
    let mut cmd = Command::new("curl");
    cmd.args(["-fsSL", "--connect-timeout", "5", "--max-time", "15"]);
    if let Some(tok) = token {
        cmd.arg("-u").arg(format!("x-access-token:{tok}"));
    }
    cmd.arg(&url).stdout(Stdio::piped()).stderr(Stdio::piped());
    let out = cmd.output().map_err(|e| format!("spawn curl token: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "GHCR token exchange failed ({:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let parsed: TokenResp = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("parse GHCR token JSON: {e}"))?;
    if parsed.token.is_empty() {
        return Err("GHCR returned empty bearer token".into());
    }
    Ok(parsed.token)
}

fn curl_status_and_body(args: &[String]) -> Result<(u16, Vec<u8>), String> {
    let seq = OCI_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let body_path = env::temp_dir().join(format!("carnage_oci_body_{}_{seq}", std::process::id()));
    let out = Command::new("curl")
        .args(["-sSL", "--connect-timeout", "5", "--max-time", "30", "-o"])
        .arg(&body_path)
        .args(["-w", "%{http_code}"])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            let _ = fs::remove_file(&body_path);
            format!("spawn curl: {e}")
        })?;
    let body = fs::read(&body_path).unwrap_or_default();
    let _ = fs::remove_file(&body_path);
    let code_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let code: u16 = code_str.parse().unwrap_or(0);
    if !out.status.success() && code == 0 {
        return Err(format!(
            "curl failed ({:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok((code, body))
}

fn curl_start_upload(url: &str, bearer: &str) -> Result<String, String> {
    let seq = OCI_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let hdr_path = env::temp_dir().join(format!("carnage_oci_hdr_{}_{seq}", std::process::id()));
    let body_path = env::temp_dir().join(format!("carnage_oci_ubody_{}_{seq}", std::process::id()));
    let out = Command::new("curl")
        .args([
            "-sS",
            "--connect-timeout",
            "5",
            "--max-time",
            "15",
            "-X",
            "POST",
            "-H",
            &format!("Authorization: Bearer {bearer}"),
            "-H",
            "Content-Length: 0",
            "-D",
        ])
        .arg(&hdr_path)
        .arg("-o")
        .arg(&body_path)
        .args(["-w", "%{http_code}", url])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            let _ = fs::remove_file(&hdr_path);
            let _ = fs::remove_file(&body_path);
            format!("spawn curl POST upload: {e}")
        })?;
    let headers = fs::read_to_string(&hdr_path).unwrap_or_default();
    let body = fs::read_to_string(&body_path).unwrap_or_default();
    let _ = fs::remove_file(&hdr_path);
    let _ = fs::remove_file(&body_path);
    let code: u16 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or(0);
    if code != 202 && code != 201 {
        let detail = body.trim();
        if detail.is_empty() {
            return Err(format!("GHCR POST upload returned HTTP {code}"));
        }
        return Err(format!("GHCR POST upload returned HTTP {code}: {detail}"));
    }
    let location = headers
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim().eq_ignore_ascii_case("location").then(|| v.trim().to_string())
        })
        .ok_or_else(|| "GHCR POST upload missing Location header".to_string())?;
    if location.starts_with("http://") || location.starts_with("https://") {
        Ok(location)
    } else {
        Ok(format!("https://ghcr.io{location}"))
    }
}

fn ghcr_upload_blob_if_missing(
    repo_lower: &str,
    bearer: &str,
    digest_hex: &str,
    file_path: &Path,
) -> Result<(), String> {
    let digest = format!("sha256:{digest_hex}");
    let head_url = format!("https://ghcr.io/v2/{repo_lower}/blobs/{digest}");
    let (head_code, _) = curl_status_and_body(&[
        "-I".into(),
        "-H".into(),
        format!("Authorization: Bearer {bearer}"),
        head_url,
    ])?;
    if head_code == 200 {
        return Ok(());
    }
    let start_url = format!("https://ghcr.io/v2/{repo_lower}/blobs/uploads/");
    let loc = curl_start_upload(&start_url, bearer)?;
    let sep = if loc.contains('?') { '&' } else { '?' };
    let put_url = format!("{loc}{sep}digest={digest}");
    let (put_code, body) = curl_status_and_body(&[
        "-X".into(),
        "PUT".into(),
        "-H".into(),
        format!("Authorization: Bearer {bearer}"),
        "-H".into(),
        "Content-Type: application/octet-stream".into(),
        "--data-binary".into(),
        format!("@{}", file_path.display()),
        put_url,
    ])?;
    if put_code != 201 && put_code != 202 && put_code != 200 {
        return Err(format!(
            "GHCR PUT blob returned HTTP {put_code}: {}",
            String::from_utf8_lossy(&body).trim()
        ));
    }
    Ok(())
}

/// Pulls `cgr1-<digest16>-<tree_sha>` from GHCR into `dest_path` (or hits valid local cache).
/// Verifies SHA-256, `CGR1` header CRC32, `baseline_sha == tree_sha`, and `build_digest`.
/// Returns `Ok(None)` on HTTP 404 (clean miss -> caller fails closed to fallback).
pub fn ghcr_pull_cgr1(
    repo: &str,
    token: Option<&str>,
    tree_sha: &str,
    build_digest: [u8; 32],
    dest_path: &Path,
) -> Result<Option<GhcrPullStats>, String> {
    let t0 = Instant::now();
    let tag = cgr1_oci_tag(&build_digest, tree_sha);
    if dest_path.is_file()
        && let Ok(arch) = crate::cgr1::open_cgr1_file(dest_path)
        && arch.header.baseline_sha == tree_sha
        && arch.header.build_digest == build_digest
    {
        let bytes = fs::metadata(dest_path).map(|m| m.len() as usize).unwrap_or(0);
        return Ok(Some(GhcrPullStats {
            path: dest_path.to_path_buf(),
            tag,
            bytes,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            from_local_cache: true,
        }));
    }

    let repo_lower = repo.to_ascii_lowercase();
    let bearer = fetch_ghcr_bearer_token(&repo_lower, "pull", token)?;
    let manifest_url = format!("https://ghcr.io/v2/{repo_lower}/manifests/{tag}");
    let (mcode, mbody) = curl_status_and_body(&[
        "-H".into(),
        format!("Authorization: Bearer {bearer}"),
        "-H".into(),
        "Accept: application/vnd.oci.image.manifest.v1+json".into(),
        manifest_url,
    ])?;
    if mcode == 404 || mcode == 401 || mcode == 403 {
        return Ok(None);
    }
    if mcode != 200 {
        return Err(format!("GHCR GET manifest `{tag}` returned HTTP {mcode}"));
    }
    let manifest: OciManifest = serde_json::from_slice(&mbody)
        .map_err(|e| format!("parse GHCR OCI manifest: {e}"))?;
    let layer = manifest
        .layers
        .first()
        .ok_or_else(|| "GHCR OCI manifest missing layer".to_string())?;
    let expected_hex = layer
        .digest
        .strip_prefix("sha256:")
        .ok_or_else(|| format!("unsupported OCI layer digest `{}`", layer.digest))?;

    let blob_url = format!("https://ghcr.io/v2/{repo_lower}/blobs/{}", layer.digest);
    let (bcode, bytes) = curl_status_and_body(&[
        "-H".into(),
        format!("Authorization: Bearer {bearer}"),
        blob_url,
    ])?;
    if bcode != 200 {
        return Err(format!("GHCR GET blob `{}` returned HTTP {bcode}", layer.digest));
    }
    let actual_hex = sha256_hex(&bytes);
    if !actual_hex.eq_ignore_ascii_case(expected_hex) {
        return Err(format!(
            "GHCR blob SHA-256 mismatch: expected {expected_hex}, got {actual_hex}"
        ));
    }

    // Fail-closed admission check BEFORE writing to local cache.
    let nbytes = bytes.len();
    let arch = Cgr1Archive::from_bytes(bytes.clone())?;
    if arch.header.baseline_sha != tree_sha {
        return Err(format!(
            "GHCR CGR1 tree_sha mismatch: archive has `{}`, expected `{tree_sha}`",
            arch.header.baseline_sha
        ));
    }
    if arch.header.build_digest != build_digest {
        return Err("GHCR CGR1 build_digest mismatch".into());
    }
    write_bytes_atomic(dest_path, &bytes)?;

    Ok(Some(GhcrPullStats {
        path: dest_path.to_path_buf(),
        tag,
        bytes: nbytes,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        from_local_cache: false,
    }))
}

/// Pushes an on-disk verified `CGR1` archive to GHCR as `cgr1-<digest16>-<tree_sha>`.
pub fn ghcr_push_cgr1(
    repo: &str,
    token: &str,
    tree_sha: &str,
    build_digest: [u8; 32],
    archive_path: &Path,
) -> Result<GhcrPushStats, String> {
    let t0 = Instant::now();
    let raw = fs::read(archive_path)
        .map_err(|e| format!("read CGR1 for push {}: {e}", archive_path.display()))?;
    let nbytes = raw.len();
    let digest_hex = sha256_hex(&raw);
    let tag = cgr1_oci_tag(&build_digest, tree_sha);
    let repo_lower = repo.to_ascii_lowercase();

    let bearer = fetch_ghcr_bearer_token(&repo_lower, "pull,push", Some(token))?;
    let manifest_url = format!("https://ghcr.io/v2/{repo_lower}/manifests/{tag}");
    let (exists_code, _) = curl_status_and_body(&[
        "-I".into(),
        "-H".into(),
        format!("Authorization: Bearer {bearer}"),
        "-H".into(),
        "Accept: application/vnd.oci.image.manifest.v1+json".into(),
        manifest_url.clone(),
    ])?;
    if exists_code == 200 {
        return Ok(GhcrPushStats {
            tag,
            bytes: nbytes,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            skipped_existing: true,
        });
    }

    let seq = OCI_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let cfg_path = env::temp_dir().join(format!("carnage_oci_cfg_{}_{seq}.json", std::process::id()));
    fs::write(&cfg_path, EMPTY_CONFIG_BYTES)
        .map_err(|e| format!("write empty oci config: {e}"))?;
    let cfg_res = ghcr_upload_blob_if_missing(&repo_lower, &bearer, EMPTY_CONFIG_SHA256, &cfg_path);
    let _ = fs::remove_file(&cfg_path);
    cfg_res?;

    ghcr_upload_blob_if_missing(&repo_lower, &bearer, &digest_hex, archive_path)?;

    let source_url = resolve_oci_source_url(&repo_lower);
    let manifest_json = build_oci_manifest_json(&digest_hex, nbytes, &source_url);
    let mpath = env::temp_dir().join(format!("carnage_oci_man_{}_{seq}.json", std::process::id()));
    fs::write(&mpath, manifest_json.as_bytes()).map_err(|e| format!("write manifest: {e}"))?;
    let (mcode, mbody) = curl_status_and_body(&[
        "-X".into(),
        "PUT".into(),
        "-H".into(),
        format!("Authorization: Bearer {bearer}"),
        "-H".into(),
        "Content-Type: application/vnd.oci.image.manifest.v1+json".into(),
        "--data-binary".into(),
        format!("@{}", mpath.display()),
        manifest_url,
    ])?;
    let _ = fs::remove_file(&mpath);
    if mcode != 201 && mcode != 200 {
        return Err(format!(
            "GHCR PUT manifest `{tag}` returned HTTP {mcode}: {}",
            String::from_utf8_lossy(&mbody).trim()
        ));
    }

    Ok(GhcrPushStats {
        tag,
        bytes: nbytes,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        skipped_existing: false,
    })
}

fn resolve_oci_source_url(repo_lower: &str) -> String {
    let server = env::var("GITHUB_SERVER_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https://github.com".to_string());
    let gh_repo = env::var("GITHUB_REPOSITORY")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let mut parts = repo_lower.split('/');
            match (parts.next(), parts.next()) {
                (Some(owner), Some(name)) => {
                    let clean_name = name.strip_suffix("-cgr1").unwrap_or(name);
                    format!("{owner}/{clean_name}")
                }
                _ => repo_lower.to_string(),
            }
        });
    format!("{server}/{gh_repo}")
}

fn build_oci_manifest_json(digest_hex: &str, nbytes: usize, source_url: &str) -> String {
    serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "application/vnd.carnage.cgr1.v1",
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": format!("sha256:{EMPTY_CONFIG_SHA256}"),
            "size": EMPTY_CONFIG_BYTES.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.carnage.cgr1.v1+bin",
            "digest": format!("sha256:{digest_hex}"),
            "size": nbytes,
        }],
        "annotations": {
            "org.opencontainers.image.source": source_url,
        },
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_includes_oci_source_annotation() {
        let json = build_oci_manifest_json(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            1234,
            "https://github.com/stefanpenner/carnage",
        );
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            parsed["annotations"]["org.opencontainers.image.source"],
            "https://github.com/stefanpenner/carnage"
        );
        assert_eq!(parsed["layers"][0]["size"], 1234);
    }
}
