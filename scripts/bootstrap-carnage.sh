#!/usr/bin/env bash
# Verified, fail-closed release bootstrapper for `carnage`.
# Verifies the downloaded release tarball against git-pinned `scripts/release-checksums.txt`
# shipped in this exact action commit (1 curl + local SHA-256, zero external trust calls).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ACTION_REF=""; VERSION=""; REPO="stefanpenner/carnage"; BASE_URL=""
CHECKSUMS_FILE="${SCRIPT_DIR}/release-checksums.txt"
TOOL_CACHE="${RUNNER_TOOL_CACHE:-${HOME}/.cache/carnage/tool-cache}"

while [ $# -gt 0 ]; do
  case "$1" in
    --action-ref)     ACTION_REF="${2:-}"; shift 2 ;;
    --version)        VERSION="${2:-}"; shift 2 ;;
    --repo)           REPO="${2:-}"; shift 2 ;;
    --base-url)       BASE_URL="${2:-}"; shift 2 ;;
    --checksums-file) CHECKSUMS_FILE="${2:-}"; shift 2 ;;
    --tool-cache)     TOOL_CACHE="${2:-}"; shift 2 ;;
    *) echo "ERROR: unknown argument: $1" >&2; exit 2 ;;
  esac
done

case "$ACTION_REF" in v*) VERSION="$ACTION_REF" ;; esac
if [ -z "$VERSION" ] && [ -f "${SCRIPT_DIR}/../crates/carnage/Cargo.toml" ]; then
  TOML_VER="$(awk -F'"' '/^\[package\]/{p=1;next} /^\[/{p=0} p && /^version[[:space:]]*=/{print $2;exit}' "${SCRIPT_DIR}/../crates/carnage/Cargo.toml")"
  [ -n "$TOML_VER" ] && VERSION="v${TOML_VER}"
fi
[ -n "$VERSION" ] || { echo "ERROR: release version is required" >&2; exit 2; }

gha() { [ "${GITHUB_ACTIONS:-}" = "true" ] && echo "$1" || true; }
lower() { printf '%s' "$1" | tr 'A-F' 'a-f'; }
is_sha256() { printf '%s' "$1" | grep -Eq '^[0-9a-fA-F]{64}$'; }
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else echo "ERROR: neither sha256sum nor shasum found" >&2; return 1; fi
}
emit_bin() {
  [ -n "${GITHUB_PATH:-}" ] && printf '%s\n' "$(dirname "$1")" >> "$GITHUB_PATH"
  [ -n "${GITHUB_OUTPUT:-}" ] && printf 'bin=%s\n' "$1" >> "$GITHUB_OUTPUT"
  printf 'CARNAGE_BIN=%s\n' "$1"
}

case "$(uname -s):$(uname -m)" in
  Linux:x86_64)                TARGET="x86_64-unknown-linux-gnu" ;;
  Linux:aarch64|Linux:arm64)   TARGET="aarch64-unknown-linux-gnu" ;;
  Darwin:arm64|Darwin:aarch64) TARGET="aarch64-apple-darwin" ;;
  Darwin:x86_64)               TARGET="x86_64-apple-darwin" ;;
  *) echo "ERROR: unsupported platform $(uname -s)/$(uname -m)" >&2; exit 1 ;;
esac

ASSET="carnage-${VERSION}-${TARGET}.tar.gz"
INSTALL_DIR="${TOOL_CACHE}/carnage/${VERSION}/${TARGET}"
CACHED_BIN="${INSTALL_DIR}/carnage"

if [ -x "$CACHED_BIN" ] && [ ! -L "$CACHED_BIN" ] && [ -f "${INSTALL_DIR}/.bin.sha256" ]; then
  CACHED_BIN_SHA="$(lower "$(tr -d ' \n\r' < "${INSTALL_DIR}/.bin.sha256")")"
  if is_sha256 "$CACHED_BIN_SHA" && [ "$(lower "$(sha256_file "$CACHED_BIN")")" = "$CACHED_BIN_SHA" ]; then
    echo "✓ Carnage ${VERSION} (${TARGET}) verified from tool-cache" >&2
    emit_bin "$CACHED_BIN"; exit 0
  fi
fi

[ -f "$CHECKSUMS_FILE" ] || { echo "ERROR: missing git-pinned checksums file ${CHECKSUMS_FILE}" >&2; exit 1; }
EXPECTED_SHA="$(awk -v f="$ASSET" '$2 == f || $2 == "*" f { print $1; exit }' "$CHECKSUMS_FILE")"
is_sha256 "$EXPECTED_SHA" || { echo "ERROR: missing git-pinned SHA-256 for ${ASSET} (pin a release tag like @${VERSION})" >&2; exit 1; }

URL="${BASE_URL:-https://github.com/${REPO}/releases/download/${VERSION}}"
TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/carnage-bootstrap.XXXXXX")"
trap 'rm -rf "$TMP_WORK"' EXIT

gha "::group::Download & verify carnage ${VERSION} (${TARGET})"
TARBALL="${TMP_WORK}/${ASSET}"
curl -fsSL "${URL}/${ASSET}" -o "$TARBALL"

ACTUAL_LOWER="$(lower "$(sha256_file "$TARBALL")")"
EXPECTED_LOWER="$(lower "$EXPECTED_SHA")"
if [ "$ACTUAL_LOWER" != "$EXPECTED_LOWER" ]; then
  echo "ERROR: SHA-256 verification failed for ${ASSET} (expected ${EXPECTED_LOWER}, got ${ACTUAL_LOWER})" >&2
  exit 1
fi

STAGE="${TOOL_CACHE}/carnage/${VERSION}/.${TARGET}.staging.$$"
mkdir -p "$(dirname "$INSTALL_DIR")"; rm -rf "$STAGE"; mkdir -p "$STAGE"
tar -xzf "$TARBALL" -C "$STAGE" carnage
[ -f "${STAGE}/carnage" ] && [ ! -L "${STAGE}/carnage" ] || { rm -rf "$STAGE"; echo "ERROR: missing regular file 'carnage'" >&2; exit 1; }
chmod 755 "${STAGE}/carnage"
lower "$(sha256_file "${STAGE}/carnage")" > "${STAGE}/.bin.sha256"
rm -rf "$INSTALL_DIR"; mv "$STAGE" "$INSTALL_DIR"

gha "::endgroup::"
echo "✓ Verified carnage ${VERSION} (${TARGET}) sha256=${ACTUAL_LOWER:0:12}..." >&2
emit_bin "$CACHED_BIN"
