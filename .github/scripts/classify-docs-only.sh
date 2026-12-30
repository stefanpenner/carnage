#!/usr/bin/env bash
set -euo pipefail

# Docs-only iff event is pull_request and every changed file is README.md or under docs/.
# Fails closed (docs_only=false) for non-PR events, empty diffs, or fetch errors.
# Usage: classify-docs-only.sh <event_name> <base_sha> [repo_dir]

event="${1:-}"
base="${2:-}"
repo="${3:-.}"

finish() {
  local val="$1" msg="$2"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf 'docs_only=%s\n' "$val" >> "$GITHUB_OUTPUT"
  else
    printf 'docs_only=%s\n' "$val"
  fi
  printf '%s\n' "$msg" >&2
  if [ "$val" = "true" ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '### CI Summary\n\n- **Diff:** %s\n' "$msg" >> "$GITHUB_STEP_SUMMARY"
  fi
  exit 0
}

[ "$event" = "pull_request" ] && [ -n "$base" ] || finish false "▸ Code verification required (event=${event:-none})"

if ! git -C "$repo" cat-file -e "${base}^{commit}" 2>/dev/null; then
  git -C "$repo" fetch --no-tags --depth=1 origin "$base" >/dev/null 2>&1 || finish false "▸ Base commit unavailable; failing closed"
  base="FETCH_HEAD"
fi

changed="$(git -C "$repo" diff --name-only "$base" HEAD 2>/dev/null || true)"
[ -n "$changed" ] || finish false "▸ Empty diff; failing closed"

if printf '%s\n' "$changed" | grep -qvE '^(README\.md|docs/)'; then
  finish false "▸ Code verification required (non-doc paths changed)"
fi

finish true "✓ Docs-only diff (README.md / docs/*) — skipping Rust build & tests"
