#!/usr/bin/env bash
set -euo pipefail

# Save immutable Registry-Only CoW Seeds and cache the carnage binary for subsequent runs.
# Usage: save-seed.sh <profile> <carnage_bin> [workspace ...]

profile="${1:?missing profile}"
carnage_bin="${2:?missing carnage binary path}"
shift 2

ci_bin="${CARNAGE_CI_BIN:-$HOME/.cache/carnage/ci-bin/carnage}"
mkdir -p "$(dirname "$ci_bin")"
install -m 755 "$carnage_bin" "$ci_bin"

args=()
if [ "$#" -eq 0 ]; then
  args+=(-w ".")
else
  for ws in "$@"; do
    args+=(-w "$ws")
  done
fi

start_s=$SECONDS
printf '::group::Save Registry-Only CoW Seed (%s)\n' "$profile"
if [ "$profile" = "debug" ] && [ "${CARNAGE_SKIP_PRECHECK:-0}" != "1" ]; then
  cargo check --workspace
fi
card="$("$carnage_bin" seed save "${args[@]}" --profile "$profile")"
printf '%s\n' "$card"
printf '::endgroup::\n'
elapsed=$((SECONDS - start_s))
printf '✓ CoW Seed saved (%s) in %ss\n' "$profile" "$elapsed"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    printf '### Registry-Only CoW Seed (Saved)\n\n'
    printf '```text\n%s\n```\n\n' "$card"
  } >> "$GITHUB_STEP_SUMMARY"
fi
