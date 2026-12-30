#!/usr/bin/env bash
set -euo pipefail

# Restore immutable Registry-Only CoW Seeds using a cached carnage binary.
# Clean no-op when the cached binary is absent (cache miss).
# Usage: restore-seed.sh <profile> [workspace ...]

profile="${1:?missing profile}"
shift

bin="${CARNAGE_CI_BIN:-$HOME/.cache/carnage/ci-bin/carnage}"
if [ ! -x "$bin" ]; then
  printf 'ℹ CoW Seed: no cached carnage binary yet — will populate after build\n'
  exit 0
fi

args=()
if [ "$#" -eq 0 ]; then
  args+=(-w ".")
else
  for ws in "$@"; do
    args+=(-w "$ws")
  done
fi

start_s=$SECONDS
printf '::group::Restore Registry-Only CoW Seed (%s)\n' "$profile"
card="$("$bin" seed restore "${args[@]}" --profile "$profile")"
printf '%s\n' "$card"
printf '::endgroup::\n'
elapsed=$((SECONDS - start_s))
printf '✓ CoW Seed restored (%s) in %ss\n' "$profile" "$elapsed"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    printf '### Registry-Only CoW Seed (Restore)\n\n'
    printf '```text\n%s\n```\n\n' "$card"
  } >> "$GITHUB_STEP_SUMMARY"
fi
