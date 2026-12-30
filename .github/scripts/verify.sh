#!/usr/bin/env bash
set -euo pipefail

# Run workspace verification stages with collapsible GitHub Actions log groups,
# per-stage timings, clear annotations on failure, and a GitHub Step Summary table.

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cargo_bin="${CARNAGE_CARGO_BIN:-cargo}"
carnage_bin="${CARNAGE_VERIFY_BIN:-target/debug/carnage}"
seed_cache_hit="${CARNAGE_SEED_CACHE_HIT:-false}"

summary_rows=""
total_start=$SECONDS

write_summary() {
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    local total_elapsed=$((SECONDS - total_start))
    {
      printf '### Verification Summary\n\n'
      printf '| Stage | Status | Duration |\n'
      printf '|---|---|---:|\n'
      printf '%b' "$summary_rows"
      printf '| **Total** | — | **%ss** |\n\n' "$total_elapsed"
    } >> "$GITHUB_STEP_SUMMARY"
  fi
}

run_stage() {
  local label="$1"
  shift
  local start_s=$SECONDS
  printf '::group::%s\n' "$label"
  printf '$ %s\n' "$*"
  if "$@"; then
    local elapsed=$((SECONDS - start_s))
    printf '::endgroup::\n'
    printf '✓ %s (%ss)\n' "$label" "$elapsed"
    summary_rows="${summary_rows}| ${label} | Passed | ${elapsed}s |\n"
  else
    local rc=$?
    local elapsed=$((SECONDS - start_s))
    printf '::endgroup::\n'
    printf '::error title=%s failed::Command exited with code %s: %s\n' "$label" "$rc" "$*"
    printf '✗ %s failed (exit %s, %ss)\n' "$label" "$rc" "$elapsed"
    summary_rows="${summary_rows}| ${label} | Failed (exit ${rc}) | ${elapsed}s |\n"
    write_summary
    exit "$rc"
  fi
}

run_stage "Workspace tests" "$cargo_bin" test --workspace
run_stage "Clippy (-D warnings)" "$cargo_bin" clippy --workspace --all-targets -- -D warnings

# `cargo test --workspace` already builds `target/debug/carnage` via `CARGO_BIN_EXE_carnage`.
if [ ! -x "$carnage_bin" ]; then
  run_stage "Build carnage binary" "$cargo_bin" build -p carnage --bin carnage
fi

if [ "$seed_cache_hit" != "true" ]; then
  "${script_dir}/save-seed.sh" debug "$carnage_bin" .
fi

run_stage "Dogfood carnage check" "$carnage_bin" check -w .
run_stage "Dogfood carnage ratchet" "$carnage_bin" ratchet -w . --check

write_summary
printf '✓ All verification stages passed in %ss\n' "$((SECONDS - total_start))"
