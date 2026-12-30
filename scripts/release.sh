#!/usr/bin/env bash
# Release helper for `.github/workflows/release.yml` (keeps YAML free of inline scripts).
# Usage:
#   scripts/release.sh build <target>
#   scripts/release.sh publish <owner/repo> <base_sha>
set -euo pipefail

cmd="${1:-}"
ver="v$(cargo pkgid -p carnage | sed 's/.*#//')"

case "$cmd" in
  build)
    target="${2:?missing target triple}"
    grep -q -- "--version ${ver}" action.yml || {
      echo "ERROR: action.yml out of lockstep with ${ver}" >&2
      exit 1
    }
    cargo build --locked --release --bin carnage --bin carnage_header
    tar -czf "carnage-${ver}-${target}.tar.gz" -C target/release carnage carnage_header
    ;;
  publish)
    repo="${2:?missing owner/repo}"
    base="${3:?missing base_sha}"
    (cd dist && LC_ALL=C sha256sum *.tar.gz > SHA256SUMS && sha256sum -c SHA256SUMS)
    blob="$(jq -Rs '{content:., encoding:"utf-8"}' dist/SHA256SUMS \
      | gh api "repos/${repo}/git/blobs" --input - -q .sha)"
    tree="$(jq -n --arg base "$base" --arg sha "$blob" \
      '{base_tree:$base, tree:[{path:"scripts/release-checksums.txt", mode:"100644", type:"blob", sha:$sha}]}' \
      | gh api "repos/${repo}/git/trees" --input - -q .sha)"
    commit="$(jq -n --arg msg "release: pin ${ver} checksums" --arg tree "$tree" --arg p "$base" \
      '{message:$msg, tree:$tree, parents:[$p]}' \
      | gh api "repos/${repo}/git/commits" --input - -q .sha)"
    gh release create "$ver" dist/*.tar.gz dist/SHA256SUMS \
      --draft --target "$commit" --title "$ver" --generate-notes
    gh release edit "$ver" --draft=false
    ;;
  *)
    echo "Usage: $0 {build <target>|publish <owner/repo> <base_sha>}" >&2
    exit 2
    ;;
esac
