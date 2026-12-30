#!/usr/bin/env bash
set -euo pipefail

# Ensure stable Rust (>= 1.85 for edition 2024) and optional components are ready,
# detect a fast Linux linker (mold, system ld.lld, or rustc's bundled gcc-ld/ld.lld),
# export RUSTFLAGS to $GITHUB_ENV, and emit 16-char rustc+linker and external-deps hashes.
# Usage: setup-rust-env.sh [components] [lockfile]

components="${1:-}"
lockfile="${2:-Cargo.lock}"
rustc_bin="${CARNAGE_RUSTC_BIN:-rustc}"
cargo_bin="${CARNAGE_CARGO_BIN:-cargo}"
os_name="${CARNAGE_OS_OVERRIDE:-$(uname -s)}"

sha16() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | cut -c1-16
  else
    shasum -a 256 | cut -c1-16
  fi
}

needs_install=0
source_label="preinstalled"

if ! command -v "$rustc_bin" >/dev/null 2>&1 || ! command -v "$cargo_bin" >/dev/null 2>&1; then
  needs_install=1
else
  ver_line="$("$rustc_bin" --version)"
  major="$(printf '%s' "$ver_line" | awk '{print $2}' | cut -d. -f1)"
  minor="$(printf '%s' "$ver_line" | awk '{print $2}' | cut -d. -f2)"
  if [ "${major:-0}" -lt 1 ] || { [ "${major:-0}" -eq 1 ] && [ "${minor:-0}" -lt 85 ]; }; then
    needs_install=1
  fi
fi

if [ "$needs_install" -eq 1 ]; then
  source_label="rustup"
  printf '::group::Install stable Rust toolchain\n'
  if [ -n "$components" ]; then
    rustup toolchain install stable --profile minimal --component "$components"
  else
    rustup toolchain install stable --profile minimal
  fi
  rustup default stable
  printf '::endgroup::\n'
elif [ -n "$components" ]; then
  for comp in $components; do
    if [ "$comp" = "clippy" ] && ! "$cargo_bin" clippy --version >/dev/null 2>&1; then
      source_label="preinstalled+component"
      printf '::group::Install rustup component (%s)\n' "$comp"
      rustup component add "$comp"
      printf '::endgroup::\n'
    fi
  done
fi

linker_label="default"
linker_flags=""
if [ "$os_name" = "Linux" ]; then
  if command -v mold >/dev/null 2>&1; then
    linker_label="mold"
    linker_flags="-C link-arg=-fuse-ld=mold"
  elif command -v ld.lld >/dev/null 2>&1; then
    linker_label="lld"
    linker_flags="-C link-arg=-fuse-ld=lld"
  else
    sysroot="$("$rustc_bin" --print sysroot 2>/dev/null || true)"
    host="$("$rustc_bin" -vV 2>/dev/null | awk '/^host:/{print $2}' || true)"
    gcc_ld="${sysroot}/lib/rustlib/${host}/bin/gcc-ld"
    if [ -n "$sysroot" ] && [ -n "$host" ] && [ -x "${gcc_ld}/ld.lld" ]; then
      linker_label="rust-lld"
      linker_flags="-C link-arg=-B${gcc_ld} -C link-arg=-fuse-ld=lld"
    fi
  fi
fi

resolved_rustflags="${RUSTFLAGS:-}"
if [ -n "$linker_flags" ]; then
  if [ -n "$resolved_rustflags" ]; then
    resolved_rustflags="${resolved_rustflags} ${linker_flags}"
  else
    resolved_rustflags="${linker_flags}"
  fi
fi

if [ -n "${GITHUB_ENV:-}" ] && [ -n "$resolved_rustflags" ]; then
  printf 'RUSTFLAGS=%s\n' "$resolved_rustflags" >> "$GITHUB_ENV"
fi

rustc_vv="$("$rustc_bin" -vV)"
hash="$(printf '%s\n%s\n' "$rustc_vv" "$resolved_rustflags" | sha16)"

# Hash ONLY immutable external packages (registry+/git+) from Cargo.lock so workspace
# version bumps or internal crate additions never bust the dependency cache.
if [ -f "$lockfile" ]; then
  deps_hash="$(awk '
    function flush() {
      if (name != "") {
        if (source ~ /^(registry|git)\+/) {
          imm[++ni] = name "|" ver "|" source
        } else {
          norm = tolower(name); gsub(/-/, "_", norm)
          mut[norm] = 1
        }
      }
      name = ""; ver = ""; source = ""
    }
    /^\[\[package\]\]/ || /^\[/ { flush(); next }
    /^name[[:space:]]*=[[:space:]]*"/ {
      s = $0; sub(/^name[[:space:]]*=[[:space:]]*"/, "", s); sub(/".*$/, "", s); name = s
    }
    /^version[[:space:]]*=[[:space:]]*"/ {
      s = $0; sub(/^version[[:space:]]*=[[:space:]]*"/, "", s); sub(/".*$/, "", s); ver = s
    }
    /^source[[:space:]]*=[[:space:]]*"/ {
      s = $0; sub(/^source[[:space:]]*=[[:space:]]*"/, "", s); sub(/".*$/, "", s); source = s
    }
    END {
      flush()
      for (i = 1; i <= ni; i++) {
        split(imm[i], p, "|")
        norm = tolower(p[1]); gsub(/-/, "_", norm)
        if (!(norm in mut)) print imm[i]
      }
    }
  ' "$lockfile" | LC_ALL=C sort | sha16)"
else
  deps_hash="nolock"
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  printf 'hash=%s\ndeps_hash=%s\n' "$hash" "$deps_hash" >> "$GITHUB_OUTPUT"
else
  printf 'hash=%s\ndeps_hash=%s\n' "$hash" "$deps_hash"
fi

ver_short="$("$rustc_bin" --version | awk '{print $2}')"
printf '✓ Rust %s (%s) · linker=%s · env=%s · deps=%s\n' "$ver_short" "$source_label" "$linker_label" "$hash" "$deps_hash" >&2
