<p align="center">
  <a href="assets/logo-dark.svg#gh-dark-mode-only"><img src="assets/logo-dark.svg#gh-dark-mode-only" alt="carnage" width="760" /></a>
  <a href="assets/logo-light.svg#gh-light-mode-only"><img src="assets/logo-light.svg#gh-light-mode-only" alt="carnage" width="760" /></a>
</p>

<h1 align="center">Carnage [experimental]</h1>

<p align="center">
  <strong>Rust velocity for AI agents (and humans)</strong><br>
  Isolated warm checks, hot-patched scoped tests, automatic CoW dependency seeding, and CI velocity ratchets.<br>
  Plain Rust, enforced idioms, and targeted build-tool fixes. No language switch required.
</p>

`carnage` avoids recompiling downstream crates when a change cannot affect them:
- **Concrete function body or `#[test]` edit:** Checks or hot-patches only that crate. Downstream crates stay cached.
- **Clean unused `pub` signature edit:** Scopes to the defining crate (`SymbolIndex`) when no downstream crate imports it.
- **Used `pub` signature edit:** Checks only importing crates when provably narrow, and fails closed to `cargo` otherwise.
- **Fresh shadow targets:** `carnage` automatically reuses immutable registry and Git dependencies across fresh shadow targets via Registry-Only CoW Seed (zero hardlinks, no configuration required).

Read the [6 core techniques](docs/techniques/README.md), [why Rust does not do this by default](docs/why-not-by-default.md), [safety and soundness guarantees](docs/soundness.md), and [full benchmarks](docs/benchmarks.md).

## Real OSS Workspaces

Warm 1-line concrete function body `check` times on unmodified repositories (p50, Apple M5 Ultra, warm daemon or resident `carnage-driver`). Read the [benchmark methodology](docs/benchmarks.md#3-real-oss-workspaces-warm-daemon-and-resident-carnage-driver) and [bottleneck analysis](docs/oss-workspaces.md).

| Project | `cargo check` (matching toolchain) | `carnage` | Mode | Speedup |
|---|---:|---:|---|---:|
| **[ripgrep](benchmarks/ripgrep/)** (`globset`) | 575.94 ms *(305.88 ms stable)* | **12.27 ms** | Nightly `carnage-driver` | **46.9x** *(24.9x vs stable)* |
| **[clap](benchmarks/clap/)** (`clap_lex`) | 420.29 ms | **44.96 ms** | Stable daemon | **9.4x** |
| **[ratatui](benchmarks/ratatui/)** (`ratatui-core`) | 1,195.90 ms | **177.82 ms** | Stable daemon | **6.7x** |
| **[tokio](benchmarks/tokio/)** (`tokio`, 503 files) | 1,022.99 ms *(605.73 ms stable)* | **188.13 ms** | Nightly `carnage-driver` | **5.4x** *(3.2x vs stable)* |

Extracting `tokio::util::rand` into its own crate cut `carnage-driver` checks from **188.13 ms** to **35.05 ms**. Run `carnage ratchet --init` to rank monoliths, `.rmeta` leaks, `pub_fanout`, and `build.rs` invalidation traps, and lock them in `.carnage/ratchet.txt`. See [docs/packs.md](docs/packs.md) for the four rule packs (`fast`, `safe`, `live`, `verify`) and per-rule toggles.

## Try It

Point your coding agent at [AGENTS.md](AGENTS.md), or run the CLI directly:

```bash
cargo install --git https://github.com/stefanpenner/carnage carnage
carnage install-driver                         # optional nightly driver (15-30 ms RAM checks + tcx call graph)
carnage status  -w /path/to/workspace          # confirm driver status and cache state

carnage check   -w /path/to/workspace          # fast concrete-body check
carnage test    -w /path/to/workspace          # hot-patched, scoped tests (auto-starts daemon)
carnage ratchet -w /path/to/workspace --init   # lock velocity, build.rs, and sans-IO ratchets in CI
carnage classify-diff --base main --head HEAD --json # blast-radius check for merge queues
```

When the nightly driver ABI differs from the workspace toolchain, the daemon reverts to one-shot isolated `rustc` ([fallback measurements](docs/benchmarks.md#1-local-v020-verification-and-driver-abi-fallback)). For `--release` builds after splitting crates or removing `#[inline]`, add `lto = "thin"` under `[profile.release]` to recover cross-crate inlining.

**Bazel (Bzlmod):**
```starlark
bazel_dep(name = "carnage", version = "0.1.0")
archive_override(
    module_name = "carnage",
    strip_prefix = "carnage-4fcbf58bfdde2123d00cd00d0d7bf4df779e9be8",
    urls = ["https://github.com/stefanpenner/carnage/archive/4fcbf58bfdde2123d00cd00d0d7bf4df779e9be8.tar.gz"],
)
```
Enable `--config=carnage-turbine` on both developer (`remote-exec`, `cross-rbe`) and verify (`rbe-verify`, `remote-exec-windows`) configs in `.bazelrc`, and enforce `carnage ratchet -w . --check` in CI and `git-mq`.

## Summary of Measured Results

Full tables, machine specs, fault-injection verification, and honest gaps live in [docs/benchmarks.md](docs/benchmarks.md).

| Scenario | Baseline (`cargo`) | `carnage` | Reference |
|---|---:|---:|---|
| **Warm `check` (6-crate `bench-ws`, stable daemon)** | 168.6 ms | **34.4 ms** *(0.8 ms no-change)* | [benchmarks.md](docs/benchmarks.md#1-local-v020-verification-and-driver-abi-fallback) |
| **Warm `test` (6-crate `bench-ws`, Cranelift hot-patch)** | 1,321.1 ms | **48.0 ms** *(27.5x)* | [benchmarks.md](docs/benchmarks.md#4-multi-crate-edit-to-check-and-edit-to-test-fixturesbench-ws) |
| **Test-only edit (`#[test]` body, `1` run vs `11`)** | 1,538.9 ms | **353.7 ms** *(4.3x)* | [benchmarks.md](docs/benchmarks.md#5-production-workspaces-and-blood-comparison) |
| **Fresh shadow/worktree check (CoW Seed, 6 repos)** | 3.7–30.4 s | **0.9–16.7 s** *(1.8x–4.2x, 10–57 ms clone)* | [benchmarks.md](docs/benchmarks.md#2-registry-only-cow-seed) |
| **Bazel RBE early cutoff (`starlift`, 2.33M LOC)** | 521 compiles (120.3 s) | **6 compiles (28.7 s)** *(4.2x, 0 `E0460`)* | [rmeta-early-cutoff.md](docs/techniques/rmeta-early-cutoff.md) |
| **Other signature, generic, `#[inline]`, `const`, `async`, RPIT, or `build.rs` watch edit** | Full `cargo` | **Fails closed to `cargo`** *(clean unused `pub` sigs scope via `SymbolIndex`; 0 false greens)* | [soundness.md](docs/soundness.md) |
| **Release runtime (`--release`, 50 MiB SIMD scan)** | 0.534 ms *(91.4 GiB/s)* | **0.534 ms** *(0% release overhead)* | [scenarios/release-runtime/](scenarios/release-runtime/) |

## When `carnage` Is Slower Than `cargo`

1. **Fail-closed edits:** Breaking or ambiguous signature edits (outside narrow `SymbolIndex` hits), generics, `#[inline]`, `const`, `async`, macros, and `build.rs` rerun-contract edits revert to `cargo`, adding ~1–20 ms of gate overhead. (Workspaces with a `build.rs` that emits `cargo:rustc-env` or `OUT_DIR` files without `cargo:rerun-if-changed` fail closed unless scoped with `-p <pkg>`.)
2. **First-ever cold run:** The first capture for a `(Cargo.lock, rustc, profile, RUSTFLAGS)` tuple runs one normal `cargo check` and auto-populates the CoW Seed when `Cargo.lock` has at least 15 immutable crates. `hot_runner` builds lazily on the first `carnage test`, never during check-only sessions.
3. **Single crate with many `[[bin]]` targets:** `carnage check` checks every captured target in that package instead of `--lib` alone.
4. **Tiny 1-crate repositories (`< 50 ms` `cargo check`):** With no downstream crates to skip, `carnage` matches `cargo`.
