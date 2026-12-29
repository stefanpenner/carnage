<p align="center">
  <a href="assets/logo-dark.svg#gh-dark-mode-only"><img src="assets/logo-dark.svg#gh-dark-mode-only" alt="carnage" width="760" /></a>
  <a href="assets/logo-light.svg#gh-light-mode-only"><img src="assets/logo-light.svg#gh-light-mode-only" alt="carnage" width="760" /></a>
</p>

<h1 align="center">carnage</h1>

<p align="center">
  <strong>Rust velocity for AI agents (and humans)</strong><br> 8x–53x faster warm checks, 4x–27x faster warm tests, and hardware-floor release performance.<br>
  Plain Rust, enforced idioms, and targeted build-tool fixes. No language switch required.
</p>

`carnage` avoids recompiling downstream crates when a change cannot affect them:
- **Edit a concrete function body or test:** `carnage` checks or rebuilds only that crate. Downstream crates remain cached.
- **Edit a `pub` signature that no crate imports:** `carnage` checks or rebuilds only that crate. Downstream crates remain cached.
- **Edit a `pub` signature that callers use:** Only downstream crates that import that symbol rebuild. Unrelated downstream crates remain cached, and broken code never passes.

**How `carnage` works ([Techniques](docs/techniques/README.md), 1-minute reads):**
- [Primer: How Rust Compiles, Links, and Relocates](docs/techniques/how-rust-compiles-and-links.md)
1. [AST Isolation Gate](docs/techniques/ast-isolation-gate.md)
2. [JIT Hot-Patching](docs/techniques/jit-hot-patching.md)
3. [`.rmeta` Early Cutoff](docs/techniques/rmeta-early-cutoff.md)
4. [`pub` Pruning](docs/techniques/pub-symbol-pruning.md)
5. [Velocity Ratchet](docs/techniques/velocity-ratchet.md)
6. [Registry-Only CoW Seed](docs/techniques/cow-dep-seed.md)

Read [why Rust does not do this by default and how `carnage` stays sound](docs/why-not-by-default.md).

## Real OSS Workspaces

The table below shows warm 1-line concrete function body `check` times on unmodified repositories (p50, Apple M5 Ultra). Read the [bottleneck analysis and `rust-lang` prior art](docs/oss-workspaces.md).

| Project | Rust (`cargo check`) | `carnage` (Rust) | Improvement |
|---|---:|---:|---:|
| **[ripgrep](benchmarks/ripgrep/)** | 305.88 ms | **12.27 ms** | **24.9x** *(96%)* |
| **[clap](benchmarks/clap/)** | 420.29 ms | **44.96 ms** | **9.4x** *(89%)* |
| **[ratatui](benchmarks/ratatui/)** | 1,195.90 ms | **177.82 ms** | **6.7x** *(85%)* |
| **[tokio](benchmarks/tokio/)** | 605.73 ms | **188.13 ms** | **3.2x** *(69%)* |

**Optional workspace optimizations:**
- **`tokio` (188.13 ms -> 35.05 ms measured, 5.4x faster, 17.3x vs `cargo`):** Extract `tokio::util::rand` from the 503-file `tokio` crate into a standalone `tokio-rand` crate. Warm `carnage-driver` checks then decrease from **188.13 ms** to **35.05 ms** (p50, `daemon-body-only`).
- **`clap` and `ratatui`:** Run the nightly `carnage-driver` instead of the stable one-shot `rustc` daemon. The driver stays in RAM, skips `.rmeta` writes, and stubs sibling concrete function bodies.
- **Any workspace:** Move hot logic from generic, `#[inline]`, `const`, `async`, or `impl Trait` functions into concrete `*_inner` helpers. Enable `lld` or `mold` with dev dynamic linking (`-C prefer-dynamic`) for sub-second relinks.

Run `carnage ratchet --init` to automate these checks. The ratchet ranks monolithic crates and `.rmeta` leaks by impact. It generates `.cargo/config.toml` (`sccache`, `lld`/`mold`, `-C prefer-dynamic`, Cranelift) and `clippy.toml` (sans-IO). It also writes `.carnage/ratchet.txt`, a sorted allowlist with one entry per line, to block velocity regressions in CI.

## Try It

Point your coding agent at this repository and [AGENTS.md](AGENTS.md), or run the CLI commands directly.

**Cargo:**
```bash
cargo install --git https://github.com/stefanpenner/carnage carnage
carnage install-driver                         # 1-command nightly driver (15-30 ms RAM checks + call graph)
carnage status  -w /path/to/workspace          # confirm driver=ready + inspect cache hits

carnage check   -w /path/to/workspace          # fast function-body check
carnage test    -w /path/to/workspace          # hot-patched, scoped tests (auto-starts daemon)
carnage compare -w /path/to/workspace          # side-by-side cargo vs carnage benchmark
carnage ratchet -w /path/to/workspace --init   # lock & progressively tighten velocity + sans-IO
```

The daemon uses one-shot `rustc` when the driver and workspace compiler versions differ.
Run `carnage status` or `carnage check -v` to inspect both versions.
With Rust 1.100.1 and a mismatched nightly driver, the local daemon benchmark measured 221.60 ms per check and 46.82 ms per test run (medians).
Read the [fallback measurements](docs/benchmarks.md#driver-abi-fallback) for the Cargo comparison.

The ratchet tracks `todo!` and `unimplemented!` under `todo`.
It reports `format!` in loop bodies under `perf` as `alloc_in_loop`.
A crate receives a `pub_fanout` finding when its public item count times its downstream crate count reaches 100.

> **Optional (`--release`):** Add `lto = "thin"` under `[profile.release]` (or `[profile.dist]`) when you split crates or remove `#[inline]`. LLVM then inlines across crate boundaries in release builds. `carnage` does not enforce this setting because thin LTO adds ~10–45 s to release links.

**Bazel (Bzlmod):**
```starlark
bazel_dep(name = "carnage", version = "0.2.0")
git_override(module_name = "carnage", remote = "https://github.com/stefanpenner/carnage.git", commit = "5c65c71")
# Build/test `@carnage//crates/carnage:carnage_header` natively on any exec platform (macOS arm64, Linux x86_64 RBE)
```

## Findings

Read the [full gap, hole, and production comparison report](docs/benchmarks.md#5-full-gap-hole--production-comparison-report) for cases where Blood wins and where `carnage` fails closed.

| Scenario | Rust 1.101.0 | Blood 0.0.24 | `carnage` |
|---|---:|---:|---:|
| **[Warm `check` on a concrete function body edit](scenarios/warm-check-fn-body/)** | 127.8 ms | 28.5 ms | **15.4 ms** |
| **[Warm `test` on a concrete function body edit](scenarios/warm-test-fn-body/)** | 1,321.1 ms | 202.1 ms | **48.0 ms** |
| **Test-only edit (`#[test]` body, `executed=1 cached=N`)** | 1,538.9 ms *(11 run)* | `executed=1 cached=N` | **353.7 ms** *(1 run, 10 cached)* |
| **Linkable SVH early cutoff (`CARNAGE_TURBINE_SVH=1`)** | Recompiles downstream crates (`E0460`) | Definition-level | **41.4 ms `rlib`** *(downstream crates cached, 0 `E0460`)* |
| **[Warm `check` on a signature, struct, or trait edit](scenarios/signature-and-trait-edits/)** | 222.7 ms | **21.9 ms** | 242.6 ms |
| **[Why generics, `const`, `async`, and `impl Trait` leak across crates](scenarios/generics-const-async-rpit/)** | 77.6–116.5 ms | **15.7 ms** | 77.6–116.5 ms |
| **[Proc-macro overhead vs in-compiler `@derive`](scenarios/macros-and-derive/)** | 121–127 ms | 24–42 ms | **11–13 ms** |
| **[Cold builds from a clean target directory](scenarios/cold-builds/)** | 813 ms | 815–839 ms | 813 ms |
| **[Release runtime (`--release`): SIMD, SoA, and zero-cost parity](scenarios/release-runtime/)** | **0.534 ms** *(91.4 GiB/s)* | 0.592 ms *(82.5 GiB/s)* | **0.534 ms** *(91.4 GiB/s)* |
| **[Deterministic testing, property shrinking, and model checking](scenarios/deterministic-testing/)** | **0.35–0.50 us** | 44.2–286.3 ms *(test VM)* | **0.35–0.50 us** |

## Why I Built This

I spent my career building and tuning build systems.
AI tools let me apply those build-system techniques quickly.
This project began with Cranelift JIT loops for fast iteration, alongside exhaustive state-model checks, nemesis tests, and property tests for soundness.
[Blood](https://blood-lang.org/) isolates work per definition and guides code toward fast patterns by default.
That design motivated me to measure and publish these Rust techniques.
Rust has large untapped headroom in compile-time velocity and default runtime patterns.
Blood and AI-assisted workflows can push the Rust ecosystem to close that gap.

## When `carnage` Is Slower Than `cargo`

`carnage` adds overhead in four cases:

1. **Fail-closed edits (signature, generic, `#[inline]`, or macro):** `carnage` reverts to `cargo`, adding ~1–20 ms of AST gate overhead.
2. **First cold run or daemon warm-up:** Starting `carnage daemon` runs one normal `cargo check` and a background `hot_runner` build before hot-patching activates.
3. **Single crate with many `[[bin]]` targets:** `carnage check` checks every captured target in that package instead of `--lib` alone.
4. **Tiny 1-crate repositories (`< 50 ms` `cargo check`):** The workspace has no downstream crates to skip, so `carnage` matches `cargo`.
