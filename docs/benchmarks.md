# Benchmarks and Evidence

Primary benchmarks ran on an **Apple M5 Ultra** (`aarch64-apple-darwin`, 30 cores, 96 GB unified memory, macOS 27.3) with `rustc 1.101.0` (stable) and `rustc 1.103.0-nightly` (`carnage-driver`).

## 1. Local `v0.2.0` Verification and Driver ABI Fallback

### Side-by-Side `carnage compare` (`fixtures/bench-ws`, stable `rustc 1.101.0` daemon)

Measured with `carnage compare -w fixtures/bench-ws` on `v0.2.0` (`8207be1`):

| Scenario | `cargo check` | `carnage check` | Speedup |
|---|---:|---:|---:|
| No-change check | 23.9 ms | **0.8 ms** | **28.4x** |
| 1-line concrete fn-body edit | 168.6 ms | **34.4 ms** | **4.9x** |
| Type-error `E0308` (caught) | 83.5 ms | **36.3 ms** | **2.3x** |
| Unused `pub` signature (`SymbolIndex` cutoff) | 164.5 ms | **37.5 ms** | **4.4x** |
| Used `pub` signature (fails closed) | 156.7 ms | 161.1 ms | 1.0x |

### Scaling & RSS Gate (`stress`, 100 crates, 600 files, 10,000 fns)

Measured with `cargo run --release --bin stress -- --crates 100 --files-per-crate 5 --fns-per-file 20 --edits 10 --max-edit-ms 5.0 --max-rss-mb 64.0`:

| Gate / Operation | p50 | p95 | Verification |
|---|---:|---:|---|
| `body-only` (gate + strip) | **0.64 ms** | 0.71 ms | 100% bit-identical `.rmeta` |
| `test-only` (test filter) | **0.56 ms** | 0.75 ms | 100% exact 1-test narrow |
| `unused-pub` (`pub` prune) | **0.06 ms** | 0.17 ms | 100% bit-identical consumer header |
| `used-pub` (fail-closed) | **0.08 ms** | 0.09 ms | 100% invalidated (0 false greens) |
| `out-dir` (`build.rs` rerun contract) | **0.28 ms** | 0.50 ms | 100% `rerun-if-changed` tracked |
| **Peak RSS** | **22.5 MB** | — | Budget `<= 64.0 MB` |

### Driver ABI Fallback and One-Shot `oss_bench`

When the nightly `carnage-driver` ABI differs from the workspace toolchain, `carnage` logs `abi-mismatch` and invokes one-shot `rustc` instead of keeping the compiler in RAM:
- **With a warm daemon** (`rustc 1.100.1` + mismatched `1.99.0-nightly` driver, `bench all`, `n=5`): local `check` 333.53 ms (`cargo`) vs **221.60 ms** (`carnage`); local `test` 1,844.41 ms (`cargo`) vs **46.82 ms** (`carnage`). Every injected fault failed.
- **Without a prestarted daemon (`oss_bench all 3` on `v0.2.0`):** One-shot `carnage check` pays CLI + state load overhead and cannot reuse the resident daemon. In addition, `v0.2.0`'s strict `build.rs` rerun contract intentionally fails closed on workspace-wide `ripgrep` checks because `ripgrep/build.rs` sets `cargo:rustc-env=RIPGREP_BUILD_GIT_HASH` without emitting `cargo:rerun-if-changed` on macOS/Linux (scoped `carnage check -p globset` stays on the fast path at `2.31 ms` no-change). `oss_bench` injects body type errors on every repository and rejects all of them.

## 2. Registry-Only CoW Seed

Measured with hidden `carnage _backtest --seed-test` (Apple M5 Ultra, macOS APFS `clonefile`), which injects older-mtime broken workspace code on every run to verify zero false greens:

| Repository | Profile | Cold Check | Seed Clone | Seeded Check | Speedup | Units Rebuilt | CoW Saved | Older Broken Caught |
|---|---|---:|---:|---:|---:|---:|---:|:---:|
| **`git-mq`** | `cargo+git-mq` | 17,505 ms | 18.8 ms | **4,123 ms** | **4.2x** | 3 / 88 (-96.6%) | 87.2 MiB | Yes |
| **`ripgrep`** (OSS) | `cargo` | 3,689 ms | 11.8 ms | **903 ms** | **4.0x** | 1 / 46 (-97.8%) | 59.3 MiB | Yes |
| **`bloody-rust`** *(cold)* | `hybrid+git-mq` | 25,474 ms | 51.1 ms | **7,512 ms** | **3.4x** | 2 / 54 (-96.3%) | 54.9 MiB | Yes |
| **`bloody-rust`** *(v0.2.0 rerun)* | `hybrid+git-mq` | 10,823 ms | 10.6 ms | **5,448 ms** | **2.0x** | 2 / 54 (-96.3%) | 54.9 MiB | Yes |
| **`realm`** | `hybrid+git-mq` | 5,815 ms | 56.5 ms | **2,024 ms** | **2.8x** | 12 / 96 (-87.5%) | 46.6 MiB | Yes |
| **`spacetime`** | `hybrid+git-mq` | 9,208 ms | 9.6 ms | **4,600 ms** | **2.0x** | 6 / 58 (-89.7%) | 70.0 MiB | Yes |
| **`bazel.rs`** | `cargo+git-mq` | 30,386 ms | 43.5 ms | **16,721 ms** | **1.8x** | 23 / 277 (-91.7%) | 427.3 MiB | Yes |

*Note: `bloody-rust` cold vs v0.2.0 rerun reflects cold vs warm OS page cache; both rebuilt `2 / 54` units with `54.9 MiB` CoW saved and `0` seed bugs. `Seeded Check` measures `cargo check` after the clone; `Speedup` includes clone time (`cold / (clone + seeded)`).*

## 3. Real OSS Workspaces (Warm Daemon and Resident `carnage-driver`)

Each run applies a 1-line edit inside a concrete function body and verifies that an injected body type error fails (`carnage-driver` runs also verify borrow-checker errors). Stable and nightly `cargo` baselines are listed separately so every speedup compares matching toolchains.

| Workspace | Crates / `.rs` | Skipped rdeps | `cargo check --workspace` (stable p50) | `cargo check --workspace` (nightly p50) | `cargo check -p <crate>` (p50) | `carnage` Stable Daemon (p50) | `carnage-driver` Nightly (p50) | Matched Speedup | Daemon RSS |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **BurntSushi/ripgrep** (`globset/src/glob.rs`) | 10 / 81 | 4 | 305.88 ms | 575.94 ms | 82.96 ms | 51.96 ms | **12.27 ms** *(0.77 ms typeck+borrowck)* | **5.9x** (stable) / **46.9x** (nightly) | 20.05 MB |
| **clap-rs/clap** (`clap_lex/src/lib.rs`) | 8 / 119 | 6 | 420.29 ms | — | 96.38 ms | **44.96 ms** | — | **9.4x** (stable) | 18.77 MB |
| **ratatui/ratatui** (`ratatui-core/src/backend/test.rs`) | 45 / 234 | 44 | 1,195.90 ms | — | 209.46 ms | **177.82 ms** | — | **6.7x** (stable) | 32.42 MB |
| **tokio-rs/tokio** (`tokio/src/util/rand.rs`) | 7 / 503 | 6 | 605.73 ms | 1,022.99 ms | 35.32 ms\* | 403.44 ms | **188.13 ms** *(5.30 ms typeck+borrowck)* | **1.5x** (stable) / **5.4x** (nightly) | 15.78 MB |

*\*`cargo check -p tokio` compiles with `default = []` (zero features); `--workspace`, `carnage`, and `carnage-driver` check full-featured `tokio` across all 503 files.*

### Why Monolithic Crates Stall Subprocess `rustc` (`tokio`, `-Z time-passes`)

On `tokio/src/util/rand.rs`, `typeck` + `mir_borrowck` for the edited body takes **5.30 ms (1.1%)** of the ~470 ms subprocess total:

| `rustc` Pass | Time | Share | Eliminated by `carnage-driver`? |
|---|---:|---:|---|
| `expand_crate` / `macro_expand_crate` (503 files) | 119 ms | 25.3% | Reduced via RAM `StubbingFileLoader` |
| `generate_crate_metadata` (`.rmeta`) | 82 ms | 17.4% | **Yes** (`Compilation::Stop`) |
| `misc_checking_3` + `privacy` + `lints` | 74 ms | 15.7% | **Yes** (skips unchanged items) |
| `resolve_crate` / `late_resolve_crate` | 45 ms | 9.6% | Reduced via sibling stubbing |
| `coherence_checking` | 38 ms | 8.1% | **Yes** |
| `serialize_dep_graph` + incremental persistence | 38 ms | 8.1% | **Yes** (`Compilation::Stop`) |
| Remaining passes (parse, lowering, HIR/query) | ~69 ms | 14.7% | Mostly eliminated by targeted query scope |
| Edited body `typeck` + `mir_borrowck` | **5.30 ms** | **1.1%** | **Kept** (real `rustc` soundness) |

## 4. Multi-Crate Edit-to-Check and Edit-to-Test (`fixtures/bench-ws`)

Workspace: 6-crate DAG (`bench-core -> bench-engine -> bench-query / bench-render -> bench-api -> bench-app`), 11 unit tests, 1-line edit in `bench-core::compute_score_inner`.

| Tier / Command | p50 | p95 | Disk / Edit | RSS | Speedup vs Cargo |
|---|---:|---:|---:|---:|---:|
| Hardware floor: read all 7 `.rs` files | 0.09 ms | — | 0.00 KB | — | — |
| Hardware floor: spawn `/usr/bin/true` | 5.28 ms | 6.33 ms | 0.00 KB | 1.3 MB | — |
| T0 `cargo check --workspace` | 341.32 ms | 2,863.97 ms | 0.01 KB | 86.4 MB | 1.0x |
| T0 `cargo test --workspace --lib` | 1,006.17 ms | 1,039.89 ms | 2,999.37 KB | 112.6 MB | 1.0x |
| T0 `cargo test --workspace` | 1,321.12 ms | 1,338.48 ms | 3,130.63 KB | 112.2 MB | 1.0x |
| T1 `carnage check` (standalone) | 48.96 ms | 52.61 ms | 0.00 KB | 87.6 MB | **7.0x** |
| T2 `carnage check` (warm daemon) | 48.37 ms | 50.35 ms | 0.00 KB | 7.7 MB | **7.1x** |
| **T3 `carnage test` (daemon + Cranelift hot-patch)** | **48.02 ms** | **50.40 ms** | **0.00 KB** | **7.7 MB** | **21.0x (lib) / 27.5x (full)** |

### 100% Accounting of the 48.02 ms T3 Edit-to-Test Window

| Stage | p50 | Share | Implementation |
|---|---:|---:|---|
| T1 AST + BLAKE3 gate | 0.36 ms | 0.7% | `stat` mtime filter + `syn::parse_file` on edited file only |
| Real `rustc` typecheck + borrowck | 43.18 ms | 89.9% | Single-crate `rustc --emit=metadata` (skips 5 rdeps) |
| T2 Cranelift AArch64 codegen | 0.41 ms | 0.9% | `cranelift-jit` per-function cache (`0.30 ms` on hit) |
| T3 Atomic slot patch | 0.0013 ms | <0.1% | `AtomicUsize::store` into warm `dlopen` runner (0 linker calls) |
| T3 Call-graph-scoped tests | 0.033 ms | <0.1% | Runs 8 impacted tests across 6 crates, skips 3 unrelated |
| CLI spawn + Unix socket IPC | ~4.0 ms | 8.3% | Newline-delimited JSON over `/tmp/carnage-<hash>.sock` |

## 5. Production Workspaces and Blood Comparison

### Production Workspaces

| Workspace | Workload | Baseline | `carnage` | Result |
|---|---|---:|---:|---|
| **`bazel.rs`** (16 crates, 243 `.rs` files, v0.2.0) | Warm concrete body `check` (`external_refs_hash` + streaming AST) | ~550 ms *(v0.1.0)* / 2,800 ms *(cargo)* | **46.9 ms** *(1.55 ms no-change, 31.95 MB RSS)* | **0.03 ms** post-edit refresh |
| **Internal Rust workspace** (17 crates, 281 files) | Live Cranelift JIT `test` (`crates/ladder`) | 11,460 ms | **69–129 ms** | **89x–166x** (0 false greens) |
| **Internal Rust workspace** (17 crates) | Live Cranelift JIT `test` (`crates/label`, `#![forbid(unsafe_code)]`) | 404.9 ms | **51.5–66.8 ms** | **6.1x–7.9x** (`rc=101` on bug) |
| **`spacetime`** (4 crates, 202 `.rs` files, Metal `build.rs`) | Concrete body edit vs `.metal` shader touch (`v0.2.0`) | — | **149.6 ms** body / **0.94–1.70 ms** no-change | Touching `blit.metal` triggers `fallback-full` and rebuilds `metallib` |
| **`starlift`** (50+ crates, 2.33M LOC, Bazel RBE) | `carnage_header` `.rmeta` + SVH early cutoff | 521 compiles (120.3 s) | **6 compiles (28.7 s)** | **-98.8%** compiles, **4.2x** faster, 0 `E0460` |
| **SVH Turbine (`a -> b -> c`)** | `CARNAGE_TURBINE_SVH=1 carnage_header -- carnage-driver` | Recompiles `b` (`E0460`) | **41.4 ms `liba.rlib`** | Downstream `libb.rlib` untouched; signature edit enforces `E0460` |
| **`fixtures/bench-ws`** (6 crates, 11 tests) | `#[test]`-only edit (`daemon-test-only`) | 1,538.9 ms *(11 run)* | **353.7 ms** *(1 run, 10 cached)* | **4.35x**; rejected assertion failure in 343.9 ms |

### Where Blood Wins vs `carnage`

For matched `blood 0.0.26` benchmarks (`1brc`, `wasm32`, `scheduler-eval`, `rbench`, and the 8 `blood-lang.org` examples), read [benchmarks/blood/README.md](../benchmarks/blood/README.md) and [docs/comparisons/blood-parity.md](comparisons/blood-parity.md).

| Edit / Workload | Normal Rust (`cargo`) | Blood 0.0.24 | `carnage` | Notes |
|---|---:|---:|---:|---|
| **Breaking signature edit (`bench-ws`)** | 222.7 ms | **21.9 ms** | 242.6 ms *(fallback)* | Blood wins (**10.2x**) via definition-level caching |
| **Generics / `const` / `async` / RPIT edit** | 77.6–116.5 ms | **15.7 ms** | 77.6–116.5 ms *(fallback)* | Blood wins (**5x–7x**); Rust leaks bodies into `.rmeta` |
| **Unused `pub fn` (17-crate workspace)** | 2,800 ms | n/a | **430 ms** *(SymbolIndex)* | `carnage` scopes to defining crate (**6.5x**) |
| **1-line body -> `test` (`bench-ws`, p50 / p95)** | 1,321.1 ms / 1,338.5 ms | 202.1 ms / 1,824.5 ms | **48.0 ms** / **50.4 ms** | `carnage` runs 8 impacted tests (**4.2x** p50, **36x** p95) |
| **50 MiB SIMD byte scan (`--release`)** | **0.534 ms** (91.4 GiB/s) | 0.592 ms (82.5 GiB/s) | **0.534 ms** (91.4 GiB/s) | 0% release overhead |

### Known Gaps

1. **Breaking or ambiguous signature, generic, `const`, `async`, `#[inline]`, and RPIT edits:** Clean unused `pub` signatures scope via `SymbolIndex`; other signature edits and generic/`const`/`async`/`#[inline]`/RPIT edits fail closed to `cargo`, where Blood wins by 5x–10x.
2. **Monolithic crates (`tokio`, 503 files):** Even with `typeck + borrowck` at 5.30 ms in `carnage-driver`, serial `rustc` parse, macro-expand, and resolve cost ~183 ms until the crate is split.
3. **First-ever cold build (empty seed store):** The first capture for a new `(Cargo.lock, rustc, profile, RUSTFLAGS)` tuple runs normal `cargo check` and auto-populates the Registry-Only CoW Seed when `Cargo.lock` has at least 15 immutable crates. Subsequent shadow targets and worktrees reuse immutable crates in 10–57 ms (1.8x–4.2x faster). Remote ephemeral CI still needs Bazel RBE or a remote cache.
4. **Warm `carnage test` coverage:** `oss_bench` measures `cargo test --workspace --lib` as the baseline; `hot_runner` test numbers cover `fixtures/bench-ws` and a 17-crate internal workspace, not yet all four OSS repositories.

## 6. Reproduce

```bash
cargo test --workspace
cargo run --release --bin stress -- --crates 100 --files-per-crate 5 --fns-per-file 20 --edits 10 --max-edit-ms 5.0 --max-rss-mb 64.0
carnage compare -w fixtures/bench-ws
carnage _backtest -w . --seed-test
cargo run --release --bin bench -- all
cargo run --release --bin blood_examples_bench -- --check
```

<!-- v0.4.1 live probe -->
