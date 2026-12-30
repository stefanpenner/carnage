# Safety and Soundness Guarantees

`carnage` accelerates isolated edits and fails closed to real `cargo` or `rustc` whenever an edit can affect unverified crates or build outputs.

## 1. Fail-Closed Decision Tree

[gate.rs](../crates/carnage/src/gate.rs), [build_inputs.rs](../crates/carnage/src/build_inputs.rs), [workspace/out_dir.rs](../crates/carnage/src/workspace/out_dir.rs), and [daemon.rs](../crates/carnage/src/daemon.rs) enforce this routing:

```text
Build-input & mtime scan (< 1 ms on unchanged files)
 ├─ Manifest, lockfile, config, toolchain, env, or build.rs contract changed?
 │   (Cargo.toml, Cargo.lock, .cargo/config, rust-toolchain, RUSTFLAGS,
 │    build.rs, rerun-if-changed file/dir, symlink, >4,096 dir entries,
 │    or rerun-if-env-changed value) ──────────────────▶ Full cargo fallback
 ├─ File added, deleted, or syntax error? ───────────▶ Full cargo fallback
 ├─ Interface changed?
 │   ├─ Clean .rs pub signature/item edit & SymbolIndex
 │   │   proves narrow rdep set (no wildcards/re-exports) ▶ Scoped check of impacted crates only
 │   └─ Generic, const, async, unsafe, #[inline],
 │       RPIT, macro_rules!, nested impl, or ambiguous ▶ Full cargo fallback
 └─ Only eligible concrete fn or #[test] body changed:
     ├─ external_refs_hash unchanged ────────────────▶ Skip reparsing unchanged files
     ├─ Real rustc typeck + mir_borrowck fails? ─────▶ Exact rustc error (exit 1)
     ├─ `carnage check` ─────────────────────────────▶ Done (0 target/ writes)
     └─ `carnage test`:
         ├─ Baseline unverified / prior failure? ────▶ Full cargo test fallback
         ├─ #[test]-only body edit ──────────────────▶ Narrowed test filter
         ├─ Impure unit test (`test_purity.rs`),
         │   `panic = "abort"`, or missing libstd? ──▶ Scoped/full cargo test fallback
         ├─ Cranelift-eligible body (hot_runner on) ─▶ JIT + atomic slot patch + scoped tests
         └─ Unsupported construct ───────────────────▶ Scoped/full cargo test fallback
```

## 2. `StubbingFileLoader` (`carnage-driver`)

In [stub.rs](../crates/carnage-driver/src/stub.rs), `StubbingFileLoader` caches unchanged sibling `.rs` files in RAM and replaces eligible concrete function bodies with `{ loop {} }` (type `!`, which coerces to any concrete return type).

It does not stub:
- The edited file (always read verbatim from disk).
- `const fn`, `async fn`, or `impl Trait` / RPIT functions.
- Bodies containing `macro_rules!`, `impl` blocks, or nested `pub` items.

## 3. Registry-Only CoW Seed Isolation (`seed.rs`)

[seed.rs](../crates/carnage/src/seed.rs) pre-warms absent shadow targets (`capture-target`, `hot_runner`) without sharing mutable workspace state:
- Keeps only `registry+...` and `git+...` crates parsed from `Cargo.lock`.
- Strips workspace members, local `path` dependencies, name collisions, `incremental/`, binaries, and Cargo lock files before atomic rename publish. Any deletion error aborts publication and removes staging.
- Never creates hardlinks (`clonefile` on APFS, `FICLONE` on Linux Btrfs/XFS, or isolated file copy).
- [DepSeed.tla](specs/DepSeed.tla) and `model_check_dep_seed_invariants_and_baits` in [nemesis_tests.rs](../crates/carnage/src/nemesis_tests.rs) check 49,600 reachable states and 6 mutant baits with 0 violations.
- [CiPlan.tla](specs/CiPlan.tla) and `model_check_ci_plan_invariants_and_baits` in [nemesis_tests.rs](../crates/carnage/src/nemesis_tests.rs) check 21,504 reachable CI states and 8 mutant baits (bootstrap SHA-256 verification, `main` always full, `include_str!` doc fail-closed, feature-unification fail-closed, doctest preservation, exit-code propagation, and seed env-key matching) with 0 violations.
- [Cgr1.tla](specs/Cgr1.tla) and [cgr1_soundness.rs](../crates/carnage/tests/cgr1_soundness.rs) check 148,608 distinct states under `tlc` across 8 safety invariants and 8/8 killed mutants for lazy-sharded call-graph selection, GHCR `tree_sha` distribution, partial PR splicing, custom sections, and exported C roots. See [CGR1 Lazy-Sharded Call Graph Index](techniques/cgr1-call-graph-index.md) and [cgr1_nemesis_categorical.rs](../crates/carnage/tests/cgr1_nemesis_categorical.rs).

## 4. Verified Fault-Injection Matrix

`cargo test --workspace` (including [nemesis_tests.rs](../crates/carnage/src/nemesis_tests.rs), [nemesis_differential.rs](../crates/carnage/tests/nemesis_differential.rs), [stellar_regressions.rs](../crates/carnage/tests/stellar_regressions.rs), and [seed/tests.rs](../crates/carnage/src/seed/tests.rs)), `carnage-driver` tests, and [bench.rs](../examples/src/bin/bench.rs) test these failure classes:

| Injected Fault | Expected Behavior | Verified |
|---|---|:---:|
| Type error inside concrete body | Exact `rustc` type error (`rc=1`) | Yes |
| Borrow-checker error inside concrete body | Rejected by `rustc` / `carnage-driver` `mir_borrowck` | Yes |
| Logic bug inside concrete body | Impacted tests fail in `hot_runner` or `cargo test` | Yes |
| Concrete `pub fn` body edit (same signature) | Isolated `BodyOnly` (`gate.rs` + `nemesis_tests.rs`) | Yes |
| Unused `pub` signature edit (clean `.rs` interface) | Scoped to defining crate (`SymbolIndex`); stamps commit only for verified crates | Yes |
| Used `pub` signature edit, re-export, or glob import | Impacted rdeps checked or fails closed to `cargo` | Yes |
| Generic, `#[inline]`, `const fn`, `async fn`, RPIT, `macro_rules!`, nested `impl`, or syntax error | Fails closed to `cargo` | Yes |
| Fresh daemon or prior test failure on no-change `test` | Forces full `cargo test` (`TestSession`) | Yes |
| `Cargo.toml`, `Cargo.lock`, `.cargo/config`, `rust-toolchain`, `build.rs`, new bin/test target, or `RUSTFLAGS` edit | Fails closed to `fallback-full` (`build_inputs.rs`) | Yes |
| `build.rs` `rerun-if-changed` file, recursive dir, symlink, `>4,096` entries, or `rerun-if-env-changed` edit | Fails closed to `fallback-full` (`workspace/out_dir.rs`, `stellar_regressions.rs`) | Yes |
| Older-mtime broken worktree or vendored `path` dep after CoW Seed restore | Rejected by `cargo check` (`seed/tests.rs`) | Yes |
| Cranelift JIT differential fuzz (24 generated scalar fns, parameter-swap cache key, overflow, `r#` raw idents, `unsafe`/`const`/`ref`/turbofish) | Bit-for-bit parity with `rustc` or fails closed without corrupting cache (`nemesis_differential.rs`, `cranelift_cache.rs`) | Yes |
| `HotRunner` nemesis corpus & unit guards (Edition 2024 `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, `#![no_std]`, cross-cdylib panicking patch, `panic = "abort"`, 5 `test_purity` classes) | Matches `cargo test`, catches patched panics via `C-unwind` + shared dynamic `libstd`, skips impure tests (`nemesis_differential.rs`, `hot_runner.rs`, `test_purity.rs`) | Yes |
| Mixed `lib` + `bin` same crate name and `Cargo.toml` edit with `Cargo.lock` | Separate capture stems; never forces `--locked` solely from `Cargo.lock` (`stellar_regressions.rs`) | Yes |

## 5. Current Limits

- **Nightly ABI for `carnage-driver`:** `carnage-driver` links against `rustc_private` and activates only when the workspace toolchain matches the driver nightly. Mismatched toolchains revert to one-shot isolated `rustc --emit=metadata`. Shallow HIR skipping is disabled for `proc-macro` crates.
- **Cranelift lowering scope (`cranelift_cache.rs`):** Lowers pure `(i64 | i32 | u64 | bool, ...) -> i64 | i32 | u64 | bool` concrete bodies using `wrapping_add`/`wrapping_sub`/`wrapping_mul`, `saturating_*`, `min`/`max`, bitwise `&`/`|`/`^`/`!`, non-zero constant `/` and `%`, comparisons, `let` bindings, `if`/`else`, and blocks. Unchecked runtime `+`, `-`, `*`, or `-x`, shifts, loops, ambiguous integer types, shadowed primitive type names, `unsafe`, `const`, `ref`, `where`, turbofish, and richer signatures fail closed to `HotRunner` `dylib` patching or `cargo test`.
- **HotRunner test purity (`test_purity.rs`):** Only stateless, synchronous, inline `#[test]` unit tests run in-process inside `HotRunner`. Out-of-line test submodules (`mod helpers;`), global state (`static`, `OnceLock`, `LazyLock`, `thread_local!`, `env`), OS I/O or subprocesses, `#[should_panic]`/`#[ignore]`/`Result`/`async`/`unsafe`/`module_path!`, custom macros, sibling files with root global state or process termination, patched bodies introducing host effects, and `panic = "abort"` profiles (in `Cargo.toml`, `.cargo/config.toml`, `$CARGO_HOME/config.toml`, or env vars) fail closed to `cargo test`. Enable `test_impure` in `carnage ratchet` to locate and migrate impure unit tests.
- **Call-graph source:** On matching nightly, `carnage-driver` enriches call graphs via `tcx` (`query_graph`). On stable, `callgraph.rs` derives edges conservatively from `syn` ASTs.
