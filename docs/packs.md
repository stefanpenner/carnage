# `carnage` Packs

Select active packs in the workspace root `Cargo.toml`.

```toml
[workspace.metadata.carnage]
packs = ["fast", "safe", "live", "verify"]
```

| Pack | What to review | Impact summary | Supporting claims |
| --- | --- | --- | --- |
| `fast` | Build costs (`.rmeta` leaks, monoliths, `pub_fanout`, linkers, `build_script_no_rerun`, `build_script_broad_watch`, `build_dep_shared_crate`, `dynamic_include`) and `hot` functions (`jagged_vec`, `large_enum_variant`, `arc_clone_in_loop`, `vendor_simd`, `alloc_in_loop`, `unpadded_shared_atomic`, `unaligned_atomic_array`, `push_from_le_bytes`, `chars_unwrap_in_loop`, `div_in_nested_loop`). | **Compile:** `5.6x–19.2x` faster warm checks (`-98.8%` RBE compiles via `.rmeta` cutoff, `5.4x` from monolith splits, `6.5x` from unused `pub` scoping). **Runtime:** `2.2x–480x` in hot loops (`1.8x–5.5x` measured on `spacetime`). | Build: [01](../claims/01-rmeta-concrete-inner/README.md). Hot path: [02](../claims/02-chunked-simd-no-panic/README.md)–[06](../claims/06-zero-alloc-hot-loop/README.md), [13](../claims/13-clock-syscall-in-hot-loop/README.md)–[15](../claims/15-early-exit-chunked-scan/README.md), [17](../claims/17-buffered-io-vs-syscall-storm/README.md)–[35](../claims/35-hoisted-div-and-reciprocal-multiply/README.md) |
| `safe` | Unsafe code, direct I/O, dependencies, build scripts, and pure-`core` functions over 120 lines (`core::long_fn`). | **Soundness:** `12/12` gate hazards fail closed, `100/100` valid requests survive bad input (`0/100` with panic poisoning), and `0` core `unsafe` or I/O leaks. **Test speed:** `2,353x` faster sans-IO fault simulation. | [07](../claims/07-typed-result-vs-panic-poison/README.md), [08](../claims/08-sans-io-deterministic-sim/README.md), [09](../claims/09-refinement-niche-and-bounds/README.md), [11](../claims/11-bounded-queue-backpressure/README.md), [16](../claims/16-fail-closed-gate-soundness/README.md) |
| `live` | Unbounded channels, tainted capacity allocations, sleeps in loops, subprocess execution in loops (`spawn_in_loop`), synchronous blocking calls inside `async` (`blocking_in_async`), work or `.await` under sync locks, and high-cardinality metric labels. | **Availability and RAM:** `175x` lower peak queue depth under bursts, `8,333x` fewer metric series (`182x` faster recording), and `4.0x` less lock contention. Caught real busy-poll loops, remote RPC OOMs, and `.await` under sync locks across 5 workspaces. | [04](../claims/04-work-under-lock/README.md), [11](../claims/11-bounded-queue-backpressure/README.md), [12](../claims/12-promise-cardinality-oom/README.md) |
| `verify` | Clocks, RNG, and unordered `HashMap` or `HashSet` iteration in pure `core` code, missing proofs (`proptest`, `stateright`, `shuttle`, `loom`, `kani`, `no_panic`, `verus`, `flux`), and ignored proofs. | **Determinism and proofs:** `9,818x` faster state-model bug finding with 3-step shrinking and `2,353x` faster sans-IO replay. Caught real nondeterministic clock and `HashMap` iteration bugs across 5 workspaces. | [08](../claims/08-sans-io-deterministic-sim/README.md), [10](../claims/10-model-check-and-shrink/README.md) |

Run `carnage analyze -w .` to list findings.
Run `carnage analyze -w . --core-crates` to list whole core crates.
Run `carnage ratchet -w . --check` to compare findings against the baseline.

## Impact and Supporting Claims

Every pack maps to falsifiable benchmarks in [claims/README.md](../claims/README.md) (`35/35 PROVEN` on Apple M5 Ultra).
Workspace measurements appear in [empirical-pack-study.md](empirical-pack-study.md) and [benchmarks.md](benchmarks.md).

### `fast`

- **Compilation impact:** Extracting concrete `*_inner` helpers produces the largest build-speed gains. Warm checks run `5.64x` faster on `bench-ws` (`316.00 ms -> 56.03 ms`) and `19.2x` faster on `git-mq`. Concrete function bodies also enable the local AST gate (`24.9x–46x`) and Cranelift JIT tests (`27.5x–128.6x`). In Bazel RBE, `.rmeta` early cutoff reduces remote compiles on `starlift` from `521` to `6` (`-98.8%`) ([rmeta-early-cutoff.md](techniques/rmeta-early-cutoff.md)). Monolith splitting cut `tokio::util::rand` warm checks by `5.4x` (`188.1 ms -> 35.1 ms`) ([velocity-ratchet.md](techniques/velocity-ratchet.md)). Pruning `pub_fanout` removes `98.7%` of `pub` symbols per downstream crate on `starlift-win32-core` ([pub-symbol-pruning.md](techniques/pub-symbol-pruning.md)).
- **Runtime impact:** Hot-path rules close the gap to hardware memory and SIMD floors. Microbenchmarks measure `2.18x–480.12x` speedups, and real `spacetime` pipelines measure `1.84x–5.5x` speedups.
- **Compilation claim:**
  - [01-rmeta-concrete-inner](../claims/01-rmeta-concrete-inner/README.md) (`5.64x` warm check on 4-crate chain)
- **Hot-path and silicon-floor claims:**
  - SIMD and branchless scans: [02-chunked-simd-no-panic](../claims/02-chunked-simd-no-panic/README.md) (`33.76x`, `0` panic bounds checks), [15-early-exit-chunked-scan](../claims/15-early-exit-chunked-scan/README.md) (`12.69x`), [25-swar-bytes-vs-utf8-chars-scan](../claims/25-swar-bytes-vs-utf8-chars-scan/README.md) (`46.44x`), [27-fp-ilp-8way-vs-serial-sum](../claims/27-fp-ilp-8way-vs-serial-sum/README.md) (`6.60x`), [29-bulk-le-copy-vs-byte-decode](../claims/29-bulk-le-copy-vs-byte-decode/README.md) (`17.35x`), [33-swar-crlf-vs-windows-position](../claims/33-swar-crlf-vs-windows-position/README.md) (`20.97x`), [35-hoisted-div-and-reciprocal-multiply](../claims/35-hoisted-div-and-reciprocal-multiply/README.md) (`15.22x`)
  - Memory layout and allocations: [05-soa-vs-boxed-pointer-chase](../claims/05-soa-vs-boxed-pointer-chase/README.md) (`41.23x`), [06-zero-alloc-hot-loop](../claims/06-zero-alloc-hot-loop/README.md) (`2.18x`), [18-flat-vec-vs-jagged-vec-of-vec](../claims/18-flat-vec-vs-jagged-vec-of-vec/README.md) (`11.87x`), [20-compact-enum-and-zero-copy-view](../claims/20-compact-enum-and-zero-copy-view/README.md) (`8.54x`), [22-row-major-vs-strided-2d-walk](../claims/22-row-major-vs-strided-2d-walk/README.md) (`83.77x`), [23-presized-single-buf-vs-realloc-storm](../claims/23-presized-single-buf-vs-realloc-storm/README.md) (`16.93x`), [24-inline-stack-buf-vs-tiny-heap-vec](../claims/24-inline-stack-buf-vs-tiny-heap-vec/README.md) (`17.09x`), [26-fxhash-vs-siphash-internal-map](../claims/26-fxhash-vs-siphash-internal-map/README.md) (`7.15x`), [31-radix-sort-vs-comparison-sort](../claims/31-radix-sort-vs-comparison-sort/README.md) (`4.15x`), [32-narrow-u16-vs-f64-bandwidth](../claims/32-narrow-u16-vs-f64-bandwidth/README.md) (`3.67x`), [34-cow-str-vs-unconditional-clone](../claims/34-cow-str-vs-unconditional-clone/README.md) (`2.74x`)
  - Concurrency, coherence, and syscalls: [03-apple-silicon-128b-padding](../claims/03-apple-silicon-128b-padding/README.md) (`28.70x`), [04-work-under-lock](../claims/04-work-under-lock/README.md) (`4.00x`), [13-clock-syscall-in-hot-loop](../claims/13-clock-syscall-in-hot-loop/README.md) (`46.81x`), [14-all-core-bandwidth-floor](../claims/14-all-core-bandwidth-floor/README.md) (`15.27x` vs 1 core), [17-buffered-io-vs-syscall-storm](../claims/17-buffered-io-vs-syscall-storm/README.md) (`126.86x`), [19-coarse-chunks-vs-arc-clone-churn](../claims/19-coarse-chunks-vs-arc-clone-churn/README.md) (`213.16x`), [21-sharded-reduction-vs-atomic-contention](../claims/21-sharded-reduction-vs-atomic-contention/README.md) (`120.24x`), [28-bitmask-batched-channel-and-repr-c](../claims/28-bitmask-batched-channel-and-repr-c/README.md) (`28.58x`), [30-seqlock-vs-rwlock-mutex](../claims/30-seqlock-vs-rwlock-mutex/README.md) (`480.12x`)

### `safe`

- **Impact:** The `safe` pack isolates `unsafe`, OS I/O, and native dependencies behind explicit crate and module grants. It prevents mutex poisoning from panics, detects thread leaks (`detached_spawn` in 4 of 5 studied repos), and flags `.lock().unwrap()` inside `Drop`. Core crates remain testable in microseconds without OS I/O.
- **Claims:**
  - [07-typed-result-vs-panic-poison](../claims/07-typed-result-vs-panic-poison/README.md) (`4,087x` error path, `100/100` surviving requests vs `0/100` poisoned)
  - [08-sans-io-deterministic-sim](../claims/08-sans-io-deterministic-sim/README.md) (`2,353x` faster deterministic I/O fault simulation)
  - [09-refinement-niche-and-bounds](../claims/09-refinement-niche-and-bounds/README.md) (`2.00x` smaller niche, `7.07x` scan, wrap caught)
  - [11-bounded-queue-backpressure](../claims/11-bounded-queue-backpressure/README.md) (`175x` lower peak queue depth under bursts)
  - [16-fail-closed-gate-soundness](../claims/16-fail-closed-gate-soundness/README.md) (`12/12` soundness hazards fail closed)

### `live`

- **Impact:** The `live` pack prevents production memory spikes, tail-latency stalls, and async deadlocks. Across 5 real workspaces (`2.5M+` LOC), `live` caught `52` busy-poll loops and a remote RPC blob OOM (`bytestream_fetcher.rs::fetch`). It also caught mutex-held TLS/network connects and synchronous lock guards held across `.await` with `0` false positives ([empirical-pack-study.md](empirical-pack-study.md)).
- **Claims:**
  - [04-work-under-lock](../claims/04-work-under-lock/README.md) (`4.00x` less multi-core contention)
  - [11-bounded-queue-backpressure](../claims/11-bounded-queue-backpressure/README.md) (`175x` lower peak queue depth: `11,394 -> 65` msgs)
  - [12-promise-cardinality-oom](../claims/12-promise-cardinality-oom/README.md) (`8,333x` fewer metric series: `50,000 -> 6`, `182x` faster recording)

### `verify`

- **Impact:** The `verify` pack restricts pure `core` modules to deterministic inputs and requires machine-checked witnesses (`proptest`, `stateright`, `loom`, `shuttle`, `kani`, `no_panic`, `verus`, `flux`). Across 5 workspaces, `verify` caught direct clock bypasses (`D2Supervisor` in `realm`), Cranelift IR pass `HashMap` nondeterminism (`starlift`), and unstable `HashMap` checksum hashing (`bazel.rs`) ([empirical-pack-study.md](empirical-pack-study.md)).
- **Claims:**
  - [08-sans-io-deterministic-sim](../claims/08-sans-io-deterministic-sim/README.md) (`2,353x` faster deterministic replay with zero OS clocks or I/O)
  - [10-model-check-and-shrink](../claims/10-model-check-and-shrink/README.md) (`9,818x` faster state-model bug finding with 3-step shrinking)

## Per-Rule Toggles

Every rule belongs to a pack. You can enable or disable individual rules in `[workspace.metadata.carnage]` or `[package.metadata.carnage]`.

```toml
[workspace.metadata.carnage]
packs = ["fast", "safe"]
enable = ["unaligned_atomic_array", "push_from_le_bytes", "live::await_under_lock"]
disable = ["index_in_hot_loop", "core::long_fn"]
```

- `enable = [...]` activates specific rules even when their pack or `hot = true` is off.
- `disable = [...]` suppresses specific rules inside active packs.
- Rule names accept the short form (`"div_in_nested_loop"`) or the pack-qualified form (`"hot::div_in_nested_loop"`, `"core::long_fn"`, `"mq::carnage_gate"`).
- Crate-level `enable` overrides workspace-level `disable` for that crate.

## Path-Glob Excludes and Overrides

Root `Cargo.toml` supports workspace path globs (`**`, `*`, `?`) via `exclude` and Cargo-style keyed tables under `[workspace.metadata.carnage.paths."<glob>"]`:

```toml
[workspace.metadata.carnage]
packs = ["fast", "safe", "live", "verify"]
exclude = ["examples/**", "xtask/**"]

[workspace.metadata.carnage.paths."crates/core-*/**"]
hot = true
enable = ["test_impure"]

[workspace.metadata.carnage.paths."crates/cli/**"]
allow_io = true
disable = ["test_impure", "core::long_fn"]

[workspace.metadata.carnage.paths."crates/legacy/**"]
packs = ["fast"]
```

- `exclude` skips matched paths before any rule runs (zero findings, zero ratchet lines).
- Each `paths."<glob>"` table accepts `packs`, `hot`, `allow_io`, `allow_ffi`, `enable`, and `disable`.
- Precedence applies top to bottom: workspace defaults, matching `paths."<glob>"` tables in file order, then crate `[package.metadata.carnage]`.
- An explicit `core = true` crate still rejects `allow_io` and `allow_ffi` path overrides.
- `.carnage/ratchet.txt` keeps exact per-finding keys (no globs) so every fix tightens the baseline automatically.

## Core Policy (Pure by Default)

With `safe` enabled, `carnage` treats every library crate as pure `core` by default (zero `unsafe`, zero ambient OS I/O).
Binary-only crates need `core = true` or `tcb = true` to appear in `--core-crates`.
Module grants remove a library crate from `--core-crates`, while `carnage` still checks the remaining modules.
Grant only the capabilities a crate needs in its `Cargo.toml`.

```toml
[package.metadata.carnage]
allow_io = ["transport"]
allow_ffi = ["bindings"]
allow_native = ["libc", "mach2"]
```

- `allow_io` exempts the named modules from strict I/O and determinism checks.
- `allow_ffi` exempts the named modules from core `unsafe` checks. Other modules retain those checks.
- Set `allow_io` or `allow_ffi` to `true` for a crate-wide grant.
- Explicit `core = true` rejects I/O and FFI grants. The legacy key is `tcb = true`.
- `allow_native` suppresses only `native_dep` for the listed package names. Any explicit `allowed_deps` list still applies.

`carnage` audits transitive dependencies for core crates and for safe libraries without a crate-wide I/O or FFI grant.
It flags packages ending in `-sys` or `-ffi`, plus `libc`, `mach2`, and `winapi`.
Duplicate versions do not produce `dup_dep` findings.

`carnage` requests offline Cargo metadata for the host target first.
It retries without the platform filter when the first request fails.
Both attempts respect an existing lockfile.
A required dependency audit fails when Cargo cannot resolve the graph.

## Production Checks

`carnage` excludes test and benchmark paths from production checks.
Excluded paths include `tests/`, `*_tests/`, `benches/`, `tests.rs`, `*_test.rs`, `*_tests.rs`, `bench.rs`, and `*_bench.rs`.
Files such as `src/test_helper.rs` remain production code.

The `live` pack flags sleeps in production loops, subprocess execution (`.spawn()`, `.output()`, `.status()`) on `Command` receivers inside production loops (`spawn_in_loop`), synchronous OS blocking calls inside `async fn` or `async {}` (`blocking_in_async`, adapted from [`praveenperera/bloodlust`](https://github.com/praveenperera/bloodlust) `no_block` without proc-macros or runtime crates; allows `spawn_blocking`, `block_in_place`, and `thread::spawn`), and work executed while a lock guard stays active.
It accepts bounded capacities such as `items.len()` and `n.min(MAX)`.
It flags high-cardinality metric labels such as `user_id` and dynamically formatted label values.

The `perf` rule skips loop formatting inside returns, `Err`, and error callbacks.
It still checks the receiver of `map_err`, `with_context`, and `ok_or_else`.

In `.mq.toml` merge-queue files, `carnage` checks for `carnage ratchet --check` (`mq::carnage_ratchet`) and `carnage check` or `carnage test` (`mq::carnage_gate`).
Release-only final gates satisfy `mq::carnage_gate` when they run `cargo build --release` or `cargo test --release` alongside `carnage ratchet --check`. They must omit dev `cargo check` and `cargo test`.

## Verification

The `verify` pack flags clock calls, RNG calls, and unordered `HashMap` or `HashSet` iteration outside I/O modules.
It permits `HashMap` and `HashSet` lookups, commutative reductions (`.count`, `.any`, `.all`, `.sum`), `BTree*` collects, and sorted `Vec` collects.
It flags ignored proofs, including `#[kani::proof]`. Ordinary ignored tests do not trigger this rule.

Start with pure Rust tests.
Use `proptest` for input properties, `stateright` for state models, and `shuttle` or `loom` for concurrent schedules.
Use `#[no_panic]`, `verus!`, or `#[flux::sig]` for static proofs.
One recognized test or proof can cover the workspace, even from a dedicated integration test crate.
`carnage` scans only the source code. Run the tests with `cargo test --workspace`.

Formal artifacts are optional.
`carnage` checks `formal/tla/`, `formal/verify.sh`, and Lean files under `formal/`.
If `formal/` does not exist, `carnage` checks `tla/` and `spec/` when present.
Pair each `.tla` file with a matching `.cfg` file. Reference each model in that directory's `verify.sh`.

The legacy `tiers` key still works. The `proven` tier enables the `verify` pack.
Only the legacy `promises` tier adds workspace promise checks to the `live` pack.

## Test Purity Ratchet (`test_impure`)

`test_impure` is an opt-in rule in the `verify` pack. It uses the exact same AST classifier (`test_purity.rs`) as `HotRunner` so every finding corresponds 1:1 to a library unit test that `HotRunner` skips onto `cargo test`.

Enable it at the workspace or crate level:

```toml
[workspace.metadata.carnage]
enable = ["test_impure"]
```

To forbid new impure unit tests once the count hits zero, add `# lock test_impure=0` to `.carnage/ratchet.txt`.

`carnage analyze` lists impure unit tests with fix hints, and `carnage ratchet --check` prints the same hint under any new regression:

| Reason | Why `HotRunner` routes to `cargo test` | How to make the test fast |
| --- | --- | --- |
| `out_of_line_submod` | Out-of-line `mod helpers;` file inside `#[cfg(test)]` | Inline the test module or move shared fixtures to an integration test under `tests/` |
| `global_state` | `static`, `OnceLock`, `LazyLock`, `thread_local!`, `env::*`, `current_dir`, `CARGO_MANIFEST_DIR`, `CARGO_BIN_EXE_*` | Pass state explicitly instead of reading or mutating process globals |
| `process_or_io` | Filesystem, network, `Command`, threads, `sleep`, `process::exit`, `process::abort` | Inject `Fs`, `Clock`, or `Net` traits for pure logic and move OS I/O checks to `tests/` |
| `unsupported_harness` | `#[should_panic]`, `#[ignore]`, `Result` return type, `async`, `unsafe`, `module_path!` | Assert values directly in a plain sync `#[test]` or move harness-bound tests to `tests/` |
| `unresolved_macro` | Custom macro outside standard `assert*!`, `format*!`, `vec!`, `matches!`, `panic!` | Replace custom test macros with plain `#[test]` and `assert!` macros |
