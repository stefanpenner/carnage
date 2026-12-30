# Cranelift JIT & `dlopen` Hot-Patching (`carnage test`)

`carnage test` compiles only the edited function and swaps one atomic pointer in RAM to run impacted tests without relinking.

## Terms

- **Relinking:** Combining `.rlib` archives into a new test executable on disk, often taking 5–30 seconds.
- **`AtomicUsize` trampoline slot:** A slot storing the patched function address (`0` until patched, falling back to the original body) so callers jump without patching executable code.
- **[Cranelift](https://cranelift.dev/):** A fast code generator suited for dev iteration.

## Core Rule

Do not relink a test binary for a 1-line concrete function body edit. Compile only the edited function and swap its slot address in RAM.

## Why a Trampoline Slot

- **OS-legal:** Overwriting executable pages violates macOS AMFI code signing (`SIGKILL`), ASLR, and unwind tables. Updating one atomic slot works with both Cranelift JIT and `dlopen` `dylib` targets.
- **Minimal overhead:** Adds ~1–2 ns per call in dev shadow harnesses and **0 ns** in `--release` builds.

### Code Example

```rust
// Compiled once into the shadow test harness (0 = original body):
#[doc(hidden)]
#[allow(non_upper_case_globals, missing_docs, dead_code)]
pub static CARNAGE_SLOT_MOD__compute: ::core::sync::atomic::AtomicUsize =
    ::core::sync::atomic::AtomicUsize::new(0);

#[inline(never)]
pub fn compute(x: i64) -> i64 {
    let p = CARNAGE_SLOT_MOD__compute.load(::core::sync::atomic::Ordering::Relaxed);
    if p != 0 {
        let f: extern "C-unwind" fn(i64) -> i64 = unsafe { ::core::mem::transmute(p) };
        return f(x);
    }
    x.wrapping_add(1)
}

// On body edit (zero relink):
let new_ptr: usize = compile_just_compute_to_ram();
CARNAGE_SLOT_MOD__compute.store(new_ptr, ::core::sync::atomic::Ordering::Release);
```

## How `carnage` Runs It

- `hot_runner` builds **lazily** on the first `carnage test` request (check-only sessions never build a shadow harness).
- When the workspace has at least 15 immutable crates, `hot_runner` restores immutable dependencies from the [Registry-Only CoW Seed](cow-dep-seed.md) before compiling the shadow harness.
- On a concrete function body edit, `carnage` compiles only the edited function, updates its slot, and runs only call-graph-impacted tests in the warm process.

## Fail-Closed Boundary & Test Purity

Both `HotRunner` and the opt-in `test_impure` ratchet share one sans-IO AST classifier in [test_purity.rs](../../crates/carnage/src/test_purity.rs).

- **Shared dynamic `libstd` and `C-unwind`:** The shadow harness and patch `cdylib` crates link one verified shared dynamic `libstd` (`-C prefer-dynamic` with `rustc --print target-libdir` rpath) and call patched functions across `extern "C-unwind"` so panics unwind into `catch_unwind` instead of aborting. Workspaces configured with `panic = "abort"` (in `Cargo.toml`, `.cargo/config.toml`, `$CARGO_HOME/config.toml`, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_PROFILE_DEV_PANIC`, or `CARGO_PROFILE_TEST_PANIC`) fail closed to `cargo test`.
- **Edition 2024 and strict crate lints:** Shadow harnesses emit `#[unsafe(no_mangle)]` on Edition 2024, use `::core::` paths for `#![no_std]` crates, annotate generated items with `#[doc(hidden)]` and `#[allow(...)]` for `#![deny(missing_docs)]` and `-D warnings`, and strip `#![forbid(unsafe_code)]` only in the private shadow copy.
- **Cranelift JIT boundary (`cranelift_cache.rs`):** Lowers pure `(i64 | i32 | u64 | bool, ...) -> i64 | i32 | u64 | bool` concrete bodies using wrapping/saturating arithmetic, `min`/`max`, bitwise ops, non-zero `/` and `%`, comparisons, `let` bindings, `if`/`else`, and blocks, keying its cache on both parameter names and types. Unchecked runtime `+`, `-`, `*`, `-x`, shifts, loops, shadowed primitive type names, `unsafe`, `const`, `ref`, `where`, turbofish, and richer signatures fail closed without corrupting cached entries.
- **Five impure test classes (always routed to `cargo test`):**
  1. `out_of_line_submod`: `mod helpers;` files inside `#[cfg(test)]`.
  2. `global_state`: `static`, `OnceLock`, `LazyLock`, `thread_local!`, `env::*`, `current_dir`, `CARGO_MANIFEST_DIR`, `CARGO_BIN_EXE_*`.
  3. `process_or_io`: filesystem, sockets, `Command`, threads, `sleep`, `process::exit`, `process::abort`.
  4. `unsupported_harness`: `#[should_panic]`, `#[ignore]`, `Result` return types, `async`, `unsafe`, `module_path!`.
  5. `unresolved_macro`: custom macros outside standard assertions and formatting.
- **Ratcheting toward faster tests:** Add `enable = ["test_impure"]` under `[workspace.metadata.carnage]` to surface impure unit tests with fix hints in `carnage analyze` and lock them in `.carnage/ratchet.txt`. See [docs/packs.md](../packs.md#test-purity-ratchet-test_impure).

## Constraints and Trade-offs

- Until the lazy `hot_runner` build completes, `carnage test` runs normal `cargo test`.
- Only eligible concrete function bodies hot-patch in place. Signature, struct-layout, `#[inline]`, generic, macro, `proc-macro`, and `cdylib`-only crate edits fail closed to `cargo test`.
- Impure unit tests stay on `cargo test` so `HotRunner` never leaks state across warm runs.

## Upstream Replacement

Native dev hot-patching and per-`#[test]` body caching inside `cargo test` would remove the shadow harness. See [upstream-wishlist.md](../upstream-wishlist.md).

## Related Techniques

- **[AST Isolation Gate](ast-isolation-gate.md)** · **[Registry-Only CoW Seed](cow-dep-seed.md)** · **[Velocity Ratchet](velocity-ratchet.md)** · **[Benchmarks](../benchmarks.md)**
