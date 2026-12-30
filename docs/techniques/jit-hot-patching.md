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
pub static CARNAGE_SLOT_MOD__compute: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub fn compute(x: i64) -> i64 {
    let p = CARNAGE_SLOT_MOD__compute.load(std::sync::atomic::Ordering::Relaxed);
    if p != 0 {
        let f: extern "C" fn(i64) -> i64 = unsafe { std::mem::transmute(p) };
        return f(x);
    }
    x + 1
}

// On body edit (zero relink):
let new_ptr: usize = compile_just_compute_to_ram();
CARNAGE_SLOT_MOD__compute.store(new_ptr, std::sync::atomic::Ordering::Release);
```

## How `carnage` Runs It

- `hot_runner` builds **lazily** on the first `carnage test` request (check-only sessions never build a shadow harness).
- When the workspace has at least 15 immutable crates, `hot_runner` restores immutable dependencies from the [Registry-Only CoW Seed](cow-dep-seed.md) before compiling the shadow harness.
- On a concrete function body edit, `carnage` compiles only the edited function, updates its slot, and runs only call-graph-impacted tests in the warm process.

## Constraints and Trade-offs

- Until the lazy `hot_runner` build completes, `carnage test` runs normal `cargo test`.
- Only eligible concrete function bodies hot-patch in place. Signature, struct-layout, `#[inline]`, generic, and macro edits fail closed to `cargo test`.
- Functions mutating crate-level `static` globals require shared `dylib` linkage or fail closed to `cargo test`.

## Upstream Replacement

Native dev hot-patching and per-`#[test]` body caching inside `cargo test` would remove the shadow harness. See [upstream-wishlist.md](../upstream-wishlist.md).

## Related Techniques

- **[AST Isolation Gate](ast-isolation-gate.md)** · **[Registry-Only CoW Seed](cow-dep-seed.md)** · **[Velocity Ratchet](velocity-ratchet.md)** · **[Benchmarks](../benchmarks.md)**
