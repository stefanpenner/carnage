# `carnage` Techniques

Do not recompile downstream crates for a change that no downstream crate can observe.

Each page explains one mechanism inside `carnage`. Each page also documents how the mechanism fails closed to `rustc` and reports measured workspace results.

## Start Here

- **[Primer: How Rust Compiles, Links, and Relocates Code](how-rust-compiles-and-links.md)**: Defines `.rmeta`, `.rlib`, `SVH`, symbols, relocations, and body-edit cascades.

## The 6 Core Techniques

Each technique removes one specific class of redundant compilation or linking work.

| # | Technique | Eliminated Work | Measured Impact (Apple M5 Ultra) |
|---:|---|---|---|
| 1 | **[AST Isolation Gate & Resident `carnage check`](ast-isolation-gate.md)** | Re-checking unchanged downstream crates and writing `.rmeta` after an edit to a concrete function body | `ripgrep` `305.9 ms → 12.3 ms` (**24.9×**) · `bazel.rs` `2,800 ms → 60–96 ms` (**30–46×**) |
| 2 | **[Cranelift JIT & `dlopen` Hot-Patching (`carnage test`)](jit-hot-patching.md)** | Relinking test binaries (`5–30 s`) and running unaffected tests after a 1-line concrete function body edit | `bench-ws` `1,321 ms → 48.0 ms` (**27.5×**) · `bazel.rs` `11.5 s → 69 ms` (**128×**) |
| 3 | **[`.rmeta` Header Stripping & `SVH` Early Cutoff](rmeta-early-cutoff.md)** | Cascading CI and Bazel RBE rebuilds when concrete function bodies change (with `0` `E0460` link errors) | `starlift` (`2.33M` LOC RBE): `521 → 6` remote compiles (**-98.8%**), `120.3 s → 28.7 s` (**4.2×**, `1,003 PR/hr`) |
| 4 | **[Per-Consumer `pub` Pruning & `pub`-Fanout](pub-symbol-pruning.md)** | Rebuilding every downstream crate of a shared crate when an unused `pub` signature changes | `starlift-win32-core` (`1,389` `pub` items, `28` rdeps): **98.7%** of symbols prunable per downstream crate |
| 5 | **[Velocity Ratchet & Monolith Splitting (`carnage ratchet`)](velocity-ratchet.md)** | Regression into monolithic crates, `.rmeta` leaks, panics, unsafe sprawl, and slow hot loops | `6.9–15.2 ms` warm `--check` (**23–41×**) · 4 packs (`fast`, `safe`, `live`, `verify`) + per-rule toggles |
| 6 | **[Registry-Only CoW Seed](cow-dep-seed.md)** | Recompiling immutable external crates across fresh git worktrees, `git-mq` slots, and shadow targets (`0` hardlinks) | `git-mq` `17.5 s → 4.1 s` (**4.2×**, 85/88 skipped) · `bazel.rs` `30.4 s → 16.7 s` (**1.8×**, 427 MiB CoW saved) |

## How the Techniques Stack

The six techniques run at different stages of the local and CI build pipeline.

```text
Fresh worktree / shadow target
  └─ Registry-Only CoW Seed ─► 1-syscall clonefile/FICLONE (10–45 ms, 0 hardlinks, 0 false greens)

1-line edit
  ├─ Concrete body? ──► Local:  AST Isolation Gate ─► resident rustc check (12–60 ms)
  │                                                ─► Cranelift JIT + AtomicPtr test (48–69 ms)
  │                 ──► CI/RBE: .rmeta Header Stripping + SVH Early Cutoff (98.8% fewer compiles)
  ├─ Unused `pub`?  ──► Per-Consumer `pub` Pruning (only importing crates rebuild)
  ├─ Signature/API? ──► Fail closed to normal `cargo` / `bazel` (0 false greens)
  └─ Every PR / CI  ──► `carnage ratchet --check` locks packs + hard-zero invariants in ~10 ms
```

## Related Docs

- [Why Rust Does Not Do This by Default and Soundness](../why-not-by-default.md)
- [Carnage Packs and Per-Rule Toggles](../packs.md)
- [Full Benchmarks and Evidence](../benchmarks.md)
- [35 Falsifiable Engineering and Silicon-Floor Claims](../../claims/README.md)
- [Upstream `rustc` and `cargo` Wishlist](../upstream-wishlist.md)
