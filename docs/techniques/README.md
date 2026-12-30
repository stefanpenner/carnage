# `carnage` Techniques

Each page explains one mechanism inside `carnage`, how it fails closed to `rustc` or `cargo`, and what upstream compiler or Cargo change would replace it.

## Start Here

- **[Primer: How Rust Compiles, Links, and Relocates Code](how-rust-compiles-and-links.md)**: Defines `.rmeta`, `.rlib`, `SVH`, symbols, relocations, and body-edit cascades.

## The 7 Core Techniques

| # | Technique | Eliminated Work |
|---:|---|---|
| 1 | **[AST Isolation Gate & Resident `carnage check`](ast-isolation-gate.md)** | Re-checking unchanged downstream crates and writing `.rmeta` after a concrete function body edit |
| 2 | **[Cranelift JIT & `dlopen` Hot-Patching (`carnage test`)](jit-hot-patching.md)** | Relinking test binaries and running unaffected tests after a concrete function body edit |
| 3 | **[`.rmeta` Header Stripping & `SVH` Early Cutoff](rmeta-early-cutoff.md)** | Cascading CI and Bazel RBE rebuilds when concrete function bodies change |
| 4 | **[Per-Consumer `pub` Pruning & `pub`-Fanout](pub-symbol-pruning.md)** | Rebuilding every downstream crate when an unused `pub` signature changes |
| 5 | **[Velocity Ratchet & Monolith Splitting (`carnage ratchet`)](velocity-ratchet.md)** | Regression into monolithic crates, `.rmeta` leaks, `build.rs` invalidation traps, panics, and slow hot loops |
| 6 | **[Registry-Only CoW Seed](cow-dep-seed.md)** | Recompiling immutable external crates across fresh shadow targets and worktrees (zero hardlinks) |
| 7 | **[`CGR1` Lazy-Sharded Call Graph Index](cgr1-call-graph-index.md)** | Rebuilding or running unaffected tests in CI and `git-mq` via `tree_sha`-keyed GHCR OCI shards and ELF64/Mach-O object relocations |

## Related Docs

- [Why Rust Does Not Do This by Default](../why-not-by-default.md)
- [Safety and Soundness Guarantees](../soundness.md)
- [Carnage Packs and Per-Rule Toggles](../packs.md)
- [Full Benchmarks and Evidence](../benchmarks.md)
- [35 Falsifiable Engineering and Silicon-Floor Claims](../../claims/README.md)
- [Upstream `rustc` and `cargo` Wishlist](../upstream-wishlist.md)
