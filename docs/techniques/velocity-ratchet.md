# Velocity Ratchet & Monolith Splitting (`carnage ratchet`)

`carnage ratchet` ranks build and runtime hotspots and blocks new regressions in CI with a sorted allowlist (`.carnage/ratchet.txt`).

## Terms

- **Monolithic crate:** A crate with many `.rs` files that forces serial parsing on every edit.
- **`.rmeta` leak:** Hot logic inside generic, `#[inline]`, `const`, `async`, or `impl Trait` functions that propagates edits to downstream crates.
- **Ratchet:** A sorted, line-number-free allowlist (`.carnage/ratchet.txt`). Fixes delete entries cleanly; CI fails on any new finding.

## Core Rule

Fast build tools cannot offset a tangled crate graph forever. Measure the top bottlenecks, fix them, and lock every gain in CI.

## How `carnage` Measures and Locks Improvements

- `carnage analyze` ranks monoliths, `pub`-fanout (`pub_items * rdeps`), `.rmeta` leaks, `build.rs` invalidation traps (`build_script_no_rerun`, `build_script_broad_watch`, `build_dep_shared_crate`, `dynamic_include`), sans-IO violations, optional impure unit tests (`test_impure`), and missing fast linkers.
- `carnage init` scaffolds `.cargo/config.toml`, [`clippy.toml`](https://doc.rust-lang.org/clippy/configuration.html), and `CARNAGE.md`.
- `carnage ratchet` tightens `.carnage/ratchet.txt` automatically. With `--check`, it runs read-only and fails CI on regressions (printing inline fix hints for `test_impure` regressions).
- Configure rule packs (`fast`, `safe`, `live`, `verify`) and per-rule or per-crate `enable`/`disable` toggles (such as `enable = ["test_impure"]`) in `.carnage/config.toml` or `Cargo.toml`. See [docs/packs.md](../packs.md).

### Code Example

```rust
// Before (.rmeta leak: edits rebuild downstream crates)
pub fn parse_input<R: AsRef<str>>(raw: R) -> Option<u64> {
    raw.as_ref().trim().parse().ok()
}

// After (thin wrapper + concrete *_inner helper: stays on fast path)
pub fn parse_input<R: AsRef<str>>(raw: R) -> Option<u64> {
    parse_input_inner(raw.as_ref())
}
fn parse_input_inner(s: &str) -> Option<u64> {
    s.trim().parse().ok()
}
```

## Constraints and Trade-offs

- `carnage ratchet` flags and blocks regressions; engineers or agents still apply crate splits and `*_inner` extractions.
- Split cohesive domains with low downstream overlap rather than creating micro-crate sprawl.
- Fast linkers (`lld`, `mold`) and Cranelift require local toolchain installation.

## Upstream Replacement

Fast default dev settings in `cargo` and built-in `clippy` lints for monoliths, `pub`-fanout, `.rmeta` leaks, and `build.rs` invalidation hazards would replace the ratchet checks. See [upstream-wishlist.md](../upstream-wishlist.md).

## Related Docs

- **[Packs & Per-Rule Toggles](../packs.md)** · **[AST Isolation Gate](ast-isolation-gate.md)** · **[`.rmeta` Early Cutoff](rmeta-early-cutoff.md)** · **[Benchmarks](../benchmarks.md)**
