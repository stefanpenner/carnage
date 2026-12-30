# AST Isolation Gate & Resident `carnage check`

The AST Isolation Gate compares the parsed interface of edited `.rs` files against the last verified build and routes isolated edits to single-crate `rustc` or the resident `carnage-driver`.

## Terms

- **Concrete function body:** The body of a non-generic `fn` that is not `#[inline]`, `const`, `async`, or `impl Trait`.
- **Fail closed:** Defer to full `cargo` whenever an edit can affect unverified crates or build scripts.

## Core Rule

Do not recompile downstream crates for a change that no downstream crate can observe.

## How `carnage` Runs the Gate

- `carnage` checks build inputs (`Cargo.toml`, `Cargo.lock`, config, toolchain, `RUSTFLAGS`, and `build.rs` `rerun-if-changed` / `rerun-if-env-changed` watches) and scans `.rs` `mtime`/`len` in `< 1 ms`.
- For edited `.rs` files, `carnage` hashes the public interface and `external_refs_hash` with [`syn`](https://docs.rs/syn). On ordinary body edits where `external_refs_hash` is unchanged, `carnage` skips reparsing unchanged files.
- When only concrete function bodies change, `carnage` checks only the edited crate with real `rustc` (`carnage-driver` in RAM on matching nightly, or isolated one-shot `rustc --emit=metadata` on stable). This path never mutates `target/`.
- When a clean `pub` signature edit affects a narrow `SymbolIndex` set (no re-exports or glob imports), `carnage` checks only those impacted crates. All other signature, generic, `#[inline]`, `const`, `async`, macro, `build.rs`, or syntax edits fail closed to `cargo`.

### Code Example

Starting code:
```rust
pub fn validate_name(name: &str) -> bool {
    !name.is_empty()
}
```

**Edit A: Concrete function body edit (fast path, skips downstream crates):**
```diff
 pub fn validate_name(name: &str) -> bool {
-    !name.is_empty()
+    !name.is_empty() && !name.contains("..")
 }
```

**Edit B: Used signature edit (checks impacted callers or fails closed to `cargo`):**
```diff
-pub fn validate_name(name: &str) -> bool {
+pub fn validate_name(name: &str) -> Result<(), &'static str> {
```

## How Builds Stay Consistent

- **`carnage check`:** Checks types and borrows in `~/.cache/carnage/<ws-hash>/scratch/` without mutating `target/`.
- **`carnage test`:** Compiles only the edited function and swaps its trampoline slot in RAM ([jit-hot-patching.md](jit-hot-patching.md)).
- **`cargo build` / `bazel build`:** Normal builds read the modified `.rs` file from disk and compile and link it normally (with Bazel RBE early cutoff when using `carnage_header`).

## Constraints and Trade-offs

- Only concrete function bodies take the body-only fast path. Generics, `#[inline]`, `const`, `async`, `impl Trait`, and macros fail closed to `cargo`.
- Monolithic crates (such as the 503-file `tokio` crate) still pay serial `rustc` parse and resolve costs before `typeck` starts.
- The resident RAM driver requires a matching nightly `rustc-dev`. Stable workspaces use isolated one-shot `rustc`.

## Upstream Replacement

A persistent `rustc` query server holding `SessionGlobals`, AST/HIR, and `TyCtxt` in RAM across invocations would replace this gate. See [upstream-wishlist.md](../upstream-wishlist.md).

## Related Techniques

- **[JIT Hot-Patching](jit-hot-patching.md)** · **[Velocity Ratchet](velocity-ratchet.md)** · **[`.rmeta` Early Cutoff](rmeta-early-cutoff.md)** · **[Benchmarks](../benchmarks.md)**
