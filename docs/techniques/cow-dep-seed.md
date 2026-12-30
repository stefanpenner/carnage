# Registry-Only CoW Seed

`carnage` automatically reuses immutable registry and pinned-Git dependencies across fresh shadow targets (`capture-target` and `hot_runner`) with zero configuration and zero hardlinks.

## When It Runs

- **Auto-populate:** After a successful `carnage` capture, `carnage` populates the seed when `Cargo.lock` contains at least 15 immutable crates.
- **Auto-restore:** When creating an absent shadow target, `carnage` restores the matching seed when `Cargo.lock` contains at least 15 immutable crates.
- **Pure Bazel repos:** Repositories with `MODULE.bazel` or `WORKSPACE` and no `Cargo.toml` skip seeding and leave `bazel-out/` untouched.

## Cache Key and Isolation

- **Key (`crates/carnage/src/seed.rs`):** BLAKE3 over `Cargo.lock`, `rustc -vV` (run in the workspace directory so `rust-toolchain.toml` applies), profile, `RUSTFLAGS` plus `CARGO_ENCODED_RUSTFLAGS`, and `CARGO_BUILD_TARGET`. Seeds live under `~/.cache/carnage/dep-seed/<key>/`.
- **Fail-closed sanitization:** `carnage` parses `Cargo.lock` in pure Rust and keeps only `registry+...` and `git+...` crates. It strips workspace crates, local `path` dependencies, name-colliding crates, `incremental/`, binaries, and Cargo lock files in a PID-scoped staging directory before atomic rename publish. Any deletion failure aborts publication and removes staging.
- **Zero hardlinks (`crates/carnage/src/seed/os.rs`):** Every restore allocates distinct inodes: `clonefile(2)` on macOS APFS, per-file `ioctl(FICLONE)` on Linux Btrfs/XFS, or isolated file copy (`std::fs::copy`) on ext4, tmpfs, and Windows.

## Verification and Measurements

- **Formal model:** [DepSeed.tla](../specs/DepSeed.tla) and `model_check_dep_seed_invariants_and_baits` in [nemesis_tests.rs](../../crates/carnage/src/nemesis_tests.rs) check 49,600 reachable states and 6 mutant baits (including older-mtime broken worktrees, mid-clone crashes, and hardlink rejection) with 0 violations.
- **Benchmarks:** See [docs/benchmarks.md](../benchmarks.md#2-registry-only-cow-seed) for cold-worktree timings and CoW disk savings.
- **Upstream replacement:** A sound cross-worktree Cargo shared cache (`cargo#15010` / `#17287`) would replace this layer. See [upstream-wishlist.md](../upstream-wishlist.md).
