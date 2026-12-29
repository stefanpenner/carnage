# Registry-Only CoW Seed

The Registry-Only CoW Seed pre-warms fresh `target/` directories with immutable external dependencies in 10–45 ms at zero extra disk cost. It never caches mutable workspace crates across worktrees and never uses hardlinks.

## Terms

- **Copy-on-Write (CoW) clone:** A kernel clone that creates separate inodes sharing read-only disk blocks until a writer modifies a file.
- **Registry-Only allowlist:** The set of packages in `Cargo.lock` whose entries all carry `source = "registry+..."` or `"git+..."`.
- **Fail closed:** Strip any workspace crate, local `path` dependency, or name-colliding crate so Cargo always checks your worktree files.

## Core Rule

Do not recompile immutable third-party crates across worktrees or shadow targets, and never share mutable workspace fingerprints across checkouts.

## How `carnage` Runs the Seed

`carnage check` and `carnage test` invoke the seed automatically when creating an empty `capture-target` or `hot_runner` shadow target (on workspaces with at least 15 immutable crates).

- **1. Key computation (`seed.rs`):** Hash `Cargo.lock`, `rustc -vV` (resolved in the target workspace directory for `rust-toolchain.toml`), profile, `RUSTFLAGS`, and target triple with BLAKE3 into `~/.cache/carnage/dep-seed/<key>/`.
- **2. Fail-closed sanitization:** Parse `Cargo.lock` in pure Rust without subprocesses. Keep only allowlisted registry and pinned-git crates across both Cargo 1.101 (`build/<crate>/`) and legacy (`.fingerprint/`, `deps/`, `build/<crate>-<hash>/`) layouts. Delete `incremental/`, Cargo locks, binaries, workspace members, and local `path` dependencies.
- **3. Atomic publish:** Write into a PID-scoped staging directory and rename atomically into `<cache>/dep-seed/<key>/`. A crash mid-build never exposes a partial seed.
- **4. Zero-hardlink restore (`seed/os.rs`):** Stage into a sibling temp directory and rename atomically into the destination `target/`:
  - **macOS APFS:** One `clonefile(2)` syscall on the directory tree (~10–45 ms, separate inodes, 0 extra disk blocks).
  - **Linux Btrfs / XFS / bcachefs:** Per-file `ioctl(FICLONE)`, reverting to `std::fs::copy` (`copy_file_range`) on ext4 and tmpfs.
  - **Windows:** `CopyFileW` (`std::fs::copy`). Works without Developer Mode or administrator rights.

### Why Zero Hardlinks

Hardlinks share one mutable inode across paths. Any in-place truncate (`O_TRUNC`), permission change, `mtime` update, or macOS code-signing `xattr` update mutates every linked copy silently. CoW clones and isolated copies always allocate distinct inodes.

### Why Registry-Only (No Workspace Fingerprints)

Empirical testing on Cargo 1.101 proved that both naive `clonefile(wt1/target, wt2/target)` and shared `CARGO_BUILD_BUILD_DIR` (even with `-Z checksum-freshness`) return `rc=0` (silent false green) when `wt2` holds older broken workspace files. Stripping every workspace crate and local `path` dependency eliminates cross-worktree false greens permanently.

## Formal Verification (`DepSeed.tla` and BFS Model Check)

[DepSeed.tla](../specs/DepSeed.tla) and `model_check_dep_seed_invariants_and_baits` in [nemesis_tests.rs](../../crates/carnage/src/nemesis_tests.rs) exhaustively verify **49,600 reachable states** across 2 concurrent worktrees, 2 toolchain/lock keys, crashes mid-stage and mid-clone, older-mtime broken checkouts, and inode isolation in **0.67 s** with **0 violations**.

Six adversarial mutant baits confirm every invariant has teeth:

| Invariant | Mutant Bait | Caught? |
|---|---|---|
| `SeedNeverHasWsFp` | Keep workspace fingerprints in seed | Yes |
| `NoFalseGreen` | Keep workspace fingerprints (bypassing `SeedNeverHasWsFp`) | Yes |
| `NeverSharesInode` | Use hardlinks instead of CoW clones | Yes |
| `NoPartialObservation` | Non-atomic clone with mid-clone crash | Yes |
| `SeedNeverHasWsFp` | Publish staging before sanitizing | Yes |
| `NoWrongKeyClone` | Ignore target `rust-toolchain.toml` in key | Yes |

## Measured Impact (Apple M5 Ultra)

Measured with hidden `carnage _backtest --seed-test` (which injects older-mtime broken workspace code on every run to assert zero false greens):

| Repository | Profile | Cold Check | Seed Clone | Seeded Check | Speedup | Units Rebuilt | CoW Saved | Older Broken Caught |
|---|---|---:|---:|---:|---:|---:|---:|:---:|
| **`git-mq`** | `cargo+git-mq` | 17,505 ms | 18.8 ms | **4,123 ms** | **4.2×** | 3 / 88 (96.6% cut) | 87.2 MiB | Yes (`0` bugs) |
| **`ripgrep`** (OSS) | `cargo` | 3,689 ms | 11.8 ms | **903 ms** | **4.0×** | 1 / 46 (97.8% cut) | 59.3 MiB | Yes (`0` bugs) |
| **`bloody-rust`** | `hybrid+git-mq` | 25,474 ms | 51.1 ms | **7,512 ms** | **3.4×** | 2 / 54 (96.3% cut) | 54.9 MiB | Yes (`0` bugs) |
| **`realm`** | `hybrid+git-mq` | 5,815 ms | 56.5 ms | **2,024 ms** | **2.8×** | 12 / 96 (87.5% cut) | 46.6 MiB | Yes (`0` bugs) |
| **`spacetime`** | `hybrid+git-mq` | 9,208 ms | 9.6 ms | **4,600 ms** | **2.0×** | 6 / 58 (89.7% cut) | 70.0 MiB | Yes (`0` bugs) |
| **`bazel.rs`** | `cargo+git-mq` | 30,386 ms | 43.5 ms | **16,721 ms** | **1.8×** | 23 / 277 (91.7% cut) | 427.3 MiB | Yes (`0` bugs) |

## Constraints and Trade-offs

- **First-ever cold build:** Adds ~50–150 ms once per `(Cargo.lock, rustc, profile, RUSTFLAGS)` tuple to populate the seed.
- **Requires `Cargo.lock`:** Libraries without a committed `Cargo.lock` (such as `tokio`) fail closed and skip seeding.
- **Tiny dependency graphs:** Auto-seeding skips repositories with fewer than 15 immutable crates (such as `clap` at 3.9 MiB).
- **Local `path` patches:** Vendored `[patch.crates-io]` path crates (such as `bazel.rs`'s `third_party/starlark`) are stripped as mutable and compile normally.
- **Remote ephemeral CI:** Fresh CI VMs share no local CoW filesystem. Use Bazel RBE or a remote cache (such as `mr-boxington` / `mbx`) on ephemeral CI runners.

## Interactions With Bazel, `git-mq`, and Other Techniques

- **Bazel:** On pure Bazel workspaces (`MODULE.bazel` without `Cargo.toml`), `seed` is a no-op and leaves `bazel-out/` untouched. Bazel `--disk_cache`, RBE, and [`.rmeta` Early Cutoff](rmeta-early-cutoff.md) own the outer and mid loops.
- **`git-mq`:** Requires zero changes in `git-mq`. Agent worktrees auto-seed `carnage` shadow targets, `[impact] classify_cmd` routes isolated diffs to the fast lane, and `post_land_async` can optionally run `carnage _seed -w .` after each land.
- **[AST Isolation Gate](ast-isolation-gate.md) & [JIT Hot-Patching](jit-hot-patching.md):** `seed` eliminates the one-time cold dependency tax when `carnage check` initializes `capture-target` or `carnage test` initializes `hot_runner`.

## Upstream Replacement

A sound cross-worktree Cargo shared cache (`cargo#15010` / `#17287` with fixed cross-worktree workspace path fingerprinting) would replace this mechanism for Cargo workspaces. See [upstream-wishlist.md](../upstream-wishlist.md).
