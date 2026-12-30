# `CGR1` Lazy-Sharded Call Graph Index

`CGR1` is a pure-Rust, compiler-derived reverse call graph archive (`#![forbid(unsafe_code)]`) shared by `carnage ci` and `git-mq`. It narrows body-only edits to the exact reachable tests without recompiling or reparsing untouched crates, and fails closed to unit-scoped or full-workspace `cargo test` on every unsupported boundary.

## 1. Tree TL;DR

```text
CGR1 End-to-End Flow
 ├─ Build / Capture (zero third-party rebuilds, pure dep-seed)
 │   ├─ RUSTC_WORKSPACE_WRAPPER (`carnage _rustc`, stable path in target/.carnage-cgr1-shims/)
 │   │   └─ Injects `-C linker=carnage-link.sh` ONLY on workspace `--test` and `--crate-type=bin`
 │   ├─ Linker capture (`carnage _link`): parses `.o` files before rustc deletes temp CGUs
 │   ├─ Library capture: parses workspace `.rlib` (`ar` archives) directly
 │   ├─ Source & dep-info scan (`scan.rs`): records `build.rs`, `include*!`, non-`.rs` `.d` assets,
 │   │   `CARGO_BIN_EXE_*` / `current_exe`, `#[path = ...]` / `#[cfg_attr(..., path = ...)]`,
 │   │   and custom `[lib]`/`[[bin]]`/`[[test]]` Cargo layouts
 │   └─ Reachability-preserving contraction (`contract.rs`)
 │       ├─ Pins workspace symbols, tests, runtime roots, and cross-unit bridges
 │       ├─ Stamps 128-bit BLAKE3 `bridge_id` on every pinned linkable symbol before stripping raw names
 │       └─ Eliminates dead ends and bounded-product interior helpers (~8x–12x smaller)
 │
 ├─ Distribution (keyed on canonical Git `tree_sha`, not commit SHA)
 │   ├─ Shallow checkout (`fetch-depth: 1`): `ensure_tree_sha` auto-fetches `--depth=1 origin <base>`
 │   ├─ GHCR OCI Distribution v2 (`oci.rs`, zero new deps, built-in `GITHUB_TOKEN`)
 │   │   ├─ Tag: `ghcr.io/<owner>/<repo>-cgr1:cgr1-<digest16>-<tree_sha>`
 │   │   └─ Admission: verifies SHA-256 + CGR1 header CRC32 + `baseline_sha == tree_sha` + `build_digest`
 │   ├─ Local cache: `~/.cache/carnage/cgr1/by-tree/<tree_sha>/` and `.git/mq/cache/baselines/by-tree/` (pruned to 16)
 │   └─ Pre-merge PR splice (`splice_cgr1_archive`):
 │       ├─ Replaces ONLY freshly compiled units when every owning unit compiled cleanly
 │       ├─ Preserves retained `bridge_id`s, rejects crate-disambiguator drift (`CARGO_INCREMENTAL`)
 │       └─ Rebuilds `inputs`, `all_inputs`, `input_to_units`, and `bin_to_consumers`
 │
 └─ Lazy Seek-Only Query (`eval.rs`, `cli.rs`, `wire.rs`)
     ├─ Open single fd (`Cgr1ReadSeekSource`), read header + directory only
     ├─ Check `build_digest` (`CGR1_BUILD_DIGEST_V2`), `tree_sha` drift, `feature_unification_unsafe`
     ├─ Classify diff via `git cat-file --batch` + `gate.rs` (concrete `BodyOnly` or `TestOnly`)
     ├─ Widen on `IncludedData`, `#[path]`, `line!()`/`column!()`, or opaque macro changes
     ├─ Load ONLY shards in `reverse_unit_closure(seed_units)` (CRC32 verified per shard)
     ├─ Match edited symbols inside their owning `seed_units` using target-specific crate idents
     │   └─ Any owning unit missing an edited symbol (inlining) widens that unit + its reverse closure
     └─ Reverse BFS across intra-shard CSR edges + cross-unit 128-bit `bridge_id`s
         ├─ Hits `NODE_FLAG_TEST` (verified in `listed_tests`) ──▶ Run exact test filter
         ├─ Hits `NODE_FLAG_INIT_ROOT` / `BOUNDARY` / `COLLAPSED_SECTION` / unlisted test
         │                                                  ──▶ Widen unit + reverse unit closure
         └─ Structural diff, drift, corruption, or miss     ──▶ Fail closed to standard verification
```

## 2. Object Relocations, Custom Sections, and Exported C Roots

[obj_reloc.rs](../../crates/carnage/src/cgr1/obj_reloc.rs) parses ELF64 LE, Mach-O 64 LE, and Unix `ar` archives with zero I/O and zero `unsafe`. It uses **strict allowlists** for standard compiler sections and runtime symbols so unrecognized hooks fail closed as `NODE_FLAG_INIT_ROOT`:

```text
Object Relocation & Symbol Classifier (`obj_reloc.rs`)
 ├─ Format & Safety Gate
 │   ├─ Rejects LLVM bitcode / LTO wrappers (`BC\xc0\xde`) ─────────▶ Incomplete (widen unit)
 │   ├─ Rejects ELF `SHN_XINDEX` (`0xFFFF`) and `SHT_RELR` (`19`) ──▶ Incomplete (widen unit)
 │   └─ Rejects Mach-O scattered relocs (`r_addr < 0`) and invalid `N_INDR` ──▶ Incomplete
 │
 ├─ Section Classification (Allowlist, NOT Denylist)
 │   ├─ Ignorable metadata: `.debug*`, `.eh_frame*`, `.gcc_except_table*`, `.note*`,
 │   │   `__DWARF,*`, `(__LD,__compact_unwind)`, `(__TEXT,__eh_frame|__gcc_except_tab)`
 │   ├─ Standard code/data:
 │   │   ├─ ELF: `.text*`, `.data*`, `.rodata*`, `.bss*`, `.tdata*`, `.tbss*`, `.got*`, `.plt*`
 │   │   └─ Mach-O: `(__TEXT,__text|__const|__cstring|__literal*)`, `(__DATA_CONST,__const|__got)`,
 │   │       `(__DATA,__const|__data|__bss|__common|__thread_*|__la_symbol_ptr|__nl_symbol_ptr)`
 │   └─ EVERYTHING ELSE (custom `#[link_section]`, `linkme`, `inventory`, `.init_array*`,
 │       `.fini_array*`, `.ctors*`, `.dtors*`, `SHT_INIT/FINI/PREINIT_ARRAY`,
 │       `S_MOD_INIT/TERM_FUNC_POINTERS`, `(__DATA,__debug_hooks)`)
 │       └─ Every defined symbol AND every relocation target ───────▶ NODE_FLAG_INIT_ROOT
 │
 ├─ Exported Unmangled C & Runtime Entry Points
 │   ├─ Rust demangler requires leading `_` (`_ZN`/`_R` or `__ZN`/`__R`) + valid v0 root tag
 │   │   └─ Prevents C exports like `R2D2` / `_R2D2` from being misclassified as Rust v0
 │   ├─ Excludes only harness/runtime boilerplate (`main`/`_main`, `DW.ref.*`,
 │   │   `rust_eh_personality`, `__rust_probestack`, `__rust_no_alloc_shim_is_unstable*`)
 │   ├─ Any other exported unmangled symbol (`#[no_mangle]`, `#[export_name = "plugin.value"]`,
 │   │   C FFI callbacks, `dlsym` exports) ─────────────────────────▶ NODE_FLAG_INIT_ROOT
 │   ├─ Allocator & panic shims (unmangled `__rg_*` AND Rust v0 `__rustc::__rust_alloc*`,
 │   │   `rust_begin_unwind`) ──────────────────────────────────────▶ NODE_FLAG_INIT_ROOT
 │   └─ ELF `STT_GNU_IFUNC` (`st_type == 10`) and `SHN_COMMON` ─────▶ NODE_FLAG_INIT_ROOT
 │
 └─ Alias, Shared-Section, and Addend Preservation
     ├─ Identical-address aliases (code & data, ELF & Mach-O): `find_owners_in_sorted` returns
     │   ALL symbols at the matched offset and connects aliases bidirectionally (blocks `ltmp0`
     │   and weak data alias shadowing)
     ├─ File-local assembler labels (`ltmp*`, `.L*`, `l_anon.*`): scoped per object hash
     │   (`$local:<hash>:<name>`) so unrelated objects never bridge across units
     ├─ Shared executable sections: ELF multi-symbol `.text` AND Mach-O missing
     │   `MH_SUBSECTIONS_VIA_SYMBOLS` (`0x2000`) ───────────────────▶ NODE_FLAG_COLLAPSED_SECTION
     ├─ Mach-O `N_INDR` indirect symbol aliases (`_alias = _real`) ─▶ Bidirectional alias edge
     └─ Named-symbol addends (`slots + 8 -> second`):
         ├─ ELF: resolves `st_value + r_addend` (+4 for x86_64 PC-rel) and connects shared `.data`
         └─ Mach-O: decodes paired `ARM64_RELOC_ADDEND` AND 8-byte `UNSIGNED` embedded addends
             (fails closed to `Incomplete` on nonzero addends against external symbols)
```

## 3. Target-Scoped Symbol Matching & Source Guards

- **Crate-root identity (`cli.rs`, `producer.rs`):** Integration tests (`tests/it.rs`) and binaries (`src/bin/tool.rs`) qualify edited functions with their target crate ident (`it::leaf`, `tool::leaf`), never the package name (`p::leaf`). A library crate's `mod main;` in `src/main.rs` qualifies as `p::main::leaf`, never `p::leaf`.
- **Per-owner inlining check (`eval.rs`):** Every owning `seed_unit` must match every edited symbol belonging to its crate prefix. If `a:rlib` inlined a helper while `a:lib` kept it, `a:rlib` widens automatically.
- **Unambiguous test binding (`producer.rs`):** `match_listed_test_for_demangled` requires the unit's `<target_crate_ident>::` prefix and accepts only exact test names or `<test>::*` closure children. Any unbound `--list` test marks the shard incomplete.
- **Source-level guards (`scan.rs`, `cli.rs`):** Non-`.rs` `.d` files become `IncludedData`. Aliased `include_str`/`include_bytes`/`include` (including `r#` raw idents), `#[path = ...]` / `#[cfg_attr(..., path = ...)]`, nonstandard `[lib]`/`[[bin]]`/`[[test]]` paths, and files containing `line!` or `column!` widen safely.

## 4. Wire Format & CLI

- **Archive layout (`wire.rs`):** `Header (CRC32) | Directory (CRC32, unit rdeps, sorted inputs, bin consumers) | Shard_0 (CRC32) | ... | Shard_N-1 (CRC32)` using front-coded UTF-8 strings, ULEB128 delta-encoded CSR edges, and a 64 MiB decoded-string budget.
- **CLI subcommands (`cli.rs`):**
  - `carnage cgr1 build -w <ws> [--out <path>]`
  - `carnage cgr1 inspect <archive>`
  - `carnage cgr1 query <archive> -w <ws> --base <rev> --head <rev>`
  - `carnage cgr1 pull -w <ws> --base <rev> [--repo <owner/repo>]`
  - `carnage cgr1 push <archive> -w <ws> [--repo <owner/repo>]`

## 5. Verification and Formal Model

- **Formal TLA+ proof:** [Cgr1.tla](../specs/Cgr1.tla) and [Cgr1.cfg](../specs/Cgr1.cfg) verify 148,608 distinct reachable states across 8 safety invariants (`InvNoFalseGreen`, `InvIdentityFailClosed`, `InvCacheMissFailClosed`, `InvStructuralDriftFailClosed`, `InvCorruptShardFailClosed`, `InvDataAndBinExePreserved`, `InvUnlistedFilterFailClosed`, `InvSplicePreservesCompleteness`) with 0 errors under `tlc`, mirrored by an exhaustive 73,728-scenario Rust test with 8/8 killed mutants in [cgr1_soundness.rs](../../crates/carnage/tests/cgr1_soundness.rs).
- **Deterministic fuzzing:** [cgr1_fuzz.rs](../../crates/carnage/tests/cgr1_fuzz.rs) runs 12,500+ cases covering hostile wire/object decoding, seek-only shard isolation, 1,000 full-workspace contraction equivalence proofs, and 500 partial-splice contraction equivalence proofs.
- **Real-compiler & synthetic nemesis matrix:** [cgr1_soundness.rs](../../crates/carnage/tests/cgr1_soundness.rs) and [cgr1_nemesis_categorical.rs](../../crates/carnage/tests/cgr1_nemesis_categorical.rs) test `dyn Trait`, `Drop`, `Display`, `CARGO_BIN_EXE_*`, `current_exe()`, custom `#[link_section]`, `#[no_mangle]`, dotted `#[export_name]`, `R2D2`, `#[global_allocator]`, `#[path]` swaps, `mod main`, `line!()`, aliased `include_str!`, partial PR splice + disambiguator-drift rejection, and ELF64/Mach-O 64 parser edge cases.
- **Upstream replacement:** First-class compiler-emitted reverse call-graph metadata and content-addressed test selection inside `cargo` would replace `CGR1`. See [upstream-wishlist.md](../upstream-wishlist.md).
