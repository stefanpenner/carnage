//! `CGR1` — Lazy-Sharded Call Graph Reverse Index v1, workspace dependency graph, and
//! build-input tracking (`#![forbid(unsafe_code)]`).
#![forbid(unsafe_code)]

pub mod build_inputs;
pub mod cli;
pub mod contract;
pub(crate) mod demangle;
pub mod eval;
pub(crate) mod linker;
pub mod obj_reloc;
pub mod oci;
pub mod producer;
pub(crate) mod scan;
pub mod wire;
pub mod workspace_graph;

pub use cli::{Cgr1QuerySession, open_cgr1_file};
pub use contract::contract_workspace_shards;

pub use eval::{
    Cgr1Decision, Cgr1DiffEntry, Cgr1EditSummary, Cgr1EvalRequest, Cgr1EvalResult,
    Cgr1ShadowReport, compare_shadow_prediction, evaluate_cgr1,
};
pub use obj_reloc::{
    ObjParseOutcome, ObjRelocGraph, demangle_rust_path,
    parse_object_or_archive,
};
pub use wire::{
    CGR1_MAGIC, CGR1_VERSION, Cgr1Archive, Cgr1ByteSource, Cgr1Directory, Cgr1Header,
    Cgr1InputRole, Cgr1Node, Cgr1Shard, Cgr1TargetKind, Cgr1UnitDir, Csr, NODE_FLAG_BOUNDARY,
    NODE_FLAG_COLLAPSED_SECTION, NODE_FLAG_INIT_ROOT, NODE_FLAG_TEST, NODE_FLAG_VTABLE_DATA,
    UNIT_FLAG_BOUNDARY, UNIT_FLAG_HAS_BIN_EXE, UNIT_FLAG_HAS_DATA_INCLUDE, UNIT_FLAG_INCOMPLETE,
    UNIT_FLAG_SHARED_SECTION, blake3_bridge_id, crc32_ieee, encode_cgr1_archive,
};
