//! Idiomatic, memory-safe Rust equivalents for every showcase example on https://blood-lang.org/.
//! Every module matches Blood's exact test cases and invariants with zero garbage collection.

pub mod airlock;
#[doc(hidden)]
pub mod bench_cmd;
pub mod concurrency;
pub mod derive_cli;
pub mod derive_http;
pub mod derive_json;
pub mod derive_soa;
pub mod drum_ui;
pub mod effects_and_simd;
pub mod incremental;
pub mod orbit;
pub mod refinements;
pub mod shrinking;
