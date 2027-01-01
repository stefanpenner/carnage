//! Pure Rust AST gate, DefId-counted Bazel Turbine header stripper, and unified scope oracle.
//!
//! Shared as the single trusted computing base (TCB) by both Bazel (`carnage_header`,
//! `classify-diff`) and Cargo (`carnage check`, `carnage test`, `carnage ci`).
#![forbid(unsafe_code)]

pub mod gate;
pub mod header;
pub mod scope;
