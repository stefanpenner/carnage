//! Standalone static workspace analyzer, structural ratchet, and policy lint suite.
#![forbid(unsafe_code)]

pub mod analyze;
pub mod host;
pub mod os_seam;
pub mod profile;
pub mod promises;
pub mod proven;
pub mod ratchet;
pub use ratchet::{
    RATCHET_HEADER, RatchetResult, count_ratchet_categories, evaluate_ratchet,
    evaluate_ratchet_with_locks, format_category_breakdown, format_ratchet_txt,
    format_ratchet_txt_with_locks, parse_ratchet_locks, parse_ratchet_txt,
};
pub mod rules_tiered;
pub mod tcb;
pub(crate) mod toml_fields;
