//! Rust core and optional Python compatibility bindings for tpdecomp.

#[cfg(all(test, not(feature = "python")))]
extern crate self as tpdecomp_rs;

#[cfg(test)]
#[path = "../../tests/native_helpers/live_capture.rs"]
mod live_capture;

pub mod artifact;
pub mod bundle_data;
pub mod bundle_layout_evidence;
pub mod bundle_link;
pub mod bundle_object;
pub mod bundle_plan;
pub mod bundle_render;
pub mod config;
pub mod const_strings;
pub mod data_layout;
pub mod emu;
pub mod exe;
pub mod exe_bundle;
mod file_cells;
pub mod frame_layout;
pub mod helpers;
pub mod ledger;
mod low_constants;
pub mod low_data;
pub mod main_text;
mod main_arrays;
mod main_prefix;
mod main_procedures;
mod main_constants;
pub mod pool_constants;
pub mod runtime_operands;
pub mod m1;
pub mod mapfile;
pub mod model;
pub mod mz;
pub mod nested;
pub mod omf;
pub mod open_arrays;
mod parallel;
pub mod param_recovery;
pub mod pre_entry_text;
pub mod reachability;
mod record_tables;
pub mod reindent;
pub mod report;
pub mod s1a;
pub mod s1b;
pub mod s1b_compose;
mod s1b_ordinal;
pub mod s1b_drive;
mod s1b_cases;
mod s1b_heap;
mod s1b_help;
mod s1b_loops;
mod s1b_ranges;
mod s1b_nest;
mod s1b_rows;
mod far_record_moves;
mod s1b_units;
mod s1b_while;
mod object_calls;
pub(crate) mod objects;
pub(crate) mod stock_calls;
pub mod s2;
pub mod s3;
pub mod s4;
pub mod s5;
pub mod s6;
pub mod span;
mod span_cache;
pub mod span_text;
pub mod stock_catalog;
pub mod stock_patch;
pub mod sysentries;
pub mod system_recovery;
pub mod toolchain;
pub mod tpu_body;
pub mod tpu_checksum;
pub mod tpu_layout;
pub mod tpu_line_budget;
pub mod tpu_link;
pub mod tpu_match;
pub mod tpu_objects;
pub mod tpu_signatures;
pub mod tpu_solve;
pub mod tpu_source;
pub mod tpu_verify;
pub mod tpulines;
pub mod unit_text;
pub mod value_records;
pub mod x86_ids;

#[cfg(feature = "python")]
include!("python.rs");
