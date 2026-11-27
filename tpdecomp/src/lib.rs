//! Native accelerators for tpdecomp (see docs/rust-porting-todo.md).
//!
//! Each function here twins one pure Python helper exactly; the
//! `tpdecomp._accel` shim routes calls here when the extension is
//! present (or back to Python when it is missing or disabled).
//! Differential tests pin twin behavior over corpus inputs.

use pyo3::prelude::*;

mod accel;
mod config;
mod data_layout;
mod detect;
mod disasm;
mod emu;
mod extract;
mod extract_signatures_from_tpus;
mod helpers;
mod ledger;
mod segments;
mod stockunits;
mod system_layout;
mod cli;
mod project;
mod reconstruct;
mod tpu;
mod tpu_engine;
mod tpu_solver;
mod tpunames;
mod m1;
mod mapfile;
mod parallel;
mod model;
mod mz;
mod omf;
mod reindent;
mod sysentries;
mod s1a;
mod s1b;
mod s1b_drive;
mod s1b_help;
mod s1b_nest;
mod s1b_rows;
mod s2;
mod s3;
mod s4;
mod s5;
mod s6;
mod span;
mod toolchain;
mod tpulines;
mod unit_reconstruct;
mod x86_ids;

/// (data offset, value) for `mov word ptr [imm16], imm16`, else None.
///
/// Rust twin of `tpdecomp.disasm.word_const_assign`: raw bytes decide
/// (relocated words and non-`mov` never qualify, exactly 6 bytes);
/// the value is the raw unsigned word.
#[pyfunction]
fn word_const_at(reloc: bool, id: i64, raw: &[u8]) -> Option<(u16, u16)> {
    if reloc || id != crate::x86_ids::X86_INS_MOV || raw.len() != 6 {
        return None;
    }
    if raw[0] != 0xC7 || raw[1] != 0x06 {
        return None;
    }
    let addr = u16::from_le_bytes([raw[2], raw[3]]);
    let value = u16::from_le_bytes([raw[4], raw[5]]);
    Some((addr, value))
}

#[pymodule]
fn tpdecomp_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(word_const_at, m)?)?;
    m.add_class::<span::SpanView>()?;
    m.add_class::<span::ProbeCtx>()?;
    accel::bridge::register(m)?;
    config::bridge::register(m)?;
    data_layout::bridge::register(m)?;
    detect::bridge::register(m)?;
    disasm::bridge::register(m)?;
    emu::bridge::register(m)?;
    extract::bridge::register(m)?;
    extract_signatures_from_tpus::bridge::register(m)?;
    helpers::bridge::register(m)?;
    ledger::bridge::register(m)?;
    segments::bridge::register(m)?;
    stockunits::bridge::register(m)?;
    system_layout::register(m)?;
    cli::bridge::register(m)?;
    project::bridge::register(m)?;
    reconstruct::bridge::register(m)?;
    tpu::bridge::register(m)?;
    tpu_engine::bridge::register(m)?;
    tpu_solver::bridge::register(m)?;
    tpunames::bridge::register(m)?;
    m1::probe::register(m)?;
    mapfile::bridge::register(m)?;
    mz::bridge::register(m)?;
    parallel::bridge::register(m)?;
    omf::bridge::register(m)?;
    reindent::bridge::register(m)?;
    sysentries::bridge::register(m)?;
    s1a::probe::register(m)?;
    s1b::probe::register(m)?;
    s1b_drive::bridge::register(m)?;
    s1b_help::probe::register(m)?;
    s2::probe::register(m)?;
    s2::bridge::register(m)?;
    s3::bridge::register(m)?;
    s4::probe::register(m)?;
    s4::bridge::register(m)?;
    s5::probe::register(m)?;
    s5::bridge::register(m)?;
    s6::bridge::register(m)?;
    toolchain::bridge::register(m)?;
    tpulines::bridge::register(m)?;
    unit_reconstruct::bridge::register(m)?;
    Ok(())
}
