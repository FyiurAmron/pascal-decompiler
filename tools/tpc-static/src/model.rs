//! Offsets in the plan are linear byte offsets from the MZ load base.

use crate::Insn;
use std::collections::{BTreeMap, BTreeSet};

pub const PSP: u16 = 0x1000;
pub const LOAD: u16 = PSP + 0x10;

pub type Code = BTreeMap<usize, Insn>;

#[derive(Default, Debug, Clone)]
pub struct Plan {
    pub code: Code,
    /// Entry, computed destinations and call continuations.
    pub roots: BTreeSet<usize>,
    /// Statically recovered destinations grouped by transfer site.
    pub indirect: BTreeMap<usize, BTreeSet<usize>>,
    /// Replacement C statements, executed with IP advanced past the site.
    pub seams: BTreeMap<usize, String>,
}
