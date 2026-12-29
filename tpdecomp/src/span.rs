//! ProbeCtx + Val: context maps and results of the span matchers.
//!
//! Matchers return `None` on a miss or a `Val` tree on a hit.

use std::collections::{HashMap, HashSet};

pub use crate::s6::MInsn;
pub(crate) use crate::s6::py_space;

/// The context maps matchers consult, built once per span next to
/// the view. Only `HelperShape.name` is ever read (audit), so the
/// helper map keeps offset -> name only.
pub struct ProbeCtx {
    pub helper_names: HashMap<i64, String>,
    pub span_starts: HashSet<i64>,
    pub ret_bytes: HashMap<i64, i64>,
    pub cross_bytes: Option<HashMap<i64, i64>>,
}

/// A dynamically shaped hit value: nested tuples/lists of ints,
/// strings, bytes, and bools.
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Int(i64),
    Str(String),
    Bytes(Vec<u8>),
    Bool(bool),
    None,
    Tuple(Vec<Val>),
    List(Vec<Val>),
}

/// True when a wanted prefix byte leads the instruction. A membership test is wrong:
/// an operand byte can equal a prefix byte.
pub fn has_pfx(raw: &[u8], want: &[u8]) -> bool {
    for byte in raw {
        if want.contains(byte) {
            return true;
        }
        if !matches!(
            byte,
            0xF0 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0x66 | 0x67
        ) {
            return false;
        }
    }
    false
}

/// `insns[i]` with negative indexes counting from the end. Over-range panics.
pub fn at(insns: &[MInsn], i: i64) -> &MInsn {
    let n = insns.len() as i64;
    let j = if i < 0 { n + i } else { i };
    &insns[j as usize]
}

/// Slice bounds `[a:b]` clamped exactly (negatives wrap,
/// over-range clamps, start > stop gives empty).
fn clamped(n: i64, a: i64, b: i64) -> (usize, usize) {
    let lo = if a < 0 {
        0.max(n + a)
    } else {
        a.min(n)
    };
    let hi = if b < 0 {
        0.max(n + b)
    } else {
        b.min(n)
    };
    let lo = lo as usize;
    let hi = hi as usize;
    if lo > hi {
        (lo, lo)
    } else {
        (lo, hi)
    }
}

/// `insns[a:b]` iterated (never fails, may be empty).
pub fn slice_span(insns: &[MInsn], a: i64, b: i64) -> &[MInsn] {
    let (lo, hi) = clamped(insns.len() as i64, a, b);
    &insns[lo..hi]
}

/// `x, y, z = insns[pos:pos + 3]`: unpack panics unless the
/// clamped slice holds exactly 3.
pub fn slice3(insns: &[MInsn], pos: i64) -> [&MInsn; 3] {
    let part = slice_span(insns, pos, pos + 3);
    assert!(part.len() == 3, "slice3 unpack of {}", part.len());
    [&part[0], &part[1], &part[2]]
}

/// `x, y = insns[pos:pos + 2]`: unpack panics unless exactly 2.
pub fn slice2(insns: &[MInsn], pos: i64) -> [&MInsn; 2] {
    let part = slice_span(insns, pos, pos + 2);
    assert!(part.len() == 2, "slice2 unpack of {}", part.len());
    [&part[0], &part[1]]
}

/// `a, b, c, d = insns[pos:pos + 4]`: unpack panics unless exactly 4.
pub fn slice4(insns: &[MInsn], pos: i64) -> [&MInsn; 4] {
    let part = slice_span(insns, pos, pos + 4);
    assert!(part.len() == 4, "slice4 unpack of {}", part.len());
    [&part[0], &part[1], &part[2], &part[3]]
}

/// `a, b, c, d, e = insns[pos:pos + 5]`: unpack panics unless exactly 5.
pub fn slice5(insns: &[MInsn], pos: i64) -> [&MInsn; 5] {
    let part = slice_span(insns, pos, pos + 5);
    assert!(part.len() == 5, "slice5 unpack of {}", part.len());
    [&part[0], &part[1], &part[2], &part[3], &part[4]]
}

/// Six-unpack; panics unless exactly 6.
pub fn slice6(insns: &[MInsn], pos: i64) -> [&MInsn; 6] {
    let part = slice_span(insns, pos, pos + 6);
    assert!(part.len() == 6, "slice6 unpack of {}", part.len());
    [&part[0], &part[1], &part[2], &part[3], &part[4], &part[5]]
}

/// Eight-unpack; panics unless exactly 8.
pub fn slice8(insns: &[MInsn], pos: i64) -> [&MInsn; 8] {
    let part = slice_span(insns, pos, pos + 8);
    assert!(part.len() == 8, "slice8 unpack of {}", part.len());
    [
        &part[0], &part[1], &part[2], &part[3], &part[4], &part[5], &part[6],
        &part[7],
    ]
}

macro_rules! slice_n {
    ($name:ident, $n:literal) => {
        /// Unpack of exactly $n; panics otherwise.
        pub fn $name(insns: &[MInsn], pos: i64) -> [&MInsn; $n] {
            let part = slice_span(insns, pos, pos + $n);
            assert!(part.len() == $n);
            std::array::from_fn(|i| &part[i])
        }
    };
}

slice_n!(slice11, 11);
slice_n!(slice13, 13);

/// `int.from_bytes(b, "little")`; empty gives 0. Over 8 bytes
/// or over `i64::MAX` panics (every site passes <= 2 bytes).
pub fn u_le(b: &[u8]) -> i64 {
    assert!(b.len() <= 8, "u_le over 8 bytes");
    let mut v: u64 = 0;
    for (i, byte) in b.iter().enumerate() {
        v |= (*byte as u64) << (8 * i);
    }
    i64::try_from(v).expect("u_le exceeds i64")
}

/// `int.from_bytes(b, "little", signed=True)`.
pub fn i_le(b: &[u8]) -> i64 {
    assert!(b.len() <= 8, "i_le over 8 bytes");
    let v = u_le(b);
    let bits = b.len() * 8;
    if bits == 0 {
        0
    } else {
        (v << (64 - bits)) >> (64 - bits)
    }
}
