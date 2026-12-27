//! Link and frame evidence shared by the TP 5.5 statement matchers.
use crate::s6::MInsn;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(crate) struct Facts {
    pub near: BTreeMap<i64, usize>,
    pub results: BTreeMap<i64, &'static str>,
    pub far: BTreeMap<(i64, i64), usize>,
    pub names: BTreeMap<(i64, i64), &'static str>,
    pub strings: BTreeSet<(i64, i64)>,
    pub system: Option<i64>,
    pub helpers: BTreeMap<i64, &'static str>,
    pub pool: BTreeMap<i64, String>,
    pub data: Vec<u8>,
    pub real_locals: BTreeSet<i64>,
}

/// One complete word load into AX. Do not treat a relocated segment
/// immediate or an address overlapping the return IP as an integer.
pub(crate) fn word(code: &[MInsn]) -> Option<(usize, String)> {
    let i = code.first()?;
    if i.reloc || i.branch_target.is_some() || i.far_call.is_some() {
        return None;
    }
    let frame = |d: i16| match d {
        ..=-2 => Some(format!("L{:04X}", d.unsigned_abs())),
        4.. => Some(format!("A{d:04X}")),
        _ => None,
    };
    let value = match *i.raw.as_slice() {
        [0x31, 0xc0] => "0".into(),
        [0xb8, lo, hi] => i16::from_le_bytes([lo, hi]).to_string(),
        [0xa1, lo, hi] | [0x8b, 6, lo, hi] if [lo, hi] != [255, 255] =>
            format!("G{:04X}", u16::from_le_bytes([lo, hi])),
        [0x8b, 0x46, disp] => frame(i16::from(disp as i8))?,
        [0x8b, 0x86, lo, hi] => frame(i16::from_le_bytes([lo, hi]))?,
        _ => return None,
    };
    Some((1, value))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_loads_and_frame_boundaries() {
        let decode = |raw: &[u8]| crate::s6::disassemble_rs(raw, 0, &Default::default());
        assert_eq!(word(&decode(&[0xb8, 0, 0x80])), Some((1, "-32768".into())));
        assert_eq!(word(&decode(&[0x8b, 0x46, 0xfe])), Some((1, "L0002".into())));
        assert!(word(&decode(&[0x8b, 0x46, 3])).is_none());
        let mut code = decode(&[0xb8, 3, 0]);
        code[0].reloc = true;
        assert!(word(&code).is_none());
    }
}
