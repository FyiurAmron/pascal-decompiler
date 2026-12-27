//! TP 5.5 direct word index followed by an unscaled DS byte access.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

fn access(code: &[MInsn], compare: bool) -> Option<(String, u8)> {
    let [load, op, ..] = code else { return None };
    if [load, op].iter().any(|i| {
        !(0..=0xffff).contains(&i.addr) || i.reloc || i.far_call.is_some() || i.branch_target.is_some()
    }) || load.end() != op.addr || op.end() > 0x10000 {
        return None;
    }
    let index = match crate::s1a::index_di_load(load)? {
        ("global", addr @ 0..=65534) => format!("G{addr:04X}"),
        ("local", offset @ 2..) => format!("L{offset:04X}"),
        ("param", offset @ 4..) => format!("A{offset:04X}"),
        _ => return None,
    };
    // Keep the encoded displacement, including any lower-bound bias.
    let (lo, hi, value) = match (compare, op.raw.as_slice()) {
        (false, &[0xc6, 0x85, lo, hi, v]) | (true, &[0x80, 0xbd, lo, hi, v]) => (lo, hi, v),
        _ => return None,
    };
    let base = u16::from_le_bytes([lo, hi]);
    Some((format!("BA{base:04X}[{index}]"), value))
}

pub fn statement(code: &[MInsn], _ctx: &Facts) -> Option<(usize, String)> {
    let (cell, value) = access(code, false)?;
    Some((2, format!("{cell} := {value};")))
}

/// Return the fallthrough predicate and forward skip address.
pub fn condition(code: &[MInsn], _ctx: &Facts) -> Option<(usize, String, i64)> {
    let (cell, value) = access(code, true)?;
    let jump = code.get(2)?;
    let &[mut op, disp @ 1..=127] = jump.raw.as_slice() else { return None };
    if jump.addr != code[1].end() || jump.reloc || jump.far_call.is_some() {
        return None;
    }
    let mut target = jump.end() + i64::from(disp);
    if target > 0xffff || jump.branch_target != Some(target) {
        return None;
    }
    let mut count = 3;
    // The short branch skips the near JMP when the condition is true.
    if let Some(long) = code.get(3).filter(|i| disp == 3 && i.raw.first() == Some(&0xe9)) {
        let &[_, lo, hi] = long.raw.as_slice() else { return None };
        if long.addr != jump.end() || long.reloc || long.far_call.is_some() {
            return None;
        }
        target = long.end() + i64::from(i16::from_le_bytes([lo, hi]));
        if target <= long.end() || target > 0xffff || long.branch_target != Some(target) {
            return None;
        }
        op ^= 1;
        count += 1;
    }
    let relation = match op {
        0x72 => ">=",
        0x73 => "<",
        0x74 => "<>",
        0x75 => "=",
        0x76 => ">",
        0x77 => "<=",
        _ => return None,
    };
    Some((count, format!("{cell} {relation} {value}"), target))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        crate::s6::disassemble_rs(bytes, 0, &Default::default())
    }

    #[test]
    fn immediate_store_and_unsigned_compare() {
        let ctx = Facts::default();
        let code = decode(&[0x8b, 0x7e, 0xfe, 0xc6, 0x85, 0xff, 1, 200]);
        assert_eq!(statement(&code, &ctx), Some((2, "BA01FF[L0002] := 200;".into())));
        let code = decode(&[0x8b, 0x7e, 4, 0x80, 0xbd, 0xff, 1, 240, 0x73, 4]);
        assert_eq!(condition(&code, &ctx), Some((3, "BA01FF[A0004] < 240".into(), 14)));
    }

    #[test]
    fn long_skip_checks_targets_and_relocations() {
        let ctx = Facts::default();
        let mut code = decode(&[0x8b, 0x3e, 8, 0, 0x80, 0xbd, 1, 2, 0, 0x74, 3, 0xe9, 128, 0]);
        assert_eq!(condition(&code, &ctx), Some((4, "BA0201[G0008] = 0".into(), 142)));
        for i in 0..4 {
            code[i].reloc = true;
            assert!(condition(&code, &ctx).is_none());
            code[i].reloc = false;
        }
        code[3].branch_target = Some(141);
        assert!(condition(&code, &ctx).is_none());
    }

    #[test]
    fn rejects_wrong_index_frame_slot_and_backward_skip() {
        let ctx = Facts::default();
        for raw in [
            [0x8b, 0x76, 4, 0xc6, 0x85, 1, 2, 0],
            [0x8b, 0x7e, 2, 0xc6, 0x85, 1, 2, 0],
            [0x8b, 0x7e, 4, 0xc6, 0x84, 1, 2, 0],
        ] {
            assert!(statement(&decode(&raw), &ctx).is_none());
        }
        let code = decode(&[0x8b, 0x7e, 4, 0x80, 0xbd, 1, 2, 0, 0x74, 0xf6]);
        assert!(condition(&code, &ctx).is_none());
    }
}
