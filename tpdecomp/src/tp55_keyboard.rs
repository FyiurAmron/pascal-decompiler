//! TP 5.5 Crt keyboard functions, identified by linked unit exports.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

fn target(call: &MInsn) -> Option<(i64, i64)> {
    let &[0x9a, lo, hi, sl, sh] = call.raw.as_slice() else { return None };
    let dest = (
        i64::from(u16::from_le_bytes([sl, sh])),
        i64::from(u16::from_le_bytes([lo, hi])),
    );
    (call.reloc && call.far_call == Some(dest) && call.branch_target.is_none()).then_some(dest)
}

fn plain(insn: &MInsn) -> bool {
    !insn.reloc && insn.branch_target.is_none() && insn.far_call.is_none()
}

fn contiguous(code: &[MInsn]) -> bool {
    code.iter().all(|i| (0..=0xffff).contains(&i.addr) && i.end() <= 0x10000)
        && code.windows(2).all(|p| p[0].end() == p[1].addr)
}

fn jump(insn: &MInsn, opcode: u8) -> Option<i64> {
    let &[op, disp] = insn.raw.as_slice() else { return None };
    let dest = insn.end() + i64::from(disp as i8);
    (op == opcode && !insn.reloc && insn.far_call.is_none()
        && insn.branch_target == Some(dest) && (0..=0xffff).contains(&dest)).then_some(dest)
}

pub(crate) fn pressed(code: &[MInsn], ctx: &Facts) -> Option<(bool, i64)> {
    let [call, test, branch] = code.get(..3)? else { return None };
    if !contiguous(&code[..3]) || *ctx.names.get(&target(call)?)? != "KeyPressed"
        || !plain(test) || test.raw != [0x08, 0xc0]
    {
        return None;
    }
    let op = *branch.raw.first()?;
    if !matches!(op, 0x74 | 0x75) {
        return None;
    }
    Some((op == 0x74, jump(branch, op)?))
}

/// Return the fallthrough predicate and forward skip. Leave long jumps
/// and backedges for the enclosing control flow recognizer.
pub fn condition(code: &[MInsn], ctx: &Facts) -> Option<(usize, String, i64)> {
    let (positive, dest) = pressed(code, ctx)?;
    if dest <= code[2].end() || code.get(3).is_some_and(|i| i.raw.first() == Some(&0xe9)) {
        return None;
    }
    let expr = if positive { "Crt.KeyPressed" } else { "not Crt.KeyPressed" };
    Some((3, expr.into(), dest))
}

/// Return the exit predicate and backedge for a nonempty repeat body.
/// The caller checks the loop head and any other short-circuit conditions.
pub fn until(code: &[MInsn], ctx: &Facts) -> Option<(usize, String, i64)> {
    let (positive, dest) = pressed(code, ctx)?;
    let (count, positive, back) = if dest < code[0].addr {
        (3, positive, dest)
    } else {
        // A long backedge inverts the short test to skip a near JMP.
        let long = code.get(3)?;
        let &[0xe9, lo, hi] = long.raw.as_slice() else { return None };
        if !contiguous(&code[..4]) || long.reloc || long.far_call.is_some() || dest != long.end() {
            return None;
        }
        let back = long.end() + i64::from(i16::from_le_bytes([lo, hi]));
        if long.branch_target != Some(back) || !(0..code[0].addr).contains(&back) {
            return None;
        }
        (4, !positive, back)
    };
    let expr = if positive { "Crt.KeyPressed" } else { "not Crt.KeyPressed" };
    Some((count, expr.into(), back))
}

fn destination(store: &MInsn) -> Option<String> {
    if !plain(store) {
        return None;
    }
    let offset = match *store.raw.as_slice() {
        [0xa2, lo, hi] => return Some(format!("B{:04X}", u16::from_le_bytes([lo, hi]))),
        [0x88, 0x46, disp] => i16::from(disp as i8),
        [0x88, 0x86, lo, hi] => {
            let d = i16::from_le_bytes([lo, hi]);
            if i8::try_from(d).is_ok() { return None; }
            d
        }
        _ => return None,
    };
    match offset {
        ..=-1 => Some(format!("L{:04X}", offset.unsigned_abs())),
        4.. if offset % 2 == 0 => Some(format!("A{offset:04X}")),
        _ => None,
    }
}

// TP 5.5 can discard a character by comparing its temporary string
// with ''. The JNE skips an empty statement; both paths poll again.
fn drain(code: &[MInsn], ctx: &Facts, exit: i64) -> Option<(usize, String)> {
    let body = code.get(..14)?;
    let [lea, ss, di, read, ax, convert, pop_di, es, cmp, skip, back] = &body[3..] else {
        return None;
    };
    if !contiguous(body) || exit != back.end() || jump(back, 0xeb)? != body[0].addr
        || jump(skip, 0x75)? != back.addr || *ctx.names.get(&target(read)?)? != "ReadKey"
        || target(read)?.0 != target(&body[0])?.0
    {
        return None;
    }
    let (seg, off) = target(convert)?;
    if Some(seg) != ctx.system || *ctx.helpers.get(&off)? != "str_of_char" {
        return None;
    }
    let &[0x8d, 0xbe, lo, hi] = lea.raw.as_slice() else { return None };
    if i16::from_le_bytes([lo, hi]) > -256 || ![lea, ss, di, ax, pop_di, es, cmp].into_iter().all(plain)
        || ss.raw != [0x16] || di.raw != [0x57] || ax.raw != [0x50]
        || pop_di.raw != [0x5f] || es.raw != [0x07] || cmp.raw != [0x26, 0x80, 0x3d, 0]
    {
        return None;
    }
    Some((body.len(), "while Crt.KeyPressed do if Crt.ReadKey = '' then;".into()))
}

/// The caller checks external entries and supplies Char/Boolean slots.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let [call, store] = code.get(..2)? else { return None };
    if !contiguous(&code[..2]) { return None; }
    let name = *ctx.names.get(&target(call)?)?;
    if name == "KeyPressed" && store.raw == [0x08, 0xc0] {
        let (positive, dest) = pressed(code, ctx)?;
        if dest == call.addr {
            let expr = if positive { "Crt.KeyPressed" } else { "not Crt.KeyPressed" };
            return Some((3, format!("repeat until {expr};")));
        }
        return if positive { drain(code, ctx, dest) } else { None };
    }
    if !matches!(name, "ReadKey" | "KeyPressed") { return None; }
    Some((2, format!("{} := Crt.{name};", destination(store)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn facts() -> Facts {
        let mut ctx = Facts::default();
        ctx.names.insert((7, 1), "ReadKey");
        ctx.names.insert((7, 2), "KeyPressed");
        ctx.system = Some(8);
        ctx.helpers.insert(3, "str_of_char");
        ctx
    }

    fn decode(off: u8, tail: &[u8]) -> Vec<MInsn> {
        let mut bytes = vec![0x9a, off, 0, 7, 0];
        bytes.extend_from_slice(tail);
        disassemble_rs(&bytes, 0, &[3].into())
    }

    #[test]
    fn keyboard_assignments_require_known_calls_and_byte_stores() {
        let ctx = facts();
        assert_eq!(statement(&decode(1, &[0x88, 0x46, 0xff]), &ctx),
            Some((2, "L0001 := Crt.ReadKey;".into())));
        assert_eq!(statement(&decode(2, &[0xa2, 1, 2]), &ctx),
            Some((2, "B0201 := Crt.KeyPressed;".into())));
        for bytes in [&[0xa3, 1, 2][..], &[0x88, 0x46, 2], &[0x3c, 1], &[0x88, 0x06]] {
            assert_eq!(statement(&decode(1, bytes), &ctx), None);
        }
        let mut code = decode(1, &[0x88, 0x46, 4]);
        code[0].reloc = false;
        assert_eq!(statement(&code, &ctx), None);
        code[0].reloc = true;
        code[1].reloc = true;
        assert_eq!(statement(&code, &ctx), None);
        assert_eq!(statement(&decode(3, &[0xa2, 1, 2]), &ctx), None);
    }

    #[test]
    fn separates_forward_conditions_from_polling_backedges() {
        let ctx = facts();
        for (opcode, expr) in [(0x74, "Crt.KeyPressed"), (0x75, "not Crt.KeyPressed")] {
            let code = decode(2, &[8, 0xc0, opcode, 5]);
            assert_eq!(condition(&code, &ctx), Some((3, expr.into(), 14)));
            let code = decode(2, &[8, 0xc0, opcode, 0xf7]);
            assert_eq!(condition(&code, &ctx), None);
            assert_eq!(statement(&code, &ctx), Some((3, format!("repeat until {expr};"))));
        }
        assert_eq!(condition(&decode(1, &[8, 0xc0, 0x74, 5]), &ctx), None);
        assert_eq!(statement(&decode(2, &[8, 0xc0, 0x74, 0xf6]), &ctx), None);
    }

    #[test]
    fn until_checks_short_and_inverted_near_backedges() {
        let ctx = facts();
        let post = |tail: &[u8]| {
            let mut bytes = vec![0x9a, 2, 0, 7, 0, 8, 0xc0];
            bytes.extend_from_slice(tail);
            disassemble_rs(&bytes, 0x100, &[0x103].into())
        };
        for (op, expr) in [(0x74, "Crt.KeyPressed"), (0x75, "not Crt.KeyPressed")] {
            assert_eq!(until(&post(&[op, 0xf0]), &ctx), Some((3, expr.into(), 0xf9)));
            let mut code = post(&[op ^ 1, 3, 0xe9, 0, 0xff]);
            assert_eq!(until(&code, &ctx), Some((4, expr.into(), 12)));
            code[3].reloc = true;
            assert_eq!(until(&code, &ctx), None);
        }
        assert_eq!(until(&post(&[0x74, 0xf7]), &ctx), None);
        assert_eq!(until(&post(&[0x75, 2, 0xe9, 0, 0xff]), &ctx), None);
        assert_eq!(until(&post(&[0x75, 3, 0xe9, 1, 0]), &ctx), None);
    }

    #[test]
    fn draining_requires_the_string_helper_and_exact_loop_edges() {
        let ctx = facts();
        let bytes = [
            0x9a, 2, 0, 7, 0, 8, 0xc0, 0x74, 27, 0x8d, 0xbe, 0, 0xff, 0x16, 0x57,
            0x9a, 1, 0, 7, 0, 0x50, 0x9a, 3, 0, 8, 0, 0x5f, 7, 0x26, 0x80, 0x3d,
            0, 0x75, 0, 0xeb, 0xdc,
        ];
        let mut code = disassemble_rs(&bytes, 0, &[3, 18, 24].into());
        assert_eq!(statement(&code, &ctx),
            Some((14, "while Crt.KeyPressed do if Crt.ReadKey = '' then;".into())));
        code[13].branch_target = Some(1);
        assert_eq!(statement(&code, &ctx), None);
        code[13].branch_target = Some(0);
        let mut missing = ctx;
        missing.helpers.clear();
        assert_eq!(statement(&code, &missing), None);
    }
}
