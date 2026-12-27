//! Direct TP 5.5 text and typed-file operations.

use std::collections::BTreeMap;

use crate::s6::MInsn;
use crate::tp55_context::Facts;

pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    file_statement(code, ctx.system?, &ctx.helpers, &ctx.pool)
}

fn system_call(ins: &MInsn, system: i64) -> Option<i64> {
    let &[0x9a, lo, hi, sl, sh] = ins.raw.as_slice() else { return None };
    let offset = i64::from(u16::from_le_bytes([lo, hi]));
    (ins.reloc && ins.branch_target.is_none()
        && i64::from(u16::from_le_bytes([sl, sh])) == system
        && ins.far_call == Some((system, offset))).then_some(offset)
}

fn file_statement(
    code: &[MInsn], system: i64, helpers: &BTreeMap<i64, &'static str>,
    pool: &BTreeMap<i64, String>,
) -> Option<(usize, String)> {
    let [address, segment, push, tail @ ..] = code else { return None };
    if push.raw != [0x57] {
        return None;
    }
    // Text opens pass only a file pointer. For a typed file TPC also
    // pushes SizeOf(element), implicit in the Pascal declaration.
    let (index, literal) = match tail {
        [load, cs, di, ..] if cs.raw == [0x0e] && di.raw == [0x57] => {
            let &[0xbf, lo, hi] = load.raw.as_slice() else { return None };
            (6, Some(pool.get(&i64::from(u16::from_le_bytes([lo, hi])))?.clone()))
        }
        [load, ss, di, ..] if ss.raw == [0x16] && di.raw == [0x57] => {
            let &[0x8d, 0xbe, lo, hi] = load.raw.as_slice() else { return None };
            let offset = i16::from_le_bytes([lo, hi]);
            if offset > -256 { return None; }
            (6, Some(format!("L{:04X}", offset.unsigned_abs())))
        }
        [load, ax, ..] if ax.raw == [0x50] => {
            let &[0xb8, lo, hi] = load.raw.as_slice() else { return None };
            if u16::from_le_bytes([lo, hi]) == 0 { return None; }
            (5, None)
        }
        _ => (3, None),
    };
    if code[..index].iter().any(|i| i.reloc || i.branch_target.is_some() || i.far_call.is_some()) {
        return None;
    }
    let target = system_call(code.get(index)?, system)?;
    let name = *helpers.get(&target)?;
    // The local must fit the file descriptor below BP. A first local
    // binary file occupies exactly 128 bytes and uses a short displacement.
    let size = if name.ends_with("_untyped") { 128 } else { 256 };
    let file = match (address.raw.as_slice(), segment.raw.as_slice()) {
        (&[0xbf, lo, hi], [0x1e]) => format!("F{:04X}", u16::from_le_bytes([lo, hi])),
        ([0x8d, 0x7e, 0x80], [0x16]) if size == 128 => format!("L{size:04X}"),
        (&[0x8d, 0xbe, lo, hi], [0x16]) => {
            let disp = i16::from_le_bytes([lo, hi]);
            if disp > -size { return None; }
            format!("L{:04X}", disp.unsigned_abs())
        }
        _ => return None,
    };
    let mut count = index + 1;
    let text = match (index, name) {
        (6, "file_assign" | "file_assign_untyped") => format!("Assign({file}, {})", literal.as_ref()?),
        (3, "file_open_reset") | (5, "file_open_reset_untyped") => format!("Reset({file})"),
        (3, "file_open_rewrite") | (5, "file_open_rewrite_untyped") => format!("Rewrite({file})"),
        (3, "file_close" | "file_close_untyped") => format!("Close({file})"),
        _ => return None,
    };

    // Assign initializes the record without doing I/O. For unchecked
    // calls require a separate IOResult read; leave it for the caller.
    let result = if literal.is_some() {
        format!("{text};")
    } else {
        let next = code.get(count)?;
        if code[index].end() != next.addr { return None; }
        let next = system_call(next, system)?;
        match *helpers.get(&next)? {
            "io_check" => {
                count += 1;
                format!("{text};")
            }
            "ioresult" => format!("{{$I-}} {text} {{$I+}};"),
            _ => return None,
        }
    };
    if code[..count].windows(2).any(|p| p[0].end() != p[1].addr) {
        return None;
    }
    Some((count, result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn lift(code: &[MInsn]) -> Option<(usize, String)> {
        let helpers = BTreeMap::from([
            (1, "file_assign"), (2, "file_open_reset_untyped"), (3, "file_close"),
            (4, "io_check"), (5, "ioresult"), (6, "file_open_rewrite"),
        ]);
        file_statement(code, 7, &helpers, &BTreeMap::from([(8, "'data'".into())]))
    }

    #[test]
    fn local_assign_requires_pool_and_stack_address() {
        let mut code = disassemble_rs(&[
            0x8d, 0xbe, 0xf0, 0xfe, 0x16, 0x57, 0xbf, 8, 0, 0x0e, 0x57,
            0x9a, 1, 0, 7, 0,
        ], 0, &[14].into());
        assert_eq!(lift(&code), Some((7, "Assign(L0110, 'data');".into())));
        code[3].raw[1] = 9;
        assert_eq!(lift(&code), None);
        code[3].raw[1] = 8;
        code[1].raw[0] = 0x1e;
        assert_eq!(lift(&code), None);
    }

    #[test]
    fn typed_reset_leaves_ioresult_for_next_expression() {
        let mut code = disassemble_rs(&[
            0xbf, 0x20, 3, 0x1e, 0x57, 0xb8, 16, 0, 0x50,
            0x9a, 2, 0, 7, 0, 0x9a, 5, 0, 7, 0,
        ], 0, &[12, 17].into());
        assert_eq!(lift(&code), Some((6, "{$I-} Reset(F0320) {$I+};".into())));
        assert_eq!(lift(&code[..6]), None);
        code[3].reloc = true;
        assert_eq!(lift(&code), None);
    }

    #[test]
    fn checked_text_file_requires_both_relocated_calls() {
        for (entry, name) in [(3, "Close"), (6, "Rewrite")] {
            let mut code = disassemble_rs(&[
                0xbf, 0x20, 3, 0x1e, 0x57, 0x9a, entry, 0, 7, 0, 0x9a, 4, 0, 7, 0,
            ], 0, &[8, 13].into());
            assert_eq!(lift(&code), Some((5, format!("{name}(F0320);"))));
            code[4].reloc = false;
            assert_eq!(lift(&code), None);
            code[4].reloc = true;
            code[3].raw[0] = 0xea;
            assert_eq!(lift(&code), None);
        }
    }

    #[test]
    fn first_local_binary_file_uses_short_displacement() {
        let mut code = disassemble_rs(&[
            0x8d, 0x7e, 0x80, 0x16, 0x57, 0xb8, 2, 0, 0x50,
            0x9a, 2, 0, 7, 0, 0x9a, 4, 0, 7, 0,
        ], 0, &[12, 17].into());
        assert_eq!(lift(&code), Some((7, "Reset(L0080);".into())));
        code[0].raw[2] = 0xfe;
        assert_eq!(lift(&code), None);
    }
}
