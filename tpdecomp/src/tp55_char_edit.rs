//! TP 5.5 local short-string edits, including the hidden append buffers.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

fn local(raw: &[u8], opcode: u8, reg: u8) -> Option<i32> {
    let disp = match *raw {
        [op, m, d] if op == opcode && m == 0x46 | reg => i32::from(d as i8),
        [op, m, a, b] if op == opcode && m == 0x86 | reg => i32::from(i16::from_le_bytes([a, b])),
        _ => return None,
    };
    (disp < 0).then_some(-disp)
}

fn pointer(code: &[MInsn]) -> Option<i32> {
    let [lea, ss, di, ..] = code else { return None };
    if ss.raw != [0x16] || di.raw != [0x57] {
        return None;
    }
    local(&lea.raw, 0x8d, 0x38)
}

fn checked(code: &[MInsn], ctx: &Facts, calls: &[(usize, &str)]) -> bool {
    let mut next = code[0].addr;
    for (i, ins) in code.iter().enumerate() {
        if !(0..=0xffff).contains(&next) || ins.addr != next || ins.branch_target.is_some() {
            return false;
        }
        next = ins.end();
        if let Some((_, name)) = calls.iter().find(|(pos, _)| *pos == i) {
            let &[0x9a, a, b, c, d] = ins.raw.as_slice() else { return false };
            let seg = i64::from(u16::from_le_bytes([c, d]));
            let off = i64::from(u16::from_le_bytes([a, b]));
            if !ins.reloc || ctx.system != Some(seg) || ins.far_call != Some((seg, off))
                || ctx.helpers.get(&off) != Some(name)
            {
                return false;
            }
        } else if ins.reloc || ins.far_call.is_some() {
            return false;
        }
    }
    true
}

pub fn edited(code: &[MInsn], ctx: &Facts) -> Option<(i32, i32)> {
    let span = code.get(..20)?;
    let (20, _) = statement(span, ctx)? else { return None };
    Some((pointer(&span[3..])?, local(&span[10].raw, 0x8a, 0)?))
}

pub fn char_argument(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let end = code.iter().take(48).position(|i| i.reloc || i.branch_target.is_some())?;
    let first = end.checked_sub(5)?;
    let tail = code.get(first..end+2)?;
    let temp = pointer(tail)?;
    let key = local(&tail[3].raw, 0x8a, 0)?;
    if temp < key + 256 || tail[4].raw != [0x50] || !checked(&tail[..6], ctx, &[(5, "str_of_char")])
        || !tail[6].reloc || code[..end+2].windows(2).any(|p| p[0].end() != p[1].addr)
    { return None; }
    let target = tail[6].far_call?;
    let mut args = crate::tp55_arg_math::arguments(&code[..first])?;
    if !ctx.strings.contains(&target) || ctx.names.contains_key(&target)
        || ctx.far.get(&target) != Some(&(args.len() + 2)) { return None; }
    args.push(format!("Char(L{key:04X})"));
    Some((end + 2, format!("U{:04X}.P{:04X}({});", target.0, target.1, args.join(", "))))
}

/// Match only edits that consume the whole helper chain and its arguments.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let first = pointer(code)?;
    let v = code.get(..9)?;
    if local(&v[3].raw, 0x8a, 0) == Some(first) && v[4].raw == [0x30, 0xe4]
        && v[5].raw == [0x50] && v[6].raw == [0xb8, 1, 0] && v[7].raw == [0x50]
        && checked(v, ctx, &[(8, "str_delete")])
    {
        let s = format!("L{first:04X}");
        return Some((9, format!("Delete({s}, Length({s}), 1);")));
    }

    let v = code.get(..20)?;
    let s = pointer(&v[3..])?;
    let temp = pointer(&v[7..])?;
    let key = local(&v[10].raw, 0x8a, 0)?;
    // Both temporary strings occupy 256 bytes below the source locals.
    if first != temp + 256 || temp < s + 256 || s < 256 || key > temp - 256
        || (s - 255..=s).contains(&key) || pointer(&v[14..])? != s
        || v[11].raw != [0x50] || v[17].raw != [0xb8, 255, 0] || v[18].raw != [0x50]
        || !checked(v, ctx, &[(6, "str_copy"), (12, "str_of_char"),
            (13, "str_append"), (19, "str_insert")])
    {
        return None;
    }
    Some((20, format!("L{s:04X} := L{s:04X} + Char(L{key:04X});")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    #[test]
    fn delete_requires_same_string_and_verified_helper() {
        let bytes = [0x8d, 0x7e, 0xf0, 0x16, 0x57, 0x8a, 0x46, 0xf0, 0x30, 0xe4,
            0x50, 0xb8, 1, 0, 0x50, 0x9a, 2, 0, 1, 0];
        let mut code = disassemble_rs(&bytes, 0, &[18].into());
        let mut ctx = Facts { system: Some(1), ..Facts::default() };
        assert!(statement(&code, &ctx).is_none());
        ctx.helpers.insert(2, "str_delete");
        assert_eq!(statement(&code, &ctx), Some((9, "Delete(L0010, Length(L0010), 1);".into())));
        code[3].raw[2] = 0xff;
        assert!(statement(&code, &ctx).is_none());
    }

    #[test]
    fn append_requires_distinct_temporaries_and_copy_back() {
        let bytes = [
            0x8d, 0xbe, 0, 0xfc, 0x16, 0x57, 0x8d, 0xbe, 0, 0xfe, 0x16, 0x57,
            0x9a, 1, 0, 1, 0, 0x8d, 0xbe, 0, 0xfd, 0x16, 0x57, 0x8a, 0x46, 0xfe, 0x50,
            0x9a, 2, 0, 1, 0, 0x9a, 3, 0, 1, 0, 0x8d, 0xbe, 0, 0xfe, 0x16, 0x57,
            0xb8, 255, 0, 0x50, 0x9a, 4, 0, 1, 0,
        ];
        let mut code = disassemble_rs(&bytes, 0, &[15, 30, 35, 50].into());
        let ctx = Facts { system: Some(1), helpers: [(1, "str_copy"), (2, "str_of_char"),
            (3, "str_append"), (4, "str_insert")].into(), ..Facts::default() };
        assert_eq!(statement(&code, &ctx), Some((20, "L0200 := L0200 + Char(L0002);".into())));
        assert!(statement(&code[..19], &ctx).is_none());
        code[7].raw[3] = 0xfe;
        assert!(statement(&code, &ctx).is_none());
    }
}
