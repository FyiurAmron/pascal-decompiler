//! TP 5.5 unit procedures taking a local short string as the last argument.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

/// Require a confirmed string slot: a far pointer alone does not identify a string.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let last = code.iter().take(64).position(|i| {
        i.reloc || i.branch_target.is_some() || i.far_call.is_some()
    })?;
    let (prefix, tail) = code[..=last].split_at(last.checked_sub(3)?);
    let [lea, ss, di, call] = tail else { return None };
    let &[0x9a, lo, hi, sl, sh] = call.raw.as_slice() else { return None };
    let target = (
        i64::from(u16::from_le_bytes([sl, sh])),
        i64::from(u16::from_le_bytes([lo, hi])),
    );
    if !call.reloc || call.branch_target.is_some() || call.far_call != Some(target)
        || !ctx.strings.contains(&target) || ss.raw != [0x16] || di.raw != [0x57]
        || code[..=last].windows(2).any(|pair| pair[0].end() != pair[1].addr)
    {
        return None;
    }

    // LEA DI,[BP-disp]. A string needs at least a length and one character.
    let disp = match lea.raw.as_slice() {
        [0x8d, 0x7e, d] => i64::from(*d as i8),
        [0x8d, 0xbe, lo, hi] => {
            let d = i16::from_le_bytes([*lo, *hi]);
            if d >= -128 {
                return None;
            }
            i64::from(d)
        }
        _ => return None,
    };
    if disp > -2 {
        return None;
    }
    let mut args = crate::tp55_arg_math::arguments(prefix)?;
    if args.len() + 2 != *ctx.far.get(&target)? {
        return None;
    }
    args.push(format!("L{:04X}", -disp));
    let (seg, off) = target;
    let name = match ctx.names.get(&target) {
        Some(&"OutTextXY") => "Graph.OutTextXY".to_string(),
        _ => format!("U{seg:04X}.P{off:04X}"),
    };
    Some((last + 1, format!("{name}({});", args.join(", "))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn facts(words: usize) -> Facts {
        let mut ctx = Facts::default();
        ctx.strings.insert((0x123, 0x45));
        ctx.far.insert((0x123, 0x45), words);
        ctx
    }

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        disassemble_rs(bytes, 0, &[(bytes.len() - 2) as i64].into())
    }

    #[test]
    fn local_after_scalar_pushes() {
        let mut code = decode(b"\xb8\x03\x00\x50\xff\x76\x04\x8d\xbe\xfe\xfe\x16\x57\x9a\x45\x00\x23\x01");
        code.extend(disassemble_rs(&[0x90], 18, &Default::default()));
        assert_eq!(statement(&code, &facts(4)),
            Some((7, "U0123.P0045(3, A0004, L0102);".into())));
        assert!(statement(&code, &facts(3)).is_none());
        code[2].reloc = true;
        assert!(statement(&code, &facts(4)).is_none());
    }

    #[test]
    fn requires_confirmed_string_and_direct_relocated_call() {
        let code = decode(b"\x8d\x7e\xf0\x16\x57\x9a\x45\x00\x23\x01");
        let mut ctx = facts(2);
        assert_eq!(statement(&code, &ctx), Some((4, "U0123.P0045(L0010);".into())));
        for mutate in [
            |c: &mut [MInsn]| c[0].addr += 1,
            |c: &mut [MInsn]| c[1].branch_target = Some(0),
            |c: &mut [MInsn]| c[2].reloc = true,
            |c: &mut [MInsn]| c[3].reloc = false,
            |c: &mut [MInsn]| c[3].raw[0] = 0xea,
            |c: &mut [MInsn]| c[3].far_call = Some((0x123, 1)),
        ] {
            let mut bad = code.clone();
            mutate(&mut bad);
            assert!(statement(&bad, &ctx).is_none());
        }
        ctx.strings.clear();
        assert!(statement(&code, &ctx).is_none());
    }

    #[test]
    fn rejects_other_addresses_and_pushes() {
        for prefix in [
            &b"\x8d\x7e\x06\x16\x57"[..], b"\x8d\x7e\xff\x16\x57",
            b"\x8d\xbe\xf0\xff\x16\x57", b"\x8d\x7f\xf0\x16\x57",
            b"\x8d\x7e\xf0\x1e\x57", b"\x8d\x7e\xf0\x16\x56",
            b"\xbf\x10\x00\x0e\x57", b"\x50\x8d\x7e\xf0\x16\x57",
        ] {
            let code = decode(&[prefix, b"\x9a\x45\x00\x23\x01"].concat());
            assert!(statement(&code, &facts(2)).is_none());
        }
    }
}
