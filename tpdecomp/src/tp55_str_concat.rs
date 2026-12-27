//! TP 5.5 local short-string concatenation through a stack temporary.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

fn local(code: &[MInsn]) -> Option<u16> {
    let [lea, ss, di] = code else { return None };
    if ss.raw != [0x16] || di.raw != [0x57] {
        return None;
    }
    let depth = match *lea.raw.as_slice() {
        [0x8d, 0x7e, d] => i16::from(d as i8),
        [0x8d, 0xbe, lo, hi] => i16::from_le_bytes([lo, hi]),
        _ => return None,
    };
    (depth < 0).then(|| depth.unsigned_abs())
}

/// Copy and append each leave the temporary's far address on the stack.
/// Only claim the chain when the bounded store writes the original string.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let body = code.get(..17)?;
    if body.windows(2).any(|p| p[0].end() != p[1].addr) {
        return None;
    }
    let system = ctx.system?;
    for (i, ins) in body.iter().enumerate() {
        if ins.branch_target.is_some() {
            return None;
        }
        let expected = match i {
            6 => "str_copy",
            10 => "str_append",
            16 => "str_insert",
            _ if ins.reloc || ins.far_call.is_some() => return None,
            _ => continue,
        };
        let &[0x9a, lo, hi, sl, sh] = ins.raw.as_slice() else { return None };
        let entry = i64::from(u16::from_le_bytes([lo, hi]));
        if !ins.reloc || system != i64::from(u16::from_le_bytes([sl, sh]))
            || ins.far_call != Some((system, entry)) || ctx.helpers.get(&entry) != Some(&expected)
        {
            return None;
        }
    }
    let temp = local(&body[..3])?;
    let src = local(&body[3..6])?;
    let &[0xbf, lo, hi] = body[7].raw.as_slice() else { return None };
    let &[0xb8, capacity @ 1..=255, 0] = body[14].raw.as_slice() else { return None };
    if body[8].raw != [0x0e] || body[9].raw != [0x57] || body[15].raw != [0x50]
        || local(&body[11..14])? != src || src <= u16::from(capacity)
        || temp < src + 256
    {
        return None;
    }
    let literal = ctx.pool.get(&i64::from(u16::from_le_bytes([lo, hi])))?;
    Some((17, format!("L{src:04X} := L{src:04X} + {literal};")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> (Vec<MInsn>, Facts) {
        let bytes = b"\x8d\xbe\xf0\xfe\x16\x57\x8d\x7e\xf0\x16\x57\x9a\x01\x00\x02\x00\
                      \xbf\x24\x00\x0e\x57\x9a\x03\x00\x02\x00\x8d\x7e\xf0\x16\x57\
                      \xb8\x0f\x00\x50\x9a\x05\x00\x02\x00\x90";
        let ctx = Facts {
            system: Some(2),
            helpers: [(1, "str_copy"), (3, "str_append"), (5, "str_insert")].into(),
            pool: [(0x24, "'xyz'".into())].into(),
            ..Default::default()
        };
        (crate::s6::disassemble_rs(bytes, 0, &[14, 24, 38].into()), ctx)
    }

    #[test]
    fn consumes_only_the_complete_chain() {
        let (code, mut ctx) = example();
        assert_eq!(statement(&code, &ctx), Some((17, "L0010 := L0010 + 'xyz';".into())));
        assert!(statement(&code[..16], &ctx).is_none());
        ctx.helpers.insert(3, "str_copy");
        assert!(statement(&code, &ctx).is_none());
        ctx.helpers.insert(3, "str_append");
        ctx.pool.clear();
        assert!(statement(&code, &ctx).is_none());
    }

    #[test]
    fn rejects_aliases_mismatched_store_and_invalid_transfers() {
        let (code, ctx) = example();
        for mutate in [
            |c: &mut [MInsn]| c[0].raw[2] += 1,
            |c: &mut [MInsn]| c[11].raw[2] -= 1,
            |c: &mut [MInsn]| c[14].raw[1] += 1,
            |c: &mut [MInsn]| c[8].raw[0] = 0x1e,
            |c: &mut [MInsn]| c[7].reloc = true,
            |c: &mut [MInsn]| c[6].reloc = false,
            |c: &mut [MInsn]| c[10].raw[0] = 0xea,
            |c: &mut [MInsn]| c[16].far_call = Some((4, 5)),
            |c: &mut [MInsn]| c[2].branch_target = Some(0),
            |c: &mut [MInsn]| c[5].addr += 1,
        ] {
            let mut bad = code.clone();
            mutate(&mut bad);
            assert!(statement(&bad, &ctx).is_none());
        }
    }
}
