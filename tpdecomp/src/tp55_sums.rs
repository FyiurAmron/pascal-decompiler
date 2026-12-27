//! Integer arithmetic on near function results in TP 5.5.

use crate::s6::MInsn;
use crate::tp55_context::{Facts, word};
use crate::tp55_functions::expression;

fn call(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let (n, text) = expression(code, ctx)?;
    let last = code.get(n.checked_sub(1)?)?;
    (ctx.results.get(&last.branch_target?) == Some(&"Integer")).then_some((n, text))
}

fn destination(raw: &[u8]) -> Option<String> {
    let offset = match raw {
        [0xa3, lo, hi] => {
            let addr = u16::from_le_bytes([*lo, *hi]);
            return (addr != u16::MAX).then(|| format!("G{addr:04X}"));
        }
        [0x89, 0x46, d] => i16::from(*d as i8),
        [0x89, 0x86, lo, hi] => i16::from_le_bytes([*lo, *hi]),
        _ => return None,
    };
    match offset {
        ..=-2 => Some(format!("L{:04X}", offset.unsigned_abs())),
        4.. => Some(format!("A{offset:04X}")),
        _ => None,
    }
}

/// Recover a direct accumulator update or a pair of calls combined in AX.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    // At most two calls with scalar pushes. Bound the argument scans too.
    let code = &code[..code.len().min(128)];
    let (n, first) = call(code, ctx)?;
    let tail = code.get(n..)?;
    let (store, rhs) = match tail.first()?.raw.as_slice() {
        [op @ (0x03 | 0x2b), operand @ ..] => {
            let raw = tail.get(1)?.raw.as_slice();
            let dst = destination(raw)?;
            // The memory operand must be the same word that receives AX.
            match raw {
                [0xa3, lo, hi] if operand == [6, *lo, *hi] => {}
                [0x89, mem @ ..] if operand == mem => {}
                _ => return None,
            }
            let rhs = if *op == 3 { format!("{dst} + {first}") } else { format!("{first} - {dst}") };
            (n + 1, rhs)
        }
        [0x8b, 0xd0] | [0x50] => {
            // TP evaluates the right call first. DX survives a plain load,
            // but another call requires saving the result on the stack.
            let saved = tail[0].raw == [0x50];
            let rest = &tail[1..];
            let (at, left) = if saved {
                let (m, left) = call(rest, ctx)?;
                if rest.get(m)?.raw != [0x5a] {
                    return None;
                }
                (m + 1, left)
            } else {
                word(rest)?
            };
            let op = match rest.get(at)?.raw.as_slice() {
                [0x03, 0xc2] => "+",
                [0x2b, 0xc2] => "-",
                _ => return None,
            };
            (n + 2 + at, format!("{left} {op} {first}"))
        }
        _ => return None,
    };
    let dst = destination(&code.get(store)?.raw)?;
    let span = &code[..=store];
    if span.iter().any(|i| i.reloc || i.far_call.is_some()
        || (i.branch_target.is_some() && !matches!(i.raw.as_slice(), [0xe8, _, _])))
        || span.windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    Some((span.len(), format!("{dst} := {rhs};")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        disassemble_rs(bytes, 0x100, &Default::default())
    }

    fn facts() -> Facts {
        let mut ctx = Facts::default();
        ctx.near.insert(0x200, 1);
        ctx.results.insert(0x200, "Integer");
        ctx
    }

    #[test]
    fn direct_accumulation_requires_the_same_word() {
        let mut code = decode(b"\xb8\x17\0\x50\xe8\xf9\0\x03\x46\xfa\x89\x46\xfa\x90");
        let mut ctx = facts();
        assert_eq!(statement(&code, &ctx), Some((5, "L0006 := L0006 + P0200(23);".into())));
        assert!(statement(&code[..4], &ctx).is_none());
        code[4].raw[2] = 0xfc;
        assert!(statement(&code, &ctx).is_none());
        code[4].raw[2] = 0xfa;
        ctx.results.insert(0x200, "Boolean");
        assert!(statement(&code, &ctx).is_none());
    }

    #[test]
    fn subtraction_preserves_operand_order() {
        let ctx = facts();
        let direct = decode(b"\xb8\x03\0\x50\xe8\xf9\0\x2b\x06\x3e\0\xa3\x3e\0");
        assert_eq!(statement(&direct, &ctx), Some((5, "G003E := P0200(3) - G003E;".into())));
        let dx = decode(b"\xb8\x02\0\x50\xe8\xf9\0\x8b\xd0\xa1\x3e\0\x2b\xc2\xa3\x3e\0");
        assert_eq!(statement(&dx, &ctx), Some((7, "G003E := G003E - P0200(2);".into())));
    }

    #[test]
    fn saved_result_requires_an_intact_pair() {
        let ctx = facts();
        let mut code = decode(b"\xb8\x07\0\x50\xe8\xf9\0\x50\xb8\x06\0\x50\xe8\xf1\0\x5a\x2b\xc2\xa3\x3e\0");
        assert_eq!(statement(&code, &ctx), Some((10, "G003E := P0200(6) - P0200(7);".into())));
        code[7].reloc = true;
        assert!(statement(&code, &ctx).is_none());
        code[7].reloc = false;
        code[7].addr += 1;
        assert!(statement(&code, &ctx).is_none());
        code[7].addr -= 1;
        code[7].raw[0] = 0x59;
        assert!(statement(&code, &ctx).is_none());
    }
}
