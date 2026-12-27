//! TP 5.5 near functions with direct scalar arguments.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

struct Function {
    count: usize,
    text: String,
    word: bool,
}

fn function(code: &[MInsn], ctx: &Facts) -> Option<Function> {
    // Allow up to 64 setup instructions. Stop at the first transfer,
    // even when it is not the call we were looking for.
    let index = code.iter().take(65).position(|op| {
        op.reloc || op.far_call.is_some() || op.branch_target.is_some()
    })?;
    let call = &code[index];
    let &[0xe8, lo, hi] = call.raw.as_slice() else { return None };
    if call.reloc || call.far_call.is_some() || !(0..=0xfffd).contains(&call.addr)
        || !(0..=call.addr).contains(&code[0].addr)
        || code[..index].last().is_some_and(|op| op.end() != call.addr)
    {
        return None;
    }
    let target = call.branch_target?;
    if target != (call.end() + i64::from(i16::from_le_bytes([lo, hi]))) & 0xffff
        || (code[0].addr..=call.end()).contains(&target)
    {
        return None;
    }
    let word = match *ctx.results.get(&target)? {
        "Integer" => true,
        "Boolean" | "Byte" => false,
        _ => return None,
    };
    let arity = *ctx.near.get(&target)?;
    let args = crate::tp55_arg_math::arguments(&code[..index])?;
    if args.len() != arity {
        return None;
    }
    let text = if args.is_empty() {
        format!("P{target:04X}")
    } else {
        format!("P{target:04X}({})", args.join(", "))
    };
    Some(Function { count: index + 1, text, word })
}

/// Return the prefix through the call. The consumer must check that the
/// next operation uses the correct register width for the known result.
pub fn expression(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let f = function(code, ctx)?;
    Some((f.count, f.text))
}

/// Recover the predicate for entering the then arm of a Boolean call test.
pub fn condition(code: &[MInsn], ctx: &Facts) -> Option<(usize, String, i64)> {
    let f = function(code, ctx)?;
    let call = &code[f.count - 1];
    let callee = call.branch_target?;
    let [test, jump, rest @ ..] = code.get(f.count..)? else { return None };
    if ctx.results.get(&callee) == Some(&"Integer") && test.addr == call.end()
        && jump.addr == test.end() && !test.reloc && !jump.reloc && test.branch_target.is_none()
    {
        let [0x3b, 0x46, disp] = *test.raw.as_slice() else { return None };
        let [op, d @ 1..=127] = *jump.raw.as_slice() else { return None };
        let rhs = match i16::from(disp as i8) {
            off @ ..=-2 => format!("L{:04X}", -off),
            off @ 4.. => format!("A{off:04X}"),
            _ => return None,
        };
        let relation = match op {
            0x7d => "<", 0x7e => ">", 0x75 => "=", 0x74 => "<>", _ => return None,
        };
        let target = jump.end() + i64::from(d);
        return (target <= 0xffff && jump.branch_target == Some(target))
            .then(|| (f.count + 2, format!("{} {relation} {rhs}", f.text), target));
    }
    if ctx.results.get(&callee) != Some(&"Boolean") || test.raw != [0x08, 0xc0]
        || test.addr != call.end() || test.reloc || test.branch_target.is_some()
        || test.far_call.is_some() || jump.addr != test.end()
    {
        return None;
    }
    let &[op @ (0x74 | 0x75), disp] = jump.raw.as_slice() else { return None };
    let forward = |insn: &MInsn, delta: i64| {
        let target = insn.end() + delta;
        (delta > 0 && target <= 0xffff && insn.branch_target == Some(target)
            && !insn.reloc && insn.far_call.is_none()).then_some(target)
    };
    let mut target = forward(jump, i64::from(disp as i8))?;
    let mut count = f.count + 2;
    let mut negate = op == 0x75;
    // In the long form the short branch skips the unconditional jump.
    if let Some(long) = rest.first().filter(|i| disp == 3 && i.raw.first() == Some(&0xe9)) {
        let &[_, lo, hi] = long.raw.as_slice() else { return None };
        if long.addr != jump.end() {
            return None;
        }
        target = forward(long, i64::from(i16::from_le_bytes([lo, hi])))?;
        count += 1;
        negate = !negate;
    }
    if (test.addr..code[count - 1].end()).contains(&callee) {
        return None;
    }
    let predicate = if negate { format!("not {}", f.text) } else { f.text };
    Some((count, predicate, target))
}

/// Accept only an immediate store of the entire result. The enclosing
/// statement matcher checks for branches entering the matched sequence.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let f = sum_argument(code, ctx).or_else(|| function(code, ctx))?;
    let call = &code[f.count - 1];
    let store = code.get(f.count)?;
    if store.reloc || store.far_call.is_some() || store.branch_target.is_some()
        || store.addr != call.end() || store.end() > 0x10000
        || (store.addr..store.end()).contains(&call.branch_target?)
    {
        return None;
    }
    let (global, framed, prefix) = if f.word { (0xa3, 0x89, 'G') } else { (0xa2, 0x88, 'B') };
    let destination = match *store.raw.as_slice() {
        [op, lo, hi] if op == global => {
            let offset = u16::from_le_bytes([lo, hi]);
            if f.word && offset == u16::MAX {
                return None;
            }
            format!("{prefix}{offset:04X}")
        }
        [op, 0x46, disp] if op == framed => slot(i16::from(disp as i8), f.word)?,
        [op, 0x86, lo, hi] if op == framed => {
            let disp = i16::from_le_bytes([lo, hi]);
            if i8::try_from(disp).is_ok() {
                return None;
            }
            slot(disp, f.word)?
        }
        _ => return None,
    };
    Some((f.count + 1, format!("{destination} := {};", f.text)))
}

// TP evaluates the rightmost summand first and saves it on the stack.
// Each POP DX; ADD AX,DX consumes exactly one saved function result.
fn sum_argument(code: &[MInsn], ctx: &Facts) -> Option<Function> {
    let mut pos = 0;
    let mut terms = Vec::new();
    loop {
        let term = function(code.get(pos..)?, ctx)?;
        if !term.word || terms.len() == 8 { return None; }
        terms.push(term.text);
        pos += term.count;
        if code.get(pos)?.raw != [0x50] { break; }
        pos += 1;
    }
    if terms.len() < 2 { return None; }
    for _ in 1..terms.len() {
        if code.get(pos)?.raw != [0x5a] || code.get(pos + 1)?.raw != [0x03, 0xc2] {
            return None;
        }
        pos += 2;
    }
    if code.get(pos)?.raw != [0x50] { return None; }
    pos += 1;
    let call_index = pos + code.get(pos..)?.iter().take(32).position(|i| i.branch_target.is_some())?;
    let call = &code[call_index];
    let &[0xe8, lo, hi] = call.raw.as_slice() else { return None };
    let target = call.branch_target?;
    if (call.end() + i64::from(i16::from_le_bytes([lo, hi]))) & 0xffff != target
        || ctx.results.get(&target) != Some(&"Integer")
        || code[..=call_index].iter().any(|i| i.reloc || i.far_call.is_some()
            || i.branch_target.is_some_and(|t| (code[0].addr..call.end()).contains(&t)))
        || code[..=call_index].windows(2).any(|p| p[0].end() != p[1].addr)
    { return None; }
    let mut args = crate::tp55_arg_math::arguments(&code[pos..call_index])?;
    if args.len() + 1 != *ctx.near.get(&target)? { return None; }
    terms.reverse();
    // Break only between complete expressions, leaving space for the
    // destination, indentation and longer symbols in a linked program.
    args.insert(0, terms.join("\n    + "));
    Some(Function { count: call_index + 1, text: format!("P{target:04X}({})", args.join(", ")), word: true })
}

fn slot(disp: i16, word: bool) -> Option<String> {
    match disp {
        ..=-1 if !word || disp <= -2 => Some(format!("L{:04X}", disp.unsigned_abs())),
        4.. if disp % 2 == 0 => Some(format!("A{disp:04X}")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn facts(words: usize, ty: &'static str) -> Facts {
        let mut ctx = Facts::default();
        ctx.near.insert(0xab, words);
        ctx.results.insert(0xab, ty);
        ctx
    }

    fn decode(args: &[u8], suffix: &[u8]) -> Vec<MInsn> {
        let mut bytes = args.to_vec();
        let displacement = 0xabi16 - 0x103 - args.len() as i16;
        bytes.push(0xe8);
        bytes.extend(displacement.to_le_bytes());
        bytes.extend(suffix);
        disassemble_rs(&bytes, 0x100, &Default::default())
    }

    #[test]
    fn boolean_call_test_uses_fallthrough_polarity() {
        let ctx = facts(1, "Boolean");
        let code = decode(b"\xff\x76\x04", b"\x08\xc0\x74\x32");
        assert_eq!(condition(&code, &ctx), Some((4, "P00AB(A0004)".into(), 0x13c)));
        let code = decode(b"\xff\x76\x04", b"\x08\xc0\x75\x04");
        assert_eq!(condition(&code, &ctx), Some((4, "not P00AB(A0004)".into(), 0x10e)));
        let code = decode(b"\xff\x76\x04", b"\x08\xc0\x75\x03\xe9\x00\x01");
        assert_eq!(condition(&code, &ctx), Some((5, "P00AB(A0004)".into(), 0x20d)));
    }

    #[test]
    fn rejects_non_boolean_and_bad_skips() {
        let mut code = decode(&[], b"\x08\xc0\x74\x04");
        for ty in ["Byte", "Integer"] {
            assert!(condition(&code, &facts(0, ty)).is_none());
        }
        let ctx = facts(0, "Boolean");
        code[2].reloc = true;
        assert!(condition(&code, &ctx).is_none());
        for suffix in [&b"\x09\xc0\x74\x04"[..], b"\x08\xc0\x74\xfa",
                       b"\x08\xc0\x77\x02", b"\x08\xc0\x75\x03\xe9\xfa\xff"] {
            assert!(condition(&decode(&[], suffix), &ctx).is_none());
        }
    }

    #[test]
    fn mixed_arguments_and_direct_store() {
        let code = decode(b"\xff\x76\xfe\xff\x36\x6a\x02\xb8\xff\xff\x50", b"\x89\x46\x04\x40");
        let ctx = facts(3, "Integer");
        assert_eq!(expression(&code, &ctx), Some((5, "P00AB(L0002, G026A, -1)".into())));
        assert_eq!(statement(&code, &ctx), Some((6, "A0004 := P00AB(L0002, G026A, -1);".into())));
        assert!(expression(&code, &facts(2, "Integer")).is_none());
    }

    #[test]
    fn matches_only_the_result_width() {
        for (ty, store, name) in [
            ("Byte", &b"\xa2\x6a\x02"[..], "B026A"),
            ("Boolean", b"\x88\x46\xff", "L0001"),
            ("Integer", b"\x89\x86\x00\xff", "L0100"),
            ("Integer", b"\xa3\x6a\x02", "G026A"),
        ] {
            let code = decode(b"\x31\xc0\x50", store);
            assert_eq!(statement(&code, &facts(1, ty)), Some((4, format!("{name} := P00AB(0);"))));
            let other = if ty == "Integer" { "Byte" } else { "Integer" };
            assert!(statement(&code, &facts(1, other)).is_none());
        }
    }

    #[test]
    fn expressions_stop_at_call() {
        let code = decode(&[], b"\x03\x46\xfe");
        assert_eq!(expression(&code, &facts(0, "Integer")), Some((1, "P00AB".into())));
        assert!(statement(&code, &facts(0, "Integer")).is_none());
        assert!(expression(&code, &facts(0, "Real")).is_none());
        let mut ctx = facts(0, "Integer");
        ctx.results.clear();
        assert!(expression(&code, &ctx).is_none());
        let mut ctx = facts(0, "Integer");
        ctx.near.clear();
        assert!(expression(&code, &ctx).is_none());
    }

    #[test]
    fn rejects_other_transfers_relocations_and_gaps() {
        let ctx = facts(1, "Integer");
        for prefix in [
            &b"\x75\x00\xff\x76\x04"[..], b"\x9a\xab\x00\x02\x00\x50", b"\x50", b"\xff\x37",
        ] {
            assert!(expression(&decode(prefix, &[]), &ctx).is_none());
        }
        for suffix in [&b"\x89\x46\x02"[..], b"\x89\x46\xff", b"\x89\x05", b"\x89\x56\xfe"] {
            assert!(statement(&decode(b"\xff\x76\x04", suffix), &ctx).is_none());
        }
        let code = decode(b"\xff\x76\x04", b"\x89\x46\xfe");
        for i in 0..code.len() {
            let mut bad = code.clone();
            bad[i].reloc = true;
            assert!(statement(&bad, &ctx).is_none());
            bad[i].reloc = false;
            bad[i].addr += 1;
            assert!(statement(&bad, &ctx).is_none());
        }
        let mut bad = code;
        bad[1].raw[1] ^= 1;
        assert!(expression(&bad, &ctx).is_none());
    }
}
