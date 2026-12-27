//! TP 5.5 System random-number helpers and direct result stores.

use crate::s6::MInsn;
use crate::tp55_context::Facts;
use std::collections::BTreeMap;

fn seed_pair(lo: u8, hi: u8, next_lo: u8, next_hi: u8) -> bool {
    let first = u16::from_le_bytes([lo, hi]);
    first <= 0xfffc && u16::from_le_bytes([next_lo, next_hi]) == first + 2
}

fn helper(system: &[u8], at: usize) -> Option<&'static str> {
    match system[at..] {
        // DOS time, then store CX:DX in adjacent RandSeed words.
        [0xb4, 0x2c, 0xcd, 0x21, 0x89, 0x0e, a, b, 0x89, 0x16, c, d, 0xcb, ..]
            if seed_pair(a, b, c, d) => Some("randomize"),
        // Unlike the multiply-high variant, this wrapper divides by
        // SS:[SP+4] unless zero, returns the remainder and pops one word.
        [0xe8, lo, hi, 0x33, 0xc0, 0x8b, 0xdc, 0x36, 0x8b, 0x5f, 4,
            0x0b, 0xdb, 0x74, 4, 0x92, 0xf7, 0xf3, 0x92, 0xca, 2, 0, ..] => {
            let core = (at + 3).checked_add_signed(i16::from_le_bytes([lo, hi]) as isize)?;
            let &[0xa1, a, b, 0x8b, 0x1e, c, d, 0x8b, 0xc8, 0x2e, 0xf7, 0x26, ..] =
                system.get(core..)? else { return None };
            seed_pair(a, b, c, d).then_some("random_limit")
        }
        _ => None,
    }
}

/// Keep only unambiguous entry points within a known System segment.
pub fn random_names(system: &[u8]) -> BTreeMap<i64, &'static str> {
    let mut found = BTreeMap::new();
    for at in 0..system.len().min(0x10000) {
        if let Some(name) = helper(system, at) {
            found.entry(name).and_modify(|slot| *slot = None).or_insert(Some(at as i64));
        }
    }
    found.into_iter().filter_map(|(name, at)| Some((at?, name))).collect()
}

fn destination(store: &MInsn) -> Option<String> {
    if store.reloc || store.branch_target.is_some() || store.far_call.is_some() {
        return None;
    }
    let (op, disp) = match *store.raw.as_slice() {
        [op @ (0xa2 | 0xa3), lo, hi] => {
            let offset = u16::from_le_bytes([lo, hi]);
            if op == 0xa3 && offset == u16::MAX {
                return None;
            }
            let prefix = if op == 0xa3 { 'G' } else { 'B' };
            return Some(format!("{prefix}{offset:04X}"));
        }
        [op @ (0x88 | 0x89), 0x46, d] => (op, i16::from(d as i8)),
        [op @ (0x88 | 0x89), 0x86, lo, hi] => (op, i16::from_le_bytes([lo, hi])),
        _ => return None,
    };
    match disp {
        ..=-1 if op == 0x88 || disp < -1 => Some(format!("L{:04X}", disp.unsigned_abs())),
        4.. => Some(format!("A{disp:04X}")),
        _ => None,
    }
}

/// A bounded Random call with its word result still in AX.
pub fn expression(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let (n, value) = random_call(code, ctx.system?, &ctx.helpers)?;
    Some((n, value?))
}

pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    match_statement(code, ctx.system?, &ctx.helpers)
}

fn match_statement(
    code: &[MInsn], system: i64, helpers: &BTreeMap<i64, &'static str>,
) -> Option<(usize, String)> {
    let (mut n, value) = random_call(code, system, helpers)?;
    let Some(mut value) = value else { return Some((n, "Randomize;".into())) };
    // INC AX; MOV DI,AX; SHL DI,1; MOV AX,[BP+DI+disp].
    // Model a one-based local word array: index 1 starts at disp+2.
    if let [inc, mov, shift, load, ..] = &code[n..] {
        if inc.raw == [0x40] && mov.raw == [0x8b, 0xf8] && shift.raw == [0xd1, 0xe7] {
            let disp = match *load.raw.as_slice() {
                [0x8b, 0x43, d] => i16::from(d as i8),
                [0x8b, 0x83, lo, hi] => i16::from_le_bytes([lo, hi]),
                _ => return None,
            };
            if disp > -4 || disp % 2 != 0 || code[n..n + 4].iter().any(|i| {
                i.reloc || i.branch_target.is_some() || i.far_call.is_some()
            }) {
                return None;
            }
            value = format!("L{:04X}[{value} + 1]", (disp + 2).unsigned_abs());
            n += 4;
        }
    }
    let store = code.get(n)?;
    if code[..=n].windows(2).any(|w| w[0].end() != w[1].addr) {
        return None;
    }
    Some((n + 1, format!("{} := {value};", destination(store)?)))
}

fn random_call(
    code: &[MInsn], system: i64, helpers: &BTreeMap<i64, &'static str>,
) -> Option<(usize, Option<String>)> {
    let n = code.iter().take(3).position(|i| i.far_call.is_some())?;
    let call = &code[n];
    let &[0x9a, lo, hi, sl, sh] = call.raw.as_slice() else { return None };
    let off = i64::from(u16::from_le_bytes([lo, hi]));
    let seg = i64::from(u16::from_le_bytes([sl, sh]));
    if !call.reloc || call.branch_target.is_some() || call.far_call != Some((seg, off))
        || seg != system || code[..n].iter().any(|i| i.branch_target.is_some())
        || code[..=n].windows(2).any(|w| w[0].end() != w[1].addr)
    {
        return None;
    }
    match *helpers.get(&off)? {
        "randomize" if n == 0 => Some((1, None)),
        "random_limit" => {
            let args = crate::tp55_calls::arguments(&code[..n])?;
            let [limit] = args.as_slice() else { return None };
            Some((n + 1, Some(format!("Random({limit})"))))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_expression_and_one_based_selection() {
        let mut ctx = Facts::default();
        ctx.system = Some(3);
        ctx.helpers.insert(8, "random_limit");
        let mut code = crate::s6::disassemble_rs(&[
            0xff, 0x76, 0xfe, 0x9a, 8, 0, 3, 0, 0x40, 0x8b, 0xf8, 0xd1, 0xe7,
            0x8b, 0x43, 0xee, 0x89, 0x46, 0xfc,
        ], 0, &[6].into());
        assert_eq!(expression(&code, &ctx), Some((2, "Random(L0002)".into())));
        assert_eq!(statement(&code, &ctx), Some((7, "L0004 := L0010[Random(L0002) + 1];".into())));
        assert_eq!(statement(&code[..6], &ctx), None);
        code[5].reloc = true;
        assert_eq!(statement(&code, &ctx), None);
        code[5].reloc = false;
        code[5].raw[1] = 0x45;
        assert_eq!(statement(&code, &ctx), None);
    }

    #[test]
    fn clock_seed_requires_adjacent_words_and_unique_entry() {
        let mut clock = [0xb4, 0x2c, 0xcd, 0x21, 0x89, 0x0e, 0xfe, 1, 0x89, 0x16, 0, 2, 0xcb];
        assert_eq!(random_names(&clock), BTreeMap::from([(0, "randomize")]));
        assert!(random_names(&clock.repeat(2)).is_empty());
        clock[10] = 2;
        assert!(random_names(&clock).is_empty());
    }

    #[test]
    fn limit_requires_seed_generator() {
        let mut data = [
            0xe8, 19, 0, 0x33, 0xc0, 0x8b, 0xdc, 0x36, 0x8b, 0x5f, 4, 0x0b, 0xdb,
            0x74, 4, 0x92, 0xf7, 0xf3, 0x92, 0xca, 2, 0,
            0xa1, 8, 0, 0x8b, 0x1e, 10, 0, 0x8b, 0xc8, 0x2e, 0xf7, 0x26,
        ];
        assert_eq!(random_names(&data), BTreeMap::from([(0, "random_limit")]));
        data[1] += 1;
        assert!(random_names(&data).is_empty());
    }

    #[test]
    fn requires_system_call_and_direct_result_use() {
        let helpers = BTreeMap::from([(8, "random_limit"), (16, "randomize")]);
        let parse = |code: &[MInsn]| match_statement(code, 3, &helpers);
        let decode = |bytes: &[u8], at| crate::s6::disassemble_rs(bytes, 0, &[at].into());
        let seed = decode(&[0x9a, 16, 0, 3, 0], 3);
        assert_eq!(parse(&seed), Some((1, "Randomize;".into())));
        let mut code = decode(&[0xb8, 7, 0, 0x50, 0x9a, 8, 0, 3, 0, 0xa3, 0x34, 2], 7);
        assert_eq!(parse(&code), Some((4, "G0234 := Random(7);".into())));
        assert_eq!(parse(&code[..3]), None);
        code[2].reloc = false;
        assert_eq!(parse(&code), None);
        let local = decode(&[0xff, 0x76, 4, 0x9a, 8, 0, 3, 0, 0x89, 0x46, 0xfe], 6);
        assert_eq!(parse(&local), Some((3, "L0002 := Random(A0004);".into())));
        let test = decode(&[0xff, 0x76, 4, 0x9a, 8, 0, 3, 0, 0x3d, 0, 0], 6);
        assert_eq!(parse(&test), None);
        assert_eq!(match_statement(&local, 4, &helpers), None);
    }
}
