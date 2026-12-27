//! Recover `B := X in [Lo..Hi]` for a Byte or Char X.
//!
//! TPC tests a set constant of one byte range with two compares, then
//! loads 0 or 1 and stores it (`BSET` and `CSET`,
//! `corpus/synthetic/small/M15.EXE`).

use crate::s1a;
use crate::s1b::{Engine, RowVerdict, STATEMENT_CAP};
use crate::s1b_help;
use crate::s1b_heap::{address, push_size};
use crate::span::MInsn;
use crate::value_records::alias_name;

#[path = "word_mask.rs"]
mod word_mask;

#[path = "remainder_poll.rs"]
mod remainder_poll;

#[path = "range_alternatives.rs"]
mod range_alternatives;

#[cfg(test)]
mod retry_byte_set {
    use super::*;
    use crate::s1b::SpanCtx;

    fn scan(below: u8, within: u8) -> Engine {
        // Static TPC 7.0 {$G+,S-}: repeat K := F until K in [2..4,7]
        // where F is a nested Byte function and K is a local Byte.
        let code = [
            0x55, 0xe8, 0xe9, 0xff, 0x88, 0x46, 0xff,
            0x8a, 0x46, 0xff, 0x3c, 2, 0x72, below, 0x3c, 4,
            0x76, within, 0x3c, 7, 0x75, 0xea,
        ];
        let mut ctx = SpanCtx::default();
        ctx.g_plus = true;
        ctx.body_end = code.len() as i64;
        ctx.frame_locals.insert(1, ("K".into(), "byte".into()));
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn retry_edges_share_the_body_and_only_the_test_is_consumed() {
        let mut e = scan(0xf2, 4);
        assert_eq!(e.attempt_range_test(3), RowVerdict::Commit(10));
        assert_eq!(e.found.repeats[&7], (0, 22, "  until K in [2..4,7];".into()));
        assert_eq!(e.consumed, (3..10).collect());
        assert_eq!(scan(0xf3, 4).attempt_range_test(3), RowVerdict::Next);
        assert_eq!(scan(0xf2, 2).attempt_range_test(3), RowVerdict::Next);
        let mut external = scan(0xf2, 4);
        external.label_addrs.insert(18);
        assert_eq!(external.attempt_range_test(3), RowVerdict::Next);
    }
}
#[path = "s1b_membership.rs"]
mod membership;

fn displacement(raw: &[u8]) -> Option<i64> {
    match raw {
        [0x46, low] => Some(i64::from(*low as i8)),
        [0x86, low, high] => Some(i64::from(i16::from_le_bytes([*low, *high]))),
        _ => None,
    }
}

impl Engine {
    pub(crate) fn set_statements(&mut self, pos: i64) -> Option<i64> {
        match self.insns[pos as usize].raw.first()? {
            0xc6 | 0x8a => self.small_set(pos),
            0xbf => self.pooled_set(pos),
            _ => None,
        }
    }

    /// One-byte sets (caseset_probe.py SS). Both an out-of-range index
    /// and a missing bit skip the same then-block.
    fn small_set(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let assignment = code.first()?.raw[0] == 0xc6;
        let skip = usize::from(assignment);
        let [load, bound, outside, one, rotate, test, absent] = code.get(skip..skip + 7)? else { return None };
        let &[0x8a, 0x0e, lo, hi] = load.raw.as_slice() else { return None };
        let &[0x84, 6, l, h] = test.raw.as_slice() else { return None };
        let target = absent.branch_target?;
        if bound.raw != [0x80, 0xf9, 8] || outside.raw.first() != Some(&0x73)
            || outside.branch_target != Some(target) || one.raw != [0xb0, 1]
            || rotate.raw != [0xd2, 0xc0] || absent.raw.first() != Some(&0x74)
            || self.ctx.data_bases.get(&address(l, h))?.1 != Some(1)
        {
            return None;
        }
        let offset = address(lo, hi);
        let entry = self.ctx.variables.get(&offset)?;
        if !matches!(entry.1.as_str(), "byte" | "shortint") {
            return None;
        }
        let index = s1b_help::var_text(&self.ctx, offset, entry);
        let set = alias_name(address(l, h), "TBits8");
        self.straight_group(pos, skip + 7)?;
        if assignment {
            let &[0xc6, 6, a, b, mask] = code[0].raw.as_slice() else { return None };
            if (a, b) != (l, h) {
                return None;
            }
            let bits = (0..8).filter(|i| mask & (1 << i) != 0).map(|i| i.to_string()).collect::<Vec<_>>();
            let line = format!("  {set} := [{}];", bits.join(", "));
            self.consumed.insert(pos);
            self.found.flats.insert(code[0].addr, (load.addr, vec![line]));
            return Some(pos + 1);
        }
        let header = ("set".into(), offset, address(l, h), false, 1, "je".into(), target, absent.end() - load.addr);
        self.commit_cond(Some(header), pos, Some(&format!("{index} in {set}")))
    }

    /// A 32-byte pool copy followed by a constant member test. Recover
    /// the element from the byte displacement and its single-bit mask.
    fn pooled_set(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let [src, cs, di, dst, ds, di2, rest @ ..] = code else { return None };
        let &[0xbf, a, b] = src.raw.as_slice() else { return None };
        let &[0xbf, l, h] = dst.raw.as_slice() else { return None };
        if cs.raw != [0x0e] || ds.raw != [0x1e] || di.raw != [0x57] || di2.raw != di.raw {
            return None;
        }
        let call = 6 + push_size(rest, 32, self.ctx.g_plus)?;
        let [test, zero, skip, inc, store] = code.get(call + 1..call + 6)? else { return None };
        let &[0xf6, 6, x, y, mask] = test.raw.as_slice() else { return None };
        let &[0xa2, u, v] = store.raw.as_slice() else { return None };
        let base = address(l, h);
        let byte = address(x, y) - base;
        if !self.helper_named(pos + call as i64, "set_copy") || !mask.is_power_of_two()
            || !(0..32).contains(&byte) || !self.ctx.data_bases.contains_key(&base)
            || zero.raw != [0xb0, 0] || skip.raw != [0x74, 1] || inc.raw != [0x40]
            || skip.branch_target != Some(store.addr)
            || self.jumpers.get(&store.addr)?.iter().any(|&origin| origin != skip.addr)
            || store.reloc || self.ctx.unlifted_sites.contains(&store.addr)
        {
            return None;
        }
        self.straight_group(pos, call + 5)?;
        let stop = self.take(pos, store.end() - src.addr)?;
        let pool = address(a, b);
        let constant = self.ctx.constants.get(&pool)?;
        let set = alias_name(base, "TSET");
        let mut lines = constant.set_lines(&format!("  {set} := "), ";");
        if lines.is_empty() {
            return None;
        }
        let dest = address(u, v);
        let entry = self.ctx.variables.get(&dest)?;
        let name = s1b_help::var_text(&self.ctx, dest, entry);
        let result = match entry.1.as_str() {
            "boolean" => name,
            "shortint" | "byte" => format!("Boolean({name})"),
            _ => return None,
        };
        let member = byte * 8 + i64::from(mask.trailing_zeros());
        lines.push(format!("  {result} := {member} in {set};"));
        if !self.found.order.contains(&pool) {
            self.found.order.push(pool);
        }
        self.consumed.extend(pos..stop);
        self.found.flats.insert(src.addr, (store.end(), lines));
        Some(stop)
    }

    pub fn attempt_range_test(&mut self, pos: i64) -> RowVerdict {
        self.mask_test(pos).or_else(|| self.repeat_byte_set(pos))
            .or_else(|| self.remainder_poll(pos))
            .or_else(|| self.range_alternatives(pos))
            .or_else(|| self.commit_range_test(pos))
            .or_else(|| self.signed_pair_store(pos))
            .or_else(|| self.commit_membership(pos))
            .map_or(RowVerdict::Next, RowVerdict::Commit)
    }

    /// `until K in [Lo..Hi,Extra]`: a value below Lo retries immediately;
    /// only values above Hi reach the singleton comparison.
    fn repeat_byte_set(&mut self, pos: i64) -> Option<i64> {
        let test = self.insns.get(pos as usize..pos as usize + 7)?;
        let [load, low, below, high, within, extra, retry] = test else { return None };
        let (&[0x3c, lo], &[0x3c, hi], &[0x3c, value]) =
            (low.raw.as_slice(), high.raw.as_slice(), extra.raw.as_slice()) else { return None };
        let top = retry.branch_target?;
        if !self.ctx.g_plus || lo == 0 || hi.saturating_sub(lo) < 2 || value.saturating_sub(hi) < 2
            || !matches!(below.raw.as_slice(), [0x72, _]) || below.branch_target != Some(top)
            || within.raw != [0x76, 4] || within.branch_target != Some(retry.end())
            || !matches!(retry.raw.as_slice(), [0x75, _])
            || test.iter().any(|i| i.reloc || self.label_addrs.contains(&i.addr)
                || self.ctx.unlifted_sites.contains(&i.addr))
        {
            return None;
        }
        let (source, kind) = self.range_source(load)?;
        let line = format!("  until {source} in [{lo}..{hi},{value}];");
        let stop = self.take(pos, retry.end() - load.addr)?;
        if kind != "byte" || line.len() > STATEMENT_CAP || stop != pos + 7
            || !self.loop_ok(top, pos, retry.end())
            || self.jumpers.iter().any(|(&target, sources)| {
                (top..load.addr).contains(&target) && sources.iter().any(|&origin| {
                    if target == top {
                        origin != below.addr && origin != retry.addr
                    } else {
                        !(top..load.addr).contains(&origin)
                    }
                })
            })
        {
            return None;
        }
        self.consumed.extend(pos..stop);
        self.found.repeats.insert(load.addr, (top, retry.end(), line));
        Some(stop)
    }

    fn commit_range_test(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.compose {
            return None;
        }
        let window = self.insns.get(pos as usize..pos as usize + 9)?;
        let [load, low, below, high, within, no, skip, yes, store] = window else { return None };
        if window.iter().any(|insn| insn.reloc) {
            return None;
        }
        let (&[0x3c, lo], &[0x3c, hi]) = (low.raw.as_slice(), high.raw.as_slice()) else { return None };
        let shape = matches!(below.raw.as_slice(), [0x72, _]) && below.branch_target == Some(no.addr)
            && matches!(within.raw.as_slice(), [0x76, _]) && within.branch_target == Some(yes.addr)
            && no.raw == [0xb0, 0] && yes.raw == [0xb0, 1]
            && matches!(skip.raw.as_slice(), [0xeb, _]) && skip.branch_target == Some(store.addr);
        if !shape || lo > hi {
            return None;
        }
        let own: Vec<_> = window.iter().map(|insn| insn.addr).collect();
        if window[1..].iter().any(|insn| {
            self.jumpers.get(&insn.addr).is_some_and(|origins| origins.iter().any(|origin| !own.contains(origin)))
        }) {
            return None;
        }
        let (source, kind) = self.range_source(load)?;
        let target = self.range_target(store)?;
        let literal = |value: u8| {
            if kind == "char" { s1a::char_literal(i64::from(value)) } else { value.to_string() }
        };
        let line = format!("  {target} := {source} in [{}..{}];", literal(lo), literal(hi));
        if line.len() > STATEMENT_CAP {
            return None;
        }
        let length = window.iter().map(|insn| insn.raw.len() as i64).sum();
        let stop = self.take(pos, length)?;
        self.consumed.extend(pos..stop);
        self.found.flats.insert(load.addr, (store.end(), vec![line]));
        Some(stop)
    }

    /// A Byte or Char in `al`: a value parameter, a local or a global.
    fn range_source(&self, load: &MInsn) -> Option<(String, String)> {
        let (text, kind) = match load.raw.as_slice() {
            [0x8a, rest @ ..] => {
                let disp = displacement(rest)?;
                if disp > 0 {
                    let (name, slot) = s1b_help::value_param(&self.ctx, disp)?;
                    (name, slot.typename.to_lowercase())
                } else {
                    self.ctx.frame_locals.get(&-disp)?.clone()
                }
            }
            [0xa0, low, high] => {
                let offset = i64::from(u16::from_le_bytes([*low, *high]));
                let entry = self.ctx.variables.get(&offset)?;
                (s1b_help::var_text(&self.ctx, offset, entry), entry.1.clone())
            }
            _ => return None,
        };
        matches!(kind.as_str(), "byte" | "char").then_some((text, kind))
    }

    /// A Boolean that receives `al`: the function result, a local or a global.
    fn range_target(&self, store: &MInsn) -> Option<String> {
        match store.raw.as_slice() {
            [0x88, rest @ ..] => {
                let depth = -displacement(rest)?;
                if let Some((name, kind)) = self.ctx.frame_locals.get(&depth) {
                    return (kind == "boolean").then(|| name.clone());
                }
                let result = s1a::frame_temp_bytes(&self.ctx.slots)
                    + s1a::result_temp_bytes(self.ctx.funct.clone(), &self.ctx.slots)?;
                if self.ctx.funct.as_deref() != Some("Boolean") || depth != result {
                    return None;
                }
                let own = self.ctx.spans.iter().copied().filter(|&start| start <= store.addr).max()?;
                Some(s1b_help::own_name(&self.ctx, own))
            }
            [0xa2, low, high] => {
                let offset = i64::from(u16::from_le_bytes([*low, *high]));
                let entry = self.ctx.variables.get(&offset)?;
                (entry.1 == "boolean").then(|| s1b_help::var_text(&self.ctx, offset, entry))
            }
            _ => None,
        }
    }
}
