//! Recover `B := X in [Lo..Hi]` for a Byte or Char X.
//!
//! TPC tests a set constant of one byte range with two compares, then
//! loads 0 or 1 and stores it (`BSET` and `CSET` in
//! probes/py/params_probe.py, `corpus/synthetic/small/M15.EXE`).

use crate::s1a;
use crate::s1b::{Engine, RowVerdict, STATEMENT_CAP};
use crate::s1b_help;
use crate::s1b_heap::{address, push_size};
use crate::span::MInsn;
use crate::value_records::alias_name;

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
        self.commit_range_test(pos).map_or(RowVerdict::Next, RowVerdict::Commit)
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
