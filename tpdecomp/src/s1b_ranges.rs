//! Recover `B := X in [Lo..Hi]` for a Byte or Char X.
//!
//! TPC tests a set constant of one byte range with two compares, then
//! loads 0 or 1 and stores it (`BSET` and `CSET` in
//! probes/py/params_probe.py, `corpus/synthetic/small/M15.EXE`).

use crate::s1a;
use crate::s1b::{Engine, RowVerdict, STATEMENT_CAP};
use crate::s1b_help;
use crate::span::MInsn;

fn displacement(raw: &[u8]) -> Option<i64> {
    match raw {
        [0x46, low] => Some(i64::from(*low as i8)),
        [0x86, low, high] => Some(i64::from(i16::from_le_bytes([*low, *high]))),
        _ => None,
    }
}

impl Engine {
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
