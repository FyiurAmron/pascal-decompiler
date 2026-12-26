//! Local and packed row byte results of signed division through a captured var Byte.
//! TPC evaluates a runtime divisor first and keeps it in CX.

use super::{update, Engine, STATEMENT_CAP};
use crate::far_record::{disp, Base};

pub(super) fn anchor(base: &Base) -> Option<String> {
    (base.hops > 0 && base.is_var && base.typename == "Byte")
        .then(|| format!("PChar(@{})", base.name))
}

fn word(base: &Base, offset: i64) -> Option<String> {
    if !(0..32767).contains(&offset) {
        return None;
    }
    Some(format!("Integer((@{}[{offset}])^)", anchor(base)?))
}

impl Engine {
    /// Only the first fall-through arm can inherit the selector's ES:DI.
    /// Require the case row to have already claimed the selector and test.
    fn case_field_base(&self, pos: i64) -> Option<Base> {
        let body = self.insns.get(pos as usize)?.addr;
        if self.jumpers.contains_key(&body) || self.label_addrs.contains(&body) {
            return None;
        }
        let (&start, (test, _, _, _, _)) = self.found.cases.iter()
            .find(|(_, case)| case.3.first().is_some_and(|arm| arm.1 == body))?;
        let from = *self.by_addr.get(&start)?;
        let leaf = self.far_leaf(from)?;
        if leaf.base.start != from || leaf.index.is_some() || leaf.width != 1 || leaf.reg != 0
            || leaf.end + 2 != pos || self.insns[leaf.end as usize].addr != *test
            || !(from..pos).all(|n| self.consumed.contains(&n))
        {
            return None;
        }
        let [cmp, skip] = &self.insns[leaf.end as usize..pos as usize] else { return None };
        if !matches!(cmp.raw.as_slice(), [0x3c, _]) || !matches!(skip.raw.as_slice(), [0x75, _])
            || [cmp, skip].iter().any(|i| i.reloc || self.jumpers.contains_key(&i.addr)
                || self.label_addrs.contains(&i.addr) || self.ctx.unlifted_sites.contains(&i.addr))
        {
            return None;
        }
        Some(leaf.base)
    }

    pub(crate) fn runtime_field_mod(&self, pos: i64, row: bool) -> Option<(String, i64)> {
        let code = self.insns.get(pos as usize..)?;
        let [load, clear, inc, save, first, ..] = code else { return None };
        let &[0xa0, lo, hi] = load.raw.as_slice() else { return None };
        if clear.raw != [0x30, 0xe4] || inc.raw != [0x40] || save.raw != [0x8b, 0xc8] {
            return None;
        }
        let offset = i64::from(u16::from_le_bytes([lo, hi]));
        let entry = self.ctx.variables.get(&offset)?;
        let name = crate::s1b_help::var_text(&self.ctx, offset, entry);
        let size = match entry.1.as_str() {
            "byte" => name,
            "shortint" => format!("Byte({name})"),
            _ => return None,
        };
        let (numerator, tail) = if first.raw == load.raw && code.get(5)?.raw == clear.raw {
            // The unsigned byte is loaded first; the signed Word is the
            // memory source of ADD, not a second AX load.
            let (base, at) = if let Some(base) = self.far_base(pos + 6) {
                let at = base.end;
                (base, at)
            } else {
                (self.case_field_base(pos)?, pos + 6)
            };
            let [0x26, 3, operand @ ..] = self.insns.get(at as usize)?.raw.as_slice() else { return None };
            let field = disp(operand)?;
            if operand[0] & 0x38 != 0 {
                return None;
            }
            let sum = format!("{size} + {}", word(&base, field)?);
            if row {
                let &[0x2d, lo, hi] = self.insns.get(at as usize + 1)?.raw.as_slice() else { return None };
                let step = i16::from_le_bytes([lo, hi]);
                if step < 3 { return None }
                (format!("{sum} - {step}"), at + 2)
            } else {
                (sum, at + 1)
            }
        } else {
            let leaf = self.far_leaf(pos + 4)?;
            if leaf.base.start != pos + 4 || leaf.index.is_some() || leaf.width != 2 || leaf.reg != 0 {
                return None;
            }
            let adjust = self.insns.get(leaf.end as usize)?.raw.as_slice();
            let step = if row {
                let &[5, lo, hi] = adjust else { return None };
                let add = i16::from_le_bytes([lo, hi]);
                if add < 3 { return None }
                add
            } else {
                if adjust != [0x40] { return None }
                1
            };
            (format!("{} + {step}", word(&leaf.base, leaf.disp)?), leaf.end + 1)
        };
        let [cwd, div, swap, ..] = self.insns.get(tail as usize..)? else { return None };
        if cwd.raw != [0x99] || div.raw != [0xf7, 0xf9] || swap.raw != [0x92] {
            return None;
        }
        Some((format!("({numerator}) mod ({size} + 1)"), tail + 3))
    }

    pub(super) fn local_field_remainder(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let (rhs, store) = match code.first()?.raw.as_slice() {
            [0xa0, ..] => self.runtime_field_mod(pos, false)?,
            [0x8b, 0x7e, 4] => {
                let u = update(code)?;
                let leaf = self.far_leaf(pos)?;
                if leaf.index.is_some() || leaf.disp != u.field || !(0..32767).contains(&leaf.disp) {
                    return None;
                }
                let cell = format!("{}[{}]", anchor(&leaf.base)?, leaf.disp);
                let cast = if u.signed { "ShortInt" } else { "Ord" };
                (format!("({cast}({cell}) + {}) mod {}", u.add, u.divisor), pos + u.store as i64)
            }
            _ => return None,
        };
        let dest = self.insns.get(store as usize)?;
        let local = self.remainder_local(store)?;
        let line = format!("  {local} := {rhs};");
        let stop = self.take(pos, dest.end() - code[0].addr)?;
        if stop != store + 1 || line.len() > STATEMENT_CAP || code[..(stop - pos) as usize].iter()
            .enumerate().any(|(n, i)| i.reloc || self.ctx.unlifted_sites.contains(&i.addr)
                || n != 0 && (self.label_addrs.contains(&i.addr) || self.jumpers.contains_key(&i.addr)))
        {
            return None;
        }
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}
