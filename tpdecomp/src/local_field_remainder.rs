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
    // TPC retains a captured var address across a local byte initialization.
    // Require both stores to be Pascal already: asm can force a fresh LES.
    fn initialized_field_base(&self, pos: i64) -> Option<Base> {
        let init = self.insns.get((pos - 1) as usize)?;
        if !matches!(init.raw.as_slice(), [0xc6, 0x46, 128..=255, _]) {
            return None;
        }
        let base = self.live_far_base(pos - 1)?;
        let store = self.insns.get(base.end as usize)?;
        let start = self.insns[base.start as usize].addr;
        if base.end + 2 != pos || !store.raw.starts_with(&[0x26, 0xc6])
            || self.found.flats.get(&start)?.0 != init.addr
            || self.found.flats.get(&init.addr)?.0 != self.insns[pos as usize].addr
        {
            return None;
        }
        self.far_span(base.start, pos + 1)?;
        Some(base)
    }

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
        let repeated = first.raw == load.raw && code.get(5)?.raw == clear.raw;
        let (numerator, tail) = if row && (!repeated || code.get(6)?.raw == [0x8b, 0xd0])
            && code.get(if repeated { 7 } else { 4 })?.raw.first() == Some(&0x8a)
        {
            // The row store registers the destination alias. Only reuse
            // that declaration when the numerator reads the same cell.
            let field = self.unit_row_field(pos + if repeated { 7 } else { 4 })?;
            let at = field.access as usize;
            if !matches!(self.insns[at].raw.as_slice(), [0x36, 0x8a, 0x45 | 0x85, ..])
                || self.insns.get(at + 1)?.raw != [0x98] { return None; }
            let (adjust, tail) = if repeated {
                let [add, dec, again] = self.insns.get(at + 2..at + 5)? else { return None };
                if add.raw != [3, 0xc2] || dec.raw != [0x48] || again.raw != dec.raw { return None; }
                (format!("+ {size} - 2"), field.access + 5)
            } else {
                let &[5, lo, hi] = self.insns.get(at + 2)?.raw.as_slice() else { return None };
                let step = i16::from_le_bytes([lo, hi]);
                if step < 3 { return None; }
                (format!("+ {step}"), field.access + 3)
            };
            let dst = self.unit_row_field(tail + 4)?;
            if dst.key != field.key || dst.text != field.text { return None; }
            (format!("ShortInt({}) {adjust}", field.text), tail)
        } else if repeated {
            // The unsigned byte is loaded first; the signed Word is the
            // memory source of ADD, not a second AX load.
            let (base, at) = if let Some(base) = self.far_base(pos + 6) {
                let at = base.end;
                (base, at)
            } else if !row && code.get(7)?.raw == [0x48] {
                (self.initialized_field_base(pos)?, pos + 6)
            } else {
                (self.case_field_base(pos)?, pos + 6)
            };
            let [0x26, 3, operand @ ..] = self.insns.get(at as usize)?.raw.as_slice() else { return None };
            let field = disp(operand)?;
            if operand[0] & 0x38 != 0 {
                return None;
            }
            let sum = format!("{size} + {}", word(&base, field)?);
            // TPC uses SUB AX,imm16 from three onward for local and row results.
            let adjust = self.insns.get(at as usize + 1)?.raw.as_slice();
            if let &[0x2d, lo, hi] = adjust {
                let step = i16::from_le_bytes([lo, hi]);
                if step < 3 { return None }
                (format!("{sum} - {step}"), at + 2)
            } else if row {
                return None;
            } else if adjust == [0x48] && self.insns.get(at as usize + 2)?.raw == [0x48] {
                (format!("{sum} - 2"), at + 3)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;
    use crate::s6::disassemble_rs;

    #[test]
    fn adjusted_sum_uses_explicit_or_retained_captured_address() {
        // Static TPC 7.0 {$G+}: a signed field sum minus two uses DEC AX twice.
        let address = b"\x8b\x7e\x04\x36\xc4\x7d\x0c";
        let divisor = b"\xa0\x34\x12\x30\xe4\x40\x8b\xc8\xa0\x34\x12\x30\xe4";
        let add = b"\x26\x03\x85\x00\x01";
        let tail = b"\x99\xf7\xf9\x92\x88\x46\xfe";
        for (retained, step, adjust) in [
            (false, 2, &b"\x48\x48"[..]),
            (true, 2, &b"\x48\x48"[..]),
            (false, 3, &b"\x2d\x03\x00"[..]),
        ] {
            let bytes = if retained {
                [&address[..], b"\x26\xc6\x45\x06\x00\xc6\x46\xff\x03", divisor, add, adjust, tail].concat()
            } else {
                [&divisor[..], address, add, adjust, tail].concat()
            };
            let link = ParamSlotMirror {
                offset: 4, size: 2, typename: "Word".into(), capacity: None,
                is_link: true, is_result: false, is_var: false,
            };
            let mut ctx = SpanCtx {
                g_plus: true, body_end: bytes.len() as i64, spans: vec![0, 64],
                nested_owners: [(0, 64)].into(), slots: vec![link.clone()], ..Default::default()
            };
            ctx.params.insert(64, vec![ParamSlotMirror {
                offset: 12, size: 4, typename: "Byte".into(), is_link: false,
                is_var: true, ..link.clone()
            }, link]);
            ctx.variables.insert(0x1234, ("Max".into(), "shortint".into()));
            ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
            ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
            let mut e = Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
            let pos = if retained {
                e.commit_flat(0, 3, "  PChar(@A0)[6] := #0;".into());
                assert_eq!(e.local_field_remainder(4), None);
                e.commit_flat(3, 4, "  I := 3;".into());
                let join = e.insns[4].addr;
                e.label_addrs.insert(join);
                assert_eq!(e.local_field_remainder(4), None);
                e.label_addrs.remove(&join);
                4
            } else { 0 };
            let end = e.insns.len();
            let index = usize::from(step > 2);
            e.insns[end - 5].raw[index] = if step == 2 { 0x40 } else { 2 };
            assert_eq!(e.local_field_remainder(pos), None);
            e.insns[end - 5].raw[index] = adjust[index];
            assert_eq!(e.local_field_remainder(pos), Some(end as i64));
            assert_eq!(e.found.flats[&e.insns[pos as usize].addr].1,
                [format!("  J := (Byte(Max) + Integer((@PChar(@A0)[256])^) - {step}) mod (Byte(Max) + 1);")]);
        }
    }
}
