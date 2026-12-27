//! A bounded string copy followed by a LongInt argument store can expose
//! the layout of an otherwise unnamed DS record.

use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help;

impl Engine {
    pub(super) fn string_long_pair(
        &mut self, pos: i64, base: i64, cap: i64, source: &str,
    ) -> Option<i64> {
        if self.ctx.main_body || !(1..=255).contains(&cap)
            || self.ctx.linked_prefix_end.is_some_and(|end| base < end)
        {
            return None;
        }
        let code = self.insns.get(pos as usize..pos as usize + 12)?;
        let [0x8b, 0x46, low] = code[8].raw.as_slice() else { return None };
        let disp = i64::from(*low);
        if !(1..=125).contains(&disp) || code[9].raw != [0x8b, 0x56, *low + 2] {
            return None;
        }
        let (arg, slot) = s1b_help::value_param(&self.ctx, disp)?;
        if slot.size != 4 || slot.typename != "LongInt" { return None; }
        let &[0xa3, lo, hi] = code[10].raw.as_slice() else { return None };
        let field = i64::from(u16::from_le_bytes([lo, hi]));
        let pad = match field - base - cap - 1 {
            0 => "",
            1 if field % 2 == 0 => " Pad: Byte;",
            _ => return None,
        };
        let [lo, hi] = u16::try_from(field + 2).ok()?.to_le_bytes();
        if field + 4 > 65536 || self.ctx.program_gaps.get(&base) != Some(&(field + 4 - base))
            || code[11].raw != [0x89, 0x16, lo, hi]
            || self.ctx.variables.keys().chain(self.ctx.arrays.keys()).any(|at| (base..field + 4).contains(at))
            || code[8..].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let name = format!("Pair{base:04X}");
        let view = format!("packed record S: string[{cap}];{pad} N: LongInt end absolute F{base:04X}");
        let string = format!("  {name}.S := {source};");
        let number = format!("  {name}.N := {arg};");
        if string.len().max(number.len()) > STATEMENT_CAP
            || self.ctx.index_views.get(&name).is_some_and(|old| *old != view)
        {
            return None;
        }
        let stop = self.take_rtl(pos, code[11].end() - code[0].addr)?;
        self.straight_group(pos, 12)?;
        self.commit_flat(pos, pos + 8, string);
        self.commit_flat(pos + 8, stop, number);
        self.ctx.index_views.insert(name, view);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> Engine {
        let mut e = super::super::tests::example(
            b"\x8d\x7e\xfa\x16\x57\xbf\x00\x02\x1e\x57\x6a\x04\x9a\x08\x00\x03\x00\
              \x8b\x46\x06\x8b\x56\x08\xa3\x06\x02\x89\x16\x08\x02",
        );
        e.ctx.param_temps.insert(6, "A0".into());
        e.ctx.program_gaps.insert(512, 10);
        e.ctx.outer_frames.clear();
        let string = &mut e.ctx.slots[0];
        string.is_link = false;
        string.offset = 10;
        string.size = 4;
        string.typename = "string".into();
        string.capacity = Some(4);
        let mut slot = string.clone();
        slot.capacity = None;
        slot.offset = 6;
        slot.typename = "LongInt".into();
        e.ctx.slots.push(slot);
        e
    }

    #[test]
    fn string_and_long_argument_fill_a_padded_record() {
        let mut e = example();
        assert_eq!(e.outer_string_assignment(0), Some(12));
        assert_eq!(e.ctx.index_views["Pair0200"],
            "packed record S: string[4]; Pad: Byte; N: LongInt end absolute F0200");
        assert_eq!(e.found.flats[&0].1[0], "  Pair0200.S := A0;");
        assert_eq!(e.found.flats[&17].1[0], "  Pair0200.N := A1;");
    }

    #[test]
    fn reject_split_stores_and_unavailable_storage() {
        for case in 0..6 {
            let mut e = example();
            match case {
                0 => e.insns[9].raw[2] += 1,
                1 => e.insns[11].raw[2] += 1,
                2 => e.ctx.slots[1].is_var = true,
                3 => { e.ctx.program_gaps.insert(512, 9); }
                4 => e.ctx.linked_prefix_end = Some(514),
                _ => { e.label_addrs.insert(17); }
            }
            assert_eq!(e.outer_string_assignment(0), None);
            assert!(e.ctx.index_views.is_empty() && e.found.flats.is_empty());
        }
    }
}
