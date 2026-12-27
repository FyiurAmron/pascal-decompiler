//! Captured byte tests sharing one static link in G+ code.

use super::{field, Engine};
use crate::s1b::STATEMENT_CAP;
use crate::s1b_help::word_ref_entry;

impl Engine {
    pub(super) fn linked_byte_guard(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let depth = super::super::link_depth(code)?;
        let [cmp, skip, rest @ ..] = &code[depth..] else { return None };
        let join = skip.branch_target?;
        let test = |cmp: &super::MInsn, skip: &super::MInsn| {
            let (name, kind) = self.ancestor_local(depth, field(cmp, 0x80, 7, true)?)?;
            if kind != "byte" || skip.branch_target != Some(join) {
                return None;
            }
            let op = match skip.raw.as_slice() {
                [0x74, 1..=127] => "<>",
                [0x75, 1..=127] => "=",
                _ => return None,
            };
            Some(format!("{name} {op} {}", cmp.raw.last()?))
        };
        let first = test(cmp, skip)?;
        let (text, last, poll) = match rest {
            // The call or LES overwrites DI before another use of the link.
            [other, branch, body, ..] if matches!(body.raw.as_slice(),
                [0x9a, _, _, _, _] | [0xc4, 0x3e, _, _]) => {
                let second = test(other, branch)?;
                (format!("({first}) and ({second})"), branch, None)
            }
            [load, compare, back, reload, save, ..] => {
                let &[0xa0, a, b] = load.raw.as_slice() else { return None };
                let &[0x3a, 6, c, d] = compare.raw.as_slice() else { return None };
                if back.raw != [0x74, 0xf7] || back.branch_target? != load.addr
                    || self.jumpers.get(&load.addr)?.as_slice() != [back.addr]
                    || reload.raw != load.raw || save.raw != [0xa2, c, d] || save.end() != join
                    || [a, b] == [c, d]
                {
                    return None;
                }
                let start = pos + depth as i64 + 2;
                self.far_span(start, start + 5)?;
                self.straight_group(start, 5)?;
                // TPC widens mixed Byte/ShortInt comparisons. Keep both
                // operands byte-sized even if flag inference changes sign.
                let global = |lo, hi| {
                    let offset = i64::from(u16::from_le_bytes([lo, hi]));
                    let (name, kind) = word_ref_entry(&self.ctx, "mem", offset)?;
                    matches!(kind.as_str(), "byte" | "shortint").then_some(name)
                };
                let line = format!("  repeat until Byte({}) <> Byte({});", global(a, b)?, global(c, d)?);
                if line.len() > STATEMENT_CAP { return None; }
                (first, skip, Some(line))
            }
            _ => return None,
        };
        let length = last.end() - code[0].addr;
        let stop = self.take(pos, length)?;
        self.far_span(pos, stop)?;
        let got = ("frame".into(), 0, 0, false, 1, last.mnemonic.clone(), join, length);
        let body = self.commit_cond(Some(got), pos, Some(&text))?;
        if let Some(line) = poll {
            self.commit_flat(body, body + 3, line);
            return Some(body + 3);
        }
        Some(body)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::scan;

    #[test]
    fn paired_tests_need_one_join_and_a_fresh_di() {
        let code = b"\x36\x80\x7d\xfe\x00\x75\x0c\x36\x80\x7d\xfd\x03\x74\x05\x9a\x00\x00\x01\x00";
        let mut e = scan(code);
        assert_eq!(e.unit_link_updates(0), Some(5));
        assert_eq!(e.found.conds[&68].1, "  if (Count = 0) and (Row <> 3) then");
        for at in [6, 14] {
            let mut bad = code.to_vec();
            bad[at] ^= 1;
            assert_eq!(scan(&bad).unit_link_updates(0), None);
        }
    }

    #[test]
    fn guarded_poll_requires_private_back_edge_and_matching_save() {
        let sample = || {
            let mut e = scan(b"\x36\x80\xbd\x00\xff\x04\x74\x0f\xa0\x10\x01\x3a\x06\x11\x01\
                \x74\xf7\xa0\x10\x01\xa2\x11\x01");
            e.ctx.outer_frames.get_mut(&64).unwrap().insert(256, ("Mode".into(), "byte".into()));
            e.ctx.variables.insert(272, ("Tick".into(), "shortint".into()));
            e.ctx.variables.insert(273, ("Saved".into(), "byte".into()));
            e
        };
        let mut e = sample();
        assert_eq!(e.unit_link_updates(0), Some(6));
        assert_eq!(e.found.conds[&68].1, "  if Mode <> 4 then");
        assert_eq!(e.found.flats[&79].1, ["  repeat until Byte(Tick) <> Byte(Saved);"]);
        for case in 0..3 {
            let mut e = sample();
            match case {
                0 => e.jumpers.get_mut(&79).unwrap().push(0),
                1 => e.insns[7].raw[1] ^= 1,
                _ => e.ctx.variables.get_mut(&272).unwrap().1 = "word".into(),
            }
            assert_eq!(e.unit_link_updates(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn captured_clear_before_copy_needs_a_join() {
        let mut e = scan(b"\x36\xc6\x45\xfe\x00\xa0\x10\x01\xa2\x11\x01");
        assert_eq!(e.unit_link_updates(0), None);
        e.jumpers.insert(68, vec![61]);
        assert_eq!(e.unit_link_updates(0), Some(2));
        assert_eq!(e.found.flats[&68].1, ["  Count := 0;"]);
    }
}
