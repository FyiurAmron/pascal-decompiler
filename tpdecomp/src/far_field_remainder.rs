//! A captured var Byte can retain ES:DI across adjacent remainder stores.
use super::{adjusted_remainder, local::anchor, remainder_tail, Engine, STATEMENT_CAP};
use crate::far_record::Leaf;

#[path = "captured_words.rs"]
mod captured_words;

impl Engine {
    fn far_remainder_line(&self, leaf: &Leaf) -> Option<(i64, String)> {
        if leaf.index.is_some() || leaf.reg != 0 || leaf.width != 1 || !(0..32767).contains(&leaf.disp) {
            return None;
        }
        let cell = format!("{}[{}]", anchor(&leaf.base)?, leaf.disp);
        let at = leaf.end - 1;
        let code = self.insns.get(at as usize..)?;
        let cast = match code.get(1)?.raw.as_slice() {
            [0x98] => "ShortInt",
            [0x30, 0xe4] => "Ord",
            _ => return None,
        };
        // Keep ADD followed by DEC separate: folding the constants
        // changes TPC's instruction sequence for a backward step.
        let (step, divisor, store) = match code.get(2)?.raw.as_slice() {
            [5, lo, hi] if code.get(3)?.raw == [0x48] => {
                let add = i16::from_le_bytes([*lo, *hi]);
                if add < 3 { return None }
                let (divisor, store) = remainder_tail(code, 4)?;
                (format!("{add} - 1"), divisor, store)
            }
            _ => {
                let (add, divisor, store) = adjusted_remainder(code, 2)?;
                (add.to_string(), divisor, store)
            }
        };
        let [0x26, 0x88, dest @ ..] = code[store].raw.as_slice() else { return None };
        if dest != &code[0].raw[2..] { return None }
        let stop = at + store as i64 + 1;
        self.far_span(leaf.base.start, stop)?;
        let line = format!("  {cell} := Chr(({cast}({cell}) + {step}) mod {divisor});");
        (line.len() <= STATEMENT_CAP).then_some((stop, line))
    }

    pub(super) fn far_field_remainder(&mut self, pos: i64) -> Option<i64> {
        if self.insns.get(pos as usize)?.raw.starts_with(&[0x8b, 0x56]) {
            return self.captured_word_store(pos);
        }
        if self.insns.get(pos as usize)?.raw != [0x8b, 0x7e, 4] { return None }
        let first = self.far_leaf(pos)?;
        let (mut stop, line) = self.far_remainder_line(&first)?;
        let mut lines = vec![line];
        // far_leaf checks live_far_base for a load without another LES.
        // Keep the pair together: even an empty asm boundary forces a reload.
        if self.insns.get(stop as usize).is_some_and(|i| i.raw.starts_with(&[0x26, 0x8a])) {
            if let Some((end, line)) = self.far_leaf(stop).filter(|next| next.base == first.base)
                .and_then(|next| self.far_remainder_line(&next))
            {
                stop = end;
                lines.push(line);
            } else if let Some(end) = self.captured_word_result(&first, stop, &lines[0]) {
                return Some(end);
            }
        }
        self.commit_captured_stores(pos, stop, &first.base, lines)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    // TPC 7.0 {$G+}: the ten substitutions in TPD0176 compiled back
    // byte-for-byte, including two pairs sharing a single link and LES.
    fn example(body: &[u8]) -> Engine {
        prefixed(&[], body)
    }

    fn prefixed(prefix: &[u8], body: &[u8]) -> Engine {
        let bytes = [prefix, &[0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12], body].concat();
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 128], nested_owners: [(0, 128)].into(),
            body_end: bytes.len() as i64, ..Default::default()
        };
        ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false, is_var: false,
        });
        ctx.params.insert(128, vec![ParamSlotMirror {
            offset: 12, size: 4, typename: "Byte".into(), capacity: None,
            is_link: false, is_result: false, is_var: true,
        }]);
        Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn captured_word_store_folds_even_bias_and_checks_view() {
        let store = || {
            let mut e = prefixed(&[0x8b, 0x56, 6], &[
                0x26, 0x8a, 0x45, 8, 0x30, 0xe4, 0xd1, 0xe0, 3, 0xf8, 0x26, 0x89, 0x55, 10,
            ]);
            e.ctx.slots.insert(0, ParamSlotMirror {
                offset: 6, size: 2, typename: "Word".into(), capacity: None,
                is_link: false, is_result: false, is_var: false,
            });
            e.ctx.ancestor_param_names.insert((128, 0), "Data".into());
            e
        };
        let mut e = store();
        assert_eq!(e.field_remainder(0), Some(8));
        assert_eq!(e.found.flats[&0].1, ["  WordsData[Ord(PChar(@Data)[8])] := A0;"]);
        assert_eq!(e.ctx.index_views["WordsData"], "array[-5..255] of Word absolute Data");
        for case in 0..5 {
            let mut e = store();
            match case {
                0 => e.insns[7].raw[3] = 11,
                1 => e.insns[7].raw[2] = 0x45,
                2 => { e.label_addrs.insert(e.insns[1].addr); }
                3 => e.ctx.slots[0].is_var = true,
                _ => { e.ctx.index_views.insert("WordsData".into(), "Byte".into()); }
            }
            assert_eq!(e.field_remainder(0), None);
            assert!(e.found.flats.is_empty() && e.consumed.is_empty());
        }
    }

    fn pair(step: &[u8]) -> Engine {
        let mut body = Vec::new();
        for field in [0xf8, 0xf9] {
            body.extend([0x26, 0x8a, 0x85, field, 2, 0x98]);
            body.extend_from_slice(step);
            body.extend([0x99, 0xb9, 4, 0, 0xf7, 0xf9, 0x92, 0x26, 0x88, 0x85, field, 2]);
        }
        example(&body)
    }

    #[test]
    fn boolean_skip_reuses_pointer_only_for_a_private_increment() {
        for case in 0..6 {
            let mut e = example(&[
                0x26, 0x8a, 0x45, 8, 0x30, 0xe4, 0x40, 0x99, 0xb9, 100, 0, 0xf7, 0xf9,
                0x92, 0x26, 0x88, 0x45, 8, 0x80, 0x7e, 6, 0, 0x74, 3, 0x26, 0xfe, 5,
            ]);
            e.ctx.slots.insert(0, ParamSlotMirror {
                offset: 6, size: 2, typename: "Boolean".into(), capacity: None,
                is_link: false, is_result: false, is_var: false,
            });
            e.ctx.ancestor_param_names.insert((128, 0), "Data".into());
            match case {
                0 => {
                    assert_eq!(e.field_remainder(0), Some(13));
                    assert_eq!(e.found.flats[&0].1[1], "  if A0 then Inc(Data);");
                    continue;
                }
                1 => e.ctx.slots[0].typename = "Byte".into(),
                2 => e.insns[11].branch_target = Some(e.insns[12].addr),
                3 => { e.label_addrs.insert(e.insns[10].addr); }
                4 => { e.label_addrs.insert(e.insns[12].addr); }
                _ => e.insns[11].raw[0] = 0x75,
            }
            assert_eq!(e.field_remainder(0), Some(10));
            assert_eq!(e.found.flats[&0].1.len(), 1);
            assert!(!e.consumed.contains(&10));
        }
    }

    #[test]
    fn signed_pair_uses_one_live_base() {
        for (step, add) in [(&[0x40][..], 1), (&[5, 3, 0][..], 3)] {
            let mut e = pair(step);
            assert_eq!(e.field_remainder(0), Some(18));
            assert_eq!(e.found.flats[&0].1, [760, 761].map(|d| {
                let cell = format!("PChar(@A0)[{d}]");
                format!("  {cell} := Chr((ShortInt({cell}) + {add}) mod 4);")
            }));
        }
    }

    #[test]
    fn unsigned_steps_include_indexed_load_only_for_word_results() {
        for (step, text, stop) in [(&[0x40][..], "1", 10), (&[5, 100, 0, 0x48][..], "100 - 1", 11)] {
            let mut body = vec![0x26, 0x8a, 0x85, 0xfe, 2, 0x30, 0xe4];
            body.extend_from_slice(step);
            body.extend([0x99, 0xb9, 100, 0, 0xf7, 0xf9, 0x92, 0x26, 0x88, 0x85, 0xfe, 2,
                0x26, 0x8a, 0x85, 0xfe, 2, 0x30, 0xe4, 0xd1, 0xe0, 3, 0xf8,
                0x26, 0x8b, 0x85, 0, 3, 0x89, 0x46, 0xfe]);
            let mut e = example(&body);
            assert_eq!(e.field_remainder(0), Some(stop));
            assert_eq!(e.found.flats[&0].1, [format!(
                "  PChar(@A0)[766] := Chr((Ord(PChar(@A0)[766]) + {text}) mod 100);"
            )]);
            assert!(!e.consumed.contains(&stop));
            let mut e = example(&body);
            e.ctx.funct = Some("Word".into());
            e.ctx.results.insert(0, "Word".into());
            assert_eq!(e.field_remainder(0), Some(stop + 6));
            assert_eq!(e.found.flats[&0].1[1], "  P0000 := WordsA0[Ord(PChar(@A0)[766])];");
            assert_eq!(e.ctx.index_views["WordsA0"], "array[-384..255] of Word absolute A0");
        }
    }

    #[test]
    fn reject_changed_field_divisor_narrowing_and_joins() {
        for case in 0..9 {
            let mut e = pair(&[0x40]);
            match case {
                0 => e.insns[9].raw[3] ^= 1,
                1 => e.insns[6].raw[1] = 0,
                2 => e.insns[6].raw[2] = 0xff,
                3 => e.insns[8].raw[0] = 0x91,
                4 => e.insns[9].raw[1] = 0x89,
                5 => e.insns[9].raw[2] = 0x95,
                6 => e.insns[7].reloc = true,
                7 => { e.label_addrs.insert(e.insns[4].addr); }
                _ => e.ctx.g_plus = false,
            }
            assert_eq!(e.field_remainder(0), None, "case {case}");
            assert!(e.found.flats.is_empty() && e.consumed.is_empty());
        }
        let mut e = pair(&[0x40]);
        e.label_addrs.insert(e.insns[10].addr);
        assert_eq!(e.field_remainder(0), Some(10));
        assert_eq!(e.field_remainder(10), None);
        assert!(!e.consumed.contains(&10));
    }
}
