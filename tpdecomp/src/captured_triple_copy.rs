//! A captured var Byte indexes its own triples. The scaled address has
//! displaced DI, so TPC reloads the original pointer before writing AL.
use super::{captured, field, Engine};

impl Engine {
    pub(super) fn captured_triple_copy(&mut self, pos: i64) -> Option<i64> {
        let leaf = self.far_leaf(pos)?;
        let src = &leaf.base;
        if src.start != pos || !captured(src) || leaf.index != Some(0)
            || leaf.width != 1 || leaf.reg != 0 || leaf.disp != 0
        {
            return None;
        }
        let dst = self.far_base(leaf.end)?;
        if !captured(&dst) || dst.hops != src.hops || dst.offset != src.offset || dst.name != src.name {
            return None;
        }
        let [0x26, 0x88, operand @ ..] = self.insns.get(dst.end as usize)?.raw.as_slice() else {
            return None;
        };
        let name = &src.name;
        let ptr = format!("PChar(@{name})");
        let rhs = format!("{ptr}[{name} * 3]");
        let line = if operand == [5] {
            format!("  {name} := Ord({rhs});")
        } else {
            let target = field(&ptr, operand, false)?;
            format!("  {target} := {rhs};")
        };
        let stop = dst.end + 1;
        self.far_span(pos, stop)?;
        self.commit_line(pos, stop, line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    // TPC 7.0 {$G+}: A := Ord(PChar(@A)[A * 3]) and
    // PChar(@A)[1178] := PChar(@A)[A * 3]; Inc(A).
    fn example(store: &[u8]) -> Engine {
        let mut bytes = vec![
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0x8a, 5,
            0x30, 0xe4, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0, 3, 0xf8,
            0x26, 0x8a, 5, 0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6,
        ];
        bytes.extend_from_slice(store);
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 64], nested_owners: [(0, 64)].into(),
            body_end: bytes.len() as i64, ..Default::default()
        };
        ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false, is_var: false,
        });
        ctx.params.insert(64, vec![ParamSlotMirror {
            offset: 6, size: 4, typename: "Byte".into(), capacity: None,
            is_link: false, is_result: false, is_var: true,
        }]);
        Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn reload_before_store_leaves_increment_live() {
        let mut e = example(&[0x26, 0x88, 5]);
        assert_eq!(e.far_record_moves(0), Some(12));
        assert_eq!(e.found.flats[&0].1, ["  A0 := Ord(PChar(@A0)[A0 * 3]);"]);
        let mut e = example(&[0x26, 0x88, 0x85, 0x9a, 4, 0x26, 0xfe, 5]);
        assert_eq!(e.far_record_moves(0), Some(12));
        assert_eq!(e.found.flats[&0].1, ["  PChar(@A0)[1178] := PChar(@A0)[A0 * 3];"]);
        assert!(!e.consumed.contains(&12));
        assert_eq!(e.found.flats[&0].0, e.insns[12].addr);
    }

    #[test]
    fn comparisons_and_arguments_do_not_commit_the_load() {
        for tail in [&[0x26, 0x80, 5, 0][..], &[0x50, 0xe8, 0, 0]] {
            let mut e = example(tail);
            assert_eq!(e.captured_byte_update(0), None);
            assert!(e.consumed.is_empty() && e.found.flats.is_empty());
        }
    }

    #[test]
    fn reject_changed_slot_field_register_and_split_reload() {
        for case in 0..9 {
            let mut e = example(&[0x26, 0x88, 5]);
            match case {
                0 => e.ctx.g_plus = false,
                1 => e.insns[8].raw = vec![0x26, 0x8a, 0x45, 1],
                2 => e.insns[9].raw[2] = 6,
                3 => {
                    let slots = e.ctx.params.get_mut(&64).unwrap();
                    slots.push(ParamSlotMirror { offset: 10, ..slots[0].clone() });
                    e.insns[10].raw[3] = 10;
                }
                4 => e.insns[11].raw[2] = 0x15,
                5 => { e.label_addrs.insert(e.insns[9].addr); }
                6 => e.insns[10].reloc = true,
                7 => e.insns[11].raw = vec![0x26, 0x88, 0x45, 0],
                _ => e.insns[8].raw[2] = 0x0d,
            }
            assert_eq!(e.captured_byte_update(0), None, "case {case}");
            assert!(e.consumed.is_empty() && e.found.flats.is_empty());
        }
    }
}
