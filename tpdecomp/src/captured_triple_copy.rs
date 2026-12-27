//! A captured var Byte indexes its own triples. The scaled address has
//! displaced DI, so TPC reloads the original pointer before writing AL.
use super::{captured, field, Base, Engine, STATEMENT_CAP};

impl Engine {
    // A local nonzero test guards an update through a captured pointer
    // followed by Exit. The zero path reloads that pointer for Inc.
    // Leave the update, transfer and increment to their normal rows.
    pub(crate) fn captured_step_exit(&self, pos: i64, target: i64) -> Option<()> {
        if !self.ctx.g_plus { return None }
        let tail = *self.by_addr.get(&target)?;
        let src = self.far_base(pos + 2)?;
        if !captured(&src) || self.triple_assignment(&src)?.0 + 1 != tail { return None }
        let exit = &self.insns[tail as usize - 1];
        let dst = self.far_base(tail)?;
        let inc = self.insns.get(dst.end as usize)?;
        if !captured(&dst) || dst.hops != src.hops || dst.offset != src.offset
            || inc.raw != [0x26, 0xfe, 5] || inc.end() != self.ctx.body_end
            || exit.end() != target || !matches!(exit.raw.as_slice(), [0xeb, 1..=127])
            || exit.branch_target? != self.ctx.body_end
        {
            return None;
        }
        self.far_span(pos, tail)?;
        self.far_span(tail, dst.end + 1)
    }

    pub(super) fn captured_triple_copy(&mut self, base: &Base) -> Option<i64> {
        if !captured(base) { return None }
        let pos = base.start;
        // CMP and the short skip preserve ES:DI on fallthrough. Only
        // extend the setup locally: an unrelated entry invalidates it.
        let mut src = base.clone();
        let guard = if let [0x26, 0x80, operand @ .., value] =
            self.insns.get(base.end as usize)?.raw.as_slice()
        {
            let offset = crate::far_record::disp(operand)?;
            let jump = self.insns.get(base.end as usize + 1)?;
            let (rel, None) = crate::s1b_help::jcc_skip(jump.id, &jump.raw)? else { return None };
            if operand[0] & 0x38 != 0x38 || !(0..32767).contains(&offset) || jump.raw.len() != 2 {
                return None;
            }
            src.end += 2;
            let header = format!("  if PChar(@{})[{offset}] {rel} #{value} then", src.name);
            Some((jump.branch_target?, header, jump.end()))
        } else {
            None
        };
        let (stop, line, dst) = self.triple_assignment(&src)?;
        if let Some((join, header, body)) = guard {
            let exit = self.insns.get(stop as usize)?;
            let start = self.insns[pos as usize].addr;
            if !matches!(exit.raw.as_slice(), [0xeb, _]) || exit.branch_target? != self.ctx.body_end
                || exit.end() != join || join >= self.ctx.body_end || self.cond_crossed(start, join)
                || header.len() > STATEMENT_CAP || self.take(pos, join - start)? != stop + 1
            {
                return None;
            }
            self.far_span(pos, stop + 1)?;
            crate::s1a::check_then_body(&self.insns, pos, src.end - pos, join, self.ctx.body_end,
                &self.by_addr, &self.label_addrs, &self.jumpers, true, false)?;
            self.commit_line(src.end, stop, line)?;
            self.consumed.extend(pos..src.end);
            self.found.conds.insert(start, (join, header, body));
            // Leave the jump to the normal Exit renderer.
            Some(stop)
        } else {
            self.far_span(pos, stop)?;
            // Scaling changed DI. The reload before the store supplies
            // the live ES:DI for a following Inc, even for the same slot.
            self.commit_captured_stores(pos, stop, &dst, vec![line])
        }
    }

    fn triple_assignment(&self, src: &Base) -> Option<(i64, String, Base)> {
        let leaf = self.far_leaf_at(src, src.end)?;
        if leaf.index != Some(0)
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
        Some((dst.end + 1, line, dst))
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
        with_guard(&[], store)
    }

    fn with_guard(guard: &[u8], store: &[u8]) -> Engine {
        with_prefix(&[], guard, store)
    }

    fn with_prefix(prefix: &[u8], guard: &[u8], store: &[u8]) -> Engine {
        let mut bytes = prefix.to_vec();
        bytes.extend([0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6]);
        bytes.extend_from_slice(guard);
        bytes.extend_from_slice(&[
            0x26, 0x8a, 5,
            0x30, 0xe4, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0, 3, 0xf8,
            0x26, 0x8a, 5, 0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6,
        ]);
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

    fn guarded(branch: u8) -> Engine {
        with_guard(&[0x26, 0x80, 0xbd, 0, 1, 0, branch, 28],
            &[0x26, 0x88, 5, 0xeb, 10, 0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0xfe, 5])
    }

    #[test]
    fn local_guard_skips_the_copy_and_exit_only() {
        let make = || {
            let mut e = with_prefix(&[0x80, 0x7e, 0xff, 0, 0x74, 35], &[],
                &[0x26, 0x88, 5, 0xeb, 10, 0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0xfe, 5]);
            e.ctx.frame_locals.insert(1, ("B".into(), "byte".into()));
            e
        };
        let mut e = make();
        e.attempt_local_if(0);
        assert_eq!(e.found.conds[&0], (41, "  if B <> 0 then".into(), 6));
        assert_eq!(e.far_record_moves(2), Some(14));
        assert!(!e.consumed.contains(&14));
        assert_eq!(e.far_record_moves(15), Some(18));
        for case in 0..3 {
            let mut e = make();
            match case {
                0 => e.insns[14].branch_target = Some(49),
                1 => e.insns[17].raw[2] = 0x0d,
                _ => e.insns[16].reloc = true,
            }
            e.attempt_local_if(0);
            assert!(e.found.conds.is_empty());
        }
    }

    #[test]
    fn guard_reuses_pointer_and_leaves_exit_and_increment_live() {
        for (opcode, rel) in [(0x74, "<>"), (0x75, "=")] {
            let mut e = guarded(opcode);
            assert_eq!(e.far_record_moves(0), Some(14));
            assert_eq!(e.found.conds[&0], (43, format!("  if PChar(@A0)[256] {rel} #0 then"), 15));
            assert_eq!(e.found.flats[&15].1, ["  A0 := Ord(PChar(@A0)[A0 * 3]);"]);
            assert!(!e.consumed.contains(&14));
            assert_eq!(e.far_record_moves(15), Some(18));
        }
    }

    #[test]
    fn guard_requires_private_copy_and_exact_exit() {
        for case in 0..6 {
            let mut e = guarded(0x74);
            match case {
                0 => e.insns[2].raw[2] = 0x85,
                1 => e.insns[3].branch_target = Some(41),
                2 => { e.label_addrs.insert(15); }
                3 => e.insns[14].branch_target = Some(43),
                4 => e.insns[12].raw[3] = 8,
                _ => e.insns[3].reloc = true,
            }
            assert_eq!(e.captured_byte_update(0), None, "case {case}");
            assert!(e.consumed.is_empty() && e.found.flats.is_empty() && e.found.conds.is_empty());
        }
    }

    #[test]
    fn reload_before_store_supplies_final_increment() {
        let mut e = example(&[0x26, 0x88, 5]);
        assert_eq!(e.far_record_moves(0), Some(12));
        assert_eq!(e.found.flats[&0].1, ["  A0 := Ord(PChar(@A0)[A0 * 3]);"]);
        let mut e = example(&[0x26, 0x88, 0x85, 0x9a, 4, 0x26, 0xfe, 5]);
        assert_eq!(e.far_record_moves(0), Some(13));
        assert_eq!(e.found.flats[&0].1, ["  PChar(@A0)[1178] := PChar(@A0)[A0 * 3];", "  Inc(A0);"]);
        assert!(e.consumed.contains(&12));
        assert_eq!(e.found.flats[&0].0, e.ctx.body_end);
    }

    #[test]
    fn leave_an_already_claimed_increment_to_its_owner() {
        let mut e = example(&[0x26, 0x88, 0x45, 7, 0x26, 0xfe, 5]);
        e.consumed.insert(12);
        assert_eq!(e.far_record_moves(0), Some(12));
        assert_eq!(e.found.flats[&0].0, e.insns[12].addr);
        assert_eq!(e.found.flats[&0].1, ["  PChar(@A0)[7] := PChar(@A0)[A0 * 3];"]);
    }

    #[test]
    fn keep_copy_when_increment_is_not_private() {
        for case in 0..4 {
            let mut e = example(&[0x26, 0x88, 0x45, 7, 0x26, 0xfe, 5]);
            match case {
                0 => { e.label_addrs.insert(e.insns[12].addr); }
                1 => e.insns[12].reloc = true,
                2 => e.insns[12].raw[2] = 0x0d,
                _ => e.ctx.body_end += 1,
            }
            assert_eq!(e.far_record_moves(0), Some(12));
            assert_eq!(e.found.flats[&0].0, e.insns[12].addr);
            assert!(!e.consumed.contains(&12));
        }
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
