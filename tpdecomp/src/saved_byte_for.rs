//! Byte for loops with a single saved upper bound. The common frame
//! loop matcher owns branch targets, the skipped step and the latch.

use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b::Engine;
use crate::s1b_help::value_param;
use crate::s6::MInsn;

#[path = "filtered_prefix.rs"]
mod filtered_prefix;

pub(super) struct Bounds {
    pub save: i64,
    pub compare: i64,
    pub lower: String,
    pub upper: String,
    pub prefix: Option<filtered_prefix::Prefix>,
}

fn touches(ins: &MInsn, depth: i64) -> bool {
    crate::param_recovery::parameter_operands(ins).iter().any(|&(off, width)| {
        off <= -depth && -depth < off + width.max(1)
    })
}

impl Engine {
    pub(super) fn unsigned_byte_bounds(&self, pos: i64) -> Option<Bounds> {
        let code = self.insns.get(pos as usize..)?;
        if !self.ctx.g_plus || code.first()?.raw.first() != Some(&0x8a) {
            return None;
        }
        if matches!(code.get(2)?.raw.as_slice(), [0x2d, _, _]) {
            return filtered_prefix::bounds(self, pos, code);
        }
        if let [_, save, first, _, _, ..] = code {
            if save.raw.first() == Some(&0x88) {
                let depth = self.frame_disp(pos, 0x8a, 0)?;
                let (upper, kind) = self.ctx.frame_locals.get(&depth)?;
                let &[0xb0, lower] = first.raw.as_slice() else { return None };
                if kind != "byte" || depth >= self.frame_disp(pos + 1, 0x88, 0)? {
                    return None;
                }
                return Some(Bounds {
                    save: pos + 1, compare: pos + 3, lower: lower.to_string(), upper: upper.clone(), prefix: None,
                });
            }
        }
        // TPC evaluates the right operand first. Both limits narrow to
        // AL only after signed Integer arithmetic on the Byte parameters.
        let v = code.get(..14)?;
        if v[1].raw != [0x98] || v[6].raw != [0x48] || v[7].raw != [0x48]
            || v[9].raw != v[3].raw || v[10].raw != [0x98] || v[11].raw != [0x40]
        {
            return None;
        }
        let parsed = parse(&v[..8], LiveDi::None)?;
        if parsed.end != 8 || parsed.reg != 0 { return None }
        let Expr::Offset(sum, -2) = parsed.expr else { return None };
        let Expr::Add(left, right) = *sum else { return None };
        let param = |expr| {
            let Expr::Leaf(Source::Frame(off), Widen::Signed) = expr else { return None };
            let (name, slot) = value_param(&self.ctx, off)?;
            (off > 0 && slot.size == 2 && slot.typename == "Byte").then_some(name)
        };
        let a = param(*left)?;
        let b = param(*right)?;
        Some(Bounds {
            save: pos + 8, compare: pos + 12,
            lower: format!("Byte(ShortInt({a}) + 1)"),
            upper: format!("Byte(ShortInt({a}) + ShortInt({b}) - 2)"),
            prefix: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn saved_byte_edges(
        &self, pos: i64, body: i64, tail: i64, end: i64, compare: i64,
        counter: i64, bound: i64, unsigned: bool,
    ) -> bool {
        let at = |i: i64| &self.insns[i as usize];
        let guard = at(compare + 1);
        let back = at(end - 1);
        let step = at(body - 1);
        let exit = back.end();
        if crate::frame_layout::saved_bound_span(&self.insns, at(tail).addr, bound) != 1
            || self.ctx.param_temps.contains_key(&bound)
            || self.insns[pos as usize..end as usize].windows(2).any(|p| p[0].end() != p[1].addr)
        {
            return false;
        }
        match (unsigned, guard.raw.as_slice(), back.raw.as_slice()) {
            (true, [0x77, _], [0x75, _]) if guard.branch_target == Some(exit) => {}
            (true, [0x76, 3], [0xe9, _, _]) | (false, [0x7e, 3], [0xe9, _, _]) => {
                let escape = at(compare + 2);
                // A short latch would end three bytes before this E9.
                if escape.branch_target != Some(exit) || exit - escape.end() <= 127
                    || step.addr - back.addr >= -128 || at(end - 2).raw != [0x74, 3]
                {
                    return false;
                }
            }
            _ => return false,
        }
        // The frame matcher checks bound aliases in the body. Permit
        // counter reads, but no store, address escape or second step.
        for i in body..tail {
            let ins = at(i);
            if touches(ins, counter) && !matches!(ins.mnemonic.as_str(), "cmp" | "test")
                && !(ins.mnemonic == "mov" && !ins.op_str.split(',').next().unwrap_or("").contains('['))
            {
                return false;
            }
        }
        if !unsigned {
            return self.private_signed_bound(pos, end, bound);
        }
        // A later loop may reuse this byte, but it must overwrite AL's
        // saved value before any further use of the slot.
        for i in end..self.insns.len() as i64 {
            if touches(at(i), bound) {
                return self.frame_disp(i, 0x88, 0) == Some(bound);
            }
        }
        true
    }

    // P153C shares one temporary across short and near loops. Trimming
    // that byte also affects statements outside the current loop.
    fn private_signed_bound(&self, pos: i64, end: i64, bound: i64) -> bool {
        let at = |i: i64| &self.insns[i as usize];
        for ins in &self.insns[..pos as usize] {
            if touches(ins, bound) && !self.found.fors.iter().any(|(&head, row)| {
                row.6 == Some(bound) && row.2 <= at(pos).addr
                    && ((head..row.0).contains(&ins.addr) || (row.1..row.2).contains(&ins.addr))
                    && crate::frame_layout::saved_bound_span(&self.insns, row.1, bound) == 1
            }) {
                return false;
            }
        }
        // Each subsequent lifetime has exactly three accesses: the save,
        // the zero-trip comparison and the comparison at the equality latch.
        let mut uses = (end..self.insns.len() as i64).filter(|&i| touches(at(i), bound));
        while let Some(save) = uses.next() {
            if save == end || self.frame_disp(save, 0x88, 0) != Some(bound)
                || uses.next() != Some(save + 2) || self.frame_disp(save + 2, 0x3a, 0) != Some(bound)
                || !matches!(at(save - 1).raw.as_slice(), [0xa0, _, _])
                || !matches!(at(save + 1).raw.as_slice(), [0xb0, _])
            {
                return false;
            }
            let Some(latch) = uses.next() else { return false };
            let code = &self.insns;
            let (exit, back) = match code.get(save as usize + 3).map(|ins| ins.raw.as_slice()) {
                Some([0x7f, _]) => (save + 3, latch + 1),
                Some([0x7e, 3]) => (save + 4, latch + 2),
                _ => return false,
            };
            if back >= code.len() as i64 || latch <= exit + 4 {
                return false;
            }
            let Some(counter) = self.frame_disp(exit + 1, 0x88, 0) else { return false };
            if self.frame_disp(exit + 3, 0xfe, 0) != Some(counter)
                || at(exit + 2).branch_target != Some(at(exit + 4).addr)
                || self.frame_disp(latch - 1, 0x8a, 0) != Some(counter)
                || self.frame_disp(latch, 0x3a, 0) != Some(bound)
                || at(exit).branch_target != Some(at(back).end())
                || at(back).branch_target != Some(at(exit + 3).addr)
                || !matches!((at(latch + 1).raw.as_slice(), at(back).raw.as_slice()),
                    ([0x75, _], [0x75, _]) | ([0x74, 3], [0xe9, _, _]))
            {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame_layout::{partition_locals, trim_local_declarations, FrameEvidence};
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn scan(code: &[u8], size: i64) -> Engine {
        let body = crate::s6::disassemble_rs(code, 0, &Default::default());
        let ctx = SpanCtx {
            sub_sp: size, body_end: code.len() as i64, allow_for: true, g_plus: true,
            frame_locals: partition_locals(&body, size, 0, &FrameEvidence::default()).unwrap().1,
            variables: [(0x50, ("Max".into(), "byte".into()))].into(),
            slots: [12, 10, 8, 6].into_iter().map(|offset| ParamSlotMirror {
                offset, size: 2, typename: "Byte".into(), is_var: false, is_link: false,
                is_result: false, capacity: None,
            }).collect(),
            ..Default::default()
        };
        Engine::new(body, ctx, false)
    }

    // TPC 7 G+ signed DS limit, abbreviated body padded to require
    // both near transfers. The following unconditional jump is separate.
    fn signed() -> Vec<u8> {
        let mut code = vec![
            0xa0, 0x50, 0, 0x88, 0x46, 0xed, 0xb0, 2, 0x3a, 0x46, 0xed,
            0x7e, 3, 0xe9, 0, 0, 0x88, 0x46, 0xfe, 0xeb, 3, 0xfe, 0x46, 0xfe,
        ];
        code.extend([0x8a, 0x46, 0xfe, 0x98, 0xe8, 0, 1]);
        code.extend([0x90; 128]);
        code.extend([0x8a, 0x46, 0xfe, 0x3a, 0x46, 0xed, 0x74, 3, 0xe9]);
        let exit = code.len() as i16 + 2;
        code.extend((21 - exit).to_le_bytes());
        code[14..16].copy_from_slice(&(exit - 16).to_le_bytes());
        code.extend([0xe9, 0, 1]);
        code
    }

    #[test]
    fn signed_long_loop_leaves_call_exit_and_byte_declaration() {
        let mut e = scan(&signed(), 20);
        let exit = e.insns.len() as i64 - 1;
        assert_eq!(e.attempt_for_byte(0), RowVerdict::Commit(9));
        let row = &e.found.fors[&0];
        assert_eq!(row.3, "  for ShortInt(L2) := 2 to ShortInt(Max) do");
        assert_eq!((row.4, row.5, row.6), (Some(2), false, Some(19)));
        assert_eq!(row.2, e.insns[exit as usize].addr);
        assert!(!e.consumed.contains(&11) && !e.consumed.contains(&exit));
        let mut decls = vec![];
        trim_local_declarations(&e.insns, &e.ctx, &e.found, &[], 0, &mut decls, true,
            &FrameEvidence::default()).unwrap();
        assert_eq!(decls.iter().map(|d| d.2).sum::<i64>(), 18);
        assert!(decls.contains(&("L2".into(), "Byte".into(), 1)));
    }

    #[test]
    fn signed_slot_reuse_across_short_and_near_arms() {
        // P153C guard displacements in instruction order. Keep the jumps
        // to the common join distinct from the equality latches.
        let mut code = Vec::new();
        let mut starts = Vec::new();
        let template = signed();
        for size in [0x6e_i16, 0x6e, 0xf8, 0xa8, 0x109, 0x58, 0x70, 0x139] {
            starts.push(code.len() as i64);
            code.extend_from_slice(&template[..11]);
            let near = size > 127;
            if near {
                code.extend([0x7e, 3, 0xe9]);
                code.extend(size.to_le_bytes());
            } else {
                code.extend([0x7f, size as u8]);
            }
            let exit = code.len() + size as usize;
            code.extend_from_slice(&template[16..31]);
            code.resize(exit - if near { 11 } else { 8 }, 0x90);
            code.extend([0x8a, 0x46, 0xfe, 0x3a, 0x46, 0xed]);
            if near {
                code.extend([0x74, 3, 0xe9]);
                code.extend((5 - size).to_le_bytes());
            } else {
                code.extend([0x75, (5 - size) as u8]);
            }
            code.extend([0xe9, 0, 0x30]);
        }
        let mut e = scan(&code, 20);
        for start in starts {
            let pos = e.by_addr[&start];
            let RowVerdict::Commit(body) = e.attempt_for_local(pos) else { panic!("at {start}") };
            let row = &e.found.fors[&start];
            assert_eq!(row.6, Some(19));
            assert!(!e.consumed.contains(&(body + 2)));
            assert!(!e.consumed.contains(&e.by_addr[&row.2]));
        }
    }

    #[test]
    fn signed_bound_must_be_private_to_loop_setups_and_latches() {
        for case in 0..5 {
            let mut code = signed();
            let mut pos = 0;
            match case {
                0 => {
                    code.splice(..0, [0x8a, 0x46, 0xed]);
                    pos = 1;
                }
                1 => code.extend([0x88, 0x46, 0xed]),
                2 => code.extend_from_slice(&signed()[..11]),
                3 => code[14] -= 1,
                _ => code[24..27].copy_from_slice(&[0x88, 0x46, 0xfe]),
            }
            let mut e = scan(&code, 20);
            assert_eq!(e.attempt_for_byte(pos), RowVerdict::Next, "case {case}");
            assert!(e.found.fors.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn unsigned_wide_frame_uses_physical_byte_depth() {
        let mut e = scan(&[
            0x8a, 0x86, 4, 0xfd, 0x88, 0x86, 9, 0xe6, 0xb0, 1, 0x3a, 0x86, 9, 0xe6,
            0x77, 23, 0x88, 0x86, 1, 0xfd, 0xeb, 4, 0xfe, 0x86, 1, 0xfd,
            0xe8, 0, 1, 0x8a, 0x86, 1, 0xfd, 0x3a, 0x86, 9, 0xe6, 0x75, 0xef, 0x90,
        ], 6648);
        assert_eq!(e.attempt_for_local(0), RowVerdict::Commit(8));
        let row = &e.found.fors[&0];
        assert_eq!(row.3, "  for L767 := 1 to L764 do");
        assert_eq!(row.6, Some(6647));
        assert!(!e.consumed.contains(&8) && !e.consumed.contains(&12));
    }

    // TPC 7 G+: Byte(ShortInt(A0) + 1) through
    // Byte(ShortInt(A0) + ShortInt(A2) - 2).
    fn sum_loop() -> Vec<u8> {
        vec![
            0x8a, 0x46, 8, 0x98, 0x8b, 0xd0, 0x8a, 0x46, 12, 0x98, 3, 0xc2, 0x48, 0x48,
            0x88, 0x46, 0xfd, 0x8a, 0x46, 12, 0x98, 0x40, 0x3a, 0x46, 0xfd, 0x77, 19,
            0x88, 0x46, 0xff, 0xeb, 3, 0xfe, 0x46, 0xff, 0xe8, 0, 1,
            0x8a, 0x46, 0xff, 0x3a, 0x46, 0xfd, 0x75, 0xf2,
        ]
    }

    #[test]
    fn narrow_once_after_signed_arithmetic() {
        let mut e = scan(&sum_loop(), 4);
        assert_eq!(e.attempt_for_byte(0), RowVerdict::Commit(17));
        assert_eq!(e.found.fors[&0].3,
            "  for L1 := Byte(ShortInt(A0) + 1) to Byte(ShortInt(A0) + ShortInt(A2) - 2) do");
        assert_eq!(e.found.fors[&0].6, Some(3));
        assert!(!e.consumed.contains(&17));
    }

    #[test]
    fn adjacent_nested_bounds_leave_two_declared_bytes() {
        // As in P3F1E, the long outer loop saves its limit at BP-3,
        // the short inner loop at BP-4. Each body remains independently liftable.
        let mut inner = sum_loop();
        for i in [16, 24, 43] { inner[i] = 0xfc; }
        let mut code = sum_loop()[..25].to_vec();
        code[2] = 6;
        code[8] = 10;
        code[19] = 10;
        code.extend([0x76, 3, 0xe9, 0, 0, 0x88, 0x46, 0xfe, 0xeb, 3, 0xfe, 0x46, 0xfe]);
        code.extend([0x90; 100]);
        let inner_at = code.len() as i64;
        code.extend(inner);
        code.extend([0x8a, 0x46, 0xfe, 0x3a, 0x46, 0xfd, 0x74, 3, 0xe9]);
        let exit = code.len() as i16 + 2;
        code.extend((35 - exit).to_le_bytes());
        code[28..30].copy_from_slice(&(exit - 30).to_le_bytes());
        let mut e = scan(&code, 4);
        let inner_pos = e.by_addr[&inner_at];
        assert_eq!(e.attempt_for_local(0), RowVerdict::Commit(18));
        assert_eq!(e.attempt_for_local(inner_pos), RowVerdict::Commit(inner_pos + 17));
        assert_eq!(e.found.fors[&0].6, Some(3));
        assert_eq!(e.found.fors[&inner_at].6, Some(4));
        let mut decls = vec![];
        trim_local_declarations(&e.insns, &e.ctx, &e.found, &[], 0, &mut decls, true,
            &FrameEvidence::default()).unwrap();
        assert_eq!(decls.iter().map(|d| d.0.as_str()).collect::<Vec<_>>(), ["L1", "L2"]);
    }

    #[test]
    fn reject_changed_sources_edges_and_intervening_writes() {
        for case in 0..8 {
            let mut code = sum_loop();
            match case {
                0 => code[19] = 10,
                1 => code[25] = 0x7f,
                2 => code[43] = 0xfc,
                3 => code[45] -= 1,
                4 => code[35..38].copy_from_slice(&[0x88, 0x46, 0xfd]),
                5 => code[35..38].copy_from_slice(&[0xfe, 0x46, 0xff]),
                6 => code[26] -= 1,
                _ => code.extend([0x8a, 0x46, 0xfd]),
            }
            let mut e = scan(&code, 4);
            assert_eq!(e.attempt_for_byte(0), RowVerdict::Next, "case {case}");
            assert!(e.found.fors.is_empty() && e.consumed.is_empty());
        }
        let mut e = scan(&signed(), 20);
        e.jumpers.get_mut(&21).unwrap().push(0);
        assert_eq!(e.attempt_for_byte(0), RowVerdict::Next);
        let mut code = signed();
        code[11] = 0x76;
        assert_eq!(scan(&code, 20).attempt_for_local(0), RowVerdict::Next);
    }
}
