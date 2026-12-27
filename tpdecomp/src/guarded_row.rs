//! A long unsigned guard leaves the var parameter in ES:DI. TPC reuses
//! it for a row subscript in the then arm or the next conjunct.

use super::{Engine, MInsn};
use crate::m1::lea_str_arm;
use crate::s1b::STATEMENT_CAP;
use crate::s1b_help::{imul_immediate, jcc_rel, push_immediate, ImulSource};

fn near_exit(code: &[MInsn], at: usize) -> Option<(&'static str, i64)> {
    let [test, jump, fall, ..] = code.get(at..)? else { return None };
    let exit = jump.branch_target?;
    if !matches!(test.raw.as_slice(), [0x72..=0x77, 3])
        || jump.raw.first() != Some(&0xe9) || test.branch_target != Some(fall.addr)
        || exit - fall.addr <= 127
    {
        return None;
    }
    Some((jcc_rel(&test.mnemonic)?, exit))
}

impl Engine {
    pub(super) fn guarded_row(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if !self.ctx.g_plus || !code.first()?.raw.starts_with(&[0xc4, 0x7e])
            || code.get(1)?.raw != [0x26, 0x8a, 5]
        {
            return None;
        }
        let [0x26, 0x3a, 0x45, offset @ 1..=127] = code.get(2)?.raw.as_slice() else { return None };
        let (rel, exit) = near_exit(code, 3)?;
        let mut base = self.far_base(pos)?;
        if !base.is_var || base.typename != "Byte"
            || self.jumpers.get(&code[5].addr)?.as_slice() != [code[3].addr]
        {
            return None;
        }
        let test = format!("{0} {rel} Ord(PChar(@{0})[{offset}])", base.name);
        // The only incoming edge skips the near JMP and preserves ES:DI.
        base.start = pos + 5;
        base.end = base.start;
        let leaf = self.far_leaf_at(&base, base.end)?;
        if leaf.index != Some(0) || leaf.reg != 0 || leaf.width != 1 || leaf.end != pos + 12
            || code.get(12)?.raw != [0x30, 0xe4]
        {
            return None;
        }
        let (index, rows, row_ty) = self.triple_view(&base.name, leaf.disp)?;
        let (7, ImulSource::Register(0), stride) = imul_immediate(code.get(13)?)? else { return None };
        if stride <= 6 || (stride as u64).is_power_of_two() { return None }
        let (count, table, text, assignment) = match code.get(14)?.raw.as_slice() {
            [0x81, 0xc7, lo, hi] => {
                let (depth, _) = lea_str_arm(code, 17)?;
                let (space, name) = self.frame_string(depth)?;
                let cap = self.ctx.frame_caps.get(&depth).copied().unwrap_or(255);
                if space != "local" || (depth <= 128) != (code[17].raw.len() == 3)
                    || code[15].raw != [0x1e] || code[16].raw != [0x57]
                    || push_immediate(code.get(20)?)? != cap
                    || code.get(21)?.end() >= exit || !self.helper_named(pos + 21, "str_insert")
                {
                    return None;
                }
                let addr = i64::from(u16::from_le_bytes([*lo, *hi]));
                let (cell, table, ty) = self.byte_lookup_view(addr, stride, &index)?;
                let line = format!("  {name} := String((@{cell})^);");
                if line.len() > STATEMENT_CAP { return None }
                (22, (table, ty), test, Some(line))
            }
            [0x80, 0xbd, lo, hi, value] => {
                let (op, second) = near_exit(code, 15)?;
                let (bound, third) = near_exit(code, 18)?;
                let [0x80, 0x7e, d @ 128..=255, limit] = code[17].raw.as_slice() else { return None };
                let local = self.scalar_local_text(i64::from(*d as i8), &["byte"])?;
                if second != exit || third != exit { return None }
                let addr = i64::from(u16::from_le_bytes([*lo, *hi]));
                let (cell, table, ty) = self.byte_lookup_view(addr, stride, &index)?;
                let text = format!("({test}) and ({cell} {op} {value}) and ({local} {bound} {limit})");
                (20, (table, ty), text, None)
            }
            _ => return None,
        };
        let span = code.get(..count)?;
        if !self.available_index_view(&table.0, &table.1)
            || span.windows(2).any(|p| p[0].end() != p[1].addr)
            || span.iter().enumerate().any(|(i, ins)| {
                self.ctx.unlifted_sites.contains(&ins.addr) || ins.reloc && i != 21
                    || !matches!(i, 0 | 5 | 17) && (self.label_addrs.contains(&ins.addr)
                        || self.jumpers.contains_key(&ins.addr))
            })
        {
            return None;
        }
        let stop = if let Some(line) = assignment {
            if self.label_addrs.contains(&code[17].addr)
                || self.straight_group(pos + 5, 17)? != pos + 22
            {
                return None;
            }
            let got = ("table".into(), 0, 0, true, 1, code[3].mnemonic.clone(), exit, code[5].addr - code[0].addr);
            self.commit_cond_else(pos, &got, &text)?;
            self.commit_flat(pos + 5, pos + 22, line);
            pos + 22
        } else {
            self.commit_while_body(pos, &text, exit, code[20].addr - code[0].addr)?
        };
        self.ctx.index_views.insert(rows, row_ty);
        self.ctx.index_views.insert(table.0, table.1);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s1b::SpanCtx;
    use crate::s6::disassemble_rs;

    // TPC 7.0 G+: a long JBE/JMP guard, followed by a row load
    // which uses the address still in ES:DI. Pad the body to force E9.
    fn example(copy: bool) -> Engine {
        let mut bytes = vec![
            0xc4, 0x7e, 6, 0x26, 0x8a, 5, 0x26, 0x3a, 0x45, 1, 0x76, 3, 0xe9, 185, 0,
            0x26, 0x8a, 5, 0x30, 0xe4, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0, 3, 0xf8,
            0x26, 0x8a, 0x45, 0xff, 0x30, 0xe4, 0x6b, 0xf8, 10,
        ];
        if copy {
            bytes.extend([0x81, 0xc7, 0x20, 1, 0x1e, 0x57, 0x8d, 0x7e, 0xf0, 0x16, 0x57,
                0x6a, 12, 0x9a, 1, 0, 2, 0]);
            bytes.resize(198, 0x90);
            bytes.extend([0xeb, 4, 0xc6, 0x46, 0xff, 1]);
        } else {
            bytes.extend([0x80, 0xbd, 0x20, 1, 0, 0x74, 3, 0xe9, 153, 0,
                0x80, 0x7e, 0xff, 25, 0x72, 3, 0xe9, 144, 0]);
            bytes.resize(197, 0x90);
            bytes.extend([0xe9, 0x38, 0xff]);
        }
        let mut ctx = SpanCtx {
            g_plus: true, rtl_safe: true, body_end: bytes.len() as i64, system_seg: Some(2),
            ..Default::default()
        };
        ctx.helpers.insert(1, HelperMirror {
            name: "str_insert".into(), pops: 10, framed: false, note: String::new(),
        });
        ctx.slots.push(ParamSlotMirror {
            offset: 6, size: 4, is_var: true, typename: "Byte".into(), capacity: None,
            is_link: false, is_result: false,
        });
        ctx.frame_locals.insert(1, ("N".into(), "byte".into()));
        ctx.frame_locals.insert(16, ("Text".into(), "string".into()));
        ctx.frame_caps.insert(16, 12);
        ctx.program_gaps.insert(80, 1024);
        Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn guarded_string_owns_the_else_jump_and_checks_capacity() {
        let mut e = example(true);
        assert_eq!(e.indexed_byte_guard(0), Some(22));
        assert_eq!(e.found.elses[&0], (200, 204, 198));
        assert_eq!(e.found.flats[&15].1[0], "  Text := String((@Lookup0120B10.A[PrevRowsA0[A0, 2],0])^);");
        let mut e = example(true);
        e.ctx.frame_caps.insert(16, 11);
        assert_eq!(e.indexed_byte_guard(0), None);
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }

    #[test]
    fn row_loop_requires_shared_exit_and_private_subscript() {
        let mut e = example(false);
        assert_eq!(e.indexed_byte_guard(0), Some(20));
        assert_eq!(e.found.conds[&0].1,
            "  while (A0 <= Ord(PChar(@A0)[1])) and (Lookup0120B10.A[PrevRowsA0[A0, 2],0] = 0) and (N < 25) do");
        for join in [true, false] {
            let mut e = example(false);
            if join { e.jumpers.get_mut(&15).unwrap().push(70); }
            else { e.insns[16].branch_target = Some(199); }
            assert_eq!(e.indexed_byte_guard(0), None);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }
}
