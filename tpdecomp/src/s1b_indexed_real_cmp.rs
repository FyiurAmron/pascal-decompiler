//! G+ indexed operands for the software Real comparison parser.
use crate::s1b::Engine;
use crate::s1b_help::{real_cmp_with_leaves, real_helper};
use indexmap::IndexMap;
use std::collections::HashMap;

impl Engine {
    pub(crate) fn indexed_real_cmp(
        &mut self,
        pos: i64,
        views: &mut IndexMap<String, String>,
    ) -> Option<(String, String, String, i64, i64)> {
        if !self.ctx.g_plus {
            return None;
        }
        let mut at = usize::try_from(pos).ok()?;
        let mut leaves = HashMap::new();
        loop {
            if let Some((text, end)) = self.indexed_real_operand(at, views) {
                leaves.insert(at as i64, (text, end as i64));
                at = end;
                continue;
            }
            let ins = self.insns.get(at)?;
            if leaves.is_empty() || ins.branch_target.is_some() || (ins.reloc && ins.far_call.is_none()) {
                return None;
            }
            if ins.far_call.is_some() {
                match real_helper(&self.ctx, ins)?.as_str() {
                    "real_compare" => break,
                    "real_add" | "real_sub" | "real_mul" | "real_div" | "int_to_real" => {}
                    _ => return None,
                }
            }
            at += 1;
        }
        let jump = self.insns.get(at + 1)?;
        if jump.reloc || jump.raw.len() != 2
            || self.insns[pos as usize + 1..=at + 1].iter()
                .any(|i| self.jumpers.contains_key(&i.addr) || self.label_addrs.contains(&i.addr))
            || self.take(pos, jump.end() - self.insns[pos as usize].addr)? != at as i64 + 2
        {
            return None;
        }
        let mut cmp = real_cmp_with_leaves(&mut self.ctx, &self.insns, pos, &self.helper_names, &leaves)
            .filter(|cmp| cmp.3 == at as i64 + 2)?;
        // For a large then arm TPC jumps into the body on success,
        // over a near transfer to the join. Keep both in the header.
        if jump.raw[1] == 3 {
            if let Some(skip) = self.insns.get(at + 2).filter(|i| i.raw.first() == Some(&0xe9)) {
                if skip.reloc || skip.addr != jump.end() || jump.branch_target != Some(skip.end())
                    || skip.branch_target? - skip.end() <= 127
                    || self.label_addrs.contains(&skip.addr) || self.jumpers.contains_key(&skip.addr)
                    || self.consumed.contains(&cmp.3)
                    || self.jumpers.get(&skip.end())?.as_slice() != [jump.addr]
                {
                    return None;
                }
                cmp.2 = crate::s1b_help::rel_not(&cmp.2)?.into();
                cmp.3 += 1;
                cmp.4 = skip.end();
            }
        }
        Some(cmp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::HelperMirror;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn example(mask: bool) -> Engine {
        // Static TPC 7.0 G+: packed rows at B+100 and B+200, strides 7
        // and 13. The second probe compares Abs(matrix[j,i]-row[i])
        // with row[i], then increments B.
        let row = [
            0x8a, 0x46, 0xff, 0x98, 0x6b, 0xf8, 7,
            0x8b, 0x85, 0xb4, 0, 0x8b, 0x9d, 0xb6, 0, 0x8b, 0x95, 0xb8, 0,
            0x52, 0x53, 0x50,
        ];
        let mut code = row.to_vec();
        if mask {
            code.extend(row);
        }
        code.extend([0x8a, 0x46, 0xff, 0x98, 0x6b]);
        if mask {
            code.extend([0xc0, 13, 0x8b, 0xd0, 0x8a, 0x46, 0xfe, 0x98, 0x6b, 0xf8, 117, 3, 0xfa]);
        } else {
            code.extend([0xf8, 13]);
        }
        code.extend([0x8b, 0x85, 0x18, 1, 0x8b, 0x9d, 0x1a, 1, 0x8b, 0x95, 0x1c, 1]);
        if mask {
            code.extend([0x59, 0x5e, 0x5f, 0x9a, 0x9b, 8, 9, 0, 0x80, 0xe6, 0x7f]);
        }
        code.extend([0x59, 0x5e, 0x5f, 0x9a, 0xb7, 8, 9, 0, if mask { 0x72 } else { 0x73 }, 4, 0xfe, 6, 0x50, 0]);
        let mut ctx = SpanCtx::default();
        ctx.g_plus = true;
        ctx.rtl_safe = true;
        ctx.system_seg = Some(9);
        ctx.helpers.insert(0x8a7, HelperMirror {
            name: "real_mul".into(), pops: 0, framed: false, note: String::new(),
        });
        ctx.body_end = code.len() as i64;
        ctx.variables.insert(0x50, ("B".into(), "byte".into()));
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn compares_reversed_operands_and_stops_before_action() {
        for (mask, text) in [
            (false, "  if R0118.A[ShortInt(I)].V < R00B4.A[ShortInt(I)].V then"),
            (true, "  if Abs(R0118.A[ShortInt(J),ShortInt(I)].V - R00B4.A[ShortInt(I)].V) >= R00B4.A[ShortInt(I)].V then"),
        ] {
            let mut e = example(mask);
            let end = e.insns.len() as i64 - 1;
            assert!(matches!(e.attempt_real_if(0), RowVerdict::Commit(stop) if stop == end));
            assert_eq!(e.found.conds[&0].1, text);
            assert_eq!(e.ctx.index_views.len(), 2);
            assert!(!e.consumed.contains(&end));
        }
    }

    #[test]
    fn rejects_split_triple_or_wrong_dialect_without_views() {
        for broken in [true, false] {
            let mut e = example(false);
            e.ctx.g_plus = broken;
            if broken {
                e.insns[4].raw[2] += 1;
            }
            assert!(matches!(e.attempt_real_if(0), RowVerdict::Next));
            assert!(e.ctx.index_views.is_empty());
            assert!(e.consumed.is_empty());
        }
    }

    fn after_outer_store() -> (Engine, i64) {
        let mut ctx = example(false).ctx;
        ctx.compose = true;
        ctx.spans = vec![0];
        ctx.slots.push(crate::model::ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false,
        });
        ctx.outer_frames.insert(0, crate::nested::frame_of(&[
            ("L1".into(), "Byte".into(), 1), ("L4".into(), "Word".into(), 2),
            ("L6".into(), "Word".into(), 2), ("L8".into(), "Word".into(), 2),
        ]));
        let row = [0x36, 0x8a, 0x45, 0xff, 0x98, 0x6b, 0xf8, 7,
            0x8b, 0x85, 0xb4, 0, 0x8b, 0x9d, 0xb6, 0, 0x8b, 0x95, 0xb8, 0];
        let mut code = vec![0x8b, 0x7e, 4];
        code.extend(row);
        code.extend([0x8b, 0x7e, 4, 0x36, 0x89, 0x45, 0xf8, 0x36, 0x89, 0x5d, 0xfa, 0x36, 0x89, 0x55, 0xfc]);
        let addr = code.len() as i64;
        code.extend(row);
        code.extend([0x52, 0x53, 0x50, 0x8a, 0x46, 0xff, 0x98, 0x6b, 0xf8, 13,
            0x8b, 0x85, 0x18, 1, 0x8b, 0x9d, 0x1a, 1, 0x8b, 0x95, 0x1c, 1,
            0x59, 0x5e, 0x5f, 0x9a, 0xb7, 8, 9, 0, 0x76, 3, 0xe9, 128, 0]);
        code.extend([0x90; 128]);
        ctx.body_end = code.len() as i64;
        let mut e = Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false);
        let pos = e.by_addr[&addr];
        assert!(matches!(e.attempt_real_store(0), RowVerdict::Commit(stop) if stop == pos));
        (e, pos)
    }

    #[test]
    fn reused_link_and_near_skip_form_one_header() {
        let (mut e, pos) = after_outer_store();
        let addr = e.insns[pos as usize].addr;
        let end = e.ctx.body_end;
        assert!(matches!(e.attempt_real_if(pos), RowVerdict::Commit(stop) if e.insns[stop as usize].addr == end - 128));
        assert_eq!(e.found.conds[&addr], (end,
            "  if R0118.A[ShortInt(I)].V <= R00B4.A[ShortInt(L1)].V then".into(), end - 128));
    }

    #[test]
    fn reused_link_requires_private_fallthrough() {
        for label in [true, false] {
            let (mut e, pos) = after_outer_store();
            if label {
                e.label_addrs.insert(e.insns[pos as usize].addr);
            } else {
                e.found.flats.clear();
            }
            assert!(matches!(e.attempt_real_if(pos), RowVerdict::Next));
            assert!(!e.ctx.index_views.contains_key("R0118"));
        }
    }
}
