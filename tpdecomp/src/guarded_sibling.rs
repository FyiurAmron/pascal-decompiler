//! A field test leaves the parent's var Byte in ES:DI. TPC reads the
//! argument through that pointer before reloading DI for the static link.
use super::{Engine, PARENT, STATEMENT_CAP};
use crate::far_record::disp;

impl Engine {
    pub(super) fn guarded_sibling(&mut self, pos: i64) -> Option<i64> {
        let [first, _, cmp, skip, load, clear, inc, push, parent, link, call, ..] =
            self.insns.get(pos as usize..)? else { return None };
        let [0x26, 0x80, operand @ .., 0] = cmp.raw.as_slice() else { return None };
        let offset = disp(operand)?;
        if offset <= 0 || operand[0] & 0x38 != 0x38
            || !matches!(skip.raw.as_slice(), [0x74 | 0x75, 1..=127])
            || load.raw != [0x26, 0x8a, 5] || clear.raw != [0x30, 0xe4]
            || inc.raw != [0x40] || push.raw != [0x50] || parent.raw != PARENT
            || link.raw != [0x57]
        {
            return None;
        }
        let base = self.far_base(pos)?;
        if base.hops != 1 || !base.is_var || base.typename != "Byte" { return None }
        let owner = *self.ctx.nested_owners.get(&self.own_start()?)?;
        let procedure = self.row_target(call, owner, false, 1, Some("Word"))?;
        let line = format!("  {procedure}({} + 1);", base.name);
        let stop = self.straight_group(pos + 4, 7)?;
        self.far_span(pos, stop)?;
        if line.len() > STATEMENT_CAP || skip.branch_target? <= call.end() { return None }

        let (op, _) = crate::s1b_help::jcc_skip(skip.id, &skip.raw)?;
        let cond = format!("PChar(@{})[{offset}] {op} #0", base.name);
        let got = ("param".into(), base.offset, 0, false, 0, skip.mnemonic.clone(),
            skip.branch_target?, skip.end() - first.addr);
        self.commit_cond_else(pos, &got, &cond)?;
        self.commit_flat(pos + 4, stop, line);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    fn example(branch: u8) -> Engine {
        let bytes = [
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0x80, 0xbd, 0, 1, 0, branch, 16,
            0x26, 0x8a, 5, 0x30, 0xe4, 0x40, 0x50, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xb3, 0xff,
            0xeb, 10, 0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0xfe, 5,
        ];
        let word = ParamSlotMirror {
            offset: 6, size: 2, typename: "Word".into(), capacity: None,
            is_link: false, is_var: false, is_result: false,
        };
        let link = ParamSlotMirror { offset: 4, is_link: true, ..word.clone() };
        let byte = ParamSlotMirror { size: 4, is_var: true, typename: "Byte".into(), ..word.clone() };
        let mut ctx = SpanCtx {
            g_plus: true, body_start: 64, body_end: 64 + bytes.len() as i64,
            spans: vec![16, 64, 128], slots: vec![link.clone()],
            nested_owners: [(16, 128), (64, 128)].into(), ..Default::default()
        };
        ctx.params.insert(16, vec![word, link]);
        ctx.params.insert(128, vec![byte]);
        Engine::new(crate::s6::disassemble_rs(&bytes, 64, &Default::default()), ctx, false)
    }

    #[test]
    fn field_test_and_sibling_call_share_one_load() {
        for (branch, op) in [(0x74, "<>"), (0x75, "=")] {
            let mut e = example(branch);
            assert_eq!(e.self_index_call(0), Some(11));
            assert_eq!(e.found.conds[&64].1, format!("  if PChar(@A0)[256] {op} #0 then"));
            assert_eq!(e.found.elses[&64], (95, 105, 93));
            assert_eq!(e.found.flats[&79].1[0], "  P0010(A0 + 1);");
        }
    }

    #[test]
    fn require_private_argument_and_matching_sibling_signature() {
        for change in 0..4 {
            let mut e = example(0x74);
            match change {
                0 => { e.label_addrs.insert(79); }
                1 => { e.ctx.nested_owners.insert(16, 64); }
                2 => e.ctx.params.get_mut(&16).unwrap()[0].typename = "Byte".into(),
                _ => e.insns[2].raw[2] = 0x85,
            }
            assert_eq!(e.self_index_call(0), None);
            assert!(e.consumed.is_empty());
        }
    }
}
