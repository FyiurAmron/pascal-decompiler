//! TPC keeps the var string in ES:DI across a guarded character replacement.

use super::{s1b_help, Engine};

impl Engine {
    // The string guard row has decoded LES, CMP ES:[DI+index], JNE.
    pub(super) fn guarded_char_store(&mut self, pos: i64, slot: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 4)?;
        let [load, cmp, skip, store] = code else { return None };
        let &[0x26, 0xc6, 0x45, index @ 1..=127, value] = store.raw.as_slice() else { return None };
        if cmp.raw[3] != index || skip.branch_target != Some(store.end())
            || load.raw.len() == 4 && slot <= 127
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let (name, capacity) = self.var_string_slot(slot)?;
        if i64::from(index) > capacity { return None; }
        let stop = self.straight_group(pos, code.len())?;
        let old = s1b_help::pas_string_literal(&[cmp.raw[4]]);
        let new = s1b_help::pas_string_literal(&[value]);
        let line = format!("  if {name}[{index}] = {old} then {name}[{index}] := {new};");
        self.found.flats.insert(load.addr, (store.end(), vec![line]));
        self.consumed.extend(pos..stop);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::Engine;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn example(index: u8, skip: u8) -> Engine {
        let bytes = [
            0xc4, 0x7e, 6, 0x26, 0x80, 0x7d, 3, b'-', 0x75, skip,
            0x26, 0xc6, 0x45, index, b'=',
        ];
        let ctx = SpanCtx {
            body_end: bytes.len() as i64,
            slots: vec![ParamSlotMirror {
                offset: 6, size: 4, typename: "string".into(), capacity: None,
                is_var: true, is_result: false, is_link: false,
            }],
            ..Default::default()
        };
        Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn replacement_requires_a_matching_guard_and_var_string() {
        let mut e = example(3, 5);
        assert!(matches!(e.attempt_if_delete(0), RowVerdict::Commit(4)));
        assert_eq!(e.found.flats[&0].1[0], "  if A0[3] = '-' then A0[3] := '=';");
        let mut by_value = example(3, 5);
        by_value.ctx.slots[0].is_var = false;
        let mut entry = example(3, 5);
        entry.label_addrs.insert(10);
        for mut e in [by_value, entry, example(2, 5), example(3, 4)] {
            assert!(matches!(e.attempt_if_delete(0), RowVerdict::Next));
            assert!(e.consumed.is_empty());
        }
    }
}
