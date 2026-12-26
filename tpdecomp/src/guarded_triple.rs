//! A captured var Byte selects a previous three-byte row. Two fields
//! guard the copy of the third into a local var parameter.
use super::Engine;
use crate::s1b::STATEMENT_CAP;

impl Engine {
    pub(super) fn guarded_triple(&mut self, pos: i64) -> Option<i64> {
        let v = self.insns.get(pos as usize..)?.get(..39)?;
        let &[0x26, 0x80, 0x3d, initial] = v[1].raw.as_slice() else { return None };
        let dst = self.far_base(pos)?;
        if dst.hops != 0 || !dst.is_var || dst.typename != "Byte" || v[37].raw != v[0].raw
            || v[38].raw != [0x26, 0x88, 5]
        {
            return None;
        }
        let src = self.far_base(pos + 3)?;
        if src.hops != 1 || !src.is_var || src.typename != "Byte" || src.name == dst.name {
            return None;
        }
        let &[0x26, 0x80, 0x3d, limit] = v[5].raw.as_slice() else { return None };
        let &[0x26, 0x80, 0x7d, 0xff, left] = v[14].raw.as_slice() else { return None };
        let &[0x26, 0x80, 0x3d, middle] = v[25].raw.as_slice() else { return None };
        if limit == 0 || v[36].raw != [0x26, 0x8a, 0x45, 1] {
            return None;
        }
        let end = v[38].end();
        for (at, op) in [(2, 0x75), (6, 0x76), (15, 0x75), (26, 0x75)] {
            if v[at].raw.len() != 2 || v[at].raw[0] != op || v[at].branch_target != Some(end) {
                return None;
            }
        }
        // The first row uses the pointer retained by the length test.
        // ADD DI,AX destroys it, so each subsequent row reloads both links.
        for at in [7, 18, 29] {
            if at != 7 && (v[at - 2].raw != v[3].raw || v[at - 1].raw != v[4].raw) {
                return None;
            }
            if v[at].raw != [0x26, 0x8a, 5] || v[at + 1].raw != [0x30, 0xe4]
                || v[at + 2].raw != [0x48] || v[at + 3].raw != [0x8b, 0xf0]
                || v[at + 4].raw != [0xd1, 0xe0] || v[at + 5].raw != [1, 0xf0]
                || v[at + 6].raw != [3, 0xf8]
            {
                return None;
            }
        }
        let stop = pos + v.len() as i64;
        self.far_span(pos, stop)?;
        if (pos..stop).any(|at| self.consumed.contains(&at)) { return None }
        let a = &src.name;
        let b = &dst.name;
        let index = format!("({a} - 1) * 3");
        // TPC folds the array lower bounds into DI displacements. Writing
        // +/- 1 in the index instead adds a DEC/INC AX before ADD DI,AX.
        let first = format!("Triples{a}Left");
        let last = format!("Triples{a}Right");
        let lines = vec![
            format!("  if ({b} = {initial}) and ({a} > {limit}) and"),
            format!("    ({first}[{index}] = {left}) and"),
            format!("    (Ord(PChar(@{a})[{index}]) = {middle}) then"),
            format!("    {b} := {last}[{index}];"),
        ];
        let views = [
            (first, format!("array[1..765] of Byte absolute {a}")),
            (last, format!("array[-1..765] of Byte absolute {a}")),
        ];
        if lines.iter().any(|line| line.len() > STATEMENT_CAP)
            || views.iter().any(|(name, ty)| self.ctx.index_views.get(name).is_some_and(|t| t != ty))
        {
            return None;
        }
        self.found.flats.insert(v[0].addr, (end, lines));
        self.ctx.index_views.extend(views);
        self.consumed.extend(pos..stop);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::ParamSlotMirror, s1b::SpanCtx, s6::disassemble_rs};

    fn example() -> Engine {
        let link = [0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 8];
        let row = [0x26, 0x8a, 5, 0x30, 0xe4, 0x48, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0, 3, 0xf8];
        let mut bytes = vec![0xc4, 0x7e, 6, 0x26, 0x80, 0x3d, 2, 0x75, 92];
        bytes.extend(link);
        bytes.extend([0x26, 0x80, 0x3d, 1, 0x76, 79]);
        bytes.extend(row);
        bytes.extend([0x26, 0x80, 0x7d, 0xff, 3, 0x75, 58]);
        bytes.extend(link);
        bytes.extend(row);
        bytes.extend([0x26, 0x80, 0x3d, 4, 0x75, 31]);
        bytes.extend(link);
        bytes.extend(row);
        bytes.extend([0x26, 0x8a, 0x45, 1, 0xc4, 0x7e, 6, 0x26, 0x88, 5, 0x90]);
        let dst = ParamSlotMirror {
            offset: 6, size: 4, typename: "Byte".into(), capacity: None,
            is_link: false, is_result: false, is_var: true,
        };
        let ctx = SpanCtx {
            g_plus: true, spans: vec![0, 128], nested_owners: [(0, 128)].into(),
            body_end: bytes.len() as i64,
            slots: vec![dst.clone(), ParamSlotMirror {
                offset: 4, size: 2, typename: "Word".into(), is_link: true, is_var: false, ..dst.clone()
            }],
            params: [(128, vec![ParamSlotMirror { offset: 8, ..dst }])].into(),
            ancestor_param_names: [((128, 0), "A0_P0080".into())].into(),
            ..Default::default()
        };
        Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn adjacent_fields_share_the_join() {
        let mut e = example();
        assert_eq!(e.far_record_predicate(0), Some(39));
        assert_eq!(e.found.flats[&0].0, e.insns[39].addr);
        assert_eq!(e.found.flats[&0].1[3], "    A0 := TriplesA0_P0080Right[(A0_P0080 - 1) * 3];");
        assert_eq!(e.ctx.index_views.len(), 2);
    }

    #[test]
    fn reject_split_or_changed_row_without_declarations() {
        for case in 0..5 {
            let mut e = example();
            match case {
                0 => e.insns[15].branch_target = Some(0),
                1 => e.insns[17].raw[3] = 12,
                2 => e.insns[31].raw[0] = 0x40,
                3 => e.insns[37].raw[2] = 10,
                _ => { e.label_addrs.insert(e.insns[27].addr); }
            }
            assert_eq!(e.far_record_predicate(0), None);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }
}
