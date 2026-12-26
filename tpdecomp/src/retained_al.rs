//! Byte dispatch keeps AL across misses. Only the selector, tests and
//! common-exit jumps belong to the case row.
use crate::s1b::{CaseArm, Engine};
use std::collections::{HashMap, HashSet};

impl Engine {
    pub(super) fn far_case_selector(&self, pos: i64) -> Option<(String, String, i64)> {
        let leaf = self.far_leaf(pos)?;
        let base = &leaf.base;
        // A preceding lifted access may already have loaded ES:DI.
        // far_leaf proves register liveness and excludes intervening joins.
        if base.start != pos && (leaf.index.is_some() || !(base.start..pos).all(|i| self.consumed.contains(&i))) {
            return None;
        }
        if !base.is_var || base.typename != "Byte"
            || leaf.width != 1 || leaf.reg != 0
            || !matches!(self.insns.get(leaf.end as usize)?.raw.as_slice(), [0x3c, _])
        {
            return None;
        }
        let name = &base.name;
        match (leaf.index, leaf.disp) {
            (Some(0), 0) => Some((format!("PChar(@{name})[{name} * 3]"), "char".into(), leaf.end)),
            (None, d @ 1..=32767) => Some((format!("Ord(PChar(@{name})[{d}])"), "byte".into(), leaf.end)),
            _ => None,
        }
    }

    // case_chain proves the common exit. Also exclude entries from arm
    // bodies into a later comparison, where AL may have been overwritten.
    pub(crate) fn valid_al_dispatch(&self, pos: i64, arms: &[CaseArm], claim: &HashSet<i64>) -> bool {
        let mut misses = HashMap::new();
        for pair in arms.windows(2) {
            let Some(&body) = self.by_addr.get(&pair[0].1) else { return false };
            if body <= pos || pair[0].3.is_none() {
                return false;
            }
            // Both bounds of a signed range can miss to the next arm.
            // Accept only incoming edges from this arm's claimed tests.
            misses.insert(pair[1].0, (pair[0].0, self.insns[body as usize - 1].addr));
        }
        arms.iter().all(|arm| arm.1 < arm.2) && claim.iter().all(|&at| {
            let ins = &self.insns[at as usize];
            if ins.reloc || self.ctx.unlifted_sites.contains(&ins.addr) {
                return false;
            }
            if at == pos {
                return true;
            }
            if self.insns[at as usize - 1].end() != ins.addr {
                return false;
            }
            // A conditional inside the arm can converge on that arm's
            // exit jump. It does not resume a test with a stale AL.
            if let Some(sources) = self.jumpers.get(&ins.addr) {
                if let Some(arm) = arms.iter().find(|arm| arm.3 == Some(ins.addr)) {
                    return sources.iter().all(|from| (arm.1..arm.2).contains(from));
                }
            }
            match misses.get(&ins.addr) {
                Some(&(first, last)) => self.jumpers.get(&ins.addr).is_some_and(|sources| {
                    sources.contains(&last) && sources.iter().all(|from| {
                        (first..=last).contains(from) && self.by_addr.get(from).is_some_and(|i| {
                            claim.contains(i) && self.insns[*i as usize].branch_target == Some(ins.addr)
                        })
                    })
                }),
                None => !self.label_addrs.contains(&ins.addr) && !self.jumpers.contains_key(&ins.addr),
            }
        })
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};

    // Static TPC 7.0 {$G+,S-}: nested procedure, var A: Byte, B: ShortInt.
    // Each arm contains Inc(B) or Dec(B); those instructions stay unclaimed.
    fn dispatch(selector: &[u8], first: u8, second: u8) -> Engine {
        dispatch_branch(selector, first, 0x75, second)
    }

    fn dispatch_branch(selector: &[u8], first: u8, branch: u8, second: u8) -> Engine {
        let mut bytes = selector.to_vec();
        bytes.extend([0x3c, first, branch, 6, 0xfe, 6, 0, 0, 0xeb, 8,
            0x3c, second, 0x75, 4, 0xfe, 0x0e, 0, 0]);
        let mut ctx = SpanCtx {
            body_end: bytes.len() as i64, g_plus: true, spans: vec![0, 64],
            nested_owners: [(0, 64)].into(), ..Default::default()
        };
        ctx.variables.insert(0, ("B".into(), "shortint".into()));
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
    fn signed_row_range_has_two_misses() {
        let selector = [
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0x8a, 5,
            0x30, 0xe4, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0, 3, 0xf8, 0x26, 0x8a, 0x45, 1,
            0x3c, 0, 0x74, 8, 0x3c, 5, 0x7c, 10,
        ];
        let make = || dispatch_branch(&selector, 7, 0x7f, 1);
        let mut e = make();
        assert!(matches!(e.attempt_case_ranges(0), RowVerdict::Commit(9)));
        let case = &e.found.cases[&0];
        assert_eq!(case.2, "  case ShortInt(RowsA0[A0, 1]) of");
        assert_eq!(case.3[0].4, "0, 5..7");
        assert!(e.ctx.index_views.contains_key("RowsA0"));
        let mut e = make();
        e.jumpers.get_mut(&e.insns[17].addr).unwrap().push(e.insns[15].addr);
        assert!(matches!(e.attempt_case_ranges(0), RowVerdict::Next));
        assert!(e.ctx.index_views.is_empty());
    }

    #[test]
    fn captured_byte_indexes_its_own_triples() {
        let mut e = dispatch(&[
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0x8a, 5,
            0x30, 0xe4, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0, 3, 0xf8, 0x26, 0x8a, 5,
        ], b'F', b'R');
        assert!(matches!(e.attempt_case(0), RowVerdict::Commit(9)));
        let case = &e.found.cases[&0];
        assert_eq!(case.2, "  case PChar(@A0)[A0 * 3] of");
        assert_eq!(case.3[0].4, "'F'");
        assert_eq!(case.3[1].4, "'R'");
        assert!(e.consumed.contains(&12));
        assert!(!e.consumed.contains(&11) && !e.consumed.contains(&15));
    }

    #[test]
    fn fixed_field_and_signed_ds_labels() {
        let mut e = dispatch(&[0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0x8a, 0x85, 0xf8, 2], 0, 1);
        assert!(matches!(e.attempt_case(0), RowVerdict::Commit(3)));
        assert_eq!(e.found.cases[&0].2, "  case Ord(PChar(@A0)[760]) of");
        let mut e = dispatch(&[0xa0, 0, 0], 255, 60);
        assert!(matches!(e.attempt_case(0), RowVerdict::Commit(1)));
        assert_eq!(e.found.cases[&0].3[0].4, "-1");
        let mut e = dispatch(&[0xa0, 0, 0], 255, 60);
        e.ctx.variables.get_mut(&0).unwrap().1 = "byte".into();
        assert!(matches!(e.attempt_case(0), RowVerdict::Commit(1)));
        assert_eq!(e.found.cases[&0].3[0].4, "255");
    }

    #[test]
    fn reject_shared_hit_wrong_exit_or_entry_into_retained_test() {
        for variant in 0..4 {
            let mut e = dispatch(&[0xa0, 0, 0], 1, 2);
            match variant {
                0 => e.insns[4].branch_target = Some(19),
                1 => e.jumpers.entry(13).or_default().push(7),
                2 => e.insns[5].reloc = true,
                _ => {
                    // JE body; CMP AL,2; JNE miss is a membership test.
                    let code = [
                        0xa0, 0, 0, 0x3c, 1, 0x74, 4, 0x3c, 2, 0x75, 1, 0x90,
                    ];
                    e.ctx.body_end = code.len() as i64;
                    e = Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), e.ctx, false);
                }
            }
            assert!(matches!(e.attempt_case(0), RowVerdict::Next));
            assert!(e.consumed.is_empty() && e.found.cases.is_empty());
        }
    }
}
