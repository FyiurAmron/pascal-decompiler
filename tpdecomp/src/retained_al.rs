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
            (None, 0) if base.view.is_none() => Some((name.clone(), "byte".into(), leaf.end)),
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
    fn child_result_dispatch_allows_a_nested_selector_on_a_long_hit() {
        // The last hit skips a near miss jump and reloads AL for a second case.
        let mut bytes = vec![
            0x55, 0xe8, 0xbc, 0xff, 0x3c, 1, 0x75, 4, 0x90, 0xe9, 135, 0,
            0x3c, 0, 0x74, 3, 0xe9, 128, 0,
            0xa0, 0, 0, 0x3c, 2, 0x75, 3, 0x90, 0xeb, 118, 0x3c, 3, 0x75, 114, 0x90,
        ];
        bytes.resize(19 + 128, 0x90);
        let make = |bytes: &[u8]| {
            let mut ctx = SpanCtx {
                body_start: 64, body_end: 64 + bytes.len() as i64, g_plus: true,
                spans: vec![0, 64], nested_owners: [(0, 64)].into(), ..Default::default()
            };
            ctx.variables.insert(0, ("B".into(), "byte".into()));
            ctx.results.insert(0, "Byte".into());
            ctx.params.insert(0, vec![ParamSlotMirror {
                offset: 4, size: 2, typename: "Word".into(), capacity: None,
                is_link: true, is_result: false, is_var: false,
            }]);
            Engine::new(crate::s6::disassemble_rs(bytes, 64, &Default::default()), ctx, false)
        };
        let mut e = make(&bytes);
        assert!(matches!(e.attempt_case(0), RowVerdict::Commit(2)));
        assert_eq!(e.found.cases[&64].2, "  case P0000 of");
        assert!(matches!(e.attempt_case(9), RowVerdict::Commit(10)));
        assert_eq!(e.found.cases[&83].2, "  case B of");
        for variant in 0..4 {
            let mut e = make(&bytes);
            match variant {
                0 => e.ctx.nested_owners.clear(),
                1 => e.ctx.params.get_mut(&0).unwrap()[0].is_link = false,
                2 => e.ctx.results.clear(),
                _ => e.insns[1].reloc = true,
            }
            assert!(matches!(e.attempt_case(0), RowVerdict::Next));
            assert!(e.consumed.is_empty());
        }

        // A list hit jumps straight to the first body. Its miss still
        // carries the child's AL into the long final test.
        bytes.splice(4..4, [0x3c, 7, 0x74, 4]);
        let mut e = make(&bytes);
        assert_eq!(e.attempt_case_ranges(0), RowVerdict::Commit(2));
        assert_eq!(e.found.cases[&64].3[0].4, "7, 1");
        assert_eq!(e.attempt_case(11), RowVerdict::Commit(12));
        assert_eq!(e.found.cases[&87].1, e.found.cases[&64].1);
        let mut e = make(&bytes);
        e.jumpers.entry(72).or_default().push(76);
        assert_eq!(e.attempt_case_ranges(0), RowVerdict::Next);
        assert!(e.consumed.is_empty());
    }

    #[test]
    fn increment_and_signed_dispatch_share_the_captured_base() {
        let selector = [
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0xfe, 0x85, 0, 1,
            0x26, 0x8a, 5, 0x30, 0xe4, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0, 3, 0xf8,
            0x26, 0x8a, 0x45, 1, 0x3c, 0, 0x74, 8, 0x3c, 5, 0x7c, 10,
        ];
        let make = || dispatch_branch(&selector, 7, 0x7f, 1);
        let mut e = make();
        e.jumpers.entry(12).or_default().push(0);
        assert_eq!(e.attempt_case_ranges(0), RowVerdict::Next);
        assert!(e.found.flats.is_empty() && e.ctx.index_views.is_empty());

        let mut e = make();
        e.insns[15].reloc = true;
        assert_eq!(e.attempt_case_ranges(0), RowVerdict::Next);
        assert!(e.found.flats.is_empty() && e.consumed.is_empty());

        let mut e = make();
        assert_eq!(e.attempt_case_ranges(0), RowVerdict::Commit(10));
        assert_eq!(e.found.flats[&0], (12, vec!["  Inc(Byte(PChar(@A0)[256]));".into()]));
        assert_eq!(e.found.cases[&12].2, "  case ShortInt(RowsA0[A0, 1]) of");
    }

    #[test]
    fn near_flag_loop_can_begin_with_unlifted_string_arguments() {
        let mut bytes = b"\xc6\x46\xfe\x00\x6a\x01\x6a\x02\x8d\xbe\xfe\xfe\x16\x57".to_vec();
        bytes.resize(134, 0x90);
        bytes.extend([0x80, 0x7e, 0xfe, 0, 0x75, 3, 0xe9, 0x75, 0xff]);
        let mut ctx = SpanCtx { g_plus: true, body_end: 143, ..Default::default() };
        ctx.frame_locals.insert(2, ("Done".into(), "byte".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        let test = e.by_addr[&134];
        assert_eq!(e.attempt_repeat_near(test), RowVerdict::Next);
        e.commit_flat(0, 1, "  Done := 0;".into());
        e.label_addrs.insert(6);
        assert_eq!(e.attempt_repeat_near(test), RowVerdict::Next);
        e.label_addrs.remove(&6);
        assert_eq!(e.attempt_repeat_near(test), RowVerdict::Commit(test + 3));
        assert_eq!(e.found.repeats[&134], (4, 143, "  until Done <> 0;".into()));
        assert!((1..test).all(|p| !e.consumed.contains(&p)));
    }

    #[test]
    fn near_back_edge_tests_a_local_byte_flag() {
        let mut bytes = vec![0x90; 130];
        bytes.extend([0x80, 0x7e, 0xff, 0, 0x75, 3, 0xe9, 0x75, 0xff]);
        let mut ctx = SpanCtx { g_plus: true, body_end: 139, ..Default::default() };
        ctx.frame_locals.insert(1, ("Done".into(), "byte".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        assert_eq!(e.attempt_repeat_near(130), RowVerdict::Next);
        e.commit_flat(0, 1, "  Inc(I);".into());
        e.jumpers.entry(136).or_default().push(1);
        assert_eq!(e.attempt_repeat_near(130), RowVerdict::Next);
        e.jumpers.remove(&136);
        assert_eq!(e.attempt_repeat_near(130), RowVerdict::Commit(133));
        assert_eq!(e.found.repeats[&130], (0, 139, "  until Done <> 0;".into()));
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
    fn first_arm_writes_two_locals_through_the_selector_base() {
        let make = || {
            let bytes = [
                0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0xc6, 0x45, 9, 1,
                0x26, 0x8a, 0x45, 3, 0x3c, 0, 0x75, 16,
                0x8a, 0x46, 0xff, 0x26, 0x88, 0x45, 4,
                0x8a, 0x46, 0xfe, 0x26, 0x88, 0x45, 5,
                0xeb, 8, 0x3c, 1, 0x75, 4, 0xfe, 6, 0, 0,
            ];
            let mut ctx = dispatch(&[], 0, 1).ctx;
            ctx.body_end = bytes.len() as i64;
            ctx.frame_locals.insert(1, ("X".into(), "byte".into()));
            ctx.frame_locals.insert(2, ("Y".into(), "byte".into()));
            let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
            assert_eq!(e.far_record_moves(0), Some(3));
            assert_eq!(e.attempt_case(3), RowVerdict::Commit(4));
            e
        };
        let mut e = make();
        assert_eq!(e.far_record_moves(6), Some(10));
        assert_eq!(e.found.flats[&20].1, [
            "  PChar(@A0)[4] := Chr(X);", "  PChar(@A0)[5] := Chr(Y);",
        ]);
        for variant in 0..4 {
            let mut e = make();
            match variant {
                0 => e.jumpers.entry(20).or_default().push(40),
                1 => e.insns[9].reloc = true,
                2 => e.found.cases.clear(),
                _ => e.insns[9].raw[2] = 0x4d,
            }
            assert_eq!(e.far_record_moves(6), None);
            assert!((6..10).all(|i| !e.consumed.contains(&i)));
        }
    }

    #[test]
    fn fixed_field_and_signed_ds_labels() {
        let mut e = dispatch(&[0xc4, 0x7e, 6, 0x26, 0x8a, 5], 110, 111);
        e.ctx.slots.insert(0, e.ctx.params[&64][0].clone());
        assert_eq!(e.attempt_case(0), RowVerdict::Commit(2));
        assert_eq!(e.found.cases[&0].2, "  case A0 of");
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
