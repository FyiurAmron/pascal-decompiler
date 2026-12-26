#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{ParamSlotMirror, RecordLayoutMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Reduced TPC 7.0 G+ chains: TPD0176 P13A2 (value parameter)
// and TPD0C6B P4935 (signed remainder). Keep a call and a store
// as independent arm bodies.
const MOD: &[u8] = &[0x8b, 0x46, 0xfe, 0x99, 0xb9, 0x80, 0, 0xf7, 0xf9, 0x92];

fn dispatch(load: &[u8], byte: bool) -> Engine {
    let mut code = load.to_vec();
    let cmp = |key| if byte { vec![0x3c, key] } else { vec![0x3d, key, 0] };
    code.extend(cmp(1));
    code.extend([0x75, 5, 0xe8, 0x40, 0, 0xeb, if byte { 8 } else { 9 }]);
    code.extend(cmp(2));
    code.extend([0x75, 4, 0xc6, 0x46, 0xfd, 1]);
    let mut ctx = SpanCtx {
        body_end: code.len() as i64,
        g_plus: true,
        slots: vec![ParamSlotMirror {
            offset: 6, size: 2, typename: "Word".into(), capacity: None,
            is_var: false, is_link: false, is_result: false,
        }],
        ..Default::default()
    };
    ctx.frame_locals.insert(2, ("N".into(), "integer".into()));
    ctx.variables.insert(32, ("Rows".into(), "record".into()));
    ctx.record_layouts.insert(32, RecordLayoutMirror {
        count: 4, stride: 3, lo: 0, fields: vec![(1, "byte".into(), None)],
    });
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, true)
}

#[test]
fn claims_only_selector_tests_and_skip() {
    for (load, byte, stop, text) in [
        (MOD, false, 5, "N mod 128"),
        (&[0x8b, 0x46, 6], false, 1, "A0"),
        (&[0xa0, 36, 0], true, 1, "Rows[1].F0001"),
    ] {
        let mut engine = dispatch(load, byte);
        assert_eq!(engine.attempt_case(0), RowVerdict::Commit(stop));
        let (first, end, header, arms, otherwise) = &engine.found.cases[&0];
        assert_eq!((*first, *end, *otherwise), (load.len() as i64, engine.ctx.body_end, None));
        assert_eq!(header, &format!("  case {text} of"));
        assert_eq!(arms.len(), 2);
        assert!(arms.iter().all(|arm| !engine.consumed.contains(&engine.by_addr[&arm.1])));
        assert_eq!(engine.consumed.len(), stop as usize + 5);
    }
}

#[test]
fn requires_signed_remainder_value_slot_and_common_join() {
    let mut quotient = dispatch(MOD, false);
    quotient.insns[4].raw = vec![0x90];
    let mut indirect = dispatch(&[0x8b, 0x46, 6], false);
    indirect.ctx.slots[0].is_var = true;
    let mut split = dispatch(MOD, false);
    split.insns[8].branch_target = Some(split.ctx.body_end - 1);
    for mut engine in [quotient, indirect, split] {
        assert_eq!(engine.attempt_case(0), RowVerdict::Next);
        assert!(engine.consumed.is_empty());
    }
}
