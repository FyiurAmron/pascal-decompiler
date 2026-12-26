#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0 {$G+,S-}: W and A0 are Word. Only the guard belongs to the row.
fn guard(code: &[u8]) -> Engine {
    let mut ctx = SpanCtx {
        g_plus: true,
        rtl_safe: true,
        system_seg: Some(7),
        body_end: code.len() as i64,
        ..Default::default()
    };
    ctx.slots.push(ParamSlotMirror {
        offset: 4,
        size: 2,
        is_var: false,
        typename: "Word".into(),
        capacity: None,
        is_link: false,
        is_result: false,
    });
    ctx.variables.insert(0x50, ("W".into(), "word".into()));
    ctx.helpers.insert(0x303, HelperMirror {
        name: "max_avail".into(),
        pops: 0,
        framed: false,
        note: String::new(),
    });
    let mut relocs = std::collections::HashSet::new();
    if code[0] == 0x9a {
        relocs.insert(3);
    }
    Engine::new(disassemble_rs(code, 0, &relocs), ctx, false)
}

#[test]
fn high_word_decides_before_unsigned_low_word() {
    let mut code = [
        0x8b, 0x46, 4, 0x99, 0x8b, 0xc8, 0x8b, 0xda, 0xa1, 0x50, 0, 0x31, 0xd2,
        0x3b, 0xd3, 0x7f, 6, 0x7c, 10, 0x3b, 0xc1, 0x72, 6, 0xc7, 6, 0x50, 0, 1, 0,
    ];
    let mut e = guard(&code);
    assert!(matches!(e.attempt_long_if(0), RowVerdict::Commit(11)));
    assert_eq!(e.found.conds[&0], (29, "  if LongInt(W) >= Integer(A0) then".into(), 23));
    assert!(!e.consumed.contains(&11));
    for (index, wrong) in [(7, 0xd9), (16, 4), (18, 4), (20, 0xc3), (21, 0x7c)] {
        let old = code[index];
        code[index] = wrong;
        assert!(!matches!(guard(&code).attempt_long_if(0), RowVerdict::Commit(_)));
        code[index] = old;
    }
}

#[test]
fn max_avail_uses_both_immediate_halves() {
    let mut code = [
        0x9a, 3, 3, 7, 0, 0x83, 0xfa, 5, 0x7c, 7, 0x7f, 11, 0x3d, 0x30, 0x57, 0x73, 6,
        0xc7, 6, 0x50, 0, 3, 0,
    ];
    let mut e = guard(&code);
    assert!(matches!(e.attempt_long_if(0), RowVerdict::Commit(6)));
    assert_eq!(e.found.conds[&0], (23, "  if MaxAvail < 350000 then".into(), 17));
    assert!(!e.consumed.contains(&6));
    code[3] = 8;
    assert!(!matches!(guard(&code).attempt_long_if(0), RowVerdict::Commit(_)));
}
