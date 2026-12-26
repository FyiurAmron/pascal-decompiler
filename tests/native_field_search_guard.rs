#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::RecordLayoutMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// Static TPC 7.01, with T rebased to $1000:
// Again: I := 1; if T[I].A <= 0 then goto Done;
// if T[I].B = 0 then for J := 1 to 8 do
//   if (T[J].A = 0) and (T[J].B = 0) then begin
//     T[J].A := 0; T[J].B := T[I].A; J := 0; goto Again
//   end;
// Done: Inc(I)
fn search() -> Engine {
    let index = |d| [0x8a, 0x86, d, 0xfe, 0x30, 0xe4, 0x8b, 0xf8, 0xd1, 0xe7, 0xd1, 0xe7];
    let mut code = vec![0xc6, 0x86, 0xff, 0xfe, 1];
    code.extend(index(0xff));
    code.extend([0x83, 0xbd, 0, 0x10, 0, 0x7f, 3, 0xe9, 0x85, 0]);
    code.extend(index(0xff));
    code.extend([0x83, 0xbd, 2, 0x10, 0, 0x75, 0x72]);
    code.extend([0xc6, 0x86, 0xfe, 0xfe, 1, 0xeb, 4, 0xfe, 0x86, 0xfe, 0xfe]);
    for (field, skip) in [(0, 0x4d), (2, 0x3a)] {
        code.extend(index(0xfe));
        code.extend([0x83, 0xbd, field, 0x10, 0, 0x75, skip]);
    }
    code.extend(index(0xfe));
    code.extend([0x31, 0xc0, 0x89, 0x85, 0, 0x10]);
    code.extend(index(0xff));
    code.extend([0x8b, 0x95, 0, 0x10]);
    code.extend(index(0xfe));
    code.extend([0x89, 0x95, 2, 0x10, 0xc6, 0x86, 0xfe, 0xfe, 0, 0xe9, 0x67, 0xff]);
    code.extend([0x80, 0xbe, 0xfe, 0xfe, 8, 0x75, 0x95, 0xfe, 0x86, 0xff, 0xfe]);
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(257, ("I".into(), "byte".into()));
    ctx.frame_locals.insert(258, ("J".into(), "byte".into()));
    ctx.variables.insert(0x1000, ("T".into(), "record".into()));
    ctx.record_layouts.insert(0x1000, RecordLayoutMirror {
        count: 9, stride: 4, lo: 0,
        fields: vec![(0, "integer".into(), None), (2, "integer".into(), None)],
    });
    let mut e = Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false);
    assert!(matches!(e.attempt_ifield_word_goto(1), RowVerdict::Commit(9)));
    e
}

#[test]
fn shared_join_keeps_search_inside_second_field_guard() {
    let mut e = search();
    assert!(matches!(e.attempt_ifield_word_if(9), RowVerdict::Commit(16)));
    assert_eq!(e.found.conds[&27], (160, "  if T[I].F0002 = 0 then".into(), 46));
    assert!(!e.consumed.contains(&16));
}

#[test]
fn search_guard_requires_private_body_and_common_join() {
    let mut external = search();
    external.jumpers.insert(46, vec![160]);
    let mut different = search();
    different.found.gotos.get_mut(&5).unwrap().0 = 153;
    for mut e in [external, different] {
        assert!(matches!(e.attempt_ifield_word_if(9), RowVerdict::Next));
    }
}
