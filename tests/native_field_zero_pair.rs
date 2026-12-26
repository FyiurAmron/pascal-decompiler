#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::RecordLayoutMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, FPAIR.PAS: T is array[0..8] of record A, B: Word end.
// for J := 1 to 8 do if (T[J].A <> 0) and (T[J].B = 0) then begin
//   T[I].A := X; T[I].B := T[J].A; Exit
// end;
// I := 2;
// Starts at the first test; the counter step precedes this slice.
const BODY: [u8; 96] = [
    0x8a, 0x46, 0xfe, 0x30, 0xe4, 0x8b, 0xf8, 0xd1, 0xe7, 0xd1, 0xe7, 0x83,
    0xbd, 0x50, 0x00, 0x00, 0x74, 0x44, 0x8a, 0x46, 0xfe, 0x30, 0xe4, 0x8b,
    0xf8, 0xd1, 0xe7, 0xd1, 0xe7, 0x83, 0xbd, 0x52, 0x00, 0x00, 0x75, 0x32,
    0x8b, 0x56, 0x08, 0x8a, 0x46, 0xff, 0x30, 0xe4, 0x8b, 0xf8, 0xd1, 0xe7,
    0xd1, 0xe7, 0x89, 0x95, 0x50, 0x00, 0x8a, 0x46, 0xfe, 0x30, 0xe4, 0x8b,
    0xf8, 0xd1, 0xe7, 0xd1, 0xe7, 0x8b, 0x95, 0x50, 0x00, 0x8a, 0x46, 0xff,
    0x30, 0xe4, 0x8b, 0xf8, 0xd1, 0xe7, 0xd1, 0xe7, 0x89, 0x95, 0x52, 0x00,
    0xeb, 0x0a, 0x80, 0x7e, 0xfe, 0x08, 0x75, 0xa1, 0xc6, 0x46, 0xff, 0x02,
];

fn example(code: &[u8]) -> Engine {
    let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
    ctx.variables.insert(0x50, ("T".into(), "record".into()));
    ctx.record_layouts.insert(0x50, RecordLayoutMirror {
        count: 9, stride: 4, lo: 0,
        fields: vec![(0, "word".into(), None), (2, "word".into(), None)],
    });
    Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false)
}

#[test]
fn field_pair_keeps_exit_inside_the_body() {
    let mut engine = example(&BODY);
    assert!(matches!(engine.attempt_ifield_word_if(0), RowVerdict::Commit(14)));
    assert_eq!(engine.found.conds[&0], (
        86, "  if (T[J].F0000 <> 0) and (T[J].F0002 = 0) then".into(), 36,
    ));
}

#[test]
fn field_pair_requires_a_shared_skip_and_private_header() {
    for (offset, replacement) in [(35, 0x38), (91, 0xb6), (85, 6)] {
        let mut code = BODY;
        // Diverging skips, external entry to second test, or a jump past
        // the body that does not reach the procedure exit.
        code[offset] = replacement;
        assert!(matches!(example(&code).attempt_ifield_word_if(0), RowVerdict::Next));
    }
}
