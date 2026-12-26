#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{HelperMirror, RecordLayoutMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, OTCHLAN TPD17C6: the string jump bypasses the indexed
// comparison, while the signed field jump skips the WriteLn. Substitute
// a one-byte body here to isolate the two short branches.
fn example(first_skip: u8, last_opcode: u8) -> Engine {
    let code = [
        0x8d, 0xbe, 0xf2, 0xfb, 0x16, 0x57, 0xbf, 0xd8, 0x2e, 0x0e, 0x57,
        0x9a, 0x5b, 0x0b, 0xae, 0x1b, 0x75, first_skip,
        0x8a, 0x86, 0xff, 0xfd, 0x30, 0xe4, 0xba, 15, 0, 0xf7, 0xe2, 0x8b, 0xf8,
        0x83, 0xbd, 0xc5, 0x46, 0, last_opcode, 1, 0x90,
    ];
    let mut ctx = SpanCtx {
        body_end: code.len() as i64, system_seg: Some(0x1bae), rtl_safe: true,
        ..Default::default()
    };
    ctx.helpers.insert(0xb5b, HelperMirror {
        name: "str_eq".into(), pops: 8, framed: false, note: String::new(),
    });
    ctx.record_text.insert(0x2ed8, b"0;".to_vec());
    ctx.frame_locals.insert(1038, ("S".into(), "string".into()));
    ctx.frame_locals.insert(513, ("I".into(), "byte".into()));
    ctx.variables.insert(0x46d0, ("Items".into(), "record".into()));
    ctx.record_layouts.insert(0x46d0, RecordLayoutMirror {
        count: 210, stride: 15, lo: 1, fields: vec![(4, "integer".into(), None)],
    });
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn string_jump_enters_body_and_signed_field_skips_it() {
    let mut e = example(20, 0x7e);
    assert!(matches!(e.attempt_str_eq_local(0), RowVerdict::Commit(15)));
    assert_eq!(e.found.ors[&0], (38, 39, vec![
        "  if (S <> '0;') or (Items[I].F0004 > 0) then".to_string(),
    ]));
    assert_eq!(e.found.order, [0x2ed8]);
}

#[test]
fn different_landing_or_unsigned_skip_keeps_string_condition_separate() {
    for mut e in [example(21, 0x7e), example(20, 0x76)] {
        assert!(matches!(e.attempt_str_eq_local(0), RowVerdict::Commit(8)));
        assert!(e.found.ors.is_empty());
        assert_eq!(e.found.conds[&0].1, "  if S = '0;' then");
    }
}
