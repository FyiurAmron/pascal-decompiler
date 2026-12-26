#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn slot(offset: i64, size: i64, typename: &str, is_var: bool) -> ParamSlotMirror {
    ParamSlotMirror {
        offset, size, typename: typename.into(), is_var,
        capacity: None, is_link: false, is_result: false,
    }
}

fn example() -> Engine {
    // Static TPC 7.01, {$F+}: P(G, F(X, 4), 2, A, B, W); followed by
    // two short-circuit gotos. The skipped body is immaterial here.
    let mut code = vec![
        0xbf, 0x50, 0, 0x1e, 0x57, 0xff, 0xb6, 0xfe, 0xfe, 0xb0, 4, 0x50,
        0x0e, 0xe8, 0x7d, 0xff, 0x50, 0xb8, 2, 0, 0x50,
        0x8d, 0xbe, 0xfd, 0xfe, 0x16, 0x57, 0x8d, 0xbe, 0xfc, 0xfe, 0x16, 0x57,
        0x8d, 0xbe, 0xfa, 0xfe, 0x16, 0x57, 0x0e, 0xe8, 0x84, 0xff,
        0x80, 0xbe, 0xfd, 0xfe, 0, 0x74, 9, 0x80, 0xbe, 0xfc, 0xfe, 0, 0x74, 2, 0xeb, 17,
        0x80, 0xbe, 0xfd, 0xfe, 0, 0x74, 10, 0x80, 0xbe, 0xfc, 0xfe, 0, 0x75, 3, 0xe9, 0xac, 0,
    ];
    code.extend([0x90; 173]);
    let mut ctx = SpanCtx {
        body_start: 0x73, body_end: 0x73 + code.len() as i64,
        spans: vec![0, 0x22], ..Default::default()
    };
    ctx.variables.insert(0x50, ("G".into(), "string".into()));
    ctx.results.insert(0, "Word".into());
    ctx.params.insert(0, vec![slot(8, 2, "Word", false), slot(6, 2, "Byte", false)]);
    ctx.params.insert(0x22, vec![
        slot(22, 4, "string", false), slot(20, 2, "Word", false), slot(18, 2, "Word", false),
        slot(14, 4, "Byte", true), slot(10, 4, "Byte", true), slot(6, 4, "Word", true),
    ]);
    for (depth, name, kind) in [(258, "X", "integer"), (259, "A", "byte"),
                                (260, "B", "byte"), (262, "W", "word")] {
        ctx.frame_locals.insert(depth, (name.into(), kind.into()));
    }
    Engine::new(disassemble_rs(&code, 0x73, &Default::default()), ctx, false)
}

#[test]
fn nested_result_with_frame_outputs_and_flag_tests() {
    let mut e = example();
    assert!(matches!(e.attempt_param_call(0), RowVerdict::Commit(32)));
    assert_eq!(e.found.flats[&0x73].1[0], "  P0022(G, P0000(X, 4), 2, A, B, W);");
    assert_eq!(e.found.gotos[&0x9e].1, "  if (A <> 0) and (B <> 0) then goto L00BF;");
    assert_eq!(e.found.gotos[&0xae].1, "  if (A <> 0) and (B = 0) then goto L016B;");
}

#[test]
fn nested_result_requires_typed_outputs_and_closed_guards() {
    let mut e = example();
    e.ctx.params.get_mut(&0x22).unwrap()[5].is_var = false;
    assert!(matches!(e.attempt_param_call(0), RowVerdict::Next));
    let mut e = example();
    e.jumpers.insert(0xae, vec![0x70]);
    assert!(matches!(e.attempt_param_call(0), RowVerdict::Commit(22)));
    assert!(e.found.gotos.is_empty());
}
