#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn sample(src: &str, displacement: u8) -> Engine {
    let code = [
        0x80, 0xbe, 0xfd, 0xfd, 0, 0x74, 14, // cmp flag,0; je join
        0x8a, 0x86, 0xff, 0xfd, 0x30, 0xe4, // mov al,idx; xor ah,ah
        0xc4, 0x7e, 6, 0x26, 0x89, 5, // les di,dest; mov es:[di],ax
        0xeb, displacement, 0x90, 0x90,
    ];
    let ctx = SpanCtx {
        body_end: code.len() as i64,
        frame_locals: [(515, ("Flag".into(), "byte".into())), (513, ("Idx".into(), src.into()))].into(),
        slots: vec![ParamSlotMirror {
            offset: 6, size: 4, typename: "Word".into(), is_var: true,
            is_link: false, is_result: false, capacity: None,
        }],
        ..SpanCtx::default()
    };
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn local_flag_skips_widening_and_exit() {
    let mut engine = sample("byte", 2);
    assert!(matches!(engine.attempt_local_if(0), RowVerdict::Commit(6)));
    assert_eq!(engine.found.conds[&0], (21, "  if Flag <> 0 then".into(), 7));
    assert_eq!(engine.found.flats[&7].1, ["  A0 := Idx;"]);
    assert!(!engine.consumed.contains(&6));
    for mut bad in [sample("shortint", 2), sample("byte", 1)] {
        assert!(matches!(bad.attempt_local_if(0), RowVerdict::Next));
        assert!(bad.found.conds.is_empty());
    }
}
