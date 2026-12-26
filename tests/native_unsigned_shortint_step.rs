#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn example(bytes: &[u8]) -> Engine {
    let mut ctx = SpanCtx { body_end: bytes.len() as i64, ..Default::default() };
    ctx.variables.insert(0x50, ("S".into(), "shortint".into()));
    Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
}

#[test]
fn unsigned_shortint_read_preserves_ax_arithmetic() {
    // Static TPC 7.01, var S: ShortInt; S := Byte(S) + 1; etc.
    for (op, expression) in [
        (&[0x40][..], "Byte(S) + 1"),
        (&[0x48], "Byte(S) - 1"),
        (&[0x40, 0x40], "Byte(S) + 2"),
        (&[0x48, 0x48], "Byte(S) - 2"),
        (&[0x05, 3, 0], "Byte(S) + 3"),
        (&[0x2d, 255, 0], "Byte(S) - 255"),
    ] {
        let mut code = vec![0xa0, 0x50, 0, 0x30, 0xe4];
        code.extend_from_slice(op);
        code.extend_from_slice(&[0xa2, 0x50, 0]);
        let mut engine = example(&code);
        assert!(matches!(engine.attempt_byte_self_arith(0),
            RowVerdict::Commit(stop) if stop == engine.insns.len() as i64));
        assert_eq!(engine.found.flats[&0], (code.len() as i64, vec![format!("  S := {expression};")]));
    }
}

#[test]
fn shortint_step_distinguishes_signed_and_memory_forms() {
    let mut signed = example(&[0xa0, 0x50, 0, 0x98, 0x40, 0xa2, 0x50, 0]);
    assert!(matches!(signed.attempt_byte_self_arith(0), RowVerdict::Commit(4)));
    assert_eq!(signed.found.flats[&0].1[0], "  S := S + 1;");
    let mut direct = example(&[0xfe, 0x06, 0x50, 0]); // Inc(S)
    assert!(matches!(direct.attempt_byte_self_arith(0), RowVerdict::Next));
    let mut other = example(&[0xa0, 0x50, 0, 0x30, 0xe4, 0x40, 0xa2, 0x51, 0]);
    other.ctx.variables.insert(0x51, ("T".into(), "shortint".into()));
    assert!(matches!(other.attempt_byte_self_arith(0), RowVerdict::Next));
}
