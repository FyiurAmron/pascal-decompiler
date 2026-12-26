#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01, TPD0D57:261D. Rebase the slots and keep a long loop body.
fn example(previous: bool, same_exit: bool) -> (Engine, i64) {
    let mut code = Vec::new();
    if previous {
        code.extend([0x89, 0x46, 0xfc]); // earlier saved bound
    }
    let guard = code.len();
    code.extend([
        0x80, 0x7e, 6, 2, 0x74, 3, 0xe9, 0, 0,
        0xa0, 0x34, 0x12, 0x30, 0xe4, 0x89, 0x46, 0xfc,
        0xb8, 1, 0, 0x3b, 0x46, 0xfc, 0x7e, 3, 0xe9, 0, 0,
        0x89, 0x46, 0xfe, 0xeb, 3,
    ]);
    let step = code.len();
    code.extend([0xff, 0x46, 0xfe]);
    code.resize(code.len() + 130, 0x90);
    code.extend([0x8b, 0x46, 0xfe, 0x3b, 0x46, 0xfc, 0x74, 3, 0xe9, 0, 0]);
    let end = code.len();
    code.extend([0x90, 0x90]);
    for (after, target) in [
        (guard + 9, if same_exit { end } else { end + 1 }),
        (guard + 28, end),
        (end, step),
    ] {
        code[after - 2..after].copy_from_slice(&(target as i16 - after as i16).to_le_bytes());
    }
    let mut ctx = SpanCtx::default();
    ctx.allow_for = true;
    ctx.variables.insert(0x1234, ("S".into(), "string".into()));
    ctx.frame_locals.insert(2, ("I".into(), "word".into()));
    let insns = disassemble_rs(&code, 0, &Default::default());
    (Engine::new(insns, ctx, false), if previous { 4 } else { 3 })
}

#[test]
fn guarded_global_length_uses_signed_counter() {
    let (mut engine, pos) = example(false, true);
    assert!(matches!(engine.attempt_for_local(pos), RowVerdict::Commit(_)));
    let row = engine.found.fors.values().next().unwrap();
    assert_eq!(row.3, "  for I := 1 to Length(S) do");
    assert_eq!((row.4, row.5, row.6), (Some(2), true, Some(4)));
}

#[test]
fn reject_unrelated_guard_and_unclaimed_saved_bound() {
    for (previous, same_exit) in [(false, false), (true, true)] {
        let (mut engine, pos) = example(previous, same_exit);
        assert!(matches!(engine.attempt_for_local(pos), RowVerdict::Next));
    }
}

#[test]
fn shared_length_loops_keep_one_saved_slot() {
    let exe = tpdecomp_rs::mz::parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
    let unit = &exe.image[0x0d57 * 16..];
    let body = disassemble_rs(&unit[0x2393..0x31d3], 0x2393, &Default::default());
    let mut ctx = SpanCtx { allow_for: true, body_end: 0x31d3, ..Default::default() };
    ctx.frame_locals.insert(774, ("I".into(), "word".into()));
    ctx.frame_locals.insert(782, ("J".into(), "word".into()));
    ctx.variables.insert(0x3048, ("G".into(), "table".into()));
    ctx.table_layouts.insert(0x3048, (101, 4, "pointer".into(), None));
    ctx.pointer_layouts.insert(0x304c, [(9, ("string".into(), Some(28)))].into());
    ctx.variables.insert(0x15da, ("S".into(), "string".into()));
    ctx.variables.insert(0x14da, ("T".into(), "string".into()));
    let mut engine = Engine::new(body, ctx, false);
    for (addr, source) in [
        (0x23ce, "G[J]^.F0009"),
        (0x2626, "S"),
        (0x2b87, "S"),
        (0x2d30, "T"),
        (0x2f8f, "S"),
    ] {
        let pos = engine.by_addr[&addr];
        assert!(matches!(engine.attempt_for_local(pos), RowVerdict::Commit(_)), "{addr:x}");
        let row = &engine.found.fors[&addr];
        assert_eq!(row.3, format!("  for I := 1 to Length({source}) do"));
        assert_eq!(row.6, Some(2394));
    }
}
