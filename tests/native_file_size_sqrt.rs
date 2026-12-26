#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::HelperMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0 {$G+,I-}: TPD0176:1083 and TPD0C6B:11006, including the
// following reload. Only the frame displacement and its width differ.
fn example(depth: i64) -> Engine {
    let mut code = match depth {
        128 => vec![0x8d, 0x7e, 0x80],
        138 => vec![0x8d, 0xbe, 0x76, 0xff],
        _ => unreachable!(),
    };
    code.extend([
        0x16, 0x57, 0x9a, 0x0b, 0x1c, 0x34, 0x1a, 0x9a, 0x5a, 0x15, 0x34, 0x1a,
        0x9a, 0x0d, 0x16, 0x34, 0x1a, 0x9a, 0x66, 0x15, 0x34, 0x1a,
        0x2d, 1, 0, 0x83, 0xda, 0, 0xa2, 0xcd, 4, 0xa0, 0xcd, 4,
    ]);
    let mut ctx = SpanCtx {
        system_seg: Some(0x1a34), rtl_safe: true, bundle_rows: true, io_bare: true,
        g_plus: true, body_end: code.len() as i64, ..Default::default()
    };
    ctx.frame_locals.insert(depth, (format!("L{depth}"), "file".into()));
    ctx.variables.insert(0x4cd, ("Side".into(), "shortint".into()));
    for (offset, name, pops) in [
        (0x1c0b, "file_size", 4), (0x1546, "real_mul", 0),
        (0x160d, "real_sqrt", 0), (0x1566, "real_round", 0),
    ] {
        ctx.helpers.insert(offset, HelperMirror {
            name: name.into(), pops, framed: false, note: String::new(),
        });
    }
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn rounds_file_size_root_and_stops_before_reload() {
    for depth in [128, 138] {
        let mut engine = example(depth);
        assert!(matches!(engine.attempt_real_trunc_store(0), RowVerdict::Commit(10)));
        assert_eq!(engine.found.flats[&0], (engine.insns[10].addr,
            vec![format!("  Side := Round(Sqrt(FileSize(L{depth}))) - 1;")]));
        assert_eq!(engine.ctx.i_minus, [true]);
        assert!(!engine.consumed.contains(&10));
    }
}

#[test]
fn preserves_checked_surroundings() {
    let mut engine = example(128);
    engine.ctx.io_bare = false;
    assert!(matches!(engine.attempt_real_trunc_store(0), RowVerdict::Commit(10)));
    assert_eq!(engine.found.flats[&0].1, ["  {$I-} Side := Round(Sqrt(FileSize(L128))) - 1; {$I+}"]);
}

#[test]
fn rejects_mismatched_operands_and_interior_entries() {
    for case in 0..8 {
        let mut engine = example(138);
        match case {
            0 => engine.ctx.frame_locals.get_mut(&138).unwrap().1 = "text".into(),
            1 => engine.insns[4].far_call = Some((1, 0x155a)),
            2 => engine.insns[5].far_call = Some((1, 0x160d)),
            3 => engine.insns[8].raw[2] = 1,
            4 => engine.ctx.variables.get_mut(&0x4cd).unwrap().1 = "word".into(),
            5 => engine.jumpers.entry(engine.insns[7].addr).or_default().push(90),
            6 => engine.insns[7].reloc = true,
            _ => engine.insns[6].far_call = Some((1, 0x1566)),
        }
        assert!(matches!(engine.attempt_real_trunc_store(0), RowVerdict::Next), "case {case}");
        assert!(engine.found.flats.is_empty() && engine.consumed.is_empty() && engine.ctx.i_minus.is_empty());
    }
}
