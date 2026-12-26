#![cfg(not(feature = "python"))]

use tpdecomp_rs::frame_layout::{partition_locals, trim_local_declarations, FrameEvidence};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn scan(code: &[u8]) -> Engine {
    let insns = disassemble_rs(code, 0, &Default::default());
    let mut ctx = SpanCtx {
        allow_for: true, g_plus: true, sub_sp: 144, body_end: code.len() as i64,
        frame_locals: partition_locals(&insns, 144, 0, &FrameEvidence::default()).unwrap().1,
        ..Default::default()
    };
    ctx.program_gaps.insert(0x861a, 60);
    Engine::new(insns, ctx, false)
}

// TPC 7 G+ P068B. Preserve the three distinct setups and both branch
// encodings, shortening the bodies to a call and a frame-local update.
fn word_loop(source: &[u8], zero: bool, near: bool) -> Vec<u8> {
    let mut code = source.to_vec();
    code.extend([0x89, 0x86, 0x70, 0xff]);
    if zero { code.extend([0x31, 0xc0]); } else { code.extend([0xb8, 1, 0]); }
    code.extend([0x3b, 0x86, 0x70, 0xff]);
    if near { code.extend([0x76, 3, 0xe9, 0, 0]); } else { code.extend([0x77, 0]); }
    let init = code.len();
    code.extend([0x89, 0x46, 0xfe, 0xeb, 3, 0xff, 0x46, 0xfe]);
    code.extend([0xe8, 0, 2, 0xff, 0x86, 0x72, 0xff]);
    if near { code.extend([0x90; 128]); }
    code.extend([0x8b, 0x46, 0xfe, 0x3b, 0x86, 0x70, 0xff]);
    if near {
        code.extend([0x74, 3, 0xe9, 0, 0]);
        let exit = code.len();
        code[init - 2..init].copy_from_slice(&((exit - init) as i16).to_le_bytes());
        code[exit - 2..].copy_from_slice(&((init + 5) as i16 - exit as i16).to_le_bytes());
    } else {
        let size = (code.len() + 2 - init) as u8;
        code[init - 1] = size;
        code.extend([0x75, 5u8.wrapping_sub(size)]);
    }
    code
}

#[test]
fn adjacent_loops_reuse_one_word_without_moving_the_body_locals() {
    let mut code = vec![0xeb, 6, 0xa1, 0x4a, 0x86, 0x89, 0x46, 0xf6];
    let mut starts = Vec::new();
    for (source, zero, near) in [
        (&[0xa1, 0x46, 0x86, 0x48][..], true, false),
        (&[0xa1, 0x48, 0x86][..], false, false),
        (&[0x8b, 0x46, 0xf6, 0x48][..], true, false),
        (&[0xa1, 0x48, 0x86][..], false, true),
        (&[0x8b, 0x46, 0xf6, 0x48][..], true, true),
    ] {
        starts.push(code.len() as i64);
        code.extend(word_loop(source, zero, near));
    }
    starts.push(code.len() as i64);
    let mut e = scan(&code);
    for (i, text) in [
        "0 to W8646.A[0] - 1", "1 to W8648.A[0]", "0 to L10 - 1",
        "1 to W8648.A[0]", "0 to L10 - 1",
    ].iter().enumerate() {
        let start = starts[i];
        let pos = e.by_addr[&start];
        let RowVerdict::Commit(body) = e.attempt_for_local(pos) else { panic!("loop {i}") };
        let row = &e.found.fors[&start];
        assert_eq!(row.3, format!("  for L2 := {text} do"));
        assert_eq!((row.2, row.4, row.6), (starts[i + 1], Some(2), Some(144)));
        assert!(!e.consumed.contains(&body) && !e.consumed.contains(&(body + 1)));
    }
    assert_eq!(e.ctx.index_views.len(), 2);
    assert!(e.ctx.index_views["W8646"].ends_with("absolute F861A"));
    let mut decls = vec![];
    trim_local_declarations(&e.insns, &e.ctx, &e.found, &[], 0, &mut decls, true,
        &FrameEvidence::default()).unwrap();
    assert_eq!(decls.iter().map(|d| d.2).sum::<i64>(), 142);
    assert_eq!(decls.last().unwrap().0, "L142");
}

#[test]
fn reject_aliases_mismatched_edges_and_short_storage_before_installing_views() {
    for case in 0..11 {
        let mut code = word_loop(&[0xa1, 0x46, 0x86, 0x48], true, false);
        let end = code.len();
        match case {
            0 => code[end - 4] ^= 2, // different comparison slot
            1 => code[15] -= 1, // wrong zero-trip exit
            2 => code[end - 1] += 1,
            3 => code[end - 11] = 0x70, // Inc(saved)
            4 => code.extend([0x8b, 0x86, 0x70, 0xff]),
            9 => code[24..27].copy_from_slice(&[0xff, 0x46, 0xfe]), // Inc(counter)
            10 => code.extend([0x89, 0x86, 0x70, 0xff]), // unrelated store
            _ => {}
        }
        let mut e = scan(&code);
        match case {
            5 => { e.ctx.program_gaps.insert(0x861a, 45); }
            6 => { e.jumpers.get_mut(&21).unwrap().push(0); }
            7 => e.ctx.frame_locals.get_mut(&2).unwrap().1 = "byte".into(),
            8 => e.insns[1].reloc = true,
            _ => {}
        }
        assert_eq!(e.attempt_for_local(0), RowVerdict::Next, "case {case}");
        assert!(e.consumed.is_empty() && e.found.fors.is_empty() && e.ctx.index_views.is_empty());
    }
}

#[test]
fn earlier_read_prevents_hiding_the_bound() {
    let mut code = vec![0x8b, 0x86, 0x70, 0xff];
    code.extend(word_loop(&[0x8b, 0x46, 0xf6, 0x48], true, true));
    let mut e = scan(&code);
    assert_eq!(e.attempt_for_local(1), RowVerdict::Next);
    assert!(e.found.fors.is_empty() && e.consumed.is_empty());
}
