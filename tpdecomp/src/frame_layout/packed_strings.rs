//! TPC aligns the base of a local array, but packs its short strings
//! at capacity + 1. Separate string declarations would round each base.

use super::{BTreeSet, FrameEvidence, Region};

pub(super) fn runs(
    fixed: &[Region], evidence: &FrameEvidence, scalars: &[Region], used: &BTreeSet<i64>,
) -> Vec<Region> {
    let rows: BTreeSet<_> = fixed.iter().copied()
        .filter(|r| r.size() >= 3 && r.size() % 2 == 1)
        .collect();
    let mut packed = Vec::new();
    let mut next = rows.iter().rev().peekable();
    while let Some(&first) = next.next() {
        if first.hi % 2 != 0 {
            continue;
        }
        let stride = first.size();
        let mut run = Region { kind: "rows", ..first };
        while let Some(row) = next.next_if(|r| r.size() == stride && r.hi == run.lo - 1) {
            run.lo = row.lo;
        }
        if run.size() == stride {
            continue;
        }
        // An address or a scalar inside the payload could belong to a
        // different local. A byte at a row's base is its length.
        let interior = |depth: i64| run.contains(depth) && (run.hi - depth) % stride != 0;
        if used.range(run.lo..=run.hi).any(|&d| interior(d))
            || scalars.iter().any(|r| run.overlaps(*r) && (r.kind != "byte" || interior(r.hi)))
            || evidence.caps.iter().any(|(&d, &cap)| {
                run.overlaps(Region::new(d, cap + 1, "string")) && (cap + 1 != stride || interior(d))
            })
            || evidence.buffers.iter().any(|(&d, &size)| run.overlaps(Region::new(d, size, "buf")))
            || evidence.pointers.range(run.lo..=run.hi + 3).next().is_some()
            || evidence.files.range(run.lo..=run.hi + 255).next().is_some()
            || evidence.untyped.range(run.lo..=run.hi + 127).next().is_some()
        {
            continue;
        }
        packed.push(run);
    }
    packed
}

#[cfg(test)]
mod tests {
    use super::super::{
        linked_frame_evidence_for_dialect, prepare_local_declarations, trim_local_declarations,
        FrameEvidence,
    };
    use crate::model::HelperMirror;
    use crate::s1b::{Engine, RowVerdict, SpanCtx};
    use crate::s6::{disassemble_rs, MInsn};

    fn copy(code: &mut Vec<u8>, depth: i16, cap: u8, literal: u8) {
        code.extend([0xbf, literal, 0, 0x0e, 0x57, 0x8d]);
        let [lo, hi] = (-depth).to_le_bytes();
        if depth <= 128 {
            code.extend([0x7e, lo]);
        } else {
            code.extend([0xbe, lo, hi]);
        }
        code.extend([0x16, 0x57, 0x6a, cap, 0x9a, 42, 0, 7, 0]);
    }

    fn evidence(code: &[u8]) -> (Vec<MInsn>, FrameEvidence) {
        let body = disassemble_rs(code, 0, &Default::default());
        let facts = linked_frame_evidence_for_dialect(
            &body, &[(42, "str_insert".into())].into(), &Default::default(),
            &Default::default(), 0, None, true,
        );
        (body, facts)
    }

    #[test]
    fn packed_rows_preserve_short_and_long_displacements() {
        // TPC 7 {$G+,S-}, TPD0C6B:P0C3E. ENTER 578; an odd-sized
        // array follows a Byte at BP-59 and precedes 258 bytes of pad.
        let mut code = Vec::new();
        for i in 0..9 {
            copy(&mut code, 320 - 29 * i, 28, 8 + i as u8 * 4);
        }
        code.extend([0xc6, 0x46, 0xc5, 0, 0xc6, 0x46, 0xe2, 0, 0xc6, 0x86, 0xc0, 0xfe, 0]);
        for i in 1..8 {
            copy(&mut code, 320 - 29 * i, 28, 40 + i as u8 * 4);
        }
        code.extend([0xc6, 0x46, 0xa8, 0]);
        let (body, mut facts) = evidence(&code);
        let (mut decls, locals, ok) = prepare_local_declarations(&body, 578, 0, &mut facts);
        assert!(ok);
        assert_eq!(decls.iter().map(|d| d.2).sum::<i64>(), 578);
        assert_eq!(decls[decls.len() - 3], ("L59".into(), "Byte".into(), 1));
        assert_eq!(decls[decls.len() - 2], ("Rows320".into(), "array[1..9] of string[28]".into(), 261));
        assert_eq!(decls.last().unwrap().2, 258);
        let mut ctx = SpanCtx {
            g_plus: true, rtl_safe: true, system_seg: Some(7), sub_sp: 578,
            body_end: code.len() as i64, frame_locals: locals,
            frame_caps: facts.caps.iter().map(|(&d, &cap)| (d, cap)).collect(), ..Default::default()
        };
        ctx.helpers.insert(42, HelperMirror {
            name: "str_insert".into(), pops: 10, framed: false, note: String::new(),
        });
        for i in 0..16 {
            ctx.record_text.insert(8 + i * 4, b"abc".to_vec());
        }
        let mut e = Engine::new(body, ctx, false);
        let mut pos = 0;
        for row in (1..=9).chain(2..=8) {
            let addr = e.insns[pos as usize].addr;
            assert_eq!(e.attempt_lea_assign(pos), RowVerdict::Commit(pos + 8));
            assert_eq!(e.found.flats[&addr].1, [format!("  Rows320[{row}] := 'abc';")]);
            pos += 8;
            if row == 9 {
                for line in ["  L59 := 0;", "  L30 := 0;", "  Rows320[1] := '';"] {
                    let addr = e.insns[pos as usize].addr;
                    assert_eq!(e.attempt_byte_const(pos), RowVerdict::Commit(pos + 1));
                    assert_eq!(e.found.flats[&addr].1, [line]);
                    pos += 1;
                }
            }
        }
        assert_eq!(e.attempt_byte_const(pos), RowVerdict::Commit(pos + 1));
        assert_eq!(e.found.flats[&e.insns[pos as usize].addr].1, ["  Rows320[9] := '';"]);
        assert_eq!(e.found.order.len(), 16);
        let source = ["  Rows320[2] := 'abc';".into()];
        e.ctx.frame_ws = vec![1];
        trim_local_declarations(&e.insns, &e.ctx, &e.found, &source, 0, &mut decls, ok, &facts).unwrap();
        assert_eq!(decls.iter().map(|d| d.2).sum::<i64>(), 322);
        assert_eq!(decls.last().unwrap().2, 2);
        e.ctx.frame_ws = vec![2];
        assert_eq!(trim_local_declarations(
            &e.insns, &e.ctx, &e.found, &source, 0, &mut decls, ok, &facts,
        ), Err("temps"));
    }

    #[test]
    fn require_adjacent_proven_slots_and_an_aligned_base() {
        let mut code = Vec::new();
        copy(&mut code, 36, 8, 8);
        copy(&mut code, 27, 8, 12);
        let (body, mut facts) = evidence(&code);
        let (decls, names, _) = prepare_local_declarations(&body, 40, 18, &mut facts);
        assert_eq!(decls[0], ("Rows36".into(), "array[1..2] of string[8]".into(), 18));
        assert_eq!(names[&27].0, "Rows36[2]");
        for case in 0..7 {
            let mut f = facts.clone();
            let mut temps = 0;
            match case {
                0 => { f.caps.remove(&27); }
                1 => { f.caps.insert(27, 7); }
                2 => { f.words.insert(25); }
                3 => { f.arrays.insert((36, 9), 2); }
                4 => { f.buffers.insert(28, 4); }
                5 => temps = 20,
                _ => { f.caps.insert(23, 3); }
            }
            let (decls, _, _) = prepare_local_declarations(&body, 40, temps, &mut f);
            assert!(!decls.iter().any(|d| d.0.starts_with("Rows")), "case {case}");
        }
        for (a, b) in [(35, 26), (36, 25)] {
            let mut code = Vec::new();
            copy(&mut code, a, 8, 8);
            copy(&mut code, b, 8, 12);
            let (body, mut facts) = evidence(&code);
            let (decls, _, _) = prepare_local_declarations(&body, 40, 0, &mut facts);
            assert!(!decls.iter().any(|d| d.0.starts_with("Rows")));
        }
    }
}
