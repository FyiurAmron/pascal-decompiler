//! G+ nested byte tests and transfers to Mem. The compiler saves the
//! scaled row in DX, evaluates the column, then fetches the static link.
use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s6::MInsn;

// Keep the order recorded by index_expr: the saved row is the right
// operand of the Pascal sum. Changing that order changes register use.
fn row_index(code: &[MInsn], reg: u8) -> Option<(Expr, usize)> {
    let index = parse(code, LiveDi::None)?;
    if index.reg != reg || !index.uses_dx { return None }
    let Expr::Add(column, product) = &index.expr else { return None };
    let Expr::Scale(row, pitch) = product.as_ref() else { return None };
    let word = |e: &Expr| matches!(e, Expr::Leaf(Source::Frame(_), Widen::Word));
    let pair = |e: &Expr| matches!(e, Expr::Add(a, b) if word(a) && word(b));
    if *pitch <= 3 || (*pitch as u64).is_power_of_two() || !(word(row) || pair(row)) {
        return None;
    }
    if !pair(column) {
        let Expr::Add(product, last) = column.as_ref() else { return None };
        let Expr::Scale(twice, 3) = product.as_ref() else { return None };
        let Expr::Scale(base, 2) = twice.as_ref() else { return None };
        let Expr::Offset(byte, delta) = base.as_ref() else { return None };
        if !word(last) || !index.uses_si || delta.abs() < 3 || delta.abs() > 32767
            || !matches!(byte.as_ref(), Expr::Leaf(Source::Frame(_), Widen::Unsigned))
        {
            return None;
        }
    }
    // Reject extra register moves, folded INC/DEC chains and IMUL by
    // two: TPC uses a single shift before the SI triple.
    let row_len = if word(row) { 1 } else { 3 };
    let column_len = if pair(column) { 2 } else { 8 };
    if index.end != row_len + column_len + 2 + usize::from(reg == 7)
        || index.uses_si && code[row_len + 4].raw != [0xd1, 0xe0]
    {
        return None;
    }
    // A DI destination comes from MOV DI,AX after the DX join.
    let last = index.end.checked_sub(1)?;
    if reg == 7 && code[last].raw != [0x8b, 0xf8] { return None }
    Some((index.expr, index.end))
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    // TPC 7.0 {$G+,S-,I-}: recompiling the nested procedure with these
    // expressions and declarations reproduced all 220 bytes at 01A9h,
    // including both zero-based Word loops and their near back edges.
    fn example() -> Engine {
        let exe = include_bytes!("../../corpus/DIGIWARR.EXE");
        let image = &exe[0x14f0..];
        let code = crate::s6::disassemble_rs(&image[0x1ad..0x281], 0x1ad, &Default::default());
        let slots = [(10, "Word"), (8, "Word"), (6, "Byte"), (4, "Word")]
            .into_iter().map(|(offset, ty)| ParamSlotMirror {
                offset, size: 2, typename: ty.into(), is_link: offset == 4,
                is_var: false, is_result: false, capacity: None,
            }).collect();
        let frame = crate::nested::frame_of(&[
            ("L1672".into(), "Pointer".into(), 4),
            ("L6156".into(), "array[0..4479] of Byte".into(), 4480),
        ]);
        Engine::new(code, SpanCtx {
            slots, spans: vec![0x1a9], body_start: 0x1ad, body_end: 0x281,
            sub_sp: 4, g_plus: true, compose: true, allow_for: true,
            frame_locals: [(2, ("L2".into(), "word".into())), (4, ("L4".into(), "word".into()))].into(),
            outer_frames: [(0x1a9, frame)].into(), ..Default::default()
        }, false)
    }

    #[test]
    fn nested_guard_and_both_mem_sources() {
        let mut e = example();
        assert!(crate::s1b_drive::shapes(&mut e, false));
        let index = "(A0 + L4) + (A1 + L2) * 320";
        let cell = "L6156[((A2 - 48) * 2 * 3 + L4) + L2 * 320]";
        assert_eq!(e.found.fors[&0x1ad].3, "  for L2 := 0 to 13 do");
        assert_eq!(e.found.fors[&0x1b7].3, "  for L4 := 0 to 5 do");
        assert_eq!(e.found.conds[&0x1c1].1, format!("  if {cell} = 0 then"));
        assert_eq!(e.found.elses[&0x1c1], (0x22b, 0x26f, 0x229));
        assert_eq!(e.found.flats[&0x1ea].1, [
            format!("  Mem[$A000:{index}] := TBytes0(L1672^)[{index}];"),
        ]);
        assert_eq!(e.found.flats[&0x22b].1, [format!("  Mem[$A000:{index}] := {cell};")]);
        assert_eq!(e.ctx.index_views["TBytes0"], "type:array[0..65519] of Byte");
        assert_eq!(e.consumed.len(), e.insns.len());
        assert!(crate::span_text::structure_span(&e.insns, &e.found, 0x1ad, 0x281).is_some());
    }

    #[test]
    fn source_and_destination_have_independent_indices() {
        let mut e = example();
        let pos = e.by_addr[&0x1ea];
        let start = pos as usize;
        e.insns[start + 11].raw[2] = 0xb8;
        e.insns[start + 15].raw[2..].copy_from_slice(&200u16.to_le_bytes());
        assert!(e.segment_memory(pos).is_some());
        assert_eq!(e.found.flats[&0x1ea].1, [
            "  Mem[$B800:(A0 + L4) + (A1 + L2) * 200] := TBytes0(L1672^)[(A0 + L4) + (A1 + L2) * 320];",
        ]);
    }

    #[test]
    fn require_typed_owner_and_uninterrupted_addresses() {
        for case in 0..8 {
            let mut e = example();
            let pos = e.by_addr[&if case < 2 { 0x1c1 } else { 0x1ea }];
            let i = pos as usize;
            match case {
                0 => e.ctx.slots.truncate(3),
                1 => e.ctx.outer_frames.get_mut(&0x1a9).unwrap().get_mut(&6156).unwrap().1 = "word".into(),
                2 => e.ctx.outer_frames.get_mut(&0x1a9).unwrap().get_mut(&1672).unwrap().1 = "word".into(),
                3 => e.insns[i + 2].reloc = true,
                4 => { e.label_addrs.insert(e.insns[i + 5].addr); }
                5 => e.insns[i + 10].raw[2] = 5,
                6 => e.ctx.g_plus = false,
                _ => { e.ctx.unlifted_sites.insert(e.insns[i + 12].addr); }
            }
            assert_eq!(e.segment_memory(pos), None, "case {case}");
            assert!(e.consumed.is_empty() && e.ctx.index_views.is_empty());
        }
    }
}

impl Engine {
    pub(super) fn indexed_memory(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let (expr, start) = row_index(code, 0)?;
        let hops = crate::nested::row::links(&code[start..])?;
        let mut at = start + hops;
        let pointer = match code.get(at)?.raw.as_slice() {
            [0x36, 0xc4, operand @ ..] if operand.first()? & 0x38 == 0x38 => {
                let disp = crate::far_record::disp(operand)?;
                let (name, kind) = self.ancestor_local(hops, disp)?;
                if kind != "pointer" { return None }
                at += 1;
                Some(name)
            }
            _ => None,
        };
        if code.get(at)?.raw != [3, 0xf8] { return None }
        let access = code.get(at + 1)?;
        let index = self.render_index_expr(&expr)?;
        let mut view = None;
        let mut guard = None;
        let source = if let Some(pointer) = pointer {
            if access.raw != [0x26, 0x8a, 0x0d] { return None }
            // TPC's maximum array size. Unlike THeapBytes this cast has
            // no lower-bound adjustment in the ES:[DI] load.
            let ty = "type:array[0..65519] of Byte";
            if self.ctx.index_views.get("TBytes0").is_some_and(|prior| prior != ty) { return None }
            view = Some(("TBytes0".to_owned(), ty.to_owned()));
            format!("TBytes0({pointer}^)[{index}]")
        } else {
            let (disp, 1) = crate::ancestor_arrays::field_access(access)? else { return None };
            let (name, kind) = self.ancestor_local(hops, disp)?;
            let bound = kind.strip_prefix("array[0..")?.strip_suffix("] of Byte")?.parse::<u16>().ok()?;
            if i64::from(bound) >= -disp || (access.raw[2] & 0xc0 == 0x40) != i8::try_from(disp).is_ok() {
                return None;
            }
            match access.raw.as_slice() {
                [0x36, 0x8a, 0x4d | 0x8d, ..] => {}
                [0x36, 0x80, 0x7d | 0xbd, .., n] => guard = Some(*n),
                _ => return None,
            }
            format!("{name}[{index}]")
        };
        at += 2;
        let closed = |end: usize| {
            let span = code.get(..end)?;
            if span.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr)) {
                return None;
            }
            self.straight_group(pos, end)
        };
        if let Some(n) = guard {
            let jump = code.get(at)?;
            if !matches!(jump.raw.as_slice(), [0x74 | 0x75, 1..=127]) { return None }
            closed(at + 1)?;
            let (op, _) = crate::s1b_help::jcc_skip(jump.id, &jump.raw)?;
            let test = format!("{source} {op} {n}");
            let got = ("mem".into(), 0, 0, true, 0, jump.mnemonic.clone(), jump.branch_target?,
                jump.end() - code[0].addr);
            return self.commit_cond_else(pos, &got, &test)
                .or_else(|| self.commit_cond(Some(got), pos, Some(&test)));
        }
        let seg = super::segment(code, at)?;
        let (offset, used) = row_index(code.get(at + 2..)?, 7)?;
        at += 2 + used;
        if code.get(at)?.raw != [7] || code.get(at + 1)?.raw != [0x26, 0x88, 0x0d] { return None }
        let stop = closed(at + 2)?;
        let offset = self.render_index_expr(&offset)?;
        let line = format!("  Mem[${seg:04X}:{offset}] := {source};");
        if line.len() > STATEMENT_CAP { return None }
        self.commit_line(pos, stop, line)?;
        if let Some((name, ty)) = view {
            self.ctx.index_views.insert(name, ty);
        }
        Some(stop)
    }
}
