//! Recover `while` loops.
//!
//! TPC compiles `while C do S` as the test of C, a short jump past the
//! loop when C is false, the statement S and a jump back to the test.
//! Nothing else enters the test, so the loop is entered by falling in.

use std::collections::HashMap;

use crate::s1a;
use crate::s1b::{Engine, RowVerdict, STATEMENT_CAP};
use crate::s1b_help;
use crate::span::MInsn;
use crate::x86_ids::{X86_INS_CALL, X86_INS_CMP, X86_INS_LCALL, X86_INS_MOV};

type Test = (String, i64, i64);

#[cfg(test)]
#[test]
fn local_string_length_loop_without_composition() {
    // A NOP stands in for the append statement.
    let bytes = [0x80, 0x7e, 0xf6, 8, 0x73, 3, 0x90, 0xeb, 0xf7];
    let mut ctx = crate::s1b::SpanCtx {
        g_plus: true, compose: false, body_end: 9, ..Default::default()
    };
    ctx.frame_locals.insert(10, ("S".into(), "string".into()));
    let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
    assert_eq!(e.commit_while(0), Some(2));
    assert_eq!(e.found.conds[&0], (9, "  while Length(S) < 8 do".into(), 6));
    assert!(e.found.dropped.contains(&3));
    e.ctx.frame_locals.insert(10, ("B".into(), "byte".into()));
    assert!(e.length_test(0).is_none());
}

#[cfg(test)]
#[test]
fn signed_limit_before_text_eof_requires_common_exit() {
    let bytes = [
        0x83, 0xbe, 0xfe, 0xfe, 9, 0x7d, 18,
        0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0x9a, 1, 0, 7, 0,
        8, 0xc0, 0x75, 3, 0x90, 0xeb, 0xe7,
    ];
    let mut ctx = crate::s1b::SpanCtx {
        g_plus: true, io_bare: true, rtl_safe: true, system_seg: Some(7),
        body_end: 25, sub_sp: 258, compose: false, ..Default::default()
    };
    ctx.helpers.insert(1, crate::model::HelperMirror {
        name: "eof".into(), pops: 4, framed: true, note: String::new(),
    });
    ctx.frame_locals.insert(256, ("F".into(), "file".into()));
    ctx.frame_locals.insert(258, ("I".into(), "word".into()));
    let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &[16].into()), ctx, false);
    assert_eq!(e.commit_while(0), None);
    e.ctx.frame_locals.get_mut(&256).unwrap().1 = "text".into();
    e.insns[1].branch_target = Some(23);
    assert_eq!(e.commit_while(0), None);
    e.insns[1].branch_target = Some(25);
    e.ctx.io_bare = false;
    assert_eq!(e.commit_while(0), None);
    e.ctx.io_bare = true;
    assert_eq!(e.commit_while(0), Some(8));
    assert_eq!(e.found.conds[&0], (25, "  while (Integer(I) < 9) and not Eof(F) do".into(), 22));
    assert!(e.found.dropped.contains(&9));
}

#[cfg(test)]
#[test]
fn unchecked_eof_and_signed_word_limit_share_a_short_exit() {
    let bytes = [
        0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0x9a, 1, 0, 7, 0,
        8, 0xc0, 0x75, 10, 0x83, 0xbe, 0xfe, 0xfe, 12, 0x7d, 3, 0x90, 0xeb, 0xe7,
    ];
    let mut ctx = crate::s1b::SpanCtx {
        g_plus: true, io_bare: true, rtl_safe: true, system_seg: Some(7), body_end: 25, ..Default::default()
    };
    ctx.helpers.insert(1, crate::model::HelperMirror {
        name: "eof".into(), pops: 4, framed: true, note: String::new(),
    });
    ctx.frame_locals.insert(256, ("F".into(), "text".into()));
    ctx.frame_locals.insert(258, ("I".into(), "word".into()));
    let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
    e.insns[7].branch_target = Some(23);
    assert_eq!(e.commit_while(0), None);
    e.insns[7].branch_target = Some(25);
    assert_eq!(e.commit_while(0), Some(8));
    assert_eq!(e.found.conds[&0], (25, "  while not Eof(F) and (Integer(I) < 12) do".into(), 22));
}

#[cfg(test)]
#[test]
fn unchecked_eof_and_byte_limit_need_the_same_near_exit() {
    let mut bytes = vec![
        0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0x9a, 1, 0, 7, 0,
        8, 0xc0, 0x74, 3, 0xe9, 141, 0,
        0x80, 0xbe, 0xff, 0xfe, 200, 0x72, 3, 0xe9, 131, 0,
    ];
    bytes.resize(156, 0x90);
    bytes.extend([0xe9, 0x61, 0xff]);
    let mut ctx = crate::s1b::SpanCtx {
        g_plus: true, io_bare: true, rtl_safe: true, system_seg: Some(7), body_end: 159, ..Default::default()
    };
    ctx.helpers.insert(1, crate::model::HelperMirror {
        name: "eof".into(), pops: 4, framed: true, note: String::new(),
    });
    ctx.frame_locals.insert(256, ("F".into(), "text".into()));
    ctx.frame_locals.insert(257, ("I".into(), "byte".into()));
    let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
    e.insns[9].branch_target = Some(158);
    assert_eq!(e.commit_while(0), None);
    e.insns[9].branch_target = Some(159);
    e.ctx.io_bare = false;
    assert_eq!(e.commit_while(0), None);
    e.ctx.io_bare = true;
    assert_eq!(e.commit_while(0), Some(10));
    assert_eq!(e.found.conds[&0], (159, "  while not Eof(F) and (I < 200) do".into(), 28));
}

#[cfg(all(test, not(feature = "python")))]
#[test]
fn binary_eof_loop_with_a_far_byte_counter() {
    let image = &include_bytes!("../../corpus/DIGIWARR.EXE")[0x14f0..];
    let body = &image[0x1760 + 0xd2b..0x1760 + 0xd7a];
    let relocs = body.windows(5).enumerate().filter_map(|(i, w)| {
        (w[0] == 0x9a && w[3..] == [0x34, 0x1a]).then_some((i + 3) as i64)
    }).collect();
    let helpers = crate::helpers::runtime_shape_offsets(&image[0x1a340..0x1c000]);
    let ctx = crate::s1b::SpanCtx {
        g_plus: true, io_bare: true, rtl_safe: true, system_seg: Some(0x1a34),
        body_end: body.len() as i64, sub_sp: 402,
        helpers: helpers.into_iter().map(|(off, h)| (off, crate::model::HelperMirror {
            name: h.name, pops: h.pops, framed: h.framed, note: h.note,
        })).collect(),
        frame_locals: [(138, ("F".into(), "file".into())), (144, ("Hi".into(), "word".into())),
                       (146, ("Lo".into(), "word".into()))].into(),
        ..Default::default()
    };
    let mut e = Engine::new(crate::s6::disassemble_rs(body, 0, &relocs), ctx, false);
    e.ctx.io_bare = false;
    assert_eq!(e.commit_while(0), None);
    e.ctx.io_bare = true;
    e.ctx.frame_locals.get_mut(&138).unwrap().1 = "text".into();
    assert_eq!(e.commit_while(0), None);
    e.ctx.frame_locals.get_mut(&138).unwrap().1 = "file".into();
    assert_eq!(e.commit_while(0), Some(6));
    assert_eq!(e.found.conds[&0], (79, "  while not Eof(F) do".into(), 15));
    assert_eq!(e.far_record_moves(6), Some(8));
    assert_eq!(e.found.flats[&15].1, ["  Inc(Fields146[1]);"]);
}

fn is_call(insn: &MInsn) -> bool {
    insn.id == X86_INS_LCALL || insn.id == X86_INS_CALL && !crate::span::has_pfx(&insn.raw, b"\xf2")
}

/// The bp displacement or ds offset of a word operand: `[bp+d]` or `[addr]`.
fn word_operand(raw: &[u8]) -> Option<(&'static str, i64)> {
    match raw {
        [0x46, low] => Some(("frame", i64::from(*low as i8))),
        [0x86, low, high] => Some(("frame", i64::from(i16::from_le_bytes([*low, *high])))),
        [0x06, low, high] => Some(("mem", i64::from(u16::from_le_bytes([*low, *high])))),
        _ => None,
    }
}

impl Engine {
    /// A successful search clears its Byte counter and immediately
    /// jumps out. Only failed tests reach the constant-bound latch.
    pub(crate) fn byte_search_for(&mut self, pos: i64) -> Option<i64> {
        let start = pos as usize;
        let [init, skip, step] = self.insns.get(start..start + 3)? else { return None };
        let &[0xc6, 0x86, lo, hi, 1] = init.raw.as_slice() else { return None };
        let depth = -i64::from(i16::from_le_bytes([lo, hi]));
        let (counter, kind) = self.ctx.frame_locals.get(&depth)?;
        if depth <= 128 || kind != "byte" || skip.raw != [0xeb, 4]
            || step.raw != [0xfe, 0x86, lo, hi] || skip.branch_target != Some(step.end())
            || self.label_addrs.contains(&skip.addr)
        {
            return None;
        }
        let &[origin] = self.jumpers.get(&step.addr)?.as_slice() else { return None };
        let back = *self.by_addr.get(&origin)? as usize;
        if back < start + 7 { return None; }
        let [reset, escape, cmp, jump] = self.insns.get(back - 3..=back)? else { return None };
        let &[0x80, 0xbe, a, b, limit @ 2..=255] = cmp.raw.as_slice() else { return None };
        let out = escape.branch_target?;
        if (a, b) != (lo, hi) || jump.raw.first() != Some(&0x75)
            || reset.raw != [0xc6, 0x86, lo, hi, 0] || escape.raw.first() != Some(&0xe9)
            || out >= init.addr || escape.end() - out <= 128 || !self.by_addr.contains_key(&out)
            || self.label_addrs.contains(&escape.addr) || self.label_addrs.contains(&jump.addr)
            || !self.jumpers.contains_key(&cmp.addr)
            || self.take(pos, jump.end() - init.addr)? != back as i64 + 1
            || self.cond_crossed(init.addr, jump.end())
        {
            return None;
        }
        for ins in &self.insns[start..=back] {
            if ins.reloc || self.ctx.unlifted_sites.contains(&ins.addr) {
                return None;
            }
            if (step.end()..=cmp.addr).contains(&ins.addr)
                && self.jumpers.get(&ins.addr).is_some_and(|sources| sources.iter().any(|&src| {
                    !(step.end()..reset.addr).contains(&src)
                        && !(ins.addr == step.end() && src == skip.addr)
                }))
            {
                return None;
            }
            if (step.end()..reset.addr).contains(&ins.addr)
                && (ins.branch_target.is_some_and(|target| target != cmp.addr)
                    || matches!(ins.raw.as_slice(), [0xc6 | 0x88 | 0xfe, mode, x, y, ..]
                        if mode & 0xc7 == 0x86 && (*x, *y) == (lo, hi)))
            {
                return None;
            }
        }
        let header = format!("  for {counter} := 1 to {limit} do");
        if header.len() > STATEMENT_CAP { return None; }
        self.found.fors.insert(init.addr, (step.end(), cmp.addr, jump.end(), header,
            Some(depth), false, None));
        self.consumed.extend(pos..pos + 3);
        self.consumed.extend(back as i64 - 1..=back as i64);
        Some(pos + 3)
    }

    /// Commit `while C do` when the loop test starts at `pos`.
    pub fn attempt_while(&mut self, pos: i64) -> RowVerdict {
        self.commit_while(pos).map_or(RowVerdict::Next, RowVerdict::Commit)
    }

    fn commit_while(&mut self, pos: i64) -> Option<i64> {
        if self.ctx.g_plus {
            if let Some(stop) = self.far_row_scan(pos).or_else(|| self.bounded_row_while(pos))
                .or_else(|| self.bounded_char_scan(pos))
            {
                return Some(stop);
            }
            if let Some((text, exit, length)) = self.length_test(pos)
                .or_else(|| self.binary_eof_test(pos))
                .or_else(|| self.bounded_eof_test(pos))
                .or_else(|| self.limit_then_eof_test(pos))
                .or_else(|| self.last_char_test(pos))
                .or_else(|| self.captured_limit_test(pos))
                .or_else(|| self.local_word_exit(pos))
                .or_else(|| self.signed_byte_limit(pos))
            {
                return self.commit_while_body(pos, &text, exit, length);
            }
        }
        if !self.ctx.compose {
            return None;
        }
        let (text, exit, length) = self.while_test(pos)?;
        self.commit_while_body(pos, &text, exit, length)
    }

    fn signed_byte_limit(&self, pos: i64) -> Option<Test> {
        let [load, cmp, skip, ..] = self.insns.get(pos as usize..)? else { return None };
        let &[0x3a, 6, lo, hi] = cmp.raw.as_slice() else { return None };
        if load.reloc || cmp.reloc || skip.reloc || !matches!(skip.raw.as_slice(), [0x7f, 1..=127]) {
            return None;
        }
        let depth = self.frame_disp(pos, 0x8a, 0)?;
        let local = self.scalar_local_text(-depth, &["byte"])?;
        let address = i64::from(u16::from_le_bytes([lo, hi]));
        let limit = s1b_help::signed_global_byte(&self.ctx, address)?;
        Some((format!("ShortInt({local}) <= {limit}"), skip.branch_target?, skip.end() - load.addr))
    }

    // A scan between two local Word offsets needs no expression composition.
    fn local_word_exit(&self, pos: i64) -> Option<Test> {
        let rows = self.insns.get(pos as usize..pos as usize + 3)?;
        if self.ctx.compose || !matches!(rows[2].raw.as_slice(), [0x74, _]) {
            return None;
        }
        for (at, op) in [(pos, 0x8b), (pos + 1, 0x3b)] {
            let depth = self.frame_disp(at, op, 0)?;
            if self.ctx.frame_locals.get(&depth)?.1 != "word" {
                return None;
            }
        }
        self.word_pair_test(pos)
    }

    // Unlike Text Eof, binary Eof takes a 128-byte file record.
    fn binary_eof_test(&self, pos: i64) -> Option<Test> {
        let rows = self.insns.get(pos as usize..pos as usize + 6)?;
        let (file, _) = crate::m1::text_file_arm(rows, 0)?;
        if !self.ctx.io_bare || self.standard_files.contains(&file)
            || !rows[3].reloc || rows[3].raw.len() != 5 || !self.ctx.system_call(&rows[3], "file_eof")
            || rows[4].raw != [8, 0xc0] || !matches!(rows[5].raw.as_slice(), [0x75, _])
            || file < 0 && (file > -128 || -file > self.ctx.sub_sp
                || (file < -128) != (rows[0].raw.len() == 4))
            || rows.windows(2).any(|p| p[0].end() != p[1].addr)
            || rows.iter().any(|i| i.reloc && i.far_call.is_none() || self.ctx.unlifted_sites.contains(&i.addr))
        {
            return None;
        }
        let name = s1b_help::untyped_file_name(&self.ctx, file)?;
        Some((format!("not Eof({name})"), rows[5].branch_target?, rows[5].end() - rows[0].addr))
    }

    // A signed limit can short-circuit the file access. Preserve the
    // signed comparison even when other uses made the counter a Word.
    fn limit_then_eof_test(&self, pos: i64) -> Option<Test> {
        let rows = self.insns.get(pos as usize..pos as usize + 8)?;
        let (disp, limit) = match rows[0].raw.as_slice() {
            &[0x83, 0x7e, d, n] => (i64::from(d as i8), n as i8),
            &[0x83, 0xbe, lo, hi, n] => (i64::from(i16::from_le_bytes([lo, hi])), n as i8),
            _ => return None,
        };
        if disp >= 0 || (disp < -128) != (rows[0].raw.len() == 5)
            || !matches!(rows[1].raw.as_slice(), [0x7d, _])
            || !matches!(rows[7].raw.as_slice(), [0x75, _])
            || !self.ctx.io_bare || !rows[5].reloc || rows[5].raw.len() != 5
            || rows.windows(2).any(|p| p[0].end() != p[1].addr)
            || rows.iter().any(|i| i.reloc && i.far_call.is_none() || self.ctx.unlifted_sites.contains(&i.addr))
        {
            return None;
        }
        let (rhs, exit, _) = self.eof_condition(pos + 2)?;
        if rows[1].branch_target != Some(exit) { return None; }
        let (name, kind) = self.ctx.frame_locals.get(&-disp)?;
        let count = match kind.as_str() {
            "integer" => name.clone(),
            "word" => format!("Integer({name})"),
            _ => return None,
        };
        Some((format!("({count} < {limit}) and {rhs}"), exit, rows[7].end() - rows[0].addr))
    }

    // Both arms either branch directly to the exit or jump over near
    // exits. The common loop check owns the backward jump and body edges.
    fn bounded_eof_test(&self, pos: i64) -> Option<Test> {
        let rows = self.insns.get(pos as usize..)?;
        let short = matches!(rows.get(5)?.raw.as_slice(), [0x75, _]);
        let rows = rows.get(..if short { 8 } else { 10 })?;
        let (file, _) = crate::m1::text_file_arm(rows, 0)?;
        if !self.ctx.io_bare || self.standard_files.contains(&file)
            || !self.ctx.system_call(&rows[3], "eof") || rows[4].raw != [8, 0xc0]
            || rows.windows(2).any(|p| p[0].end() != p[1].addr)
            || rows.iter().any(|i| i.reloc && i.far_call.is_none() || self.ctx.unlifted_sites.contains(&i.addr))
        {
            return None;
        }
        let name = s1b_help::text_file_name(&self.ctx, file)?;
        if short {
            let exit = rows[5].branch_target?;
            let &[0x83, 0xbe, lo, hi, limit @ 1..=127] = rows[6].raw.as_slice() else { return None };
            let disp = i64::from(i16::from_le_bytes([lo, hi]));
            if disp >= -128 || !matches!(rows[7].raw.as_slice(), [0x7d, _]) || rows[7].branch_target != Some(exit) {
                return None;
            }
            let count = s1b_help::word_signed_text(&self.ctx, "frame", disp, "integer")?;
            return Some((format!("not Eof({name}) and ({count} < {limit})"), exit, rows[7].end() - rows[0].addr));
        }
        if rows[5].raw != [0x74, 3] || rows[8].raw != [0x72, 3] { return None }
        let exit = rows[6].branch_target?;
        for jump in [&rows[6], &rows[9]] {
            if !matches!(jump.raw.as_slice(), [0xe9, _, _]) || jump.branch_target != Some(exit)
                || exit - jump.end() <= 127
            {
                return None;
            }
        }
        let (disp, limit) = match rows[7].raw.as_slice() {
            &[0x80, 0x7e, d, n] => (i64::from(d as i8), n),
            &[0x80, 0xbe, lo, hi, n] => (i64::from(i16::from_le_bytes([lo, hi])), n),
            _ => return None,
        };
        let count = self.scalar_local_text(disp, &["byte"])?;
        Some((format!("not Eof({name}) and ({count} < {limit})"), exit, rows[9].end() - rows[0].addr))
    }

    /// TPC compares the length byte directly. For an enclosing string,
    /// DI holds the static link and SS overrides the default DS segment.
    fn length_test(&self, pos: i64) -> Option<Test> {
        let rows = self.insns.get(pos as usize..)?;
        let first = rows.first()?;
        if first.raw.first() == Some(&0x8a) {
            let links = rows.get(4..)?.iter().take_while(|i| i.raw == [0x36, 0x8b, 0x7d, 4]).count();
            let (prefix, tail) = rows.split_at_checked(5 + links)?;
            let [cmp, skip, ..] = tail else { return None };
            let &[0x36, 0x80, 0xbd, lo, hi, bound] = cmp.raw.as_slice() else { return None };
            if cmp.reloc || skip.reloc || !matches!(skip.raw.as_slice(), [0x73, _]) {
                return None;
            }
            let folded = -i64::from(i16::from_le_bytes([lo, hi]));
            let (row, _) = self.local_indexed_outer_row(prefix, folded)?;
            return Some((format!("Length({row}) < {bound}"), skip.branch_target?, skip.end() - first.addr));
        }
        let outer = first.raw == [0x8b, 0x7e, 4];
        let cmp = rows.get(usize::from(outer))?;
        let skip = rows.get(usize::from(outer) + 1)?;
        if first.reloc || cmp.reloc || skip.reloc || !matches!(skip.raw.as_slice(), [0x73, _]) {
            return None;
        }
        let (name, bound) = match (outer, cmp.raw.as_slice()) {
            (false, &[0x80, 0x7e, d @ 128..=255, n]) => {
                (self.frame_string(-i64::from(d as i8))?.1, n)
            }
            (false, &[0x80, 0xbe, lo, hi, n]) => {
                let disp = i16::from_le_bytes([lo, hi]);
                if disp >= -128 { return None }
                (self.frame_string(-i64::from(disp))?.1, n)
            }
            (true, &[0x36, 0x80, 0x7d, d @ 128..=255, n]) => {
                (self.outer_string_slot(i64::from(d as i8))?.0, n)
            }
            (true, &[0x36, 0x80, 0xbd, lo, hi, n]) => {
                let disp = i16::from_le_bytes([lo, hi]);
                if disp >= -128 { return None; }
                (self.outer_string_slot(i64::from(disp))?.0, n)
            }
            _ => return None,
        };
        Some((format!("Length({name}) < {bound}"), skip.branch_target?, skip.end() - first.addr))
    }

    /// LES supplies both the length byte and the base of S[Length(S)].
    /// This also occurs in linked units where composition is disabled.
    fn last_char_test(&self, pos: i64) -> Option<Test> {
        let start = pos as usize;
        let header = self.insns.get(start..start + 6)?;
        let [base, load, widen, add, cmp, skip] = header else { return None };
        let &[0xc4, 0x7e, offset @ 4..=127] = base.raw.as_slice() else { return None };
        let &[0x26, 0x80, 0x3d, ch] = cmp.raw.as_slice() else { return None };
        if load.raw != [0x26, 0x8a, 5] || widen.raw != [0x30, 0xe4]
            || add.raw != [0x03, 0xf8] || header.iter().any(|i| i.reloc)
        {
            return None;
        }
        let op = match skip.raw.as_slice() {
            [0x75, _] => "=",
            [0x74, _] => "<>",
            _ => return None,
        };
        let name = s1b_help::far_string_param(&self.ctx, i64::from(offset), true)?;
        let literal = s1b_help::pas_string_literal(&[ch]);
        let text = format!("{name}[Length({name})] {op} {literal}");
        Some((text, skip.branch_target?, skip.end() - base.addr))
    }

    /// Validate the loop boundaries independently of the test spelling.
    /// A long test can jump over its exit transfer into the body.
    pub(crate) fn commit_while_body(
        &mut self, pos: i64, text: &str, exit: i64, length: i64,
    ) -> Option<i64> {
        let stop = self.take(pos, length)?;
        let top = self.insns[pos as usize].addr;
        let exit_pos = match self.by_addr.get(&exit) {
            Some(&at) => at,
            None if exit == self.ctx.body_end => self.insns.len() as i64,
            None => return None,
        };
        let back_pos = exit_pos - 1;
        if back_pos <= stop || self.consumed.contains(&back_pos) {
            return None;
        }
        let back = &self.insns[back_pos as usize];
        let short = match back.raw.as_slice() {
            [0xeb, _] => true,
            [0xe9, _, _] => false,
            _ => return None,
        };
        if back.reloc || back.branch_target != Some(top) || short != (top - back.end() >= -128) {
            return None;
        }
        // Earlier statements can end with a jump to the loop, as the arms
        // of a case do. A label before `while` takes those.
        if self.jumpers.get(&top).is_none_or(|origins| {
            !origins.contains(&back.addr) || origins.iter().any(|&origin| origin != back.addr && origin > top)
        }) {
            return None;
        }
        let fall = self.insns[stop as usize].addr;
        for at in pos + 1..back_pos {
            let insn = &self.insns[at as usize];
            let origins = self.jumpers.get(&insn.addr);
            if at < stop {
                // A long comparison can jump over its own near exit
                // into the next comparison of the same condition.
                if origins.is_some_and(|from| at < pos + 2
                    || from.as_slice() != [self.insns[at as usize - 2].addr]
                    || self.insns[at as usize - 1].raw.first() != Some(&0xe9)
                    || self.insns[at as usize - 1].branch_target != Some(exit)) {
                    return None;
                }
                continue;
            }
            if insn.branch_target.is_some_and(|target| !is_call(insn) && !(fall..=back.addr).contains(&target)) {
                return None;
            }
            if origins.is_some_and(|origins| origins.iter().any(|&origin| origin < top || origin >= exit)) {
                return None;
            }
        }
        let statement = format!("  while {text} do");
        if statement.len() > STATEMENT_CAP || self.cond_crossed(top, exit) {
            return None;
        }
        self.consumed.extend(pos..stop);
        self.consumed.insert(back_pos);
        self.found.dropped.insert(back_pos);
        let header_end = self.insns[stop as usize - 1].end();
        self.found.conds.insert(top, (exit, statement, header_end));
        Some(stop)
    }

    /// The condition of a test, the target of its jump and its length.
    fn while_test(&self, pos: i64) -> Option<Test> {
        if let Some(got) = s1a::num_cond(&self.insns, pos, false).filter(|got| !got.5.ends_with("-over")) {
            let (target, length) = (got.6, got.7);
            return Some((s1a::if_cond_text(got, &self.variables_hm, &self.ctx.prefix)?, target, length));
        }
        for param in [false, true] {
            let got = if param {
                s1a::param_cmp_cond(&self.insns, pos)
            } else {
                s1a::local_cmp_cond(&self.insns, pos)
            };
            let Some(got) = got else { continue };
            let depth = if param { got.1 } else { -got.1 };
            let entry = s1b_help::word_ref_entry(&self.ctx, "frame", depth)?;
            let names = HashMap::from([(got.1, entry)]);
            let got = (got.0.to_owned(), got.1, got.2, got.3, got.4, got.5, got.6, got.7);
            let (target, length) = (got.6, got.7);
            return Some((s1a::if_cond_text(got, &names, "")?, target, length));
        }
        self.word_pair_test(pos)
    }

    /// `mov ax, A; cmp ax, B; jcc` with a local or a parameter on either side.
    fn word_pair_test(&self, pos: i64) -> Option<Test> {
        let [load, compare, jump] = self.insns.get(pos as usize..pos as usize + 3)? else { return None };
        if load.reloc || compare.reloc || jump.reloc || load.id != X86_INS_MOV || compare.id != X86_INS_CMP {
            return None;
        }
        let first = match load.raw.as_slice() {
            [0xa1, low, high] => ("mem", i64::from(u16::from_le_bytes([*low, *high]))),
            [0x8b, rest @ ..] => word_operand(rest).filter(|operand| operand.0 == "frame")?,
            _ => return None,
        };
        let [0x3b, rest @ ..] = compare.raw.as_slice() else { return None };
        let second = word_operand(rest)?;
        if first.0 == "mem" && second.0 == "mem" || jump.raw.len() != 2 {
            return None;
        }
        let target = jump.branch_target?;
        let entry = |(space, value): (&str, i64)| s1b_help::word_ref_entry(&self.ctx, space, value);
        let names = HashMap::from([(0, entry(first)?), (1, entry(second)?)]);
        let length = load.raw.len() as i64 + compare.raw.len() as i64 + jump.raw.len() as i64;
        let got = ("reg".to_owned(), 0, 1, false, 0, jump.mnemonic.clone(), target, length);
        Some((s1a::if_cond_text(got, &names, "")?, target, length))
    }
}
