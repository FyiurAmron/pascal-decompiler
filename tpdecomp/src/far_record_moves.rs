//! Direct scalar moves through a fixed ES:DI. TPC keeps a var parameter
//! loaded across statements, but reloads a pointer variable on each use.
use crate::far_record::{disp, Base};
use crate::s1b::{Engine, STATEMENT_CAP};

#[path = "captured_byte.rs"]
mod captured_byte;
#[path = "captured_field.rs"]
mod captured_field;
#[path = "local_far_fields.rs"]
mod local_far_fields;

// Only the canonical DI-only ModR/M forms, with register field zero.
fn field(base: &str, operand: &[u8], word: bool) -> Option<String> {
    let offset = disp(operand)?;
    if operand[0] & 0x38 != 0 || !(0..32767).contains(&offset) {
        return None;
    }
    let cell = format!("{base}[{offset}]");
    Some(if word { format!("Word((@{cell})^)") } else { cell })
}

impl Engine {
    // TPC folds the array lower bound into the store displacement.
    // Adding the bias to the index instead emits an extra ADD before LES.
    fn indexed_word_initializer(&mut self, pos: i64) -> Option<i64> {
        let [load, shift, _, add, first, tail @ ..] = self.insns.get(pos as usize..)? else {
            return None;
        };
        if shift.raw != [0xd1, 0xe0] || add.raw != [0x03, 0xf8] {
            return None;
        }
        let index = self.move_local(pos, 0x8b, true)?;
        let base = self.far_base(pos + 2)?;
        if base.view.is_none() || base.end != pos + 3 {
            return None;
        }
        let (operand, value, stop) = match first.raw.as_slice() {
            [0x26, 0xc7, operand @ .., lo, hi] => {
                let value = u16::from_le_bytes([*lo, *hi]);
                if value == 0 {
                    return None;
                }
                (operand, value, pos + 5)
            }
            [0x31, 0xc0] => {
                let [0x26, 0x89, operand @ ..] = tail.first()?.raw.as_slice() else {
                    return None;
                };
                (operand, 0, pos + 6)
            }
            _ => return None,
        };
        let bias = disp(operand)?;
        if operand[0] & 0x38 != 0 || bias < 0 || bias % 2 != 0 {
            return None;
        }
        let depth = -base.offset;
        let (anchor, _) = self.ctx.frame_locals.get(&depth)?;
        let ty = format!("TWords{bias}");
        let name = format!("Words{depth}_{bias}");
        let low = -(bias / 2);
        let views = [
            (ty.clone(), format!("type:array[{low}..{}] of Word", low + 16382)),
            (name.clone(), format!("^{ty} absolute {anchor}")),
        ];
        let line = format!("  {name}^[{index}] := {value};");
        self.far_span(pos, stop)?;
        let end = self.insns[stop as usize - 1].end();
        if line.len() > STATEMENT_CAP || self.take(pos, end - load.addr)? != stop
            || views.iter().any(|(n, t)| self.ctx.index_views.get(n).is_some_and(|old| old != t))
        {
            return None;
        }
        self.ctx.index_views.extend(views);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(load.addr, (end, vec![line]));
        Some(stop)
    }

    // TPC evaluates Random's unsigned limit before loading the local
    // pointer, then stores the full AX result at a fixed displacement.
    fn random_word_field(&mut self, pos: i64) -> Option<i64> {
        let [load, clear, push, call, les, store] = self.insns.get(pos as usize..pos as usize + 6)? else {
            return None;
        };
        let &[0xa0, lo, hi] = load.raw.as_slice() else { return None };
        let [0x26, 0x89, operand @ ..] = store.raw.as_slice() else { return None };
        let (seg, off) = call.far_call?;
        if clear.raw != [0x30, 0xe4] || push.raw != [0x50]
            || !matches!(call.raw.as_slice(), [0x9a, _, _, _, _])
            || self.ctx.system_seg != Some(seg) || self.ctx.helpers.get(&off)?.name != "random_limit"
        {
            return None;
        }
        let offset = i64::from(u16::from_le_bytes([lo, hi]));
        let entry = self.ctx.variables.get(&offset)?;
        if !matches!(entry.1.as_str(), "byte" | "shortint") {
            return None;
        }
        let limit = crate::s1b_help::var_text(&self.ctx, offset, entry);
        let base = self.far_base(pos + 4)?;
        let view = base.view?;
        let dst = field(&base.name, operand, true)?;
        let line = format!("  {dst} := Random(Byte({limit}));");
        let stop = pos + 6;
        self.far_span(pos, pos + 3)?;
        self.far_span(pos + 4, stop)?;
        if line.len() > STATEMENT_CAP || [call, les].iter().any(|i| {
            self.jumpers.contains_key(&i.addr) || self.label_addrs.contains(&i.addr)
                || self.ctx.unlifted_sites.contains(&i.addr)
        }) || self.take_rtl(pos, store.end() - load.addr)? != stop {
            return None;
        }
        self.ctx.index_views.insert(view.0, view.1);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(load.addr, (store.end(), vec![line]));
        Some(stop)
    }

    // A with statement evaluates the pointer once. Separate PChar
    // assignments would reload ES:DI after each potentially aliasing store.
    fn local_block_moves(&mut self, setup: &Base) -> Option<i64> {
        // WITH reserves a far pointer in the scratch frame. A two-byte
        // gap below the locals would grow ENTER by another two bytes.
        // A previous string expression already reserves 256 bytes. Its
        // provisional buffer remains in the frame until locals are trimmed.
        let deepest = self.ctx.frame_locals.keys().chain(self.ctx.frame_buffers.keys()).max()?;
        let workspace = self.ctx.frame_ws.first().copied().unwrap_or(0);
        if self.ctx.sub_sp < deepest + 4 && !(workspace > 0 && self.ctx.sub_sp >= 256) {
            return None;
        }
        let depth = -setup.offset;
        let (anchor, _) = self.ctx.frame_locals.get(&depth)?;
        let name = format!("Block{depth}");
        let views = [
            ("TByteFields".to_owned(), "type:record Cells: array[0..32766] of Byte end".to_owned()),
            (name.clone(), format!("^TByteFields absolute {anchor}")),
        ];
        if views.iter().any(|(n, ty)| self.ctx.index_views.get(n).is_some_and(|old| old != ty)) {
            return None;
        }
        let mut lines = vec![format!("  with {name}^ do begin")];
        let mut stop = setup.end;
        while let Some(ins) = self.insns.get(stop as usize) {
            match ins.raw.as_slice() {
                [0x26, 0xc6, operand @ .., value] => {
                    let Some(dst) = field("Cells", operand, false) else { break };
                    lines.push(format!("    {dst} := {value};"));
                    stop += 1;
                }
                [0x26, op @ (0x8a | 0x8b), src @ ..] => {
                    let Some(store) = self.insns.get(stop as usize + 1) else { break };
                    let [0x26, write, dst @ ..] = store.raw.as_slice() else { break };
                    let word = match (*op, *write) {
                        (0x8a, 0x88) => false,
                        (0x8b, 0x89) => true,
                        _ => break,
                    };
                    let Some(src) = field("Cells", src, word) else { break };
                    let Some(dst) = field("Cells", dst, word) else { break };
                    lines.push(format!("    {dst} := {src};"));
                    stop += 2;
                }
                _ => break,
            }
        }
        if stop - setup.end < 2 {
            return None;
        }
        self.far_span(setup.start, stop)?;
        let start = self.insns[setup.start as usize].addr;
        let end = self.insns[stop as usize - 1].end();
        if self.take(setup.start, end - start)? != stop {
            return None;
        }
        lines.push("  end;".into());
        self.ctx.index_views.extend(views);
        self.consumed.extend(setup.start..stop);
        self.found.flats.insert(start, (end, lines));
        Some(stop)
    }

    fn move_local(&self, pos: i64, opcode: u8, word: bool) -> Option<&str> {
        let depth = self.frame_disp(pos, opcode.into(), 0)?;
        let raw = &self.insns[pos as usize].raw;
        if raw.len() == 4 && depth <= 128 {
            return None;
        }
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        (kind == if word { "word" } else { "byte" }).then_some(name)
    }

    fn record_move(&self, at: i64, base: &str, setup: &Base) -> Option<(i64, String)> {
        let ins = self.insns.get(at as usize)?;
        match ins.raw.as_slice() {
            [0x26, 0xfe, disp @ ..] if setup.view.is_some() && at == setup.end => {
                let dst = field(base, disp, false)?;
                Some((1, format!("  Inc({dst});")))
            }
            [0x26, 0xc6, disp @ .., value] => {
                let dst = field(base, disp, false)?;
                Some((1, format!("  {dst} := #{value};")))
            }
            [0x26, 0xc7, disp @ .., lo, hi] => {
                let value = u16::from_le_bytes([*lo, *hi]);
                let dst = field(base, disp, true)?;
                (value != 0).then(|| (1, format!("  {dst} := {value};")))
            }
            _ => {
                let count = if at < setup.start { 3 } else { 2 };
                let next = self.insns.get((at + count - 1) as usize)?;
                let (src, word, from_local) = match ins.raw.as_slice() {
                    [0x26, op @ (0x8a | 0x8b), disp @ ..] => {
                        let word = *op == 0x8b;
                        (field(base, disp, word)?, word, false)
                    }
                    [op @ (0x8a | 0x8b), ..] if setup.hops == 0 && at != setup.end => {
                        let word = *op == 0x8b;
                        (self.move_local(at, *op, word)?.to_owned(), word, true)
                    }
                    _ => return None,
                };
                let store = if word { 0x89 } else { 0x88 };
                let (dst, src) = match next.raw.as_slice() {
                    // Ord widens the field before arithmetic, even when only
                    // AL is stored. A direct copy skips the widening entirely.
                    [0xa2, _, _] | [0x30, 0xe4]
                        if setup.view.is_some() && at == setup.end && !word && !from_local =>
                    {
                        let (count, adjust) = if next.raw[0] == 0xa2 {
                            (2, "")
                        } else {
                            let step = self.insns.get((at + 2) as usize)?;
                            match step.raw.as_slice() {
                                [0x40] => (4, " + 1"),
                                [0x48] => (4, " - 1"),
                                _ => return None,
                            }
                        };
                        let write = self.insns.get((at + count - 1) as usize)?;
                        let &[0xa2, lo, hi] = write.raw.as_slice() else { return None };
                        let offset = i64::from(u16::from_le_bytes([lo, hi]));
                        let entry = self.ctx.variables.get(&offset)?;
                        if !matches!(entry.1.as_str(), "byte" | "shortint") {
                            return None;
                        }
                        let dst = crate::s1b_help::var_text(&self.ctx, offset, entry);
                        return Some((count, format!("  {dst} := Ord({src}){adjust};")));
                    }
                    // The static link replaces DI only after reading the field.
                    [0x8b, 0x7e, 4] if setup.view.is_some() && !from_local && self.has_link() => {
                        let write = self.insns.get((at + 2) as usize)?;
                        let [0x36, op, operand @ ..] = write.raw.as_slice() else { return None };
                        let (dst, kind) = self.outer_local(disp(operand)?)?;
                        if *op != store || operand[0] & 0x38 != 0
                            || kind != if word { "word" } else { "byte" }
                        {
                            return None;
                        }
                        let src = if word { src } else { format!("Ord({src})") };
                        return Some((3, format!("  {dst} := {src};")));
                    }
                    [0x26, op, disp @ ..] if *op == store && (setup.view.is_none() || from_local) => {
                        let dst = field(base, disp, word)?;
                        let src = if from_local && !word { format!("Chr({src})") } else { src };
                        (dst, src)
                    }
                    _ if !from_local && (setup.hops == 0 || !word) => {
                        let dst = self.move_local(at + 1, store, word)?;
                        let src = if word { src } else { format!("Ord({src})") };
                        (dst.to_owned(), src)
                    }
                    _ => return None,
                };
                Some((count, format!("  {dst} := {src};")))
            }
        }
    }

    pub(crate) fn far_record_moves(&mut self, pos: i64) -> Option<i64> {
        if let Some(stop) = self.captured_field(pos) {
            return Some(stop);
        }
        if let Some(stop) = self.captured_byte_update(pos) {
            return Some(stop);
        }
        let first = self.insns.get(pos as usize)?;
        let addr = first.addr;
        if first.raw.first() == Some(&0x8b) {
            if let Some(stop) = self.indexed_word_initializer(pos) {
                return Some(stop);
            }
        }
        let start = match self.insns[pos as usize].raw.as_slice() {
            [0xa0, ..] => return self.random_word_field(pos),
            [0xc4, ..] | [0x8b, 0x7e, 4] => pos,
            [0x8a | 0x8b, ..] => pos + 1,
            _ => return None,
        };
        let setup = self.far_base(start)?;
        if setup.hops != 0 && start != pos {
            return None;
        }
        let base = if setup.view.is_some() {
            if start == pos {
                if let Some(stop) = self.local_block_moves(&setup) {
                    return Some(stop);
                }
            }
            setup.name.clone()
        } else if setup.is_var && setup.typename == "Byte" {
            if start == pos && setup.hops == 0 {
                let step = self.insns.get(setup.end as usize)?;
                if step.raw == [0x26, 0xfe, 5] {
                    let stop = setup.end + 1;
                    self.far_span(pos, stop)?;
                    if self.take(pos, step.end() - addr)? != stop {
                        return None;
                    }
                    self.commit_flat(pos, stop, format!("  Inc({});", setup.name));
                    return Some(stop);
                }
            }
            format!("PChar(@{})", setup.name)
        } else {
            return None;
        };
        let mut lines = Vec::new();
        let mut stop = if start == pos { setup.end } else { pos };
        while let Some((count, line)) = self.record_move(stop, &base, &setup) {
            if line.len() > STATEMENT_CAP || (stop..stop + count).any(|n| {
                let i = &self.insns[n as usize];
                i.reloc || self.consumed.contains(&n) || self.ctx.unlifted_sites.contains(&i.addr)
                    || (n != pos && (self.jumpers.contains_key(&i.addr) || self.label_addrs.contains(&i.addr)))
            }) {
                break;
            }
            lines.push(line);
            stop += count;
            if setup.view.is_some() {
                break;
            }
        }
        // Leave single scalar parameter stores to the existing rows.
        if lines.is_empty() || (setup.view.is_none() && lines.len() == 1 && stop == pos + 2
            && self.insns[pos as usize + 1].raw[2] == 5)
        {
            return None;
        }
        let end = self.insns[stop as usize - 1].end();
        if self.take(pos, end - addr)? != stop {
            return None;
        }
        if let Some((name, view)) = setup.view {
            self.ctx.index_views.insert(name, view);
        }
        self.consumed.extend(pos..stop);
        self.found.flats.insert(addr, (end, lines));
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::SpanCtx;
    use crate::s6::disassemble_rs;

    #[test]
    fn local_pointer_byte_to_global_checks_width_and_entry_points() {
        for (step, suffix) in [(vec![], ""), (vec![0x30, 0xe4, 0x40], " + 1"),
                               (vec![0x30, 0xe4, 0x48], " - 1")] {
            let mut code = vec![0xc4, 0x7e, 0xfa, 0x26, 0x8a, 0x45, 7];
            code.extend(step);
            code.extend([0xa2, 0x50, 0]);
            let mut ctx = SpanCtx {
                body_start: 1, body_end: 1 + code.len() as i64, prefix: "U.".into(),
                ..Default::default()
            };
            for depth in [4, 6] {
                ctx.frame_locals.insert(depth, (format!("L{depth}"), "word".into()));
            }
            ctx.variables.insert(80, ("Value".into(), "word".into()));
            let mut e = Engine::new(disassemble_rs(&code, 1, &Default::default()), ctx, true);
            let end = e.insns.len() as i64;
            let store = e.insns.last().unwrap().addr;
            assert_eq!(e.far_record_moves(0), None);
            e.ctx.variables.insert(80, ("Value".into(), "byte".into()));
            e.label_addrs.insert(store);
            assert_eq!(e.far_record_moves(0), None);
            assert!(e.ctx.index_views.is_empty());
            e.label_addrs.remove(&store);
            assert_eq!(e.far_record_moves(0), Some(end));
            assert_eq!(e.found.flats[&1].1, [format!("  U.Value := Ord(Fields6[7]){suffix};")]);
        }
    }

    #[test]
    fn indexed_word_initializers_fold_separate_bounds() {
        let code = [
            0x8b, 0x46, 0xfe, 0xd1, 0xe0, 0xc4, 0x7e, 0xfa, 3, 0xf8,
            0x26, 0xc7, 0x45, 8, 1, 0,
            0x8b, 0x46, 0xfe, 0xd1, 0xe0, 0xc4, 0x7e, 0xfa, 3, 0xf8,
            0x31, 0xc0, 0x26, 0x89, 0x85, 0x80, 0,
        ];
        let mut ctx = SpanCtx {
            g_plus: true, body_start: 1, body_end: 1 + code.len() as i64,
            ..Default::default()
        };
        for depth in [2, 4, 6] {
            ctx.frame_locals.insert(depth, (format!("L{depth}"), "word".into()));
        }
        let mut e = Engine::new(disassemble_rs(&code, 1, &Default::default()), ctx, true);
        e.label_addrs.insert(e.insns[3].addr);
        assert_eq!(e.far_record_moves(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.label_addrs.remove(&e.insns[3].addr);
        assert_eq!(e.far_record_moves(0), Some(5));
        assert_eq!(e.far_record_moves(5), Some(11));
        assert_eq!(e.found.flats[&1].1, ["  Words6_8^[L2] := 1;"]);
        assert_eq!(e.found.flats[&17].1, ["  Words6_128^[L2] := 0;"]);
        assert_eq!(e.ctx.index_views["TWords8"], "type:array[-4..16378] of Word");
        assert_eq!(e.ctx.index_views["Words6_128"], "^TWords128 absolute L6");
    }
}
