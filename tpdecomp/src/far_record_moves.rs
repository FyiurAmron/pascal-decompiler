//! Direct scalar moves through a fixed ES:DI. TPC keeps a var parameter
//! loaded across statements, but reloads a pointer variable on each use.
use crate::far_record::{disp, Base};
use crate::s1b::{Engine, STATEMENT_CAP};

#[path = "captured_byte.rs"]
mod captured_byte;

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
    // A with statement evaluates the pointer once. Separate PChar
    // assignments would reload ES:DI after each potentially aliasing store.
    fn local_byte_initializers(&mut self, setup: &Base) -> Option<i64> {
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
        for ins in &self.insns[stop as usize..] {
            let [0x26, 0xc6, operand @ .., value] = ins.raw.as_slice() else { break };
            let Some(dst) = field("Cells", operand, false) else { break };
            lines.push(format!("    {dst} := {value};"));
            stop += 1;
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
                    [0x26, op, disp @ ..] if *op == store && (setup.view.is_none() || from_local)
                        && (setup.hops == 0 || word) => {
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
        if let Some(stop) = self.captured_byte_update(pos) {
            return Some(stop);
        }
        let first = self.insns.get(pos as usize)?;
        let addr = first.addr;
        let start = match first.raw.as_slice() {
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
                if let Some(stop) = self.local_byte_initializers(&setup) {
                    return Some(stop);
                }
            }
            setup.name.clone()
        } else if setup.is_var && setup.typename == "Byte" {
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
