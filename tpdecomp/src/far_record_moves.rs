//! Direct scalar moves through a fixed ES:DI. TPC keeps a var parameter
//! loaded across statements, but reloads a pointer variable on each use.
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::far_param_name;

// Only the canonical DI-only ModR/M forms, with register field zero.
fn field(base: &str, disp: &[u8], word: bool) -> Option<String> {
    let offset = match *disp {
        [5] => 0,
        [0x45, n @ 1..=127] => u16::from(n),
        [0x85, a, b] if (128..32767).contains(&u16::from_le_bytes([a, b])) => {
            u16::from_le_bytes([a, b])
        }
        _ => return None,
    };
    let cell = format!("{base}[{offset}]");
    Some(if word { format!("Word((@{cell})^)") } else { cell })
}

impl Engine {
    fn move_local(&self, pos: i64, opcode: u8, word: bool) -> Option<&str> {
        let depth = self.frame_disp(pos, opcode.into(), 0)?;
        let raw = &self.insns[pos as usize].raw;
        if raw.len() == 4 && depth <= 128 {
            return None;
        }
        let (name, kind) = self.ctx.frame_locals.get(&depth)?;
        (kind == if word { "word" } else { "byte" }).then_some(name)
    }

    fn record_move(&self, at: i64, base: &str, les: i64, local: bool) -> Option<(i64, String)> {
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
                let count = if at < les { 3 } else { 2 };
                let next = self.insns.get((at + count - 1) as usize)?;
                let (src, word, from_local) = match ins.raw.as_slice() {
                    [0x26, op @ (0x8a | 0x8b), disp @ ..] => {
                        let word = *op == 0x8b;
                        (field(base, disp, word)?, word, false)
                    }
                    [op @ (0x8a | 0x8b), ..] if at != les + 1 => {
                        let word = *op == 0x8b;
                        (self.move_local(at, *op, word)?.to_owned(), word, true)
                    }
                    _ => return None,
                };
                let store = if word { 0x89 } else { 0x88 };
                let (dst, src) = match next.raw.as_slice() {
                    [0x26, op, disp @ ..] if *op == store && (!local || from_local) => {
                        let dst = field(base, disp, word)?;
                        let src = if from_local && !word { format!("Chr({src})") } else { src };
                        (dst, src)
                    }
                    _ if !from_local => {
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
        let first = self.insns.get(pos as usize)?;
        let setup = match first.raw.first()? {
            0xc4 => pos,
            0x8a | 0x8b => pos + 1,
            _ => return None,
        };
        let les = self.insns.get(setup as usize)?;
        let (offset, length) = crate::s1a::far_slot_ptr_load(&self.insns, setup)?;
        if self.ctx.unlifted_sites.contains(&les.addr) {
            return None;
        }
        let (base, view) = if let Some(depth) = self.frame_disp(setup, 0xc4, 7) {
            let (anchor, low) = self.ctx.frame_locals.get(&depth)?;
            let (_, high) = self.ctx.frame_locals.get(&(depth - 2))?;
            if low != "word" || high != "word" || (length == 4 && depth <= 128) {
                return None;
            }
            let name = format!("Fields{depth}");
            let view = format!("PChar absolute {anchor}");
            if self.ctx.index_views.get(&name).is_some_and(|old| old != &view) {
                return None;
            }
            (name, Some(view))
        } else {
            if !(1..=32767).contains(&offset) || (length == 4 && offset <= 127) {
                return None;
            }
            let depth = offset;
            self.ctx.slots.iter().find(|s| s.offset == depth && s.is_var && s.size == 4
                && !s.is_result && !s.is_link && s.typename == "Byte")?;
            (format!("PChar(@{})", far_param_name(&self.ctx, depth)?), None)
        };
        let mut lines = Vec::new();
        let mut stop = if setup == pos { pos + 1 } else { pos };
        while let Some((count, line)) = self.record_move(stop, &base, setup, view.is_some()) {
            if line.len() > STATEMENT_CAP || (stop..stop + count).any(|n| {
                let i = &self.insns[n as usize];
                i.reloc || self.consumed.contains(&n) || self.ctx.unlifted_sites.contains(&i.addr)
                    || (n != pos && (self.jumpers.contains_key(&i.addr) || self.label_addrs.contains(&i.addr)))
            }) {
                break;
            }
            lines.push(line);
            stop += count;
            if view.is_some() {
                break;
            }
        }
        // Leave single scalar parameter stores to the existing rows.
        if lines.is_empty() || (view.is_none() && lines.len() == 1 && stop == pos + 2
            && self.insns[pos as usize + 1].raw[2] == 5)
        {
            return None;
        }
        let end = self.insns[stop as usize - 1].end();
        if self.take(pos, end - first.addr)? != stop {
            return None;
        }
        if let Some(view) = view {
            self.ctx.index_views.insert(base, view);
        }
        self.consumed.extend(pos..stop);
        self.found.flats.insert(first.addr, (end, lines));
        Some(stop)
    }
}
