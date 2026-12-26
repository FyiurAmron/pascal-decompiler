//! Different-width accesses to the same named DS storage.
use crate::s1a;
use crate::s1b::Engine;
use crate::s1b_help::word_ref_entry;

impl Engine {
    pub(super) fn split_cell_move(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus { return None; }
        let first = self.insn(pos)?;
        let cell = |at| word_ref_entry(&self.ctx, "mem", at);
        let byte = |kind: &str| matches!(kind, "byte" | "shortint");
        let word = |kind: &str| matches!(kind, "word" | "integer");
        let (name, view, line, count) = if let Some((at, value)) = s1a::byte_const_assign(first) {
            let base = if self.ctx.variables.contains_key(&at) { at } else { at - 1 };
            let (anchor, kind) = cell(base)?;
            if !word(&kind) || base >= 65535 { return None; }
            let name = format!("Parts{base:04X}");
            let line = format!("  {name}[{}] := {value};", at - base);
            (name, format!("array[0..1] of Byte absolute {anchor}"), line, 1)
        } else {
            let (base, destination, value) = if let Some((base, value)) = s1a::word_const_assign(first) {
                (base, None, value as i16)
            } else {
                let (dst, src, _) = s1a::word_copy(&self.insns, pos)?;
                let (target, kind) = cell(dst)?;
                if !word(&kind) { return None; }
                (src, Some(target), 0)
            };
            let (anchor, kind) = cell(base)?;
            if !byte(&kind) || !byte(&cell(base + 1)?.1) { return None; }
            let name = format!("Pair{base:04X}");
            let (line, count) = match destination {
                Some(target) => (format!("  {target} := {name};"), 2),
                None => (format!("  {name} := {value};"), 1),
            };
            (name, format!("Integer absolute {anchor}"), line, count)
        };
        if self.ctx.index_views.get(&name).is_some_and(|old| old != &view) { return None; }
        let stop = self.straight_group(pos, count)?;
        self.commit_line(pos, stop, line)?;
        self.ctx.index_views.insert(name, view);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::SpanCtx;

    #[test]
    fn both_bytes_must_be_named_before_joining() {
        let code = b"\xc7\x06\x01\x02\x20\x02\xa1\x01\x02\xa3\x04\x02\xc6\x06\x05\x02\x1a";
        let mut ctx = SpanCtx { g_plus: true, body_end: code.len() as i64, ..Default::default() };
        ctx.variables.insert(513, ("LoByte".into(), "byte".into()));
        ctx.variables.insert(516, ("Pair".into(), "integer".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false);
        assert_eq!(e.split_cell_move(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.ctx.variables.insert(514, ("HiByte".into(), "byte".into()));
        assert_eq!(e.split_cell_move(0), Some(1));
        assert_eq!(e.split_cell_move(1), Some(3));
        assert_eq!(e.split_cell_move(3), Some(4));
        assert_eq!(e.found.flats[&0].1, ["  Pair0201 := 544;"]);
        assert_eq!(e.found.flats[&6].1, ["  Pair := Pair0201;"]);
        assert_eq!(e.found.flats[&12].1, ["  Parts0204[1] := 26;"]);
    }
}
