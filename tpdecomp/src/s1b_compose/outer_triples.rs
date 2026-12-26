//! TPC keeps a byte assignment's RHS in DL while indexing an outer
//! three-byte element. A two-dimensional absolute view preserves the
//! implicit scale and folds the column into the store displacement.

use super::{Engine, Machine, Step, displacement};

pub(super) fn ss_offset(raw: &[u8], opcode: u8, reg: u8) -> Option<i64> {
    let &[0x36, op, mode, ..] = raw else { return None };
    if op != opcode || (mode >> 3) & 7 != reg {
        return None;
    }
    let offset = displacement(raw, 3)?;
    let form = if i8::try_from(offset).is_ok() { 0x45 } else { 0x85 };
    (mode & 0xc7 == form && offset < 0).then_some(offset)
}

impl Engine {
    pub(super) fn outer_triple_store(&self, m: &mut Machine, pos: i64) -> Option<Step> {
        let code = self.insns.get(pos as usize..)?;
        let (prefix, staged) = match code.first()?.raw.as_slice() {
            [0x8b, 0x7e, 4] => (0, None),
            [0x8a, ..] => {
                let depth = self.frame_disp(pos, 0x8a, 0)?;
                let &[0x05, lo, hi] = code.get(2)?.raw.as_slice() else { return None };
                let amount = i16::from_le_bytes([lo, hi]);
                if amount <= 1 || code[1].raw != [0x30, 0xe4] || code.get(3)?.raw != [0x8a, 0xd0] {
                    return None;
                }
                let (kind, name) = self.frame_string(depth + 1)?;
                if kind != "local" { return None; }
                (4, Some(format!("Ord({name}[1]) + {amount}")))
            }
            _ => return None,
        };
        let window = code.get(..prefix + 8)?;
        let [link, load, extend, save, shift, add, base, store] = &window[prefix..] else { return None };
        if link.raw != [0x8b, 0x7e, 4] || extend.raw != [0x30, 0xe4] || save.raw != [0x8b, 0xf0]
            || shift.raw != [0xd1, 0xe0] || add.raw != [0x01, 0xf0] || base.raw != [0x03, 0xf8]
            || window.iter().enumerate().any(|(i, ins)| ins.reloc || self.consumed.contains(&(pos + i as i64))
                || i != 0 && self.label_addrs.contains(&ins.addr))
        {
            return None;
        }
        let offset = ss_offset(&load.raw, 0x8a, 0)?;
        let (index, kind) = self.outer_local(offset)?;
        if kind != "byte" { return None; }
        let (dest, rhs) = match staged {
            Some(rhs) => (ss_offset(&store.raw, 0x88, 2)?, rhs),
            None => {
                let (value, target) = store.raw.split_last()?;
                (ss_offset(target, 0xc6, 0)?, value.to_string())
            }
        };
        // Prefer a common zero row for fields around the index. Otherwise
        // anchor column zero directly at the named destination.
        let (start, anchor) = [offset - 1, dest].into_iter().find_map(|start| {
            let (name, kind) = self.outer_local(start)?;
            (kind == "byte" && (0..3).contains(&(dest - start)) && start <= -3).then_some((start, name))
        })?;
        let high = (-start / 3 - 1).min(255);
        let name = format!("Rows{}", -start);
        let view = format!("array[0..{high}, 0..2] of Byte absolute {anchor}");
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) {
            return None;
        }
        let column = dest - start;
        let line = format!("  {name}[{index}, {column}] := {rhs};");
        m.view = Some((name, view));
        m.skip = pos + window.len() as i64;
        m.outer = true;
        Some(Step::Done(line))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    fn scan(staged: bool) -> Engine {
        // TPC 7.0 {$G+}: local string, outer byte index and an absolute
        // array[0..254, 0..2] of Byte over the preceding byte.
        let mut code = vec![];
        if staged {
            code.extend([0x8a, 0x86, 1, 0xff, 0x30, 0xe4, 5, 47, 0, 0x8a, 0xd0]);
        }
        code.extend([0x8b, 0x7e, 4, 0x36, 0x8a, 0x85, 4, 0xfd, 0x30, 0xe4, 0x8b,
            0xf0, 0xd1, 0xe0, 1, 0xf0, 3, 0xf8]);
        if staged {
            code.extend([0x36, 0x88, 0x95, 5, 0xfd]);
        } else {
            code.extend([0x36, 0xc6, 0x85, 3, 0xfd, 16]);
        }
        let mut ctx = SpanCtx {
            compose: true, allow_temps: true, g_plus: true, spans: vec![0], body_end: code.len() as i64,
            slots: vec![ParamSlotMirror { offset: 4, size: 2, is_var: false, typename: "Word".into(),
                capacity: None, is_link: true, is_result: false }],
            ..Default::default()
        };
        ctx.frame_locals.insert(256, ("L256".into(), "string".into()));
        ctx.outer_frames.insert(0, crate::nested::frame_of(&[
            ("L764".into(), "Byte".into(), 1), ("L765".into(), "Byte".into(), 1),
        ]));
        Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn literal_and_saved_byte_share_the_outer_view() {
        for (staged, expected) in [(false, "  Rows765[L764, 0] := 16;"),
            (true, "  Rows765[L764, 2] := Ord(L256[1]) + 47;")] {
            let mut e = scan(staged);
            assert!(matches!(e.attempt_compose(0), RowVerdict::Commit(n) if n == e.insns.len() as i64));
            assert_eq!(e.found.flats[&0].1[0], expected);
            assert_eq!(e.ctx.index_views["Rows765"], "array[0..254, 0..2] of Byte absolute L765");
        }
    }

    #[test]
    fn reject_other_segment_entry_and_shadowed_anchor() {
        for case in 0..3 {
            let mut e = scan(false);
            match case {
                0 => e.insns[7].raw[0] = 0x26,
                1 => { e.label_addrs.insert(e.insns[4].addr); }
                _ => { e.ctx.frame_locals.insert(765, ("L765".into(), "byte".into())); }
            }
            assert!(matches!(e.attempt_compose(0), RowVerdict::Next));
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }
}
