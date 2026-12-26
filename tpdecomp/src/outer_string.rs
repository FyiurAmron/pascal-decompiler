//! Direct bounded string assignments through a nested procedure's link.

use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help;
use crate::s6::MInsn;

/// Canonical G+ IMUL AX, AX, stride for an array of short strings.
pub(super) fn row_stride(mul: &MInsn) -> Option<i64> {
    let (0, s1b_help::ImulSource::Register(0), stride @ 2..=256) = s1b_help::imul_immediate(mul)? else {
        return None;
    };
    Some(stride)
}

impl Engine {
    pub(super) fn row_index_byte(&self, load: &MInsn, extend: &MInsn) -> Option<String> {
        self.row_index_at(1, load, extend)
    }

    pub(super) fn row_index_at(&self, hops: usize, load: &MInsn, extend: &MInsn) -> Option<String> {
        let [0x36, 0x8a, 0x45 | 0x85, disp @ ..] = load.raw.as_slice() else { return None };
        let (name, kind) = self.ancestor_local(hops, crate::frame_layout::displacement(disp)?)?;
        match (kind.as_str(), extend.raw.as_slice()) {
            ("byte", [0x30, 0xe4]) | ("shortint", [0x98]) => Some(name),
            ("byte", [0x98]) => Some(format!("ShortInt({name})")),
            _ => None,
        }
    }

    // TPC uses a full word displacement even for shallow owner slots.
    pub(super) fn outer_address_disp(&self, pos: i64) -> Option<i64> {
        let at = usize::try_from(pos).ok()?;
        let [link, add, ss, di] = self.insns.get(at..at + 4)? else { return None };
        let &[0x81, 0xc7, lo, hi] = add.raw.as_slice() else { return None };
        if link.raw != [0x8b, 0x7e, 4] || ss.raw != [0x16] || di.raw != [0x57]
            || [link, add, ss, di].iter().any(|i| i.reloc)
        {
            return None;
        }
        Some(i64::from(i16::from_le_bytes([lo, hi])))
    }

    pub(super) fn outer_string_arm(&self, pos: i64) -> Option<(i64, String, i64)> {
        let disp = self.outer_address_disp(pos)?;
        let (name, capacity) = self.outer_string_slot(disp)?;
        Some((disp, name, capacity))
    }

    pub(super) fn outer_string_assignment(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || self.ctx.outer_frames.is_empty() || !self.has_link() {
            return None;
        }
        // One four-instruction owner address, one ordinary three-instruction
        // address, then the destination capacity and System assignment.
        let at = usize::try_from(pos).ok()?;
        let rows = self.insns.get(at..at + 9)?;
        let capacity = s1b_help::push_immediate(&rows[7])?;
        if !self.is_helper(&rows[8], "str_insert")
            || rows.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let stop = self.take_rtl(pos, rows[8].end() - rows[0].addr)?;
        let (target, source, literal) = if let Some((_, source, _)) = self.outer_string_arm(pos) {
            let (kind, depth, _) = crate::m1::str_chain_arm(&self.insns, pos + 4)?;
            let target = match kind {
                "lea" if self.ctx.frame_caps.get(&depth).copied().unwrap_or(255) == capacity => {
                    let (space, name) = self.frame_string(depth)?;
                    (space == "local").then_some(name)?
                }
                "ptr" => {
                    let slot = self.ctx.slots.iter().find(|s| s.offset == depth)?;
                    if slot.size != 4 || slot.capacity.unwrap_or(255) != capacity {
                        return None;
                    }
                    s1b_help::far_string_param(&self.ctx, depth, true)?
                }
                _ => return None,
            };
            (target, source, None)
        } else {
            let (_, target, size) = self.outer_string_arm(pos + 3)?;
            if size != capacity {
                return None;
            }
            let (kind, id, _) = crate::m1::str_chain_arm(&self.insns, pos)?;
            match kind {
                "lit" => (target, s1b_help::pas_string_literal(self.ctx.record_text.get(&id)?), Some(id)),
                "lea" => (target, self.frame_string(id)?.1, None),
                _ => return None,
            }
        };
        let line = format!("  {target} := {source};");
        if line.len() > STATEMENT_CAP || literal.is_some_and(|id| !self.note_literal(id)) {
            return None;
        }
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s1b::SpanCtx;

    fn example(body: &[u8]) -> Engine {
        let mut code = body.to_vec();
        code.extend([0x9a, 8, 0, 3, 0]);
        let mut ctx = SpanCtx {
            g_plus: true, rtl_safe: true, spans: vec![0], body_end: code.len() as i64, system_seg: Some(3),
            ..SpanCtx::default()
        };
        ctx.helpers.insert(8, HelperMirror {
            name: "str_insert".into(), pops: 10, framed: false, note: String::new(),
        });
        ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false,
        });
        ctx.outer_frames.insert(0, crate::nested::frame_of(&[("L22".into(), "string[4]".into(), 5)]));
        ctx.record_text.insert(12, b"Hi".to_vec());
        ctx.frame_locals.insert(258, ("L258".into(), "string".into()));
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn literal_requires_declared_owner_capacity() {
        let mut body = [0xbf, 12, 0, 0x0e, 0x57, 0x8b, 0x7e, 4, 0x81, 0xc7, 0xea, 0xff, 0x16, 0x57, 0x6a, 4];
        let mut e = example(&body);
        assert_eq!(e.outer_string_assignment(0), Some(9));
        assert_eq!(e.found.flats[&0].1, ["  L22 := 'Hi';"]);
        assert_eq!(e.found.order, [12]);
        body[15] = 5;
        let mut e = example(&body);
        assert_eq!(e.outer_string_assignment(0), None);
        assert!(e.found.order.is_empty());
    }

    #[test]
    fn les_destination_requires_a_writable_string() {
        let body = [0x8b, 0x7e, 4, 0x81, 0xc7, 0xea, 0xff, 0x16, 0x57,
            0xc4, 0x7e, 6, 0x06, 0x57, 0x68, 0xff, 0];
        let mut e = example(&body);
        e.ctx.slots.insert(0, ParamSlotMirror {
            offset: 6, size: 4, is_var: false, typename: "string".into(), capacity: None,
            is_link: false, is_result: false,
        });
        assert_eq!(e.outer_string_assignment(0), None);
        e.ctx.slots[0].is_var = true;
        assert_eq!(e.outer_string_assignment(0), Some(9));
        assert_eq!(e.found.flats[&0].1, ["  A0 := L22;"]);
    }

    #[test]
    fn owner_to_local_checks_link_and_shadowing() {
        let body = [0x8b, 0x7e, 4, 0x81, 0xc7, 0xea, 0xff, 0x16, 0x57,
            0x8d, 0xbe, 0xfe, 0xfe, 0x16, 0x57, 0x68, 0xff, 0];
        let mut e = example(&body);
        assert_eq!(e.outer_string_assignment(0), Some(9));
        assert_eq!(e.found.flats[&0].1, ["  L258 := L22;"]);
        let mut e = example(&body);
        e.ctx.slots[0].is_link = false;
        assert_eq!(e.outer_string_assignment(0), None);
        e.ctx.slots[0].is_link = true;
        e.ctx.frame_locals.insert(22, ("L22".into(), "byte".into()));
        assert_eq!(e.outer_string_assignment(0), None);
    }
}
