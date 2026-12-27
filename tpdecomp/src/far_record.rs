//! Typed ES:DI operands. The caller owns consumption, declarations and
//! the Pascal spelling of the field. Positions are instruction indices.

use crate::s1b::Engine;
use crate::s6::MInsn;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Base {
    pub start: i64,
    pub end: i64,
    pub name: String,
    pub offset: i64,
    pub hops: usize,
    pub is_var: bool,
    pub typename: String,
    pub view: Option<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Leaf {
    pub base: Base,
    pub end: i64,
    pub disp: i64,
    pub width: i64,
    pub reg: u8,
    /// Byte offset of the unsigned row index within this same record.
    pub index: Option<i64>,
}

/// Canonical DI-only ModR/M and displacement, excluding any immediate.
pub(crate) fn disp(raw: &[u8]) -> Option<i64> {
    let (&m, bytes) = raw.split_first()?;
    match (m & 0xc7, bytes) {
        (5, []) => Some(0),
        (0x45, [d]) if *d != 0 => Some(i64::from(*d as i8)),
        (0x85, [lo, hi]) => {
            let d = i16::from_le_bytes([*lo, *hi]);
            i8::try_from(d).is_err().then_some(i64::from(d))
        }
        _ => None,
    }
}

fn load(ins: &MInsn) -> Option<(u8, i64, i64)> {
    let [0x26, op @ (0x8a | 0x8b), operand @ ..] = ins.raw.as_slice() else { return None };
    let d = disp(operand)?;
    let reg = (operand[0] >> 3) & 7;
    (reg <= 2).then_some((reg, 1 + i64::from(op & 1), d))
}

// Keep a small positive list: even an instruction without an explicit DI
// operand (e.g. MOVSB) may change it. Permit BP-local stores only for var
// parameters, whose address is in a separate positive-displacement slot.
fn preserves(ins: &MInsn) -> bool {
    match ins.raw.as_slice() {
        // ADD AX,imm16; IDIV CX; XCHG AX,DX in adjacent byte updates.
        [0x05, _, _] | [0xf7, 0xf9] | [0x92] => true,
        [0x50..=0x57] | [0x06] | [0x40..=0x42] | [0x48..=0x4a] | [0x98 | 0x99]
        | [0x30, 0xe4] | [0x31, 0xc0 | 0xd2] | [0xb0..=0xb2, _]
        | [0xb8..=0xba, _, _] | [0xa0 | 0xa1, _, _] => true,
        [0x26, 0x88 | 0x89, operand @ ..] => disp(operand).is_some(),
        // INC byte ptr es:[di+disp] updates the field but keeps ES:DI.
        [0x26, 0xfe, operand @ ..] => disp(operand).is_some() && operand[0] & 0x38 == 0,
        [0x26, 0xc6, operand @ .., _] | [0x26, 0xc7, operand @ .., _, _] =>
            disp(operand).is_some() && operand[0] & 0x38 == 0,
        [0x88 | 0x89, 0x46, d] => (*d as i8) < 0,
        [0x88 | 0x89, 0x86, lo, hi] => i16::from_le_bytes([*lo, *hi]) < -128,
        _ => load(ins).is_some(),
    }
}

impl Engine {
    pub(crate) fn far_span(&self, start: i64, end: i64) -> Option<()> {
        let code = self.insns.get(start as usize..end as usize)?;
        let mut next = code.first()?.addr;
        for (n, ins) in code.iter().enumerate() {
            if ins.addr != next || ins.reloc || self.ctx.unlifted_sites.contains(&ins.addr)
                || n != 0 && (self.jumpers.contains_key(&ins.addr) || self.label_addrs.contains(&ins.addr))
            {
                return None;
            }
            next = ins.end();
        }
        Some(())
    }

    pub(crate) fn far_base(&self, pos: i64) -> Option<Base> {
        let code = self.insns.get(pos as usize..)?;
        let first = code.first()?;
        if first.raw == [0x8b, 0x7e, 4] && self.has_link() {
            let hops = 1 + code[1..].iter().take_while(|i| i.raw == [0x36, 0x8b, 0x7d, 4]).count();
            let [0x36, 0xc4, operand @ ..] = code.get(hops)?.raw.as_slice() else { return None };
            let offset = disp(operand)?;
            if operand[0] & 0x38 != 0x38 || offset <= 0 {
                return None;
            }
            let end = pos + hops as i64 + 1;
            self.far_span(pos, end)?;
            let (name, slot) = self.ancestor_far(hops, offset)?;
            return Some(Base {
                start: pos, end, name, offset, hops, is_var: slot.is_var,
                typename: slot.typename.clone(), view: None,
            });
        }
        let (raw, bytes) = crate::s1a::far_slot_ptr_load(code, 0)?;
        let offset = if bytes == 3 { i64::from(raw as i8) } else { i64::from(raw as i16) };
        if bytes == 4 && i8::try_from(offset).is_ok() {
            return None;
        }
        self.far_span(pos, pos + 1)?;
        let (name, is_var, typename, view) = if offset < 0 {
            let depth = -offset;
            let (anchor, low) = self.ctx.frame_locals.get(&depth)?;
            let (_, high) = self.ctx.frame_locals.get(&(depth - 2))?;
            if depth < 4 || low != "word" || high != "word" {
                return None;
            }
            let name = format!("Fields{depth}");
            let ty = format!("PChar absolute {anchor}");
            if self.ctx.index_views.get(&name).is_some_and(|old| old != &ty) {
                return None;
            }
            (name.clone(), false, "Pointer".into(), Some((name, ty)))
        } else {
            let (i, slot) = self.ctx.slots.iter().enumerate().find(|(_, s)| s.offset == offset)?;
            if offset < 4 || offset % 2 != 0 || slot.size != 4 || slot.is_link || slot.is_result
                || !slot.is_var && !slot.typename.eq_ignore_ascii_case("Pointer")
                || self.ctx.slots.iter().enumerate().any(|(j, other)| {
                    i != j && other.offset < offset + 4 && other.offset.saturating_add(other.size) > offset
                })
            {
                return None;
            }
            (crate::s1b_help::param_slot_name(i as i64), slot.is_var, slot.typename.clone(), None)
        };
        Some(Base { start: pos, end: pos + 1, name, offset, hops: 0, is_var, typename, view })
    }

    pub(crate) fn live_far_base(&self, pos: i64) -> Option<Base> {
        let code = self.insns.get(..pos as usize)?;
        let at = code.iter().rposition(|i| !preserves(i))?;
        let mut start = at;
        if code[at].raw.starts_with(&[0x36, 0xc4]) {
            while start > 0 && code[start - 1].raw == [0x36, 0x8b, 0x7d, 4] {
                start -= 1;
            }
            start = start.checked_sub(1)?;
        }
        let base = self.far_base(start as i64)?;
        // A pointer variable is reloaded on each use. Never carry it
        // through a store which may alias the pointer itself.
        if base.end != at as i64 + 1 || !base.is_var && base.end != pos {
            return None;
        }
        self.far_span(base.start, pos + 1)?;
        Some(base)
    }

    /// TPC computes the stride of three via SI, then adds a folded bias
    /// separately for an address argument or in the final MOV for a load.
    pub(crate) fn far_address_at(&self, base: &Base, pos: i64) -> Option<(i64, i64, i64)> {
        let [index, clear, save, shift, add, adjust, tail @ ..] = self.insns.get(pos as usize..)? else {
            return None;
        };
        let (0, 1, field) = load(index)? else { return None };
        if clear.raw != [0x30, 0xe4] || save.raw != [0x8b, 0xf0] || shift.raw != [0xd1, 0xe0]
            || add.raw != [1, 0xf0] || adjust.raw != [3, 0xf8]
            || (base.end != pos && &self.live_far_base(pos)? != base)
        {
            return None;
        }
        let (bias, end) = match tail.first().map(|ins| ins.raw.as_slice()) {
            Some([0x81, 0xc7, lo, hi]) => (i64::from(i16::from_le_bytes([*lo, *hi])), pos + 7),
            _ => (0, pos + 6),
        };
        self.far_span(base.start, end)?;
        Some((field, bias, end))
    }

    pub(crate) fn far_leaf_at(&self, base: &Base, pos: i64) -> Option<Leaf> {
        if pos != base.end && &self.live_far_base(pos)? != base {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        let (index, at) = if code.get(1).is_some_and(|i| i.raw == [0x30, 0xe4])
            && code.get(2).is_some_and(|i| i.raw == [0x8b, 0xf0])
        {
            let (field, 0, end) = self.far_address_at(base, pos)? else { return None };
            (Some(field), end)
        } else {
            (None, pos)
        };
        let (reg, width, disp) = load(self.insns.get(at as usize)?)?;
        let end = at + 1;
        self.far_span(base.start, end)?;
        Some(Leaf { base: base.clone(), end, disp, width, reg, index })
    }

    pub(crate) fn far_leaf(&self, pos: i64) -> Option<Leaf> {
        if let Some(base) = self.far_base(pos) {
            self.far_leaf_at(&base, base.end)
        } else {
            let base = self.live_far_base(pos)?;
            self.far_leaf_at(&base, pos)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    fn engine(bytes: &[u8]) -> Engine {
        let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
        ctx.slots.push(ParamSlotMirror {
            offset: 8, size: 4, typename: "Byte".into(), capacity: None,
            is_var: true, is_result: false, is_link: false,
        });
        Engine::new(crate::s6::disassemble_rs(bytes, 0, &Default::default()), ctx, false)
    }

    // Same TPC 7.0 triple stride as tests/native_self_index_call.rs.
    const TRIPLE: [u8; 10] = [0x30, 0xe4, 0x8b, 0xf0, 0xd1, 0xe0, 1, 0xf0, 3, 0xf8];

    #[test]
    fn signed_column_and_exact_end() {
        let mut bytes = vec![0xc4, 0x7e, 8, 0x26, 0x8a, 5];
        bytes.extend(TRIPLE);
        bytes.extend([0x26, 0x8a, 0x45, 0xff, 0x30, 0xe4]);
        let mut e = engine(&bytes);
        let leaf = e.far_leaf(0).unwrap();
        assert_eq!((leaf.index, leaf.disp, leaf.width, leaf.reg, leaf.end), (Some(0), -1, 1, 0, 8));
        assert_eq!(leaf.base.name, "A0");
        assert!(e.consumed.is_empty());
        e.label_addrs.insert(e.insns[4].addr);
        assert!(e.far_leaf(0).is_none());
        e.label_addrs.clear();
        e.insns[5].raw = vec![1, 0xd0];
        assert!(e.far_leaf(0).is_none());
    }

    #[test]
    fn local_pair_address_keeps_view_pending() {
        let mut bytes = vec![0xc4, 0xbe, 0x6e, 0xff, 0x26, 0x8a, 0x45, 1];
        bytes.extend(TRIPLE);
        bytes.extend([0x81, 0xc7, 0xff, 0xff, 6, 0x57]);
        let mut e = engine(&bytes);
        e.ctx.frame_locals.insert(146, ("L146".into(), "word".into()));
        assert!(e.far_base(0).is_none());
        e.ctx.frame_locals.insert(144, ("L144".into(), "word".into()));
        let base = e.far_base(0).unwrap();
        assert_eq!(base.offset, -146);
        assert_eq!(e.far_address_at(&base, 1), Some((1, -1, 8)));
        assert_eq!(base.view.unwrap().1, "PChar absolute L146");
        assert!(e.ctx.index_views.is_empty());
    }

    #[test]
    fn ancestor_les_requires_real_far_slot() {
        let mut e = engine(&[0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 8, 0x26, 0x8b, 0x8d, 0, 1]);
        e.ctx.spans = vec![0, 100];
        e.ctx.nested_owners.insert(0, 100);
        e.ctx.params.insert(100, std::mem::take(&mut e.ctx.slots));
        e.ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_var: false, is_link: true, is_result: false,
        });
        let leaf = e.far_leaf(0).unwrap();
        assert_eq!((leaf.base.hops, leaf.reg, leaf.width, leaf.disp), (1, 1, 2, 256));
        e.ctx.params.get_mut(&100).unwrap()[0].is_var = false;
        assert!(e.far_leaf(0).is_none());
    }

    #[test]
    fn retained_base_stops_at_join_clobber_or_call() {
        let mut e = engine(&[0xc4, 0x7e, 8, 0x26, 0x8b, 5, 0x26, 0x89, 0x45, 4, 0x26, 0x8b, 0x45, 2]);
        assert_eq!(e.far_leaf(3).unwrap().disp, 2);
        e.jumpers.insert(e.insns[3].addr, vec![30]);
        assert!(e.far_leaf(3).is_none());
        for middle in [&[0x47][..], &[0x07], &[0xa4], &[0xe8, 0, 0], &[0xeb, 0]] {
            let mut bytes = vec![0xc4, 0x7e, 8];
            bytes.extend_from_slice(middle);
            bytes.extend([0x26, 0x8a, 5]);
            assert!(engine(&bytes).far_leaf(2).is_none());
        }
    }

    #[test]
    fn require_canonical_signed_encodings() {
        assert_eq!(disp(&[0x55, 0x80]), Some(-128));
        assert_eq!(disp(&[0x85, 0x7f, 0xff]), Some(-129));
        assert_eq!(disp(&[0x45, 0]), None);
        assert_eq!(disp(&[0x85, 0xff, 0xff]), None);
        assert_eq!(disp(&[0x46, 1]), None);
        assert!(engine(&[0xc4, 0xbe, 8, 0]).far_base(0).is_none());
    }
}
