//! Typed allocation idioms from pointers_probe.py (PI, PW, PR, PL).
//! Require the uses to establish the layout: GetMem alone only gives a size.

mod indexed;
mod sized;
use crate::s1b::Engine;
use crate::span::MInsn;
use crate::value_records::alias_name;

pub(crate) fn address(lo: u8, hi: u8) -> i64 {
    i64::from(u16::from_le_bytes([lo, hi]))
}

/// Number of instructions used to push a small positive constant.
pub(crate) fn push_size(code: &[MInsn], size: u8, g_plus: bool) -> Option<usize> {
    if g_plus {
        (code.first()?.raw == [0x6a, size]).then_some(1)
    } else {
        (code.first()?.raw == [0xb8, size, 0] && code.get(1)?.raw == [0x50]).then_some(2)
    }
}

impl Engine {
    /// A zero dword by itself is ambiguous. Use the typed head from the
    /// procedure that links a new node into it (pointers_probe.py PZ).
    fn node_head_statement(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let (base, count, line) = match code {
            [zero, low, high, ..] if zero.raw == [0x31, 0xc0] => {
                let &[0xa3, a, b] = low.raw.as_slice() else { return None };
                let &[0xa3, c, d] = high.raw.as_slice() else { return None };
                let base = address(a, b);
                if address(c, d) != base + 2 {
                    return None;
                }
                (base, 3, format!("  {} := nil;", alias_name(base, "PNode")))
            }
            [high, low, rest @ ..] => {
                let &[0xff, 0x36, c, d] = high.raw.as_slice() else { return None };
                let &[0xff, 0x36, a, b] = low.raw.as_slice() else { return None };
                let base = address(a, b);
                let call = 2 + push_size(rest, 6, self.ctx.g_plus)?;
                if address(c, d) != base + 2 || call >= code.len()
                    || !self.helper_named(pos + call as i64, "freemem")
                {
                    return None;
                }
                (base, call + 1, format!("  Dispose({});", alias_name(base, "PNode")))
            }
            _ => return None,
        };
        if !self.ctx.node_heads.contains(&base) {
            return None;
        }
        let stop = self.straight_group(pos, count)?;
        self.consumed.extend(pos..stop);
        self.found.flats.insert(code[0].addr, (code[count - 1].end(), vec![line]));
        Some(stop)
    }

    /// Reject branches into a group and relocations outside its RTL calls.
    pub(crate) fn straight_group(&self, pos: i64, count: usize) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + count)?;
        if code.iter().any(|i| i.reloc && i.far_call.is_none() || self.ctx.unlifted_sites.contains(&i.addr))
            || code[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        self.take(pos, code.last()?.end() - code[0].addr)
    }

    pub(crate) fn heap_statements(&mut self, pos: i64) -> Option<i64> {
        if let Some(stop) = self.scale_heap_byte(pos) {
            return Some(stop);
        }
        if !self.ctx.node_heads.is_empty() {
            if let Some(stop) = self.node_head_statement(pos) {
                return Some(stop);
            }
        }
        let code = self.insns.get(pos as usize..)?;
        let size = match code.first()?.raw.as_slice() {
            &[0xb8, size, 0] | &[0x6a, size] if matches!(size, 2 | 6) => size,
            _ => return None,
        };
        let call = push_size(code, size, self.ctx.g_plus)?;
        let body = code.get(call + 1..)?;
        if !self.helper_named(pos + call as i64, "getmem") {
            return None;
        }
        let (count, lines, local) = if size == 2 {
            // New(p); p^ := constant; Dispose(p). Check both halves of
            // the stored pointer against the two FreeMem arguments.
            let [ax, dx, les, store, seg, off, rest @ ..] = body else { return None };
            let &[0xa3, lo, hi] = ax.raw.as_slice() else { return None };
            let &[0x89, 0x16, l, h] = dx.raw.as_slice() else { return None };
            let &[0x26, 0xc7, 5, a, b] = store.raw.as_slice() else { return None };
            let base = address(lo, hi);
            let free = call + 7 + push_size(rest, size, self.ctx.g_plus)?;
            if address(l, h) != base + 2 || les.raw != [0xc4, 0x3e, lo, hi]
                || seg.raw != [0xff, 0x36, l, h] || off.raw != [0xff, 0x36, lo, hi]
                || !self.ctx.data_bases.contains_key(&base)
                || free >= code.len() || !self.helper_named(pos + free as i64, "freemem")
            {
                return None;
            }
            let p = alias_name(base, "PHeapWord");
            (free + 1, vec![format!("  New({p});"), format!("  {p}^ := {};", address(a, b)),
                format!("  Dispose({p});")], None)
        } else {
            // A word and a link, followed by publishing the new head.
            // Only merge the two locals when this is their entire scope.
            let [ax, dx, value, les, field, head, high, again, next, next_hi,
                load, load_hi, save, save_hi] = body else { return None };
            let &[0x89, 0x46, disp] = ax.raw.as_slice() else { return None };
            let depth = -i64::from(disp as i8);
            let upper = disp.checked_add(2)?;
            let &[0x8b, 0x46, param] = value.raw.as_slice() else { return None };
            let (arg, slot) = crate::s1b_help::value_param(&self.ctx, i64::from(param))?;
            let &[0xa1, lo, hi] = head.raw.as_slice() else { return None };
            let &[0x8b, 0x16, l, h] = high.raw.as_slice() else { return None };
            let base = address(lo, hi);
            if pos != 0 || depth < 4 || slot.typename != "Word"
                || ![depth, depth - 2].iter().all(|d| self.ctx.frame_locals.get(d).is_some_and(|v| v.1 == "word"))
                || self.ctx.data_bases.get(&base)?.1 != Some(4) || address(l, h) != base + 2
                || dx.raw != [0x89, 0x56, upper] || les.raw != [0xc4, 0x7e, disp]
                || field.raw != [0x26, 0x89, 5] || again.raw != les.raw
                || next.raw != [0x26, 0x89, 0x45, 2] || next_hi.raw != [0x26, 0x89, 0x55, 4]
                || load.raw != [0x8b, 0x46, disp] || load_hi.raw != [0x8b, 0x56, upper]
                || save.raw != [0xa3, lo, hi] || save_hi.raw != [0x89, 0x16, l, h]
            {
                return None;
            }
            let head = alias_name(base, "PNode");
            let p = format!("L{depth}");
            (code.len(), vec![format!("  New({p});"), format!("  {p}^.V := {arg};"),
                format!("  {p}^.Nx := {head};"), format!("  {head} := {p};")], Some(depth))
        };
        let stop = self.straight_group(pos, count)?;
        self.found.node_local = local;
        self.consumed.extend(pos..stop);
        self.found.flats.insert(code[0].addr, (code[count - 1].end(), lines));
        Some(stop)
    }
}
