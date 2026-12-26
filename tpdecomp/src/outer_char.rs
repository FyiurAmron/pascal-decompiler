//! Indexed character assignments through a nested procedure's static link.

use crate::frame_layout::displacement;
use crate::s1a::char_literal;
use crate::s1b::Engine;
use crate::s6::MInsn;

const LINK: [u8; 3] = [0x8b, 0x7e, 4];

impl Engine {
    pub(super) fn outer_char_store(&mut self, pos: i64) -> Option<i64> {
        if !self.has_link() {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        let (count, line) = if code.first()?.raw == LINK {
            if !self.ctx.g_plus {
                return None;
            }
            (16, self.outer_row_char(code.get(..16)?)?)
        } else {
            (13, self.outer_upcase(code.get(..13)?)?)
        };
        let span = &code[..count];
        if span.iter().any(|i| i.reloc && i.far_call.is_none())
            || span[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let stop = self.take_rtl(pos, span.last()?.end() - span[0].addr)?;
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    fn outer_upcase(&self, code: &[MInsn]) -> Option<String> {
        let [load, extend, link, add, read, push, call, save, _, _, _, _, store] = code else {
            return None;
        };
        let [0x8a, 0x46 | 0x86, local @ ..] = load.raw.as_slice() else { return None };
        let [0x36, 0x8a, 0x45 | 0x85, disp @ ..] = read.raw.as_slice() else { return None };
        if link.raw != LINK || add.raw != [3, 0xf8] || push.raw != [0x50]
            || !self.is_helper(call, "upcase") || save.raw != [0x8a, 0xd0]
            || !code[..4].iter().zip(&code[8..12]).all(|(a, b)| a.raw == b.raw)
            || store.raw.strip_prefix(&[0x36, 0x88, read.raw[2] + 0x10]) != Some(disp)
        {
            return None;
        }
        let (string, _) = self.outer_string_slot(displacement(disp)?)?;
        let (index, kind) = self.ctx.frame_locals.get(&-displacement(local)?)?;
        let subscript = match (extend.raw.as_slice(), kind.as_str()) {
            ([0x98], "shortint") | ([0x30, 0xe4], "byte") => index.clone(),
            ([0x98], "byte") => format!("ShortInt({index})"),
            _ => return None,
        };
        let cell = format!("{string}[{subscript}]");
        Some(format!("  {cell} := UpCase({cell});"))
    }

    // The column expression is saved first, then the row sum is
    // multiplied by the declared short-string width (including length).
    fn outer_row_char(&self, code: &[MInsn]) -> Option<String> {
        let [_, col, z1, dec_col, cx, right, z2, dx, left, z3, sum, dec_row, mul, row, column, store] = code else {
            return None;
        };
        if [z1, z2, z3].iter().any(|i| i.raw != [0x30, 0xe4])
            || dec_col.raw != [0x48] || cx.raw != [0x8b, 0xc8]
            || dx.raw != [0x8b, 0xd0] || sum.raw != [3, 0xc2] || dec_row.raw != [0x48]
            || row.raw != [3, 0xf8] || column.raw != [3, 0xf9]
        {
            return None;
        }
        let stride = match mul.raw.as_slice() {
            [0x6b, 0xc0, n @ 2..=127] => i64::from(*n),
            [0x69, 0xc0, lo, hi] if *hi != 0 || *lo >= 128 => i64::from(u16::from_le_bytes([*lo, *hi])),
            _ => return None,
        };
        let [0x36, 0xc6, 0x45 | 0x85, disp @ .., value] = store.raw.as_slice() else { return None };
        let folded = -displacement(disp)?;
        let name = (0..=1).find_map(|lo| {
            let (name, kind) = self.outer_local(lo * stride - folded)?;
            (kind == format!("array:{folded}:{stride}:{lo}")).then_some(name)
        })?;
        let byte = |load: &MInsn| {
            let [0x36, 0x8a, 0x45 | 0x85, disp @ ..] = load.raw.as_slice() else { return None };
            let (name, kind) = self.outer_local(displacement(disp)?)?;
            (kind == "byte").then_some(name)
        };
        Some(format!("  {name}[{} + {} - 1][{} - 1] := {};",
            byte(left)?, byte(right)?, byte(col)?, char_literal(i64::from(*value))))
    }
}
