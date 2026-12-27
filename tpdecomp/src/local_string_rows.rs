//! G+ shifts a zero-extended row index in DI for full-size local strings.
use crate::s1b::Engine;

impl Engine {
    // Both Length and the character load fold the one-based lower bound
    // into the BP displacement. Preserve the individual string assignments.
    pub(crate) fn local_string_row(&self, pos: i64, disp: [u8; 2]) -> Option<(String, (String, String))> {
        let code = self.insns.get(pos as usize..)?.get(..4)?;
        if code[1].raw != [0x30, 0xe4] || code[2].raw != [0x8b, 0xf8]
            || code[3].raw != [0xc1, 0xe7, 8]
        {
            return None;
        }
        let ("frame", offset) = crate::s1a::byte_load(&code[0])? else { return None };
        let row = self.scalar_local_text(offset, &["byte"])?;
        let depth = -i64::from(i16::from_le_bytes(disp)) - 256;
        if depth > self.ctx.sub_sp { return None; }
        let full = |d: i64| {
            let (kind, name) = self.frame_string(d)?;
            (kind == "local" && !name.contains('[')
                && self.ctx.frame_caps.get(&d).is_none_or(|&cap| cap == 255)).then_some(name)
        };
        let base = full(depth)?;
        let count = (0..depth / 256).take_while(|&i| full(depth - i * 256).is_some()).count();
        if count < 2 { return None; }
        let name = format!("Rows{base}");
        let decl = format!("array[1..{count}] of string absolute {base}");
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &decl) { return None; }
        Some((format!("{name}[{row}]"), (name, decl)))
    }

    // DX holds the character index, then DL carries the byte across
    // evaluation of the Mem address.
    pub(super) fn mem_row_byte(&mut self, pos: i64) -> Option<i64> {
        let start = pos as usize;
        let code = self.insns.get(start..)?.get(..14)?;
        let [0x8a, 0x93, lo, hi] = code[6].raw.as_slice() else { return None };
        if code[5].raw != [3, 0xfa] || code[10].raw != [0xd1, 0xe0]
            || code[13].raw != [0x26, 0x88, 0x15]
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let depth = self.frame_disp(pos, 0x8b, 2)?;
        if self.frame_disp(pos + 9, 0x8b, 0)? != depth { return None; }
        let index = self.scalar_local_text(-depth, &["word"])?;
        let (row, (name, decl)) = self.local_string_row(pos + 1, [*lo, *hi])?;
        let (addr, store) = self.mem_address(start + 7, true)?;
        if store != start + 13 { return None; }
        let stop = self.straight_group(pos, 14)?;
        self.commit_line(pos, stop, format!("  Mem{addr} := Ord({row}[{index}]);"))?;
        self.ctx.index_views.insert(name, decl);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn scan() -> Engine {
        let code = b"\x8a\x46\x06\x30\xe4\x8b\xf8\xc1\xe7\x08\x8a\x83\x00\xfd\x30\xe4\
                     \x89\x86\xfc\xfd\xb8\x01\x00\x3b\x86\xfc\xfd\x77\x38\
                     \x89\x86\xfe\xfd\xeb\x04\xff\x86\xfe\xfd\
                     \x8b\x96\xfe\xfd\x8a\x46\x06\x30\xe4\x8b\xf8\xc1\xe7\x08\x03\xfa\
                     \x8a\x93\x00\xfd\xb8\x00\xa0\x50\x8b\x86\xfe\xfd\xd1\xe0\x8b\xf8\
                     \x07\x26\x88\x15\x8b\x86\xfe\xfd\x3b\x86\xfc\xfd\x75\xce";
        let mut ctx = SpanCtx {
            g_plus: true, allow_for: true, sub_sp: 516, body_end: code.len() as i64,
            ..Default::default()
        };
        ctx.slots.push(ParamSlotMirror {
            offset: 6, size: 2, typename: "Byte".into(), capacity: None,
            is_link: false, is_result: false, is_var: false,
        });
        ctx.frame_locals.extend([
            (256, ("Second".into(), "string".into())),
            (512, ("First".into(), "string".into())),
            (514, ("I".into(), "word".into())),
            (516, ("Limit".into(), "word".into())),
        ]);
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn length_and_character_share_one_local_view() {
        let mut e = scan();
        assert_eq!(e.attempt_for_local(0), RowVerdict::Commit(13));
        assert_eq!(e.found.fors[&0].3, "  for I := 1 to Length(RowsFirst[A0]) do");
        assert_eq!(e.attempt_ptr_store(13), RowVerdict::Commit(27));
        assert_eq!(e.found.flats[&e.insns[13].addr].1, ["  Mem[$A000:I * 2] := Ord(RowsFirst[A0][I]);"]);
        assert_eq!(e.ctx.index_views["RowsFirst"], "array[1..2] of string absolute First");
    }

    #[test]
    fn reject_short_rows_and_mismatched_character_index() {
        let mut e = scan();
        e.ctx.frame_caps.insert(256, 80);
        assert_eq!(e.attempt_for_local(0), RowVerdict::Next);
        assert_eq!(e.attempt_ptr_store(13), RowVerdict::Next);
        assert!(e.ctx.index_views.is_empty());
        let mut e = scan();
        e.insns[22].raw[2] = 0xfc;
        assert_eq!(e.attempt_ptr_store(13), RowVerdict::Next);
        assert!(e.ctx.index_views.is_empty());
    }
}
