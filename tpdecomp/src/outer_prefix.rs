//! A bounded append can establish a string view over a captured length byte.
use crate::s1b::Engine;
use crate::s1b_help::push_immediate;
use super::super::matrix_call::ss;

impl Engine {
    pub(super) fn prefix_view(&self, disp: i64, cap: i64) -> Option<(String, String)> {
        let (anchor, kind) = self.outer_local(disp)?;
        if kind != "byte" || !(1..=255).contains(&cap) || cap >= -disp { return None; }
        let name = format!("Prefix{}", -disp);
        let decl = format!("string[{cap}] absolute {anchor}");
        if self.ctx.index_views.get(&name).is_some_and(|old| *old != decl) { return None; }
        Some((name, decl))
    }

    // TPC copies the prefix into the deeper temporary and converts the
    // uppercased character to a one-character string in the shallower one.
    pub(crate) fn prefix_append(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 27)?;
        let (&limit, operand) = code[1].raw.strip_prefix(&[0x36, 0x80])?.split_last()?;
        if !matches!(operand.first(), Some(0x7d | 0xbd)) || code[0].raw != [0x8b, 0x7e, 4]
            || !matches!(code[2].raw.as_slice(), [0x73, _]) || code[2].branch_target? != code[26].end()
            || !self.ctx.allow_temps || self.ctx.system_seg.is_none()
        {
            return None;
        }
        let disp = crate::far_record::disp(operand)?;
        let cap = push_immediate(&code[25])?;
        if cap != i64::from(limit) || self.outer_address_disp(pos + 6)? != disp
            || self.outer_address_disp(pos + 21)? != disp || code[14].raw != code[0].raw
            || code[16].raw != [0x50] || code[18].raw != [0x50]
            || !self.is_helper(&code[10], "str_copy") || !self.is_helper(&code[17], "upcase")
            || !self.is_helper(&code[19], "str_of_char") || !self.is_helper(&code[20], "str_append")
            || !self.is_helper(&code[26], "str_insert")
        {
            return None;
        }
        let (name, decl) = self.prefix_view(disp, cap)?;
        let (key, kind) = self.outer_local(ss(&code[15], 0x8a, 0x45)?)?;
        let (deep, 6) = crate::m1::lea_str_arm(code, 3)? else { return None };
        let (shallow, 6) = crate::m1::lea_str_arm(code, 11)? else { return None };
        if kind != "byte" || deep != self.ctx.sub_sp || deep < 512 || deep - 256 != shallow
            || self.ctx.frame_locals.keys().chain(self.ctx.param_temps.keys()).any(|&d| d > deep - 512)
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let stop = self.straight_group(pos, code.len())?;
        self.take_rtl(pos, code[26].end() - code[0].addr)?;
        let line = format!("  if Length({name}) < {cap} then {name} := {name} + UpCase(Char({key}));");
        self.commit_line(pos, stop, line)?;
        self.ctx.index_views.insert(name, decl);
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(2);
        self.ctx.chain_temps.extend([(deep, 2), (shallow, 2)]);
        Some(stop)
    }

    pub(crate) fn guarded_outer_clear(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 5)?;
        let [_, _, skip, link, store] = code else { return None };
        let operand = store.raw.strip_prefix(&[0x36, 0xc6])?.strip_suffix(&[0])?;
        if !matches!(operand.first(), Some(0x45 | 0x85)) || link.raw != [0x8b, 0x7e, 4]
            || !matches!(skip.raw.as_slice(), [0x75, _]) || skip.branch_target? != store.end()
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let (name, kind) = self.outer_local(crate::far_record::disp(operand)?)?;
        let left = self.scalar_local_text(-self.frame_disp(pos, 0x8a, 0)?, &["byte"])?;
        let right = self.scalar_local_text(-self.frame_disp(pos + 1, 0x3a, 0)?, &["byte"])?;
        if kind != "byte" || left == right { return None; }
        let stop = self.straight_group(pos, code.len())?;
        self.commit_line(pos, stop, format!("  if {left} = {right} then {name} := 0;"))
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::example;
    use crate::model::HelperMirror;

    #[test]
    fn bounded_append_checks_the_guard_destination_and_both_temporaries() {
        let mut e = example(b"\x8b\x7e\x04\x36\x80\xbd\x00\xfe\x0c\x73\x43\
            \x8d\xbe\xfe\xfd\x16\x57\x8b\x7e\x04\x81\xc7\x00\xfe\x16\x57\
            \x9a\x01\x00\x03\x00\x8d\xbe\xfe\xfe\x16\x57\x8b\x7e\x04\x36\x8a\x85\xff\xfd\
            \x50\x9a\x02\x00\x03\x00\x50\x9a\x03\x00\x03\x00\x9a\x04\x00\x03\x00\
            \x8b\x7e\x04\x81\xc7\x00\xfe\x16\x57\x6a\x0c");
        e.ctx.bundle_rows = true;
        e.ctx.allow_temps = true;
        e.ctx.sub_sp = 514;
        e.ctx.outer_frames.insert(0, crate::nested::frame_of(&[
            ("L512".into(), "Byte".into(), 1), ("L513".into(), "Byte".into(), 1),
        ]));
        for (off, name, pops) in [(1, "str_copy", 4), (2, "upcase", 2),
            (3, "str_of_char", 2), (4, "str_append", 4)]
        {
            e.ctx.helpers.insert(off, HelperMirror {
                name: name.into(), pops, framed: false, note: String::new(),
            });
        }
        // The example's local at depth 258 occupies the character temporary.
        assert_eq!(e.outer_byte_arithmetic(0), None);
        e.ctx.frame_locals.clear();
        for (ins, byte) in [(1, 5), (11, 2), (22, 2)] {
            e.insns[ins].raw[byte] ^= 1;
            assert_eq!(e.outer_byte_arithmetic(0), None);
            e.insns[ins].raw[byte] ^= 1;
        }
        assert!(e.ctx.chain_temps.is_empty() && e.ctx.index_views.is_empty());
        assert_eq!(e.outer_byte_arithmetic(0), Some(27));
        assert_eq!(e.found.flats[&0].1,
            ["  if Length(Prefix512) < 12 then Prefix512 := Prefix512 + UpCase(Char(L513));"]);
        assert_eq!(e.ctx.index_views["Prefix512"], "string[12] absolute L512");
        assert_eq!(e.ctx.chain_temps, [(514, 2), (258, 2)]);
    }

    #[test]
    fn conditional_clear_requires_a_private_store() {
        let mut e = example(b"\x8a\x46\xff\x3a\x46\xfe\x75\x09\x8b\x7e\x04\x36\xc6\x85\x00\xfe\x00");
        e.ctx.bundle_rows = true;
        e.ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        e.ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
        e.ctx.outer_frames.get_mut(&0).unwrap().insert(512, ("N".into(), "byte".into()));
        let store = e.insns[4].addr;
        e.jumpers.insert(store, vec![99]);
        assert_eq!(e.outer_byte_arithmetic(0), None);
        e.jumpers.remove(&store);
        assert_eq!(e.outer_byte_arithmetic(0), Some(5));
        assert_eq!(e.found.flats[&0].1, ["  if I = J then N := 0;"]);
    }
}
