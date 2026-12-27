//! Search a byte table for the next or previous value of a captured byte.

use crate::s1b::{Engine, STATEMENT_CAP};
use crate::span::u_le;

impl Engine {
    pub(super) fn outer_lookup_scan(&mut self, pos: i64) -> Option<i64> {
        let v = self.insns.get(pos as usize..)?.get(..21)?;
        let &[0x80, 0x7e, d @ 128..=255, limit] = v[0].raw.as_slice() else { return None };
        let (bound, relation, step) = match (v[1].raw.first()?, v[8].raw.first()?, v[16].raw.as_slice()) {
            (0x77, 0x76, [0xfe, 0x46, n]) if *n == d && limit < 255 => ("<=", ">", "Inc"),
            (0x72, 0x73, [0xfe, 0x4e, n]) if *n == d && limit > 0 => (">=", "<", "Dec"),
            _ => return None,
        };
        // DI is reused for the static link, so TPC computes the subscript
        // again on the successful path. The default subscript is folded.
        let [0x8a, 0x85, base @ ..] = v[5].raw.as_slice() else { return None };
        let [0x36, 0x3a, 0x45 | 0x85, disp @ ..] = v[7].raw.as_slice() else { return None };
        let [0xa0, default @ ..] = v[18].raw.as_slice() else { return None };
        if !self.has_link() || v[2].raw != [0x8a, 0x46, d] || v[3].raw != [0x30, 0xe4]
            || v[4].raw != [0x8b, 0xf8] || v[6].raw != [0x8b, 0x7e, 4]
            || (2..7).any(|i| v[i].raw != v[i + 7].raw)
            || !v[14].raw.starts_with(&[0x36, 0x88]) || v[14].raw[2..] != v[7].raw[2..]
            || v[19].raw != v[6].raw || v[20].raw != v[14].raw
            || v[15].raw.first() != Some(&0xeb) || v[15].branch_target != Some(self.ctx.body_end)
            || v[20].end() != self.ctx.body_end || v[17].raw.first() != Some(&0xeb)
            || v.windows(2).any(|p| p[0].end() != p[1].addr)
        {
            return None;
        }
        for (from, to) in [(1usize, 18usize), (8, 16), (17, 0)] {
            if v[from].branch_target != Some(v[to].addr)
                || self.jumpers.get(&v[to].addr)?.as_slice() != [v[from].addr]
            {
                return None;
            }
        }
        self.straight_group(pos, 16)?;
        self.straight_group(pos + 16, 2)?;
        let stop = self.straight_group(pos + 18, 3)?;
        let index = self.scalar_local_text(i64::from(d as i8), &["byte"])?;
        let (target, kind) = self.outer_local(crate::frame_layout::displacement(disp)?)?;
        let base = u_le(base);
        let fallback = u_le(default) - base;
        if kind != "byte" || !(0..=255).contains(&fallback) {
            return None;
        }
        let (cell, name, view) = self.bounded_byte_lookup(base, &index, fallback.max(i64::from(limit)))?;
        if self.ctx.index_views.get(&name).is_some_and(|s| s != &view) {
            return None;
        }
        let lines = vec![
            format!("  while {index} {bound} {limit} do begin"),
            format!("    if {cell} {relation} {target} then begin"),
            format!("      {target} := {cell};"),
            "      Exit;".into(),
            "    end;".into(),
            format!("    {step}({index});"),
            "  end;".into(),
            format!("  {target} := {name}.A[{fallback}];"),
        ];
        if lines.iter().any(|line| line.len() > STATEMENT_CAP) { return None; }
        self.ctx.index_views.insert(name, view);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(v[0].addr, (v[20].end(), lines));
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;
    use crate::s6::disassemble_rs;

    fn scan(reverse: bool) -> Engine {
        let (bound, skip, step) = if reverse { (0x72, 0x73, 0x4e) } else { (0x77, 0x76, 0x46) };
        let load = [0x8a, 0x46, 0xfd, 0x30, 0xe4, 0x8b, 0xf8, 0x8a, 0x85, 0x20, 1, 0x8b, 0x7e, 4];
        let mut bytes = vec![0x80, 0x7e, 0xfd, 7, bound, 47];
        bytes.extend(load);
        bytes.extend([0x36, 0x3a, 0x85, 0, 0xff, skip, 21]);
        bytes.extend(load);
        bytes.extend([0x36, 0x88, 0x85, 0, 0xff, 0xeb, 16, 0xfe, step, 0xfd, 0xeb, 0xcb]);
        bytes.extend([0xa0, 0x23, 1, 0x8b, 0x7e, 4, 0x36, 0x88, 0x85, 0, 0xff]);
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0], body_end: bytes.len() as i64, linked_prefix_end: Some(768),
            slots: vec![ParamSlotMirror { offset: 4, size: 2, is_var: false, typename: "Word".into(),
                capacity: None, is_link: true, is_result: false }],
            ..Default::default()
        };
        ctx.frame_locals.insert(3, ("I".into(), "byte".into()));
        ctx.outer_frames.entry(0).or_default().insert(256, ("Value".into(), "byte".into()));
        Engine::new(disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn lookup_scan_keeps_direction_and_constant_fallback() {
        for reverse in [false, true] {
            let mut e = scan(reverse);
            assert_eq!(e.indexed_byte_guard(0), Some(21));
            let lines = &e.found.flats[&0].1;
            assert_eq!(lines[0], if reverse { "  while I >= 7 do begin" } else { "  while I <= 7 do begin" });
            assert_eq!(lines[5], if reverse { "    Dec(I);" } else { "    Inc(I);" });
            assert_eq!(lines[7], "  Value := Lookup0120B1.A[3];");
        }
    }

    #[test]
    fn lookup_scan_accepts_a_provisional_gap_before_prefix_rebasing() {
        for reverse in [false, true] {
            let mut e = scan(reverse);
            e.ctx.linked_prefix_end = None;
            e.ctx.program_gaps.insert(0x100, 0x28);
            assert!(crate::s1b_drive::shapes(&mut e, false));
            assert_eq!(e.found.flats[&0].1[7], "  Value := Lookup0120B1.A[3];");
            assert_eq!(e.ctx.index_views["Lookup0120B1"],
                "packed record P: array[1..32] of Byte; A: array[0..7] of Byte end absolute F0100");
        }
    }

    #[test]
    fn lookup_scan_checks_gap_bounds_and_anchor() {
        for case in 0..4 {
            let mut e = scan(false);
            e.ctx.linked_prefix_end = None;
            e.ctx.program_gaps.insert(0x100, 0x28);
            match case {
                0 => e.insns[0].raw[3] = 8,
                1 => e.insns[18].raw[1] = 0x28,
                2 => { e.ctx.program_gaps.insert(0x110, 0x30); }
                _ => { e.ctx.frame_locals.insert(5, ("F0100".into(), "byte".into())); }
            }
            assert_eq!(e.outer_lookup_scan(0), None);
            assert!(e.consumed.is_empty() && e.ctx.index_views.is_empty());
        }
    }

    #[test]
    fn lookup_scan_requires_private_edges_and_identical_reload() {
        for case in 0..5 {
            let mut e = scan(false);
            match case {
                0 => e.insns[12].raw[2] ^= 1,
                1 => e.insns[20].raw[3] ^= 1,
                2 => e.jumpers.entry(e.insns[16].addr).or_default().push(99),
                3 => e.insns[15].branch_target = Some(0),
                _ => e.ctx.linked_prefix_end = Some(0x122),
            }
            assert_eq!(e.outer_lookup_scan(0), None);
            assert!(e.consumed.is_empty() && e.ctx.index_views.is_empty());
        }
    }
}
