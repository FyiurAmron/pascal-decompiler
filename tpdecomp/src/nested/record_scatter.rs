//! A byte field selects a three-byte row or supplies a shifted Word result.
//! The owner runs before the children whose stores establish the layouts.
use super::{record_append, triple_store, Arrays, Engine, LocalDeclarations};
use crate::s1b_help::{imul_immediate, shift_immediate, ImulSource};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnerRows {
    pub(super) records: BTreeSet<(i64, i64, i64)>,
    pub(super) triples: BTreeSet<i64>,
    pub(super) arrays: Arrays,
    pub(super) views: LocalDeclarations,
}

// Layout::declare runs after the owner's committed index views have been
// added to its locals. Children may reuse only the identical declaration.
pub(super) fn share_view(locals: &mut LocalDeclarations, name: &str, view: String) -> bool {
    if let Some((id, ty, size)) = locals.iter().find(|(id, _, _)| id.eq_ignore_ascii_case(name)) {
        return id == name && ty == &view && *size == 0;
    }
    locals.push((name.into(), view, 0));
    true
}

impl OwnerRows {
    pub(crate) fn prepare(&mut self, locals: &LocalDeclarations) {
        let mut scratch = locals.clone();
        self.arrays = Arrays::default();
        record_append::declare(&mut self.arrays, &mut scratch, &self.records);
        triple_store::declare(&mut self.arrays, &mut scratch, &self.triples);
        self.views = scratch.split_off(locals.len());
    }
}

fn displacement(raw: &[u8], op: u8, mode: u8) -> Option<i64> {
    let &[opcode, modrm, lo, hi] = raw else { return None };
    let disp = i64::from(i16::from_le_bytes([lo, hi]));
    (opcode == op && modrm == mode && disp < -128).then_some(disp)
}

impl Engine {
    fn local_record_byte(&self, pos: i64, mode: u8) -> Option<(&str, String)> {
        let code = self.insns.get(pos as usize..pos as usize + 4)?;
        let depth = self.frame_disp(pos, 0x8a, 0)?;
        let (index, kind) = self.ctx.frame_locals.get(&depth)?;
        let (7, ImulSource::Register(0), stride) = imul_immediate(&code[2])? else { return None };
        if kind != "byte" || (depth <= 128) != (code[0].raw.len() == 3)
            || code[1].raw != [0x30, 0xe4] || stride < 7 || (stride as u64).is_power_of_two()
        {
            return None;
        }
        let disp = displacement(&code[3].raw, 0x8a, mode)?;
        let rows = self.ctx.owner_rows.as_ref()?;
        for (&(base, pitch, cap), (name, selector)) in &rows.arrays.4 {
            // TPC folds the one-based subscript into the displacement.
            let field = disp + base + pitch - (cap + 1);
            let tail = pitch - cap - 1;
            if pitch == stride && (1..=2).contains(&tail) && (0..tail).contains(&field) {
                let member = if field == 0 { "A" } else { "B" };
                return Some((name, format!("{name}{selector}[{index}].{member}")));
            }
        }
        None
    }

    fn shifted_record_result(&self, pos: i64) -> Option<(&str, String)> {
        let code = self.insns.get(pos as usize..pos as usize + 8)?;
        let shift = shift_immediate(&code[5])?;
        let &[0x05, lo, hi] = code[6].raw.as_slice() else { return None };
        let bias = u16::from_le_bytes([lo, hi]);
        if code[4].raw != [0x30, 0xe4] || shift.op != "shl" || shift.width != 2 || shift.rm != 0xc0
            || !(2..=7).contains(&shift.count) || !(3..=32767).contains(&bias)
            || code[7].raw != [0x89, 0x46, 0xfe] || self.ctx.frame_locals.contains_key(&2)
        {
            return None;
        }
        let dest = self.unit_result_name(pos, "Word")?;
        let (name, field) = self.local_record_byte(pos, 0x83)?;
        Some((name, format!("  {dest} := Word({field}) shl {} + {bias};", shift.count)))
    }

    fn scatter_line(&self, pos: i64) -> Option<([&str; 3], String)> {
        let rows = self.ctx.owner_rows.as_ref()?;
        let code = self.insns.get(pos as usize..pos as usize + 14)?;
        if code[8].raw != [0x30, 0xe4] || code[9].raw != [0x8b, 0xf8]
            || code[10].raw != [0x8b, 0xf7] || code[11].raw != [0xd1, 0xe7]
            || code[12].raw != [1, 0xf7]
        {
            return None;
        }
        let (src, rhs) = self.local_record_byte(pos, 0x93)?;
        let (key, index) = self.local_record_byte(pos + 4, 0x83)?;
        let disp = displacement(&code[13].raw, 0x88, 0x93)?;
        let (&base, dest) = rows.arrays.1.iter().find(|(d, _)| (0..3).contains(&(disp + **d + 3)))?;
        let line = format!("  {dest}[{index}, {}] := {rhs};", disp + base + 3);
        Some(([src, key, dest.as_str()], line))
    }

    pub(crate) fn record_scatter(&mut self, pos: i64) -> Option<i64> {
        let rows = self.ctx.owner_rows.as_ref()?;
        if !self.ctx.g_plus { return None }
        let (count, names, line) = match self.insns.get(pos as usize + 3)?.raw.get(1)? {
            0x83 => {
                let (name, line) = self.shifted_record_result(pos)?;
                (8, vec![name], line)
            }
            0x93 => {
                let (names, line) = self.scatter_line(pos)?;
                (14, names.to_vec(), line)
            }
            _ => return None,
        };
        let code = self.insns.get(pos as usize..pos as usize + count)?;
        if code.iter().any(|i| i.reloc)
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let mut views = Vec::new();
        for name in names {
            let (_, view, _) = rows.views.iter().find(|(id, _, _)| id == name)?;
            if self.ctx.index_views.get(name).is_some_and(|v| v != view) { return None }
            views.push((name.to_owned(), view.clone()));
        }
        let stop = self.straight_group(pos, code.len())?;
        if stop != pos + count as i64 { return None }
        self.commit_line(pos, stop, line)?;
        self.ctx.index_views.extend(views);
        Some(stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::nested::unit_arrays::Layout;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn example() -> (Engine, LocalDeclarations) {
        // TPC 7.0 {$G+}: the DL load uses the interior table; the
        // destination's subscript reads the first table into AL.
        let bytes = [
            0x8a, 0x86, 0x36, 0xff, 0x30, 0xe4, 0x6b, 0xf8, 11, 0x8a, 0x93, 0xc7, 0xfe,
            0x8a, 0x86, 0x37, 0xff, 0x30, 0xe4, 0x6b, 0xf8, 12, 0x8a, 0x83, 0x4e, 0xfe,
            0x30, 0xe4, 0x8b, 0xf8, 0x8b, 0xf7, 0xd1, 0xe7, 1, 0xf7, 0x88, 0x93, 0x36, 0xff,
        ];
        let locals = vec![
            ("Pad1".into(), "array[0..59] of Byte".into(), 60),
            ("L201".into(), "Byte".into(), 1), ("L202".into(), "Byte".into(), 1),
            ("Pad2".into(), "array[0..229] of Byte".into(), 230),
        ];
        let mut layout = Layout::default();
        layout.records.insert(0, [(312, 11, 9), (432, 12, 9)].into());
        layout.triples.insert(0, [200].into());
        let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
        layout.attach(0, &mut ctx);
        ctx.owner_rows.as_mut().unwrap().prepare(&locals);
        for d in [201, 202] {
            ctx.frame_locals.insert(d, (format!("L{d}"), "byte".into()));
        }
        (Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false), locals)
    }

    #[test]
    fn shifted_result_needs_a_word_function_and_private_record_read() {
        // TPC 7.0 {$G+} widens the packed byte before the shift.
        let bytes = [
            0x8a, 0x86, 0x37, 0xff, 0x30, 0xe4, 0x6b, 0xf8, 12, 0x8a, 0x83, 0x4f, 0xfe,
            0x30, 0xe4, 0xc1, 0xe0, 7, 5, 5, 0, 0x89, 0x46, 0xfe,
        ];
        let scan = || {
            let (_, locals) = example();
            let mut layout = Layout::default();
            layout.records.insert(0, [(432, 12, 9)].into());
            let mut ctx = SpanCtx {
                g_plus: true, body_end: bytes.len() as i64, spans: vec![0],
                funct: Some("Word".into()), ..Default::default()
            };
            ctx.entries.entry(0).or_default().insert(0, "Code".into());
            ctx.frame_locals.insert(201, ("Index".into(), "byte".into()));
            layout.attach(0, &mut ctx);
            ctx.owner_rows.as_mut().unwrap().prepare(&locals);
            Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
        };
        let mut e = scan();
        assert_eq!(e.attempt_word_copy_frame(0), RowVerdict::Commit(8));
        assert_eq!(e.found.flats[&0].1, ["  Code := Word(Records432R12[Index].B) shl 7 + 5;"]);
        assert_eq!(e.ctx.index_views.len(), 1);
        for case in 0..7 {
            let mut e = scan();
            match case {
                0 => e.ctx.funct = None,
                1 => e.insns[3].raw[2] += 1,
                2 => e.insns[5].raw[1] = 0xe8,
                3 => e.insns[7].raw[2] = 0xfc,
                4 => { e.label_addrs.insert(e.insns[5].addr); }
                5 => { e.ctx.index_views.insert("Records432R12".into(), "Byte absolute Pad2".into()); }
                _ => { e.ctx.frame_locals.insert(2, ("Other".into(), "word".into())); }
            }
            let before = e.ctx.index_views.clone();
            assert_eq!(e.record_scatter(0), None);
            assert_eq!(e.ctx.index_views, before);
            assert!(e.found.flats.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn owner_and_child_share_the_same_three_views() {
        let (mut e, mut locals) = example();
        assert_eq!(e.attempt_word_copy_frame(0), RowVerdict::Commit(14));
        assert_eq!(e.found.flats[&0].1, ["  Rows200[Records432R12[L201].A, 1] := R312_11.R[L202].A;"]);
        assert_eq!(e.ctx.index_views.len(), 3);
        locals.extend(e.ctx.index_views.into_iter().map(|(id, ty)| (id, ty, 0)));
        let rows = e.ctx.owner_rows.unwrap();
        let mut child = Arrays::default();
        record_append::declare(&mut child, &mut locals, &rows.records);
        triple_store::declare(&mut child, &mut locals, &rows.triples);
        assert_eq!(child, rows.arrays);
        assert_eq!(locals.len(), 7);
    }

    #[test]
    fn conflicting_view_leaves_prior_declarations_intact() {
        let (mut e, _) = example();
        e.ctx.index_views.insert("Rows200".into(), "Byte absolute Pad1".into());
        let before = e.ctx.index_views.clone();
        assert_eq!(e.record_scatter(0), None);
        assert_eq!(e.ctx.index_views, before);
        assert!(e.found.flats.is_empty() && e.consumed.is_empty());
    }

    #[test]
    fn reject_other_fields_damaged_scale_and_split_statements() {
        for case in 0..7 {
            let (mut e, _) = example();
            match case {
                0 => e.insns[3].raw[2] -= 1,
                1 => e.insns[7].raw[1] = 0x93,
                2 => e.insns[11].raw[1] = 0xe0,
                3 => e.insns[13].raw[2] += 2,
                4 => { e.label_addrs.insert(e.insns[4].addr); }
                5 => e.ctx.g_plus = false,
                _ => { e.ctx.unlifted_sites.insert(e.insns[7].addr); }
            }
            assert_eq!(e.record_scatter(0), None);
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }
}
