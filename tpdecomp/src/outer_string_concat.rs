//! G+ nested `Rows[I] := Rows[I] + literal`. The copy and assignment
//! evaluate the same address independently on opposite sides of the append.

use super::{Engine, MInsn, s1b_help};
use crate::span::i_le;

const LINK: [u8; 3] = [0x8b, 0x7e, 4];

// Only these instructions can change the lexical level of an already
// proven DI. Neither form changes AX or a saved summand in DX.
fn follow_links(mut code: &[MInsn], mut hops: usize) -> (usize, &[MInsn]) {
    if code.first().is_some_and(|i| i.raw == LINK) {
        hops = 1;
        code = &code[1..];
    }
    while code.first().is_some_and(|i| i.raw == [0x36, 0x8b, 0x7d, 4]) {
        hops += 1;
        code = &code[1..];
    }
    (hops, code)
}

pub(super) struct Row<'a> {
    index: &'a [MInsn],
    hops: usize,
    bias: &'a [u8],
    pub(super) text: String,
}

impl Engine {
    // A local index is widened and scaled before DI walks the static links.
    // The length comparison uses the same prefix as both address arms.
    pub(crate) fn local_indexed_outer_row(&self, prefix: &[MInsn], folded: i64) -> Option<(String, i64)> {
        let [load, widen, mul, link, links @ .., add] = prefix else { return None };
        let [0x8a, 0x46 | 0x86, disp @ ..] = load.raw.as_slice() else { return None };
        if !self.has_link() || widen.raw != [0x30, 0xe4] || link.raw != LINK
            || links.iter().any(|i| i.raw != [0x36, 0x8b, 0x7d, 4])
            || add.raw != [3, 0xf8] || prefix.iter().any(|i| i.reloc)
        {
            return None;
        }
        let index = self.scalar_local_text(crate::frame_layout::displacement(disp)?, &["byte"])?;
        let stride = super::outer_string::row_stride(mul)?;
        let hops = 1 + links.len();
        let name = self.outer_string_array(hops, folded, stride).or_else(|| {
            // ReadLn can already have committed a one-based view over
            // a byte buffer. Only reuse a declaration retained by that lift.
            let key = self.unit_string_row_key(hops, (folded - stride, stride))?;
            self.found.array_refs.contains(&key).then_some(key.1)
        })?;
        Some((format!("{name}[{index}]"), stride))
    }

    // A later copy from a captured row overwrites the same temporary
    // used for a filename. Check the write independently of whether
    // ReadLn has already committed the row declaration.
    pub(super) fn row_copy_redefines(&self, pos: i64, depth: i64) -> Option<()> {
        let all = self.insns.get(pos as usize..)?;
        if !self.ctx.g_plus || !self.has_link() || crate::m1::lea_str_arm(all, 0)?.0 != depth {
            return None;
        }
        let code = &all[3..];
        let hops = crate::nested::row::links(code.get(3..)?)?;
        let [add, base, ss, di, copy, ..] = code.get(3 + hops..)? else { return None };
        let &[0x81, 0xc7, lo, hi] = base.raw.as_slice() else { return None };
        let stride = super::outer_string::row_stride(&code[2])?;
        let folded = -i64::from(i16::from_le_bytes([lo, hi]));
        if !matches!(crate::s1a::index_counter_load(&code[0]), Some(("local", _, 1)))
            || code[1].raw != [0x30, 0xe4] || add.raw != [3, 0xf8]
            || ss.raw != [0x16] || di.raw != [0x57] || !self.ctx.system_call(copy, "str_copy")
            || all[..11 + hops].windows(2).any(|p| p[0].reloc || p[0].end() != p[1].addr
                || self.label_addrs.contains(&p[1].addr) || self.jumpers.contains_key(&p[1].addr))
        {
            return None;
        }
        self.unit_string_row_key(hops, (folded - stride, stride))?;
        Some(())
    }

    // Delete(Rows[I], J - 1, count). The row lives two links up;
    // TPC reloads the immediate parent's link for the position.
    pub(super) fn outer_row_delete(&mut self, pos: i64) -> Option<i64> {
        let at = usize::try_from(pos).ok()?;
        let code = self.insns.get(at..at + 17)?;
        if code[0].raw != LINK || !self.ctx.g_plus || !self.has_link()
            || code[4].raw != LINK || code[5].raw != [0x36, 0x8b, 0x7d, 4]
            || code[10].raw != LINK || code[13].raw != [0x48] || code[14].raw != [0x50]
            || !self.helper_named(pos + 16, "str_delete")
            || code[..16].iter().any(|i| i.reloc)
            || code.windows(2).any(|p| p[0].end() != p[1].addr
                || self.label_addrs.contains(&p[1].addr) || self.jumpers.contains_key(&p[1].addr)
                || self.ctx.unlifted_sites.contains(&p[1].addr))
        {
            return None;
        }
        let stride = super::outer_string::row_stride(&code[3])?;
        let row = self.outer_row(&code[..10], stride)?.text;
        let index = self.row_index_byte(&code[11], &code[12])?;
        let count = s1b_help::push_immediate(&code[15])?;
        let line = format!("  Delete({row}, {index} - 1, {count});");
        if !(1..=255).contains(&count) || line.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        let stop = self.take_rtl(pos, code[16].end() - code[0].addr)?;
        if stop != pos + 17 {
            return None;
        }
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    pub(super) fn outer_row<'a>(&self, arm: &'a [MInsn], stride: i64) -> Option<Row<'a>> {
        self.row_with_view(arm, stride, None)
    }

    fn row_with_view<'a>(&self, arm: &'a [MInsn], stride: i64,
        views: Option<&mut Vec<(String, String)>>) -> Option<Row<'a>> {
        let [prefix @ .., add, bias, ss, di] = arm else { return None };
        if arm.iter().any(|i| i.reloc) || add.raw != [0x03, 0xf8]
            || ss.raw != [0x16] || di.raw != [0x57]
        {
            return None;
        }
        let folded = match bias.raw.as_slice() {
            [0x81, 0xc7, _, _] | [0x83, 0xc7, _] => -i_le(&bias.raw[2..]),
            _ => return None,
        };
        let (mut hops, mut index, rest) = if prefix.first()?.raw == LINK {
            let (hops, rest) = follow_links(prefix, 0);
            (hops, self.row_index_at(hops, rest.first()?, rest.get(1)?)?, rest)
        } else {
            // A local right operand needs no link. The left operand
            // must establish DI before any captured load or row access.
            let ("local", depth, 1) = crate::s1a::index_counter_load(prefix.first()?)? else { return None };
            if prefix.get(1)?.raw != [0x30, 0xe4] || prefix.get(2)?.raw != [0x8b, 0xd0]
                || prefix.get(3)?.raw != LINK || (depth <= 128) != (prefix[0].raw.len() == 3)
            {
                return None;
            }
            (0, self.scalar_local_text(-depth, &["byte"])?, prefix)
        };
        let mut rest = rest.get(2..)?;
        if rest.first()?.raw == [0x8b, 0xd0] {
            (hops, rest) = follow_links(&rest[1..], hops);
            let left = self.row_index_at(hops, rest.first()?, rest.get(1)?)?;
            if rest.get(2)?.raw != [0x03, 0xc2] {
                return None;
            }
            // TPC evaluates the right operand first and saves it in DX.
            index = format!("{left} + {index}");
            rest = &rest[3..];
        }
        if rest.first()?.raw == [0x48] {
            index.push_str(" - 1");
            rest = &rest[1..];
        }
        // Check the canonical AX-to-AX encoding against the capacity,
        // including the sign-extension boundary for the short immediate.
        let (scale, links) = rest.split_first()?;
        if super::outer_string::row_stride(scale)? != stride {
            return None;
        }
        let (hops, tail) = follow_links(links, hops);
        if !tail.is_empty() {
            return None;
        }
        let name = match views {
            Some(views) if hops == 1 => self.outer_string_view(folded, stride, views)?,
            _ => self.outer_string_array(hops, folded, stride)?,
        };
        Some(Row {
            index: &prefix[..prefix.len() - links.len()],
            hops, bias: &bias.raw, text: format!("{name}[{index}]"),
        })
    }

    pub(super) fn outer_string_concat(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !self.ctx.allow_temps || self.ctx.outer_frames.is_empty()
            || !self.has_link()
        {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        let (temp, _) = crate::m1::lea_str_arm(code, 0)?;
        if !(256..=self.ctx.sub_sp).contains(&temp)
            || !(code.get(3)?.raw == LINK || code[3].raw.first() == Some(&0x8a)) {
            return None;
        }
        let copy = 3 + code[3..].iter().position(|i| i.far_call.is_some())?;
        if !self.helper_named(pos + copy as i64, "str_copy") {
            return None;
        }
        let ("lit", literal, _) = crate::m1::str_chain_arm(code, copy as i64 + 1)? else { return None };
        let append = copy + 4;
        code.get(append)?;
        if !self.helper_named(pos + append as i64, "str_append") {
            return None;
        }
        let write = append + 1;
        let call_at = write + code.get(write..)?.iter().position(|i| i.far_call.is_some())?;
        let push = call_at - 1;
        let capacity = s1b_help::push_immediate(code.get(push)?)?;
        let call = code.get(call_at)?;
        if !(1..=255).contains(&capacity) || !self.helper_named(pos + call_at as i64, "str_insert") {
            return None;
        }
        let mut views = Vec::new();
        let read_arm = &code[3..copy];
        let write_arm = code.get(write..push)?;
        let row = if code[3].raw == LINK {
            let read = self.row_with_view(read_arm, capacity + 1, Some(&mut views))?;
            let dest = self.row_with_view(write_arm, capacity + 1, Some(&mut views))?;
            // A captured index can continue walking links or reload DI.
            if read.hops != dest.hops || read.bias != dest.bias
                || !read.index.iter().map(|i| &i.raw).eq(dest.index.iter().map(|i| &i.raw))
            {
                return None;
            }
            read.text
        } else {
            let [prefix @ .., bias, ss, di] = read_arm else { return None };
            if !matches!(bias.raw.as_slice(), [0x81, 0xc7, _, _])
                || ss.raw != [0x16] || di.raw != [0x57]
                || read_arm.iter().chain(write_arm).any(|i| i.reloc)
                || !read_arm.iter().map(|i| &i.raw).eq(write_arm.iter().map(|i| &i.raw))
            {
                return None;
            }
            let (row, stride) = self.local_indexed_outer_row(prefix, -i_le(&bias.raw[2..]))?;
            if stride != capacity + 1 { return None; }
            row
        };
        let stop = self.take_rtl(pos, call.end() - code[0].addr)?;
        if code[..=call_at].windows(2).any(|p| p[0].end() != p[1].addr
            || self.label_addrs.contains(&p[1].addr) || self.jumpers.contains_key(&p[1].addr))
            || (!self.temp_scratch_free(temp, Some(stop)) && !self.temp_dead_slot(temp, pos, stop))
        {
            return None;
        }
        let text = s1b_help::pas_string_literal(self.ctx.record_text.get(&literal)?);
        let statement = format!("  {row} := {row} + {text};");
        if statement.len() > crate::s1b::STATEMENT_CAP || !self.note_literal(literal) {
            return None;
        }
        self.ctx.index_views.extend(views);
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(1);
        self.ctx.chain_temps.push((temp, 1));
        self.commit_flat(pos, stop, statement);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s1b::{RowVerdict, SpanCtx};
    use crate::unit_text::ProcedureText;

    // TPD0C6B.PAS:4698 and :16556, with synthetic stack layouts, literal
    // offsets and System entry points. Both arrays have a lower bound of 1.
    fn scan(sum: bool) -> Engine {
        scan_with(sum, None)
    }

    fn scan_with(sum: bool, write_links: Option<&[u8]>) -> Engine {
        let mut arm = vec![0x8bu8, 0x7e, 4];
        if sum {
            arm.extend([
                0x36, 0x8a, 0x85, 0x00, 0xff, 0x30, 0xe4, 0x8b, 0xd0,
                0x36, 0x8a, 0x85, 0x02, 0xff, 0x30, 0xe4, 0x03, 0xc2, 0x48,
                0x6b, 0xc0, 27,
            ]);
        } else {
            arm.extend([
                0x36, 0x8a, 0x45, 0xfe, 0x98, 0x6b, 0xc0, 29,
                0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4,
            ]);
        }
        // A saved right operand survives the walk to the second index.
        if sum {
            if let Some(links) = write_links {
                let save = arm.windows(2).position(|w| w == [0x8b, 0xd0]).unwrap();
                arm.splice(save + 2..save + 2, links.iter().copied());
            }
        }
        let capacity = if sum { 26 } else { 28 };
        arm.extend([0x03, 0xf8, 0x81, 0xc7, 0xff - capacity, 0xfd, 0x16, 0x57]);
        let mut code = vec![0x8d, 0xbe, 0, 0xff, 0x16, 0x57];
        code.extend(&arm);
        code.extend([0x9a, 1, 0, 8, 0, 0xbf, 17, 0, 0x0e, 0x57, 0x9a, 2, 0, 8, 0]);
        if let Some(links) = write_links.filter(|_| !sum) {
            let reload = arm.windows(3).rposition(|w| w == LINK).unwrap();
            arm.splice(reload..reload + 7, links.iter().copied());
        }
        code.extend(arm);
        code.extend([0x6a, capacity, 0x9a, 3, 0, 8, 0, 0xeb, 0]);
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0], allow_temps: true, rtl_safe: true,
            system_seg: Some(8), body_end: code.len() as i64, sub_sp: 256,
            slots: vec![ParamSlotMirror {
                offset: 4, size: 2, is_var: false, typename: "Word".into(),
                capacity: None, is_link: true, is_result: false,
            }],
            ..Default::default()
        };
        for (off, name) in [(1, "str_copy"), (2, "str_append"), (3, "str_insert")] {
            ctx.helpers.insert(off, HelperMirror {
                name: name.into(), pops: 0, framed: false, note: String::new(),
            });
        }
        ctx.record_text.insert(17, b"ab".to_vec());
        let frame = |start, locals| ProcedureText {
            start, locals, name: String::new(), header: String::new(), result: None,
            statements: vec![], labels: Default::default(), stack_check: false, recorded_line: None,
        };
        let array = ("L200".into(), format!("array[1..4] of string[{capacity}]"), 4 * (i64::from(capacity) + 1));
        let frames = if sum {
            vec![frame(1, vec![("L256".into(), "Byte".into(), 1), ("L254".into(), "Byte".into(), 1), array])]
        } else {
            vec![frame(1, vec![("L2".into(), "ShortInt".into(), 1)]), frame(2, vec![array])]
        };
        for frame in &frames {
            ctx.outer_frames.insert(frame.start - 1, crate::nested::frame_of(&frame.locals));
        }
        ctx.nested_owners.extend([(0, 1), (1, 2)]);
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn local_byte_indexes_grandparent_row_in_length_loop_and_append() {
        let prefix = [0x8a, 0x86, 0xff, 0xfe, 0x30, 0xe4, 0x6b, 0xc0, 29,
            0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 3, 0xf8];
        let mut code = prefix.to_vec();
        code.extend([0x36, 0x80, 0xbd, 0xe3, 0xfd, 28, 0x73, 0]);
        let body = code.len();
        code.extend([0x8d, 0xbe, 0xfe, 0xfd, 0x16, 0x57]);
        let mut arm = prefix.to_vec();
        arm.extend([0x81, 0xc7, 0xe3, 0xfd, 0x16, 0x57]);
        code.extend(&arm);
        code.extend([0x9a, 1, 0, 8, 0, 0xbf, 17, 0, 0x0e, 0x57, 0x9a, 2, 0, 8, 0]);
        code.extend(arm);
        code.extend([0x6a, 28, 0x9a, 3, 0, 8, 0, 0xeb, 0]);
        let end = code.len();
        code[body - 1] = (end - body) as u8;
        code[end - 1] = (-(end as i8)) as u8;
        let mut ctx = scan(false).ctx.clone();
        ctx.body_end = end as i64;
        ctx.sub_sp = 514;
        ctx.frame_locals.insert(257, ("I".into(), "byte".into()));
        let make = || Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx.clone(), false);
        let mut e = make();
        assert!(matches!(e.attempt_while(0), RowVerdict::Commit(8)));
        assert_eq!(e.found.conds[&0].1, "  while Length(L200[I]) < 28 do");
        assert!(e.outer_string_concat(8).is_some());
        assert_eq!(e.found.flats[&(body as i64)].1, ["  L200[I] := L200[I] + 'ab';"]);
        let mut e = make();
        e.ctx.outer_frames.get_mut(&1).unwrap().shift_remove(&512);
        e.ctx.unit_arrays.entry(2).or_default().3.insert((512, 29), "Rows".into());
        assert_eq!(e.outer_string_concat(8), None);
        e.found.array_refs.insert((2, "Rows".into()));
        assert_eq!(e.attempt_while(0), RowVerdict::Commit(8));
        assert_eq!(e.found.conds[&0].1, "  while Length(Rows[I]) < 28 do");
        assert!(e.outer_string_concat(8).is_some());
        assert_eq!(e.found.flats[&(body as i64)].1, ["  Rows[I] := Rows[I] + 'ab';"]);
        let mut e = make();
        e.insns[6].raw[3] ^= 1;
        assert!(matches!(e.attempt_while(0), RowVerdict::Next));
        let write = e.insns.len() - 12;
        e.insns[write].raw[2] ^= 1;
        assert_eq!(e.outer_string_concat(8), None);
        assert!(e.found.order.is_empty());
    }

    #[test]
    fn row_scan_requires_shared_exit_and_same_counter() {
        let mut bytes = vec![
            0x8b, 0x7e, 4, 0x36, 0x80, 0x7d, 0xfe, 1, 0x76, 0,
            0x36, 0x8a, 0x45, 0xfe, 0x30, 0xe4, 0x48, 0x8b, 0xc8,
            0x36, 0x8a, 0x85, 0, 0xff, 0x30, 0xe4, 0x8b, 0xd0,
            0x36, 0x8a, 0x85, 2, 0xff, 0x30, 0xe4, 3, 0xc2, 0x48,
            0x6b, 0xc0, 27, 3, 0xf8, 3, 0xf9, 0x36, 0x80, 0xbd, 0xe5, 0xfd, 32,
            0x75, 9, 0x8b, 0x7e, 4, 0x36, 0xfe, 0x4d, 0xfe, 0xeb, 0,
        ];
        let len = bytes.len();
        bytes[9] = (len - 10) as u8;
        bytes[len - 1] = (256 - len) as u8;
        let mut ctx = scan(true).ctx.clone();
        ctx.body_end = len as i64;
        ctx.outer_frames.get_mut(&0).unwrap().insert(2, ("J".into(), "byte".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        e.insns[18].branch_target = None;
        assert_eq!(e.outer_char_store(0), None);
        e.insns[18].branch_target = Some(len as i64);
        e.insns[20].raw[3] = 0xff;
        assert_eq!(e.outer_char_store(0), None);
        e.insns[20].raw[3] = 0xfe;
        assert_eq!(e.outer_char_store(0), Some(22));
        assert_eq!(e.found.flats[&0].1, ["  while (J > 1) and (L200[L254 + L256 - 1][J - 1] = ' ') do Dec(J);"]);
    }

    #[test]
    fn buffer_view_requires_two_complete_rows_and_matching_write() {
        let mut e = scan(true);
        e.ctx.outer_frames.get_mut(&0).unwrap().shift_remove(&512);
        e.ctx.outer_buffers.entry(0).or_default().insert(512, ("Pad1".into(), 53));
        assert_eq!(e.outer_string_concat(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.ctx.outer_buffers.get_mut(&0).unwrap().insert(512, ("Pad1".into(), 55));
        assert!(e.outer_string_concat(0).is_some());
        assert_eq!(e.ctx.index_views["OuterStrings539x27"], "array[1..2] of string[26] absolute Pad1");
    }

    #[test]
    fn unit_split_requires_matching_delete_and_free_workspace() {
        let link = [0x8b, 0x7e, 4];
        let row = [0x36, 0x8a, 0x45, 0xfe, 0x98];
        let scale = [0x6b, 0xc0, 29, 0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 3, 0xf8];
        let address = [0x81, 0xc7, 0xe3, 0xfd, 0x16, 0x57];
        let col = [0x36, 0x8a, 0x45, 0xff, 0x98];
        let args = [
            &link[..], &row, &scale, &address, &link, &col, &[0x50], &col, &[0x8b, 0xd0],
            &row, &scale, &[0x36, 0x8a, 0x85, 0xe3, 0xfd, 0x30, 0xe4, 0x2b, 0xc2, 0x40, 0x50],
        ].concat();
        let code = [
            &[0x8d, 0xbe, 0, 0xff, 0x16, 0x57][..], &args, &[0x9a, 1, 0, 8, 0],
            &link, &row, &[0x40], &scale, &address, &[0x6a, 28, 0x9a, 3, 0, 8, 0],
            &args, &[0x9a, 2, 0, 8, 0],
        ].concat();
        let mut ctx = scan(false).ctx.clone();
        ctx.body_end = code.len() as i64;
        let parent = ctx.outer_frames.get_mut(&0).unwrap();
        parent.insert(1, ("J".into(), "byte".into()));
        parent.insert(2, ("I".into(), "byte".into()));
        ctx.helpers.get_mut(&1).unwrap().name = "str_copy_fn".into();
        ctx.helpers.get_mut(&2).unwrap().name = "str_delete".into();
        let mut e = Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false);
        e.ctx.sub_sp += 2;
        assert_eq!(e.unit_row_split(0), None);
        e.ctx.sub_sp -= 2;
        e.insns[46].raw[3] = 0xfd;
        assert_eq!(e.unit_row_split(0), None);
        e.insns[46].raw[3] = 0xfe;
        assert_eq!(e.unit_row_split(0), Some(74));
        assert!(e.found.flats[&0].1[0].starts_with("  L200[ShortInt(I) + 1] := Copy("));
        assert!(e.found.flats[&0].1[2].starts_with("  Delete(L200[ShortInt(I)], ShortInt(J),"));
    }

    #[test]
    fn delete_requires_parent_reload_and_delete_helper() {
        let bytes = [
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xfe, 0x98, 0x6b, 0xc0, 29,
            0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 3, 0xf8, 0x81, 0xc7, 0xe3, 0xfd, 0x16, 0x57,
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xff, 0x98, 0x48, 0x50, 0x6a, 1, 0x9a, 1, 0, 8, 0,
        ];
        let mut ctx = scan(false).ctx.clone();
        ctx.body_end = bytes.len() as i64;
        ctx.outer_frames.get_mut(&0).unwrap().insert(1, ("J".into(), "byte".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        assert_eq!(e.outer_row_delete(0), None);
        e.ctx.helpers.get_mut(&1).unwrap().name = "str_delete".into();
        e.insns[10].raw[2] = 6;
        assert_eq!(e.outer_row_delete(0), None);
        e.insns[10].raw[2] = 4;
        assert_eq!(e.outer_row_delete(0), Some(17));
        assert_eq!(e.found.flats[&0].1[0], "  Delete(L200[L2], ShortInt(J) - 1, 1);");
    }

    #[test]
    fn writes_back_and_leaves_jump() {
        for (sum, index) in [(true, "L254 + L256 - 1"), (false, "L2")] {
            let mut e = scan(sum);
            let jump = e.insns.len() as i64 - 1;
            assert!(matches!(e.attempt_expr_chain(0), RowVerdict::Commit(stop) if stop == jump));
            assert!(!e.consumed.contains(&jump));
            assert_eq!(e.found.flats[&0].1[0], format!("  L200[{index}] := L200[{index}] + 'ab';"));
            assert_eq!(e.ctx.chain_temps, [(256, 1)]);
            assert_eq!(e.found.order, [17]);
        }
    }

    #[test]
    fn sum_resolves_each_operand_in_its_own_frame() {
        let mut e = scan_with(true, Some(&[0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4]));
        let mut grandparent = e.ctx.outer_frames[&0].clone();
        grandparent.shift_remove(&256);
        grandparent.get_mut(&254).unwrap().0 = "Base".into();
        e.ctx.outer_frames.insert(1, grandparent);
        e.ctx.outer_frames.get_mut(&0).unwrap().shift_remove(&512);
        let jump = e.insns.len() as i64 - 1;
        assert_eq!(e.outer_string_concat(0), Some(jump));
        assert_eq!(e.found.flats[&0].1, ["  L200[Base + L256 - 1] := L200[Base + L256 - 1] + 'ab';"]);
    }

    #[test]
    fn byte_declared_counter_preserves_cbw_across_link_reload() {
        for links in [None, Some(&[0x36, 0x8b, 0x7d, 4][..])] {
            let mut e = scan_with(false, links);
            e.ctx.outer_frames.get_mut(&0).unwrap().insert(2, ("I".into(), "byte".into()));
            let jump = e.insns.len() as i64 - 1;
            assert_eq!(e.outer_string_concat(0), Some(jump));
            assert_eq!(e.found.flats[&0].1, ["  L200[ShortInt(I)] := L200[ShortInt(I)] + 'ab';"]);
            assert!(!e.consumed.contains(&jump));
        }
    }

    #[test]
    fn reject_changed_hop_even_when_the_index_and_layout_match() {
        let mut e = scan_with(false, Some(&[]));
        let mut array = e.ctx.outer_frames[&1][&512].clone();
        array.0 = "NearRows".into();
        e.ctx.outer_frames.get_mut(&0).unwrap().insert(512, array);
        assert_eq!(e.outer_string_concat(0), None);
        assert!(e.found.order.is_empty() && e.ctx.chain_temps.is_empty());
    }

    #[test]
    fn nearer_local_hides_grandparent_array() {
        let mut e = scan(false);
        e.ctx.outer_frames.get_mut(&0).unwrap().extend(crate::nested::frame_of(&[
            ("L200".into(), "Text".into(), 128),
        ]));
        assert_eq!(e.outer_string_concat(0), None);
        assert!(e.consumed.is_empty());
    }

    #[test]
    fn requires_same_address_valid_links_and_declared_capacity() {
        for sum in [true, false] {
            let mut e = scan(sum);
            let n = e.insns.len();
            // Change the second bias, then both: identical arms alone do
            // not prove that the declared lower bound agrees.
            e.insns[n - 6].raw[2] ^= 1;
            assert_eq!(e.outer_string_concat(0), None);
            let first = e.insns.iter().position(|i| i.raw.starts_with(&[0x81, 0xc7])).unwrap();
            e.insns[first].raw[2] ^= 1;
            assert_eq!(e.outer_string_concat(0), None);
            assert!(e.found.order.is_empty());
            let mut e = scan(sum);
            e.insns[n - 3].raw[1] -= 1;
            assert_eq!(e.outer_string_concat(0), None);
            let mut e = scan(sum);
            e.ctx.slots[0].is_link = false;
            assert_eq!(e.outer_string_concat(0), None);
            let mut e = scan(sum);
            // Corrupt the second summand or the grandparent hop only
            // in the address recomputed after the append.
            let opcode = if sum { 0x8a } else { 0x8b };
            let operand = e.insns.iter_mut().rev()
                .find(|i| i.raw.starts_with(&[0x36, opcode])).unwrap();
            operand.raw[3] ^= 1;
            assert_eq!(e.outer_string_concat(0), None);
            let mut e = scan(sum);
            if sum {
                e.ctx.outer_frames.get_mut(&0).unwrap().shift_remove(&512);
            } else {
                e.ctx.nested_owners.clear();
            }
            assert_eq!(e.outer_string_concat(0), None);
        }
    }
}
