//! G+ string workspace assignments. Keep the entire chain provisional until the
//! final System assignment, including all temporary addresses.

use super::{Engine, MInsn, s1b_help};
use crate::index_expr::{self, Expr, LiveDi, Source, Widen};
use crate::m1::lea_str_arm;
use crate::s1b::STATEMENT_CAP;

const LINK: [u8; 3] = [0x8b, 0x7e, 4];

fn row_view(base: &str, cap: i64) -> (String, String) {
    (format!("Rows{base}{cap}"), format!("array[1..255] of string[{cap}] absolute {base}"))
}

struct Assignment {
    count: usize,
    levels: i64,
    lines: Vec<String>,
    view: Option<(String, String)>,
}

fn same(a: &[MInsn], b: &[MInsn]) -> bool {
    a.iter().map(|i| &i.raw).eq(b.iter().map(|i| &i.raw))
}

impl Engine {
    // A bounded scan saves the column in DX before computing the row.
    // The first equality either skips the second test or exits the loop.
    pub(crate) fn far_row_scan(&mut self, pos: i64) -> Option<i64> {
        let v = self.insns.get(pos as usize..)?.get(..24)?;
        let &[0x36, 0x80, 0x7d, d, limit] = v[1].raw.as_slice() else { return None };
        let exit = v[23].end();
        if !self.ctx.g_plus || v[0].raw != LINK || v[2].raw.first() != Some(&0x77)
            || v[2].branch_target != Some(exit) || v[3].raw != [0x36, 0x8a, 0x45, d]
            || v[4].raw != [0x30, 0xe4] || v[5].raw != [0x8b, 0xd0]
            || v[6].raw != LINK || v[7].raw != [0x36, 0x8b, 0x7d, 4]
            || v[9].raw != v[4].raw || !same(&v[6..8], &v[11..13])
            || v[14].raw != [3, 0xf8] || v[15].raw != [3, 0xfa]
            || v[18].raw.first() != Some(&0x74) || v[20].branch_target != Some(exit)
            || v[21].raw != LINK || v[22].raw != [0x36, 0xfe, 0x45, d]
            || v[23].raw.first() != Some(&0xeb) || v[23].branch_target != Some(v[0].addr)
        {
            return None;
        }
        let &[0x3c, lo] = v[17].raw.as_slice() else { return None };
        let &[0x3c, hi] = v[19].raw.as_slice() else { return None };
        let neg = match (v[20].raw.first()?, v[18].branch_target?) {
            (0x75, addr) if addr == v[21].addr
                && self.jumpers.get(&addr)?.as_slice() == [v[18].addr] => "",
            (0x74, addr) if addr == exit && !self.jumpers.contains_key(&v[21].addr) => "not ",
            _ => return None,
        };
        let stride = super::outer_string::row_stride(&v[10])?;
        let cap = stride - 1;
        let base = self.far_base(pos + 11)?;
        if hi <= lo.saturating_add(1) || cap != i64::from(limit) || stride > 127
            || v[16].raw != [0x26, 0x8a, 0x45, (-stride) as u8]
            || base.end != pos + 14 || !base.is_var || base.typename != "Byte"
            || self.straight_group(pos, 21)? != pos + 21
            || self.straight_group(pos + 21, 3)? != pos + 24
            || v[20].end() != v[21].addr
            || v[1..21].iter().chain(&v[22..]).any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let col = self.row_index_byte(&v[3], &v[4])?;
        let row = self.row_index_at(2, &v[8], &v[9])?;
        let (rows, view) = row_view(&base.name, cap);
        let line = format!("  while ({col} <= {limit}) and {neg}({rows}[{row}][{col}] in [#{lo},#{hi}]) do Inc({col});");
        if line.len() > STATEMENT_CAP || self.ctx.index_views.get(&rows).is_some_and(|old| old != &view) {
            return None;
        }
        self.ctx.index_views.insert(rows, view);
        self.commit_flat(pos, pos + 24, line);
        Some(pos + 24)
    }

    // TPC reuses DI for a Pointer in the index owner's frame. A second
    // walk before LES is consistent with a var array. Require a private
    // target and two frame addresses at every call before changing its ABI.
    pub(crate) fn refine_copy_parameters(
        bodies: &[crate::exe::LinkedProcedureBody], ctx: &mut crate::s1b::SpanCtx,
        excluded: &std::collections::HashSet<i64>,
    ) {
        for body in bodies {
            let Some(&parent) = ctx.nested_owners.get(&body.start) else { continue };
            let Some(&owner) = ctx.nested_owners.get(&parent) else { continue };
            if excluded.contains(&owner) { continue }
            let Some([rows, text]) = ctx.params.get(&owner).map(Vec::as_slice) else { continue };
            if rows.typename != "Pointer" || rows.offset != 10 || text.offset != 6
                || !text.typename.eq_ignore_ascii_case("string")
                || [rows, text].iter().any(|s| s.size != 4 || s.is_var || s.is_result || s.is_link)
            {
                continue;
            }
            if !body.instructions.windows(12).any(|w| {
                w[0].raw == LINK && w[1].raw == [0x36, 0x8b, 0x7d, 4]
                    && matches!(w[2].raw.as_slice(), [0x36, 0x8a, 0x45 | 0x85, ..])
                    && w[3].raw == [0x30, 0xe4] && same(&w[..2], &w[5..7])
                    && w[7].raw == [0x36, 0xc4, 0x7d, 10] && w[8].raw == [3, 0xf8]
                    && matches!(w[9].raw.as_slice(), [0x81, 0xc7, a, b]
                        if super::outer_string::row_stride(&w[4]) == Some(-i64::from(i16::from_le_bytes([*a, *b]))))
                    && w[10].raw == [6] && w[11].raw == [0x57] && !w.iter().any(|i| i.reloc)
            }) { continue }
            let mut seen = false;
            let valid = bodies.iter().all(|caller| caller.instructions.iter().enumerate().all(|(i, ins)| {
                if ins.branch_target != Some(owner) { return true }
                seen = true;
                let Some(args) = i.checked_sub(9).map(|start| &caller.instructions[start..i]) else { return false };
                ins.raw.first() == Some(&0xe8) && args[8].raw == [0x0e]
                    && args[..8].chunks_exact(4).all(|a| a[0].raw == LINK
                        && matches!(a[1].raw.as_slice(), [0x81, 0xc7, _, 128..=255])
                        && a[2].raw == [0x16] && a[3].raw == [0x57])
            }));
            if valid && seen {
                let rows = &mut ctx.params[&owner][0];
                rows.is_var = true;
                rows.typename = "Byte".into();
            }
        }
    }

    // Pad an enclosing row up to the insertion column. The guard and the
    // loop compare the same operands in opposite orders. Both exit at the
    // Copy chain, which must own the same temporary before we lift the loop.
    fn pad_before_copy(&mut self, pos: i64) -> Option<i64> {
        let v = self.insns.get(pos as usize..)?;
        let next = v.get(62)?.addr;
        if v[0].raw != LINK || v[15].raw.first() != Some(&0x7e) || v[30].raw.first() != Some(&0x7d)
            || v[15].branch_target != Some(next) || v[30].branch_target != Some(next)
            || v[61].raw.first() != Some(&0xeb) || v[61].branch_target != Some(v[16].addr)
            || self.jumpers.get(&v[16].addr)?.as_slice() != [v[61].addr]
            || self.straight_group(pos, 16)? != pos + 16 || self.straight_group(pos + 16, 46)? != pos + 62
            || v[1..62].iter().any(|i| i.addr != v[16].addr && self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let arm = &v[34..44];
        let [0x36, 0x8a, 0x45 | 0x85, disp @ ..] = v[7].raw.as_slice() else { return None };
        if !same(&v[..7], &arm[..7]) || !same(arm, &v[49..59])
            || !same(&v[1..10], &v[20..29]) || !same(&v[11..14], &v[16..19])
            || v[11].raw != LINK || v[8].raw != [0x30, 0xe4] || v[9].raw != [0x40]
            || v[10].raw != [0x8b, 0xd0] || v[19].raw != v[10].raw
            || v[14].raw != [0x3b, 0xc2] || v[29].raw != v[14].raw
            || crate::frame_layout::displacement(disp)? != crate::frame_layout::displacement(arm[7].raw.get(2..)?)?
            || lea_str_arm(v, 31)?.0 != lea_str_arm(v, 62)?.0
            || !self.helper_named(pos + 44, "str_copy") || !self.helper_named(pos + 48, "str_append")
            || !self.helper_named(pos + 60, "str_insert")
        {
            return None;
        }
        let cap = s1b_help::push_immediate(&v[59])?;
        if !(1..=255).contains(&cap) { return None; }
        let row = self.outer_row(arm, cap + 1)?.text;
        let column = self.row_index_byte(&v[12], &v[13])?;
        let (id, literal, end) = self.cs_literal_arg(pos + 45, Some(1))?;
        if end != pos + 48 || self.ctx.record_text.get(&id)?.len() != 1 { return None; }
        let lines = vec![format!("  if {column} > Length({row}) + 1 then"),
            format!("    while Length({row}) + 1 < {column} do"),
            format!("      {row} := {row} + {literal};")];
        if lines.iter().any(|s| s.len() > STATEMENT_CAP) { return None; }
        let start = v[0].addr;
        let stop = self.indexed_string_copy(pos + 62)?;
        self.note_literal(id);
        self.consumed.extend(pos..pos + 62);
        self.found.flats.insert(start, (next, lines));
        Some(stop)
    }

    pub(super) fn indexed_string_copy(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus || !self.ctx.allow_temps || !self.has_link() || self.ctx.system_seg.is_none() {
            return None;
        }
        let code = self.insns.get(pos as usize..)?;
        if code.first()?.raw == LINK { return self.pad_before_copy(pos); }
        let (temp, _) = lea_str_arm(code, 0)?;
        if temp < 256 || code.get(3)?.raw != LINK {
            return None;
        }
        let copy = 3 + code[3..].iter().position(|i| i.far_call.is_some())?;
        let assignment = if copy == 6 && temp == self.ctx.sub_sp && self.helper_named(pos + 6, "str_of_char") {
            let character = self.captured_character(&code[4])?;
            let (depth, _) = lea_str_arm(code, 7)?;
            let (space, name) = self.frame_string(depth)?;
            let capacity = self.ctx.frame_caps.get(&depth).copied().unwrap_or(255);
            if code[5].raw != [0x50] || space != "local"
                || s1b_help::push_immediate(code.get(10)?)? != capacity
            {
                return None;
            }
            Assignment {
                count: 12, levels: 1, view: None,
                lines: vec![format!("  {name} := {character};")],
            }
        } else if !self.helper_named(pos + copy as i64, "str_copy_fn") {
            return None;
        } else if temp == self.ctx.sub_sp {
            self.far_row_copy(pos, code, copy)?
        } else if temp + 512 == self.ctx.sub_sp {
            self.split_row_copy(code, copy, temp)?
        } else {
            return None;
        };
        let stop = self.straight_group(pos, assignment.count)?;
        let span = code.get(..assignment.count)?;
        if !self.helper_named(stop - 1, "str_insert")
            || span.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
            || assignment.lines.iter().any(|line| line.len() > STATEMENT_CAP)
            || self.ctx.frame_locals.keys().chain(self.ctx.param_temps.keys()).any(|&d| d > temp - 256)
        {
            return None;
        }
        // A later reference to a payload byte also keeps the workspace live.
        // The usual scratch checks below handle reuse of whole string slots.
        if self.insns[stop as usize..].iter().any(|i| {
            crate::s1a::bp_operands(i.id, &i.op_str).iter().any(|&(off, _)| {
                (temp - 255..=self.ctx.sub_sp).contains(&-off) && (temp + off) % 256 != 0
            })
        }) {
            return None;
        }
        let temps = (0..assignment.levels).map(|i| temp + i * 256);
        if !temps.clone().all(|d| self.temp_scratch_free(d, Some(stop)) || self.temp_dead_slot(d, pos, stop)) {
            return None;
        }
        if let Some((name, view)) = assignment.view {
            if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) {
                return None;
            }
            self.ctx.index_views.insert(name, view);
        }
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(assignment.levels);
        self.ctx.chain_temps.extend(temps.map(|d| (d, assignment.levels)));
        self.consumed.extend(pos..stop);
        self.found.flats.insert(span[0].addr, (span.last()?.end(), assignment.lines));
        Some(stop)
    }

    // Copy(Rows[I], First, Last - First) through a far parameter.
    fn far_row_copy(&self, pos: i64, code: &[MInsn], copy: usize) -> Option<Assignment> {
        let hops = 1 + code[4..].iter().take_while(|i| i.raw == [0x36, 0x8b, 0x7d, 4]).count();
        let at = 3 + hops;
        let parsed = index_expr::parse(code.get(at..)?, LiveDi::Outer(hops))?;
        let Expr::Scale(inner, stride @ 2..=256) = parsed.expr else { return None };
        let Expr::Leaf(Source::Outer(level, disp), Widen::Unsigned) = *inner else { return None };
        if parsed.reg != 0 || parsed.end != 3 || super::outer_string::row_stride(&code[at + 2])? != stride {
            return None;
        }
        let (index, kind) = self.ancestor_local(level, disp)?;
        let base = self.far_base(pos + (at + parsed.end) as i64)?;
        if kind != "byte" || base.hops == 0 || base.view.is_some() {
            return None;
        }
        let [add, bias, es, di, link, first, wide, push, again, extend, save, last, widen, sub, count] =
            code.get((base.end - pos) as usize..copy)? else { return None };
        let [0x81, 0xc7, a, b] = bias.raw.as_slice() else { return None };
        if add.raw != [3, 0xf8] || i64::from(i16::from_le_bytes([*a, *b])) != -stride
            || es.raw != [6] || di.raw != [0x57] || link.raw != LINK || first.raw != again.raw
            || extend.raw != wide.raw || push.raw != [0x50] || save.raw != [0x8b, 0xd0]
            || sub.raw != [0x2b, 0xc2] || count.raw != [0x50]
        {
            return None;
        }
        let first = self.row_index_byte(first, wide)?;
        let last = self.row_index_byte(last, widen)?;
        let (_, target, capacity) = self.outer_string_arm(pos + copy as i64 + 1)?;
        if s1b_help::push_immediate(code.get(copy + 5)?)? != capacity {
            return None;
        }
        let cap = stride - 1;
        let array = format!("array[1..255] of string[{cap}]");
        let (rows, view) = if base.is_var && base.typename == "Byte" {
            let view = row_view(&base.name, cap);
            (view.0.clone(), view)
        } else if !base.is_var && base.typename == "Pointer" && !self.ctx.compose && base.hops != level {
            // An untyped pointer must be dereferenced before casting the array.
            let ty = format!("TStringRows{cap}");
            (format!("{ty}({}^)", base.name), (ty, format!("type:{array}")))
        } else {
            return None;
        };
        Some(Assignment {
            count: copy + 7, levels: 1, view: Some(view),
            lines: vec![format!("  {target} := Copy({rows}[{index}], {first}, {last} - {first});")],
        })
    }

    fn captured_character(&self, ch: &MInsn) -> Option<String> {
        let [0x36, 0x8a, 0x45 | 0x85, disp @ ..] = ch.raw.as_slice() else { return None };
        let (name, kind) = self.outer_local(crate::frame_layout::displacement(disp)?)?;
        match kind.as_str() {
            "char" => Some(name),
            "byte" | "shortint" => Some(format!("Chr({name})")),
            _ => None,
        }
    }

    // The first Copy owns the concatenation result. The converted Char
    // and trailing Copy each have their own 256-byte workspace.
    fn split_row_copy(&self, code: &[MInsn], copy: usize, temp: i64) -> Option<Assignment> {
        let bounds = copy.checked_sub(6)?;
        let arm = code.get(3..bounds)?;
        let [one, link, load, wide, dec, push] = &code[bounds..copy] else { return None };
        if s1b_help::push_immediate(one)? != 1 || link.raw != LINK || dec.raw != [0x48] || push.raw != [0x50]
            || lea_str_arm(code, copy as i64 + 1)?.0 != temp + 256
        {
            return None;
        }
        let column = self.row_index_byte(load, wide)?;
        let [reload, ch, save, convert, append] = code.get(copy + 4..copy + 9)? else { return None };
        if reload.raw != LINK || save.raw != [0x50] || !self.is_helper(convert, "str_of_char")
            || !self.is_helper(append, "str_append") || lea_str_arm(code, copy as i64 + 9)?.0 != temp + 512
        {
            return None;
        }
        let character = self.captured_character(ch)?;
        let suffix = copy + 12;
        let start = suffix + arm.len();
        if !same(arm, code.get(suffix..start)?) {
            return None;
        }
        let [link, col, ext, push, again, widen, dx] = code.get(start..start + 7)? else { return None };
        if link.raw != LINK || col.raw != load.raw || again.raw != load.raw || ext.raw != wide.raw
            || widen.raw != wide.raw || push.raw != [0x50] || dx.raw != [0x8b, 0xd0]
        {
            return None;
        }
        // DI still holds the link from the column load. Length repeats
        // the scaled index without reloading that link or pushing SS:DI.
        let [_, index @ .., bias, _, _] = arm else { return None };
        let length = start + 7 + index.len();
        if !same(index, code.get(start + 7..length)?) || index.iter().any(|i| i.raw == [0x8b, 0xd0]) {
            return None; // A summed index would overwrite the saved column.
        }
        let [len, zero, sub, inc, push, tail, append] = code.get(length..length + 7)? else { return None };
        let [0x36, 0x8a, 0x45 | 0x85, disp @ ..] = len.raw.as_slice() else { return None };
        if crate::frame_layout::displacement(disp)? != crate::frame_layout::displacement(bias.raw.get(2..)?)?
            || zero.raw != [0x30, 0xe4] || sub.raw != [0x2b, 0xc2] || inc.raw != [0x40]
            || push.raw != [0x50] || !self.is_helper(tail, "str_copy_fn") || !self.is_helper(append, "str_append")
        {
            return None;
        }
        let dest = length + 7;
        let size = dest + arm.len();
        let cap = s1b_help::push_immediate(code.get(size)?)?;
        if !(1..=255).contains(&cap) || !same(arm, code.get(dest..size)?) {
            return None;
        }
        let row = self.outer_row(arm, cap + 1)?.text;
        Some(Assignment {
            count: size + 2, levels: 3, view: None,
            lines: vec![
                format!("  {row} := Copy({row}, 1, {column} - 1) + {character} +"),
                format!("    Copy({row}, {column}, Length({row}) - {column} + 1);"),
            ],
        })
    }
}
