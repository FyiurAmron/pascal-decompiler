//! Bounded string assignments and comparisons through a nested procedure's link.

use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help;
use crate::s6::MInsn;

#[path = "outer_row_shift.rs"]
mod row_shift;
#[path = "outer_prefix.rs"]
mod prefix;
#[path = "string_long_pair.rs"]
mod string_long_pair;

struct Endpoint {
    next: i64,
    text: String,
    capacity: i64,
    outer: bool,
    literal: Option<i64>,
    view: Option<(String, String)>,
}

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

    pub(super) fn outer_address_disp(&self, pos: i64) -> Option<i64> {
        let at = usize::try_from(pos).ok()?;
        crate::nested::unit_arrays::fixed_strings::address_disp(self.insns.get(at..at + 4)?)
    }

    pub(super) fn outer_string_arm(&self, pos: i64) -> Option<(i64, String, i64)> {
        let disp = self.outer_address_disp(pos)?;
        let (name, capacity) = self.outer_string_slot(disp)?;
        Some((disp, name, capacity))
    }

    // A parent can initialize each element separately. Keep its scalar
    // declarations and expose the contiguous run only in the reader.
    fn indexed_outer_assignment(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 11)?;
        let (0, s1b_help::ImulSource::Frame(offset), stride @ 2..=256) =
            s1b_help::imul_immediate(&code[0])? else { return None };
        let index = self.scalar_local_text(offset, &["word", "integer"])?;
        let &[0x81, 0xc7, lo, hi] = code[3].raw.as_slice() else { return None };
        if code[1].raw != [0x8b, 0x7e, 4] || code[2].raw != [3, 0xf8]
            || code[4].raw != [0x16] || code[5].raw != [0x57]
            || !self.is_helper(&code[10], "str_insert")
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr) || self.jumpers.contains_key(&i.addr))
            || code[..10].iter().any(|i| i.reloc)
        {
            return None;
        }
        let ("lea", depth, _) = crate::m1::str_chain_arm(&self.insns, pos + 6)? else { return None };
        let (space, target) = self.frame_string(depth)?;
        if space != "local" || self.ctx.frame_caps.get(&depth).copied().unwrap_or(255)
            != s1b_help::push_immediate(&code[9])? { return None; }
        let folded = -i64::from(i16::from_le_bytes([lo, hi]));
        let base = folded - stride;
        let (anchor, cap) = self.outer_string_slot(-base)?;
        if cap + 1 != stride || self.outer_string_slot(-folded).is_some() { return None; }
        let count = (0..base / stride).take_while(|i| {
            self.outer_string_slot(i * stride - base).is_some_and(|(_, n)| n == cap)
        }).count();
        if count < 2 { return None; }
        let name = format!("Rows{base}");
        let view = format!("array[1..{count}] of string[{cap}] absolute {anchor}");
        if self.ctx.index_views.get(&name).is_some_and(|old| *old != view) { return None; }
        let stop = self.take_rtl(pos, code[10].end() - code[0].addr)?;
        self.commit_line(pos, stop, format!("  {target} := {name}[{index}];"))?;
        self.ctx.index_views.insert(name, view);
        Some(stop)
    }

    pub(super) fn var_string_slot(&self, depth: i64) -> Option<(String, i64)> {
        let slot = self.ctx.slots.iter().find(|s| s.offset == depth && s.size == 4)?;
        let name = s1b_help::far_string_param(&self.ctx, depth, true)?;
        Some((name, slot.capacity.unwrap_or(255)))
    }

    // A BP index is evaluated before loading DI. The number of link
    // loads, not the displacement alone, selects the array declaration.
    fn declared_row(&self, pos: i64) -> Option<Endpoint> {
        let mut view = None;
        let code = self.insns.get(pos as usize..)?;
        let first = code.first()?;
        let saved_local = first.raw.first() == Some(&0x8a)
            && code.get(2).is_some_and(|i| i.raw == [0x8b, 0xd0]);
        let (end, text, stride) = if first.raw == [0x8b, 0x7e, 4] || saved_local {
            // Reuse the captured-index grammar, including summed indices.
            let end = code.iter().take(32).position(|i| i.raw == [0x16])? + 2;
            let arm = code.get(..end)?;
            let stride = arm.iter().find_map(row_stride)?;
            (end, self.outer_row(arm, stride)?.text, stride)
        } else {
            let (index, stride, at) = if let [0x8a, 0x46 | 0x86, disp @ ..] = first.raw.as_slice() {
                let offset = crate::frame_layout::displacement(disp)?;
                let mut index = match code.get(1)?.raw.as_slice() {
                    [0x30, 0xe4] => self.scalar_local_text(offset, &["byte"])?,
                    [0x98] => self.scalar_local_text(offset, &["shortint"]).or_else(|| {
                        self.scalar_local_text(offset, &["byte"]).map(|name| format!("ShortInt({name})"))
                    })?,
                    _ => return None,
                };
                let mul = match code.get(2)?.raw.as_slice() {
                    [0x40] => { index.push_str(" + 1"); 3 }
                    [0x48] => { index.push_str(" - 1"); 3 }
                    _ => 2,
                };
                (index, row_stride(code.get(mul)?)?, mul + 1)
            } else {
                let (0, s1b_help::ImulSource::Frame(offset), stride @ 2..=256) =
                    s1b_help::imul_immediate(first)? else { return None };
                (self.scalar_local_text(offset, &["word", "integer"])?, stride, 1)
            };
            if code.get(at)?.raw != [0x8b, 0x7e, 4] { return None; }
            let hops = 1 + code[at + 1..].iter().take_while(|i| i.raw == [0x36, 0x8b, 0x7d, 4]).count();
            let end = at + hops + 4;
            let [add, bias, ss, di] = code.get(at + hops..end)? else { return None };
            if add.raw != [3, 0xf8] || ss.raw != [0x16] || di.raw != [0x57]
                || !matches!(bias.raw.as_slice(), [0x81, 0xc7, _, _] | [0x83, 0xc7, _])
            {
                return None;
            }
            let folded = -crate::frame_layout::displacement(&bias.raw[2..])?;
            let name = if let Some(name) = self.outer_string_array(hops, folded, stride) {
                name
            } else {
                if hops != 1 || folded <= 128 || stride <= 2 || (stride as u64).is_power_of_two() {
                    return None;
                }
                let (name, decl) = self.outer_string_alias(folded, stride)?;
                view = Some((name.clone(), decl));
                name
            };
            (end, format!("{name}[{index}]"), stride)
        };
        Some(Endpoint { next: pos + end as i64, text, capacity: stride - 1, outer: true, literal: None, view })
    }

    // A row used by StrAppend has no capacity push. Resolve its stride
    // from the array declaration, independently of the final destination.
    pub(super) fn appended_outer_row(&self, pos: i64) -> Option<(i64, String)> {
        let row = self.declared_row(pos)?;
        if row.view.is_some() || !self.is_helper(self.insns.get(row.next as usize)?, "str_append")
            || self.insns[pos as usize..row.next as usize].iter().any(|i| i.reloc)
        {
            return None;
        }
        Some((row.next, row.text))
    }

    pub(super) fn outer_row_relation(&self, pos: i64) -> Option<(String, String, i64, i64, &'static str)> {
        if !self.ctx.g_plus || self.ctx.outer_frames.is_empty() || !self.has_link() {
            return None;
        }
        let lhs = self.declared_row(pos)?;
        let rhs = self.declared_row(lhs.next)?;
        if lhs.view.is_some() || rhs.view.is_some() { return None; }
        let rows = self.insns.get(pos as usize..rhs.next as usize + 2)?;
        if rows[..rows.len() - 2].iter().any(|i| i.reloc)
            || rows.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr)
                || self.jumpers.contains_key(&p[1].addr))
        {
            return None;
        }
        let (target, len, op) = crate::s1a::str_relation_tail(
            &self.insns, pos, rhs.next, &self.helper_names, true,
        )?;
        Some((lhs.text, rhs.text, target, len, op))
    }

    fn string_endpoint(&self, pos: i64, write: bool) -> Option<Endpoint> {
        let Some((kind, id, next)) = self.fixed_string_arm(pos) else {
            return self.declared_row(pos);
        };
        let (text, capacity) = match kind {
            "outer" => self.outer_string_slot(id)?,
            "ptr" => self.var_string_slot(id)?,
            "lea" => {
                let (space, name) = self.frame_string(id)?;
                if write && space != "local" { return None; }
                (name, self.ctx.frame_caps.get(&id).copied().unwrap_or(255))
            }
            "lit" if !write => (s1b_help::pas_string_literal(self.ctx.record_text.get(&id)?), 0),
            _ => return None,
        };
        Some(Endpoint { next, text, capacity, outer: kind == "outer", literal: (kind == "lit").then_some(id), view: None })
    }

    // TPC folds a constant row index into ADD DI,disp. The pushed bound
    // belongs to the local destination. For an undeclared buffer only use
    // a matching-width view if the source fills its last complete row.
    fn fixed_row_source(&self, pos: i64) -> Option<Endpoint> {
        let depth = -self.outer_address_disp(pos)?;
        let child = self.own_start()?;
        if depth <= 0 || self.ctx.outer_frames.get(&child)?.contains_key(&depth) {
            return None;
        }
        let (local, _) = crate::m1::lea_str_arm(&self.insns, pos + 4)?;
        let stride = self.ctx.frame_caps.get(&local)? + 1;
        if !(3..=256).contains(&stride) { return None }
        let mut view = None;
        let (name, index) = if let Some((&base, _)) = self.ctx.nested_owners.get(&child)
            .and_then(|owner| self.ctx.unit_arrays.get(owner))
            .and_then(|arrays| arrays.5.range(depth..).next())
            .filter(|&(&base, &size)| base - depth < size)
        {
            if (base - depth) % stride != 0 { return None }
            let (name, _) = self.outer_storage(-base)?;
            let lower = [0, 1].into_iter().find(|&lo| {
                self.outer_string_array(1, base + lo * stride, stride).as_ref() == Some(&name)
            })?;
            (name, lower + (base - depth) / stride)
        } else {
            let mut candidates = self.ctx.outer_buffers.get(&child)?.iter().filter(|&(&base, (anchor, size))| {
                anchor.starts_with("Pad") && *size >= 2 * stride && *size % stride <= 1
                    && base - (*size / stride - 1) * stride == depth
            });
            let (&base, (_, size)) = candidates.next()?;
            if candidates.next().is_some() { return None }
            let alias = self.outer_string_alias(base + stride, stride)?;
            let name = alias.0.clone();
            view = Some(alias);
            (name, size / stride)
        };
        Some(Endpoint {
            next: pos + 4, text: format!("{name}[{index}]"), capacity: stride - 1,
            outer: true, literal: None, view,
        })
    }

    // A circular search stops at the sentinel or a prefix match. A previous
    // bounded assignment establishes the view over a captured length byte.
    pub(super) fn prefix_search(&mut self, pos: i64) -> Option<i64> {
        let at = pos as usize;
        let code = self.insns.get(at..at + 27)?;
        let back = &code[26];
        if !matches!(back.raw.as_slice(), [0xeb, _]) || back.branch_target? != code[0].addr
            || [2usize, 17].into_iter().any(|i| code[i].raw.first() != Some(&0x74)
                || code[i].branch_target != Some(back.end()))
            || code[0].raw != code[7].raw || code[0].raw != code[18].raw
            || code[16].raw != [0x3d, 1, 0] || !self.is_helper(&code[15], "str_pos")
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
            || code.windows(2).any(|p| p[0].end() != p[1].addr)
        {
            return None;
        }
        let local = |i: usize, op| {
            let (&opcode, operand) = code[i].raw.split_first()?;
            if opcode != op { return None; }
            let (0, s1b_help::ImulSource::Frame(d)) = s1b_help::index_operand(None, operand)?
                else { return None };
            self.scalar_local_text(d, &["byte"])
        };
        let index = local(0, 0x8a)?;
        let limit = local(1, 0x3a)?;
        if index == limit || local(25, 0x88)? != index { return None; }
        let row = self.declared_row(pos + 7)?;
        if row.view.is_some() || row.next != pos + 15 { return None; }
        let (8, step) = self.outer_mod_step(pos + 18, &code[18..])? else { return None };
        let disp = self.outer_address_disp(pos + 3)?;
        let cap = self.insns[..at].windows(6).rev().find_map(|arm| {
            if !self.is_helper(&arm[5], "str_insert")
                || crate::nested::unit_arrays::fixed_strings::address_disp(&arm[..4])? != disp
            { return None; }
            s1b_help::push_immediate(&arm[4])
        })?;
        let (name, decl) = self.prefix_view(disp, cap)?;
        let line = format!("  while ({index} <> {limit}) and (Pos({name}, {}) <> 1) do{}", row.text, &step[1..]);
        let stop = self.take_rtl(pos, back.end() - code[0].addr)?;
        self.straight_group(pos, 27)?;
        self.commit_line(pos, stop, line)?;
        self.ctx.index_views.insert(name, decl);
        Some(stop)
    }

    pub(super) fn outer_string_assignment(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus { return None; }
        if let Some(stop) = self.local_string_result(pos) { return Some(stop); }
        if let Some(stop) = self.row_string_result(pos) { return Some(stop); }
        if matches!(self.insns.get(pos as usize)?.raw.first(), Some(0x8d | 0xbf)) {
            if let Some(stop) = self.local_global_string(pos) { return Some(stop); }
        }
        // A var string read uses LES even without a lexical link. Only
        // the receiving local determines the truncation immediate.
        let var_to_local = matches!(crate::m1::str_chain_arm(&self.insns, pos),
            Some(("ptr", _, _))) && crate::m1::lea_str_arm(&self.insns, pos + 3).is_some();
        if !var_to_local && (self.ctx.outer_frames.is_empty() || !self.has_link()) {
            return None;
        }
        if let Some(stop) = self.outer_row_shift(pos) {
            return Some(stop);
        }
        if let Some(stop) = self.outer_suffix_count(pos) {
            return Some(stop);
        }
        if let Some(stop) = self.outer_ordinal_literal(pos) {
            return Some(stop);
        }
        if let Some(stop) = self.outer_string_pos(pos) {
            return Some(stop);
        }
        if let Some(stop) = self.outer_copy_val(pos) {
            return Some(stop);
        }
        if let Some(stop) = self.indexed_outer_assignment(pos) {
            return Some(stop);
        }
        let (source, fixed) = match self.string_endpoint(pos, false) {
            Some(source) => (source, false),
            None => (self.fixed_row_source(pos)?, true),
        };
        let target = self.string_endpoint(source.next, true)?;
        // A full-width literal can corroborate the row stride in place
        // of a second row address. Check the helper's bound separately.
        if fixed {
            if target.capacity != source.capacity || target.view.is_some() { return None }
        } else if source.view != target.view {
            let literal = self.ctx.record_text.get(&source.literal?)?;
            if literal.len() as i64 != target.capacity { return None; }
        }
        let rows = self.insns.get(pos as usize..target.next as usize + 2)?;
        let (call, args) = rows.split_last()?;
        if !(var_to_local || source.outer || target.outer) || !self.is_helper(call, "str_insert")
            || s1b_help::push_immediate(args.last()?)? != target.capacity
            || args.iter().any(|i| i.reloc)
            || rows.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr)
                || self.jumpers.contains_key(&p[1].addr))
        {
            return None;
        }
        let stop = self.take_rtl(pos, call.end() - rows[0].addr)?;
        let line = format!("  {} := {};", target.text, source.text);
        if line.len() > STATEMENT_CAP || source.literal.is_some_and(|id| !self.note_literal(id)) {
            return None;
        }
        if let Some((name, decl)) = target.view.or(source.view) {
            self.ctx.index_views.insert(name, decl);
        }
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    // Turn a one-based delimiter position into a Copy count. With no
    // delimiter, TPC saves the index in DX before fetching the length.
    fn outer_suffix_count(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 16)?;
        let &[0x80, 0x7e, n @ 128..=255, 0] = code[0].raw.as_slice() else { return None };
        let &[0x8a, 0x46, i @ 128..=255] = code[2].raw.as_slice() else { return None };
        if !matches!(code[1].raw.as_slice(), [0x75, _]) || code[1].branch_target != Some(code[12].addr)
            || code[3].raw != [0x30, 0xe4] || code[4].raw != [0x8b, 0xd0]
            || code[5].raw != [0x8b, 0x7e, 4] || code[7].raw != code[3].raw
            || code[8].raw != [0x2b, 0xc2] || code[9].raw != [0x40] || code[10].raw != [0x88, 0x46, n]
            || !matches!(code[11].raw.as_slice(), [0xeb, _]) || code[11].branch_target != Some(code[15].end())
            || code[12].raw != [0x8a, 0x46, n] || code[13].raw != code[3].raw
            || code[14].raw != [0x48] || code[15].raw != code[10].raw
            || code.windows(2).any(|p| p[0].end() != p[1].addr)
            || self.jumpers.get(&code[12].addr)?.as_slice() != [code[1].addr]
            || code[1..].iter().any(|ins| ins.addr != code[12].addr && self.label_addrs.contains(&ins.addr))
        {
            return None;
        }
        let (source, _) = self.outer_string_slot(super::matrix_call::ss(&code[6], 0x8a, 0x45)?)?;
        let count = self.scalar_local_text(i64::from(n as i8), &["byte"])?;
        let index = self.scalar_local_text(i64::from(i as i8), &["byte"])?;
        let line = format!(
            "  if {count} = 0 then {count} := Length({source}) - {index} + 1 else {count} := {count} - 1;"
        );
        if line.len() > STATEMENT_CAP || self.straight_group(pos, 12)? != pos + 12 {
            return None;
        }
        let stop = self.straight_group(pos + 12, 4)?;
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    // Copy leaves its hidden result pointer on the stack as Val's source.
    fn outer_copy_val(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 19)?;
        let (temp, 6) = crate::m1::lea_str_arm(code, 0)? else { return None };
        if !self.ctx.allow_temps || self.ctx.system_seg.is_none()
            || !self.is_helper(&code[13], "str_copy_fn") || !self.is_helper(&code[17], "val_core")
            || temp < 256 || temp != self.ctx.sub_sp || !self.temp_scratch_free(temp, None)
            || self.ctx.frame_locals.keys().chain(self.ctx.param_temps.keys()).any(|&d| d > temp - 256)
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let (_, source, _) = self.outer_string_arm(pos + 3)?;
        let byte_arg = |at: usize| {
            let &[0x8a, 0x46, disp @ 128..=255] = code[at].raw.as_slice() else { return None };
            if code[at + 1].raw != [0x30, 0xe4] || code[at + 2].raw != [0x50] {
                return None;
            }
            self.scalar_local_text(i64::from(disp as i8), &["byte"])
        };
        let index = byte_arg(7)?;
        let count = byte_arg(10)?;
        let (depth, 5) = crate::m1::lea_str_arm(code, 14)? else { return None };
        let error = self.scalar_local_text(-depth, &["word", "integer"])?;
        let &[0x89, 0x46, disp @ 128..=254] = code[18].raw.as_slice() else { return None };
        let result = self.scalar_local_text(i64::from(disp as i8), &["word", "integer"])?;
        let stop = self.straight_group(pos, code.len())?;
        let line = format!("  Val(Copy({source}, {index}, {count}), {result}, {error});");
        self.commit_line(pos, stop, line)?;
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(1);
        self.ctx.chain_temps.push((temp, 1));
        Some(stop)
    }

    // Pos(pattern, outer) or Pos(pattern, Copy(outer, i, Length(outer) + 1 - i)).
    // The latter reloads the same index and follows the link again for Length.
    fn outer_string_pos(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let (source, id, 3) = crate::s1a::string_ptr_arm(code, 0)? else { return None };
        let (pattern, literal) = match source {
            "ss" if (id <= 128) == (code[0].raw.len() == 3) => (self.frame_string(id)?.1, None),
            "cs" if self.ctx.run_order.is_empty() || self.ctx.run_order.contains(&id) =>
                (self.cs_literal_arg(pos, None)?.1, Some(id)),
            _ => return None,
        };
        let byte = |ins: &MInsn, op: u8| {
            let &[opcode, 0x46, disp] = ins.raw.as_slice() else { return None };
            let depth = -i64::from(disp as i8);
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            (opcode == op && depth > 0 && kind == "byte").then(|| name.clone())
        };
        let temp = crate::m1::lea_str_arm(code, 3).map(|p| p.0);
        let (text, call) = if let Some(depth) = temp {
            if !self.ctx.allow_temps || depth < 256 || depth != self.ctx.sub_sp || !self.temp_scratch_free(depth, None)
                || self.ctx.frame_locals.keys().any(|&d| d > depth - 256)
            {
                return None;
            }
            let (disp, name, _) = self.outer_string_arm(pos + 6)?;
            let [load, widen, push, again, extend, save, link, len, zero, inc, sub, arg, copy] =
                code.get(10..23)? else { return None };
            let index = byte(load, 0x8a)?;
            if widen.raw != [0x30, 0xe4] || push.raw != [0x50] || again.raw != load.raw
                || extend.raw != widen.raw || save.raw != [0x8b, 0xd0] || link.raw != [0x8b, 0x7e, 4]
                || super::matrix_call::ss(len, 0x8a, 0x45)? != disp || zero.raw != widen.raw
                || inc.raw != [0x40] || sub.raw != [0x2b, 0xc2] || arg.raw != [0x50]
                || !self.is_helper(copy, "str_copy_fn")
            {
                return None;
            }
            (format!("Copy({name}, {index}, Length({name}) + 1 - {index})"), 23)
        } else {
            (self.outer_string_arm(pos + 3)?.1, 7)
        };
        let target = byte(code.get(call + 1)?, 0x88)?;
        if !self.is_helper(&code[call], "str_pos")
            || code[1..call + 2].iter().any(|ins| self.label_addrs.contains(&ins.addr))
        {
            return None;
        }
        let stop = self.straight_group(pos, call + 2)?;
        let line = format!("  {target} := Pos({pattern}, {text});");
        if line.len() > STATEMENT_CAP || literal.is_some_and(|id| !self.note_literal(id)) {
            return None;
        }
        if let Some(depth) = temp {
            self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(1);
            self.ctx.chain_temps.push((depth, 1));
        }
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    fn local_global_string(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 8)?;
        let length = code[7].end() - code[0].addr;
        let bound = s1b_help::push_immediate(&code[6])?;
        if !self.is_helper(&code[7], "str_insert")
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr) || self.jumpers.contains_key(&i.addr))
        { return None; }
        let (depth, offset, to_local) = match (self.fixed_string_arm(pos)?, self.fixed_string_arm(pos + 3)?) {
            (("lea", d, _), ("mov", off, _)) => (d, off, false),
            (("mov", off, _), ("lea", d, _)) => (d, off, true),
            _ => return None,
        };
        let (space, local) = self.frame_string(depth)?;
        if !to_local && self.ctx.program_gaps.contains_key(&offset) {
            if let Some(stop) = self.string_long_pair(pos, offset, bound, &local) {
                return Some(stop);
            }
        }
        let (global, cap, view) = if let Some((name, decl, cap)) = self.bounded_string_view(offset) {
            (name, cap, Some(decl))
        } else {
            let name = s1b_help::widen_name(&self.ctx, "global", offset, &["string"])?;
            (name, self.ctx.string_caps.get(&offset).copied().unwrap_or(255), None)
        };
        let line = if to_local {
            if space != "local" || bound != self.ctx.frame_caps.get(&depth).copied().unwrap_or(255) {
                return None;
            }
            format!("  {local} := {global};")
        } else {
            if bound != cap { return None; }
            format!("  {global} := {local};")
        };
        let stop = self.take_rtl(pos, length)?;
        let stop = self.commit_line(pos, stop, line)?;
        if let Some(decl) = view {
            self.ctx.index_views.insert(global, decl);
        }
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s1b::SpanCtx;

    pub(super) fn example(body: &[u8]) -> Engine {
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
    fn constant_captured_row_copy_checks_extent_and_destination() {
        let make = || {
            let mut e = example(b"\x8b\x7e\x04\x81\xc7\x53\xff\x16\x57\x8d\x7e\xf6\x16\x57\x6a\x08");
            e.ctx.frame_locals.insert(10, ("Local".into(), "string".into()));
            e.ctx.frame_caps.insert(10, 8);
            e
        };
        let mut e = make();
        e.ctx.nested_owners.insert(0, 64);
        e.ctx.outer_frames.insert(0, crate::nested::frame_of(&[
            ("L200".into(), "array[1..4] of string[8]".into(), 36),
        ]));
        e.ctx.unit_arrays.entry(64).or_default().5.insert(200, 36);
        e.insns[1].raw[2] = 0x5c; // One past the last row.
        assert_eq!(e.outer_string_assignment(0), None);
        e.insns[1].raw[2] = 0x52; // Inside the previous row.
        assert_eq!(e.outer_string_assignment(0), None);
        e.insns[1].raw[2] = 0x53;
        e.ctx.frame_caps.insert(10, 7);
        assert_eq!(e.outer_string_assignment(0), None);
        e.ctx.frame_caps.insert(10, 8);
        assert_eq!(e.outer_string_assignment(0), Some(9));
        assert_eq!(e.found.flats[&0].1, ["  Local := L200[4];"]);
        assert!(e.ctx.index_views.is_empty());

        let mut e = make();
        e.ctx.outer_buffers.entry(0).or_default().insert(200, ("Pad".into(), 38));
        assert_eq!(e.outer_string_assignment(0), None);
        e.ctx.outer_buffers.get_mut(&0).unwrap().insert(200, ("Pad".into(), 37));
        e.insns[7].raw[1] = 7;
        assert_eq!(e.outer_string_assignment(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.insns[7].raw[1] = 8;
        assert_eq!(e.outer_string_assignment(0), Some(9));
        assert_eq!(e.found.flats[&0].1, ["  Local := OuterStrings209x9[4];"]);
        assert_eq!(e.ctx.index_views["OuterStrings209x9"], "array[1..4] of string[8] absolute Pad");
    }

    #[test]
    fn circular_prefix_search_requires_shared_exit_and_bounded_pattern() {
        let mut e = example(b"\x8b\x7e\x04\x81\xc7\x00\xfe\x16\x57\x6a\x08\x9a\x08\x00\x03\x00\
            \x8a\x46\xff\x3a\x46\xfe\x74\x3b\x8b\x7e\x04\x81\xc7\x00\xfe\x16\x57\
            \x8a\x46\xff\x30\xe4\x6b\xc0\x09\x8b\x7e\x04\x03\xf8\x81\xc7\xd7\xfe\x16\x57\
            \x9a\x0a\x00\x03\x00\x3d\x01\x00\x74\x15\x8a\x46\xff\x30\xe4\x8b\x7e\x04\
            \x99\x36\xf7\xbd\x80\xfe\x92\x40\x88\x46\xff\xeb\xbd");
        e.ctx.helpers.insert(10, HelperMirror {
            name: "str_pos".into(), pops: 8, framed: true, note: String::new(),
        });
        e.ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        e.ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
        let frame = e.ctx.outer_frames.get_mut(&0).unwrap();
        frame.insert(512, ("Len".into(), "byte".into()));
        frame.insert(384, ("N".into(), "word".into()));
        frame.insert(288, ("Rows".into(), "array:297:9:1".into()));
        e.ctx.bundle_rows = true;
        let target = e.insns[8].branch_target.take();
        assert_eq!(e.outer_byte_arithmetic(6), None);
        e.insns[8].branch_target = target;
        e.insns[1].raw[2] = 1;
        assert_eq!(e.outer_byte_arithmetic(6), None);
        e.insns[1].raw[2] = 0;
        assert_eq!(e.outer_byte_arithmetic(6), Some(33));
        assert_eq!(e.ctx.index_views["Prefix512"], "string[8] absolute Len");
        assert_eq!(e.found.flats[&16].1, [
            "  while (I <> J) and (Pos(Prefix512, Rows[I]) <> 1) do I := I mod Integer(N) + 1;",
        ]);
    }

    #[test]
    fn val_of_outer_copy_requires_byte_args_and_word_outputs() {
        let mut e = example(b"\x8d\xbe\xf0\xfe\x16\x57\x8b\x7e\x04\x81\xc7\xea\xff\x16\x57\
            \x8a\x46\xff\x30\xe4\x50\x8a\x46\xfe\x30\xe4\x50\x9a\x09\x00\x03\x00\
            \x8d\x7e\xfa\x16\x57\x9a\x0a\x00\x03\x00\x89\x46\xfc");
        e.ctx.allow_temps = true;
        e.ctx.sub_sp = 272;
        e.ctx.frame_locals.clear();
        for (depth, name, kind) in [(1, "I", "byte"), (2, "N", "byte"), (4, "V", "integer"), (6, "Err", "word")] {
            e.ctx.frame_locals.insert(depth, (name.into(), kind.into()));
        }
        for (off, name) in [(9, "str_copy_fn"), (10, "val_core")] {
            e.ctx.helpers.insert(off, HelperMirror {
                name: name.into(), pops: 8, framed: true, note: String::new(),
            });
        }
        e.insns[18].raw[2] = 0xfe;
        assert_eq!(e.outer_string_assignment(0), None);
        e.insns[18].raw[2] = 0xfc;
        e.insns[10].raw[2] = 0xfc;
        assert_eq!(e.outer_string_assignment(0), None);
        e.insns[10].raw[2] = 0xfe;
        assert!(e.ctx.chain_temps.is_empty());
        assert_eq!(e.outer_string_assignment(0), Some(19));
        assert_eq!(e.found.flats[&0].1, ["  Val(Copy(L22, I, N), V, Err);"]);
        assert_eq!(e.ctx.chain_temps, [(272, 1)]);
    }

    #[test]
    fn length_while_requires_a_string_and_a_back_edge_to_the_link_load() {
        use crate::s1b::RowVerdict;
        // A NOP stands in for the statement between the test and back edge.
        let mut code = [0x8b, 0x7e, 4, 0x36, 0x80, 0x7d, 0xea, 5, 0x73, 3, 0x90, 0xeb, 0xf3];
        let mut e = example(&code);
        assert!(matches!(e.attempt_while(0), RowVerdict::Commit(3)));
        assert_eq!(e.found.conds[&0], (13, "  while Length(L22) < 5 do".into(), 10));
        code[12] = 0xf6;
        assert!(matches!(example(&code).attempt_while(0), RowVerdict::Next));

        let wide = [0x8b, 0x7e, 4, 0x36, 0x80, 0xbd, 0, 0xff, 5, 0x73, 3, 0x90, 0xeb, 0xf2];
        let mut e = example(&wide);
        assert!(matches!(e.attempt_while(0), RowVerdict::Next));
        e.ctx.outer_frames.get_mut(&0).unwrap().insert(256, ("Buf".into(), "string[5]".into()));
        assert!(matches!(e.attempt_while(0), RowVerdict::Commit(3)));
        assert_eq!(e.found.conds[&0], (14, "  while Length(Buf) < 5 do".into(), 11));

        let mut e = example(&[0x80, 0x7e, 0xea, 5, 0x73, 3, 0x90, 0xeb, 0xf7]);
        e.ctx.frame_locals.insert(22, ("S".into(), "byte".into()));
        assert!(matches!(e.attempt_while(0), RowVerdict::Next));
        e.ctx.frame_locals.insert(22, ("S".into(), "string".into()));
        assert!(matches!(e.attempt_while(0), RowVerdict::Commit(2)));
        assert_eq!(e.found.conds[&0], (9, "  while Length(S) < 5 do".into(), 6));
    }

    #[test]
    fn var_string_read_checks_local_capacity() {
        let mut e = example(b"\xc4\x7e\x06\x06\x57\x8d\xbe\xfe\xfe\x16\x57\x6a\x08");
        e.ctx.outer_frames.clear();
        e.ctx.slots = vec![ParamSlotMirror {
            offset: 6, size: 4, is_var: true, typename: "string".into(),
            capacity: None, is_link: false, is_result: false,
        }];
        e.ctx.frame_caps.insert(258, 7);
        assert_eq!(e.outer_string_assignment(0), None);
        e.ctx.frame_caps.insert(258, 8);
        assert_eq!(e.outer_string_assignment(0), Some(8));
        assert_eq!(e.found.flats[&0].1, ["  L258 := A0;"]);
    }

    #[test]
    fn pos_of_copied_parameter_in_outer_string() {
        let mut e = example(b"\x8d\x7e\xf6\x16\x57\x8b\x7e\x04\x81\xc7\xea\xff\x16\x57\
            \x9a\x0a\x00\x03\x00\x88\x46\xf5");
        e.ctx.param_temps.insert(10, "A0".into());
        e.ctx.frame_locals.insert(11, ("N".into(), "byte".into()));
        e.ctx.helpers.insert(10, HelperMirror {
            name: "str_pos".into(), pops: 8, framed: true, note: String::new(),
        });
        let interior = e.insns[3].addr;
        e.label_addrs.insert(interior);
        assert_eq!(e.outer_string_assignment(0), None);
        e.label_addrs.remove(&interior);
        assert_eq!(e.outer_string_assignment(0), Some(9));
        assert_eq!(e.found.flats[&0].1, ["  N := Pos(A0, L22);"]);
    }

    #[test]
    fn suffix_count_checks_both_stores_and_the_only_else_entry() {
        let mut e = example(b"\x80\x7e\xfe\x00\x75\x18\x8a\x46\xff\x30\xe4\x8b\xd0\
            \x8b\x7e\x04\x36\x8a\x45\xea\x30\xe4\x2b\xc2\x40\x88\x46\xfe\xeb\x09\
            \x8a\x46\xfe\x30\xe4\x48\x88\x46\xfe");
        e.ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        e.ctx.frame_locals.insert(2, ("N".into(), "byte".into()));
        let alt = e.insns[12].addr;
        e.jumpers.get_mut(&alt).unwrap().push(99);
        assert_eq!(e.outer_string_assignment(0), None);
        e.jumpers.get_mut(&alt).unwrap().pop();
        e.insns[15].raw[2] = 0xff;
        assert_eq!(e.outer_string_assignment(0), None);
        e.insns[15].raw[2] = 0xfe;
        e.insns[6].raw[3] += 1;
        assert_eq!(e.outer_string_assignment(0), None);
        e.insns[6].raw[3] -= 1;
        e.ctx.frame_locals.get_mut(&1).unwrap().1 = "shortint".into();
        assert_eq!(e.outer_string_assignment(0), None);
        e.ctx.frame_locals.get_mut(&1).unwrap().1 = "byte".into();
        assert!(e.consumed.is_empty());
        assert_eq!(e.outer_string_assignment(0), Some(16));
        assert_eq!(e.found.flats[&0].1, ["  if N = 0 then N := Length(L22) - I + 1 else N := N - 1;"]);
    }

    #[test]
    fn pos_of_outer_suffix_requires_matching_length_and_index() {
        let mut e = example(b"\xbf\x0c\x00\x0e\x57\x8d\xbe\xf0\xfe\x16\x57\
            \x8b\x7e\x04\x81\xc7\xea\xff\x16\x57\
            \x8a\x46\xff\x30\xe4\x50\x8a\x46\xff\x30\xe4\x8b\xd0\
            \x8b\x7e\x04\x36\x8a\x45\xea\x30\xe4\x40\x2b\xc2\x50\
            \x9a\x09\x00\x03\x00\x9a\x0a\x00\x03\x00\x88\x46\xfe");
        e.ctx.allow_temps = true;
        e.ctx.sub_sp = 272;
        e.ctx.frame_locals.clear();
        e.ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        e.ctx.frame_locals.insert(2, ("N".into(), "byte".into()));
        for (off, name) in [(9, "str_copy_fn"), (10, "str_pos")] {
            e.ctx.helpers.insert(off, HelperMirror {
                name: name.into(), pops: 8, framed: true, note: String::new(),
            });
        }
        e.insns[17].raw[3] += 1;
        assert_eq!(e.outer_string_assignment(0), None);
        e.insns[17].raw[3] -= 1;
        e.insns[13].raw[2] -= 1;
        assert_eq!(e.outer_string_assignment(0), None);
        assert!(e.found.order.is_empty() && e.ctx.chain_temps.is_empty());
        e.insns[13].raw[2] += 1;
        assert_eq!(e.outer_string_assignment(0), Some(25));
        assert_eq!(e.found.flats[&0].1, ["  N := Pos('Hi', Copy(L22, I, Length(L22) + 1 - I));"]);
        assert_eq!(e.ctx.chain_temps, [(272, 1)]);
    }

    #[test]
    fn scalar_string_anchor_requires_matching_neighbors_in_both_directions() {
        for (body, line) in [
            (b"\x8d\xbe\xfe\xfe\x16\x57\xbf\x34\x12\x1e\x57\x6a\x08", "  Str1234 := L258;"),
            (b"\xbf\x34\x12\x1e\x57\x8d\xbe\xfe\xfe\x16\x57\x6a\x04", "  L258 := Str1234;"),
        ] {
            let mut e = example(body);
            e.ctx.outer_frames.clear();
            e.ctx.frame_caps.insert(258, 4);
            e.ctx.variables.insert(0x1234, ("N".into(), "shortint".into()));
            for off in [0x123d, 0x1246] {
                e.ctx.variables.insert(off, (format!("S{off}"), "string".into()));
                e.ctx.string_caps.insert(off, 8);
            }
            e.ctx.string_caps.insert(0x1246, 7);
            assert_eq!(e.outer_string_assignment(0), None);
            assert!(e.ctx.index_views.is_empty());
            e.ctx.string_caps.insert(0x1246, 8);
            assert_eq!(e.outer_string_assignment(0), Some(8));
            assert_eq!(e.found.flats[&0].1, [line]);
            assert_eq!(e.ctx.index_views["Str1234"], "string[8] absolute N");
        }
    }

    #[test]
    fn local_string_to_global_uses_destination_capacity() {
        let mut e = example(b"\x8d\xbe\xfe\xfe\x16\x57\xbf\x34\x12\x1e\x57\x6a\x08");
        e.ctx.slots.clear();
        e.ctx.outer_frames.clear();
        e.ctx.variables.insert(0x1234, ("S".into(), "string".into()));
        assert_eq!(e.outer_string_assignment(0), None);
        e.ctx.string_caps.insert(0x1234, 8);
        assert_eq!(e.outer_string_assignment(0), Some(8));
        assert_eq!(e.found.flats[&0].1, ["  S := L258;"]);
    }

    #[test]
    fn far_row_scan_checks_membership_edges_and_row_bias() {
        let mut code = b"\x8b\x7e\x04\x36\x80\x7d\xfa\x0b\x77\x3d\x36\x8a\x45\xfa\x30\xe4\
            \x8b\xd0\x8b\x7e\x04\x36\x8b\x7d\x04\x36\x8a\x85\x00\xff\x30\xe4\
            \x6b\xc0\x0c\x8b\x7e\x04\x36\x8b\x7d\x04\x36\xc4\x7d\x06\x03\xf8\
            \x03\xfa\x26\x8a\x45\xf4\x3c\x09\x74\x04\x3c\x20\x75\x09\x8b\x7e\
            \x04\x36\xfe\x45\xfa\xeb\xb9".to_vec();
        let engine = |bytes: &[u8]| {
            let mut e = example(bytes);
            e.ctx.nested_owners.insert(0, 100);
            e.ctx.nested_owners.insert(100, 200);
            e.ctx.params.insert(100, e.ctx.slots.clone());
            e.ctx.params.insert(200, vec![ParamSlotMirror {
                offset: 6, size: 4, is_var: true, typename: "Byte".into(), capacity: None,
                is_link: false, is_result: false,
            }]);
            e.ctx.outer_frames.insert(0, crate::nested::frame_of(&[("L6".into(), "Byte".into(), 1)]));
            e.ctx.outer_frames.insert(100, crate::nested::frame_of(&[("L256".into(), "Byte".into(), 1)]));
            e
        };
        let mut e = engine(&code);
        assert_eq!(e.far_row_scan(0), Some(24));
        assert_eq!(e.found.flats[&0].1, ["  while (L6 <= 11) and (RowsA011[L256][L6] in [#9,#32]) do Inc(L6);"]);
        code[60] = 0x74;
        assert_eq!(engine(&code).far_row_scan(0), None);
        code[57] = 13;
        let mut e = engine(&code);
        assert_eq!(e.far_row_scan(0), Some(24));
        assert!(e.found.flats[&0].1[0].contains("and not ("));
        code[53] += 1;
        let mut e = engine(&code);
        assert_eq!(e.far_row_scan(0), None);
        assert!(e.ctx.index_views.is_empty());
    }

    #[test]
    fn ordered_rows_require_the_declared_ancestor_and_system_call() {
        let mut e = example(b"\x6b\x46\xfc\x1b\x8b\x7e\x04\x36\x8b\x7d\x04\x03\xf8\x81\xc7\xe5\xfd\x16\x57\
            \x6b\x46\xfe\x1b\x8b\x7e\x04\x36\x8b\x7d\x04\x03\xf8\x81\xc7\xe5\xfd\x16\x57\
            \x9a\x01\x00\x03\x00\x73\x01\x90");
        e.helper_names.insert(1, "str_eq".into());
        e.ctx.frame_locals.insert(2, ("L2".into(), "word".into()));
        e.ctx.frame_locals.insert(4, ("L4".into(), "word".into()));
        e.ctx.outer_frames.insert(1, crate::nested::frame_of(&[
            ("L512".into(), "array[1..4] of string[26]".into(), 108),
        ]));
        e.ctx.nested_owners.insert(0, 1);
        assert!(e.outer_row_relation(0).is_none());
        e.ctx.nested_owners.insert(1, 2);
        e.ctx.system_seg = Some(4);
        assert!(matches!(e.attempt_str_pair(0), crate::s1b::RowVerdict::Next));
        e.ctx.system_seg = Some(3);
        assert!(matches!(e.attempt_str_pair(0), crate::s1b::RowVerdict::Commit(16)));
        assert_eq!(e.found.conds[&0].1, "  if L512[L4] < L512[L2] then");
    }

    #[test]
    fn local_saved_in_dx_is_the_right_operand_of_a_captured_row_sum() {
        let mut e = example(b"\x8a\x46\xff\x30\xe4\x8b\xd0\x8b\x7e\x04\x36\x8a\x45\xd7\
            \x30\xe4\x03\xc2\x48\x6b\xc0\x09\x03\xf8\x81\xc7\xd3\xff\x16\x57\
            \x8d\x7e\xf6\x16\x57\x6a\x08");
        e.ctx.outer_frames.insert(0, crate::nested::frame_of(&[
            ("L36".into(), "array[1..4] of string[8]".into(), 36),
            ("L41".into(), "Byte".into(), 1),
        ]));
        e.ctx.frame_locals.insert(10, ("S".into(), "string".into()));
        e.ctx.frame_caps.insert(10, 8);
        e.ctx.frame_locals.insert(1, ("I".into(), "word".into()));
        assert_eq!(e.outer_string_assignment(0), None);
        e.ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        e.insns[3].raw[2] = 6;
        assert_eq!(e.outer_string_assignment(0), None);
        e.insns[3].raw[2] = 4;
        assert_eq!(e.outer_string_assignment(0), Some(18));
        assert_eq!(e.found.flats[&0].1, ["  S := L36[L41 + I - 1];"]);
    }

    #[test]
    fn ordinal_adjusted_loop_and_literal_share_a_byte_view() {
        use crate::s1b::RowVerdict;
        // The loop and the literal reuse the sum; only the row address
        // decrements AX before adding the saved Boolean.
        let sum = b"\x36\x8a\x45\xd7\x3a\x06\x40\x00\xb0\x00\x76\x01\x40\x98\x8b\xc8\
            \x36\x8a\x45\xd6\x30\xe4\x8b\xd0\x36\x8a\x45\xd8\x30\xe4\x03\xc2";
        let mut bytes = b"\x8b\x7e\x04\x36\xc6\x45\xd5\x01".to_vec();
        bytes.extend(sum);
        bytes.extend(b"\x03\xc1\x88\x46\xfe\xb0\x04\x3a\x46\xfe\x72\x3e\x88\x46\xff\xeb\x03\xfe\x4e\xff\
            \x8a\x46\xff\x30\xe4\x48\x6b\xc0\x09\x8b\x7e\x04\x03\xf8\x81\xc7\x2f\xff\x16\x57\
            \x8a\x46\xff\x30\xe4\x6b\xc0\x09\x8b\x7e\x04\x03\xf8\x81\xc7\x2f\xff\x16\x57\
            \x6a\x08\x9a\x08\x00\x03\x00\x8a\x46\xff\x3a\x46\xfe\x75\xc7\xbf\x0c\x00\x0e\x57\x8b\x7e\x04");
        bytes.extend(sum);
        bytes.extend(b"\x48\x03\xc1\x6b\xc0\x09\x03\xf8\x81\xc7\x2f\xff\x16\x57\x6a\x08");
        let mut e = example(&bytes);
        e.ctx.allow_for = true;
        e.ctx.sub_sp = 2;
        e.ctx.linked_prefix_end = Some(512);
        e.ctx.frame_locals.clear();
        e.ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        e.ctx.frame_locals.insert(2, ("Tmp".into(), "byte".into()));
        for depth in 40..=43 {
            e.ctx.outer_frames.get_mut(&0).unwrap().insert(depth, (format!("L{depth}"), "byte".into()));
        }
        e.ctx.outer_buffers.entry(0).or_default().insert(200, ("Pad".into(), 36));
        e.insns[5].raw[0] = 0x72;
        assert!(matches!(e.attempt_for_local(0), RowVerdict::Next));
        assert!(e.ctx.index_views.is_empty() && e.found.flats.is_empty());
        e.insns[5].raw[0] = 0x76;
        assert!(matches!(e.attempt_for_local(0), RowVerdict::Commit(23)));
        assert_eq!(e.found.flats[&0].1, ["  L43 := 1;"]);
        let row = &e.found.fors[&e.insns[2].addr];
        assert_eq!(row.3, "  for I := 4 downto L40 + L42 + Ord(L41 > Lookup0040B1.A[0]) do");
        assert_eq!(row.6, Some(2));
        assert_eq!(e.outer_string_assignment(23), Some(42));
        e.insns[69].raw[1] = 7;
        assert_eq!(e.outer_string_assignment(45), None);
        assert!(e.found.order.is_empty());
        e.insns[69].raw[1] = 8;
        assert_eq!(e.outer_string_assignment(45), Some(71));
        assert_eq!(e.found.flats[&e.insns[45].addr].1,
            ["  OuterStrings209x9[L40 + L42 - 1 + Ord(L41 > Lookup0040B1.A[0])] := 'Hi';"]);
        assert_eq!(e.found.order, [12]);
        assert_eq!(e.ctx.index_views.len(), 2);
    }

    #[test]
    fn forward_shift_checks_counter_edges_and_final_row_before_claiming_literal() {
        let mut e = example(b"\x8b\x7e\x04\x36\xc6\x45\xd5\x01\x36\x8a\x45\xd6\x30\xe4\x8b\xd0\
            \x36\x8a\x45\xd8\x30\xe4\x03\xc2\x48\x3c\x03\x77\x3c\x88\x46\xff\xeb\x03\xfe\x46\xff\
            \x8a\x46\xff\x30\xe4\x40\x6b\xc0\x09\x8b\x7e\x04\x03\xf8\x81\xc7\x2f\xff\x16\x57\
            \x8a\x46\xff\x30\xe4\x6b\xc0\x09\x8b\x7e\x04\x03\xf8\x81\xc7\x2f\xff\x16\x57\
            \x6a\x08\x9a\x08\x00\x03\x00\x80\x7e\xff\x03\x75\xc9\xbf\x0c\x00\x0e\x57\
            \x8b\x7e\x04\x81\xc7\x53\xff\x16\x57\x6a\x08");
        e.ctx.allow_for = true;
        e.ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        for depth in [40, 42, 43] {
            e.ctx.outer_frames.get_mut(&0).unwrap().insert(depth, (format!("L{depth}"), "byte".into()));
        }
        e.ctx.outer_buffers.entry(0).or_default().insert(200, ("Pad".into(), 36));
        e.insns[39].raw[2] += 1;
        assert_eq!(e.outer_string_assignment(0), None);
        e.insns[39].raw[2] -= 1;
        e.insns[33].raw[2] = 0xfe;
        assert_eq!(e.outer_string_assignment(0), None);
        e.insns[33].raw[2] = 0xff;
        let body = e.insns[14].addr;
        e.jumpers.get_mut(&body).unwrap().push(123);
        assert_eq!(e.outer_string_assignment(0), None);
        e.jumpers.get_mut(&body).unwrap().pop();
        assert!(e.found.order.is_empty() && e.ctx.index_views.is_empty());
        // Exercise frame partitioning too: the counter's alignment byte
        // would otherwise be Pad1, hiding the enclosing array.
        let mut ctx = e.ctx.clone();
        ctx.sub_sp = 2;
        ctx.run_order = vec![12];
        ctx.code_units.insert(3, ("System".into(), String::new()));
        ctx.outer_buffers.get_mut(&0).unwrap().insert(200, ("Pad1".into(), 37));
        let slots = ctx.slots.clone();
        let span = crate::span_text::convert_span(
            e.insns.clone(), ctx, &Default::default(), slots, false, crate::span_text::SpanOrigin::LinkedUnit,
        ).unwrap();
        assert!(span.lines.iter().any(|line| line.contains("for L1 := L40 + L42 - 1 to 3 do")));
        assert!(span.declarations.iter().all(|(name, _, _)| name != "Pad1"));
        assert_eq!(span.engine.ctx.index_views["OuterStrings209x9"], "array[1..4] of string[8] absolute Pad1");
        assert_eq!(e.outer_string_assignment(0), Some(44));
        assert_eq!(e.found.order, [12]);
        assert_eq!(e.found.flats[&0].1, [
            "  L43 := 1;",
            "  for I := L40 + L42 - 1 to 3 do",
            "    OuterStrings209x9[I] := OuterStrings209x9[I + 1];",
            "  OuterStrings209x9[4] := 'Hi';",
        ]);
    }

    #[test]
    fn adjacent_string_copy_requires_two_complete_buffer_rows() {
        let mut e = example(b"\x8a\x46\xff\x30\xe4\x48\x6b\xc0\x09\x8b\x7e\x04\
            \x03\xf8\x81\xc7\x2f\xff\x16\x57\
            \x8a\x46\xff\x30\xe4\x6b\xc0\x09\x8b\x7e\x04\
            \x03\xf8\x81\xc7\x2f\xff\x16\x57\x6a\x08");
        e.ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        e.ctx.outer_buffers.entry(0).or_default().insert(200, ("Pad".into(), 17));
        assert_eq!(e.outer_string_assignment(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.ctx.outer_buffers.entry(0).or_default().insert(200, ("Pad".into(), 36));
        assert_eq!(e.outer_string_assignment(0), Some(19));
        assert_eq!(e.found.flats[&0].1, ["  OuterStrings209x9[I] := OuterStrings209x9[I - 1];"]);
        assert_eq!(e.ctx.index_views["OuterStrings209x9"], "array[1..4] of string[8] absolute Pad");
    }

    #[test]
    fn signed_local_moves_a_string_to_the_next_grandparent_row() {
        let body = b"\x8a\x46\xff\x98\x6b\xc0\x09\x8b\x7e\x04\x36\x8b\x7d\x04\
            \x03\xf8\x81\xc7\xd3\xff\x16\x57\
            \x8a\x46\xff\x98\x40\x6b\xc0\x09\x8b\x7e\x04\x36\x8b\x7d\x04\
            \x03\xf8\x81\xc7\xd3\xff\x16\x57\x6a\x08";
        let mut e = example(body);
        e.ctx.nested_owners.extend([(0, 1), (1, 2)]);
        e.ctx.outer_frames.insert(1, crate::nested::frame_of(&[
            ("L36".into(), "array[1..4] of string[8]".into(), 36),
        ]));
        e.ctx.frame_locals.insert(1, ("L1".into(), "word".into()));
        assert_eq!(e.outer_string_assignment(0), None);
        e.ctx.frame_locals.insert(1, ("L1".into(), "byte".into()));
        let target = e.insns[9].addr;
        e.label_addrs.insert(target);
        assert_eq!(e.outer_string_assignment(0), None);
        e.label_addrs.remove(&target);
        assert_eq!(e.outer_string_assignment(0), Some(21));
        assert_eq!(e.found.flats[&0].1, ["  L36[ShortInt(L1) + 1] := L36[ShortInt(L1)];"]);
    }

    #[test]
    fn declared_array_to_var_requires_the_right_ancestor_and_capacity() {
        let mut e = example(b"\x8a\x46\x0a\x30\xe4\x6b\xc0\x1b\x8b\x7e\x04\x36\x8b\x7d\x04\
            \x03\xf8\x81\xc7\xe5\xfd\x16\x57\xc4\x7e\x06\x06\x57\x68\xff\x00");
        e.ctx.slots.insert(0, ParamSlotMirror {
            offset: 10, size: 2, is_var: false, typename: "Byte".into(), capacity: None,
            is_link: false, is_result: false,
        });
        e.ctx.slots.insert(1, ParamSlotMirror {
            offset: 6, size: 4, is_var: true, typename: "string".into(), capacity: Some(26),
            is_link: false, is_result: false,
        });
        e.ctx.outer_frames.insert(1, crate::nested::frame_of(&[
            ("L512".into(), "array[1..4] of string[26]".into(), 108),
        ]));
        e.ctx.nested_owners.insert(0, 1);
        assert_eq!(e.outer_string_assignment(0), None);
        e.ctx.nested_owners.insert(1, 2);
        assert_eq!(e.outer_string_assignment(0), None);
        e.ctx.slots[1].capacity = None;
        assert_eq!(e.outer_string_assignment(0), Some(14));
        assert_eq!(e.found.flats[&0].1, ["  A1 := L512[A0];"]);
    }

    #[test]
    fn literal_to_buffer_row_requires_full_width_and_matching_bound() {
        let mut e = example(b"\xbf\x0c\x00\x0e\x57\x8a\x46\xff\x30\xe4\x6b\xc0\x09\
            \x8b\x7e\x04\x03\xf8\x81\xc7\x2f\xff\x16\x57\x6a\x08");
        e.ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        e.ctx.outer_buffers.entry(0).or_default().insert(200, ("Pad".into(), 37));
        assert_eq!(e.outer_string_assignment(0), None);
        e.ctx.record_text.insert(12, b"abcdefgh".to_vec());
        e.insns[11].raw[1] = 7;
        assert_eq!(e.outer_string_assignment(0), None);
        assert!(e.found.order.is_empty());
        assert!(e.ctx.index_views.is_empty());
        e.insns[11].raw[1] = 8;
        assert_eq!(e.outer_string_assignment(0), Some(13));
        assert_eq!(e.found.flats[&0].1, ["  OuterStrings209x9[I] := 'abcdefgh';"]);
        assert_eq!(e.ctx.index_views["OuterStrings209x9"], "array[1..4] of string[8] absolute Pad");
    }

    #[test]
    fn literal_to_declared_row_requires_stride_and_uninterrupted_pushes() {
        let mut e = example(b"\xbf\x0c\x00\x0e\x57\x8a\x46\xff\x30\xe4\x6b\xc0\x1b\
            \x8b\x7e\x04\x03\xf8\x81\xc7\xe5\xfd\x16\x57\x6a\x1a");
        e.ctx.frame_locals.insert(1, ("L1".into(), "byte".into()));
        e.ctx.outer_frames.insert(0, crate::nested::frame_of(&[
            ("L512".into(), "array[1..4] of string[26]".into(), 108),
        ]));
        e.insns[5].raw[2] = 28;
        assert_eq!(e.outer_string_assignment(0), None);
        e.insns[5].raw[2] = 27;
        let addr = e.insns[6].addr;
        e.label_addrs.insert(addr);
        assert_eq!(e.outer_string_assignment(0), None);
        assert!(e.found.order.is_empty());
        e.label_addrs.remove(&addr);
        assert_eq!(e.outer_string_assignment(0), Some(13));
        assert_eq!(e.found.flats[&0].1, ["  L512[L1] := 'Hi';"]);
    }

    #[test]
    fn append_uppercase_byte_requires_character_conversion() {
        let mut e = example(b"\x8d\xbe\xfc\xfd\x16\x57\xc4\x7e\x06\x06\x57\x9a\x01\x00\x03\x00\
            \x8d\xbe\xfc\xfe\x16\x57\x8a\x46\xfc\x50\x9a\x02\x00\x03\x00\x50\
            \x9a\x03\x00\x03\x00\x9a\x04\x00\x03\x00\xc4\x7e\x06\x06\x57\x68\xff\x00");
        e.ctx.allow_temps = true;
        e.ctx.sub_sp = 516;
        e.ctx.frame_locals.clear();
        e.ctx.frame_locals.insert(4, ("Key".into(), "byte".into()));
        e.ctx.slots.insert(0, ParamSlotMirror {
            offset: 6, size: 4, is_var: true, typename: "string".into(), capacity: None,
            is_link: false, is_result: false,
        });
        for (off, name, pops) in [(1, "str_copy", 4), (2, "upcase", 2), (4, "str_append", 4)] {
            e.ctx.helpers.insert(off, HelperMirror {
                name: name.into(), pops, framed: false, note: String::new(),
            });
        }
        assert!(matches!(e.attempt_compose(0), crate::s1b::RowVerdict::Next));
        assert!(e.ctx.chain_temps.is_empty());
        e.ctx.helpers.insert(3, HelperMirror {
            name: "str_of_char".into(), pops: 2, framed: false, note: String::new(),
        });
        assert!(matches!(e.attempt_compose(0), crate::s1b::RowVerdict::Commit(21)));
        assert_eq!(e.found.flats[&0].1, ["  A0 := A0 + UpCase(Char(Key));"]);
        assert_eq!(e.ctx.chain_temps, [(516, 2), (260, 2)]);
    }

    #[test]
    fn fixed_concat_accepts_a_var_source_only_with_a_string_slot() {
        let mut e = example(b"\x8d\xbe\x00\xff\x16\x57\xc4\x7e\x06\x06\x57\x9a\x01\x00\x03\x00\
            \xbf\x0c\x00\x0e\x57\x9a\x02\x00\x03\x00\x8b\x7e\x04\x81\xc7\xea\xff\x16\x57\x6a\x04");
        e.ctx.allow_temps = true;
        e.ctx.sub_sp = 256;
        e.ctx.frame_locals.clear();
        for (off, name) in [(1, "str_copy"), (2, "str_append")] {
            e.ctx.helpers.insert(off, HelperMirror {
                name: name.into(), pops: 0, framed: false, note: String::new(),
            });
        }
        e.ctx.slots.insert(0, ParamSlotMirror {
            offset: 6, size: 4, is_var: false, typename: "string".into(), capacity: None,
            is_link: false, is_result: false,
        });
        assert!(e.outer_concat(0).is_none());
        e.ctx.slots[0].is_var = true;
        assert!(matches!(e.attempt_expr_chain(0), crate::s1b::RowVerdict::Commit(17)));
        assert_eq!(e.found.flats[&0].1, ["  L22 := A0 + 'Hi';"]);
    }

    #[test]
    fn indexed_reader_needs_adjacent_matching_strings() {
        let mut e = example(b"\x6b\x46\xfe\x05\x8b\x7e\x04\x03\xf8\x81\xc7\xe5\xff\x16\x57\
            \x8d\xbe\xfe\xfe\x16\x57\x68\xff\x00");
        e.ctx.frame_locals.insert(2, ("L2".into(), "integer".into()));
        assert_eq!(e.outer_string_assignment(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.ctx.outer_frames.get_mut(&0).unwrap().insert(17, ("L17".into(), "string[4]".into()));
        assert_eq!(e.outer_string_assignment(0), Some(11));
        assert_eq!(e.found.flats[&0].1, ["  L258 := Rows22[L2];"]);
        assert_eq!(e.ctx.index_views["Rows22"], "array[1..2] of string[4] absolute L22");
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
    fn captured_byte_to_local_string_checks_capacity_before_claiming_workspace() {
        let mut e = example(b"\x8d\xbe\xfe\xfe\x16\x57\x8b\x7e\x04\x36\x8a\x45\xf9\x50\
            \x9a\x09\x00\x03\x00\x8d\x7e\xfe\x16\x57\x6a\x01");
        e.ctx.allow_temps = true;
        e.ctx.sub_sp = 258;
        e.ctx.frame_ws = vec![0];
        e.ctx.frame_locals.clear();
        e.ctx.frame_locals.insert(2, ("L2".into(), "string".into()));
        e.ctx.outer_frames.insert(0, crate::nested::frame_of(&[("L7".into(), "Byte".into(), 1)]));
        e.ctx.helpers.insert(9, HelperMirror {
            name: "str_of_char".into(), pops: 2, framed: false, note: String::new(),
        });
        e.ctx.frame_caps.insert(2, 2);
        assert_eq!(e.indexed_string_copy(0), None);
        assert!(e.ctx.chain_temps.is_empty());
        e.ctx.frame_caps.insert(2, 1);
        assert_eq!(e.indexed_string_copy(0), Some(12));
        assert_eq!(e.found.flats[&0].1, ["  L2 := Chr(L7);"]);
        assert_eq!(e.ctx.frame_ws[0], 1);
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
