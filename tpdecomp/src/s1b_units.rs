//! Rows for the procedures of units recovered from an EXE and for the
//! calls into them from the main block (`SpanCtx::bundle_rows`).
//!
//! TPC moves a word through `ax`: a load, then a store. A `var` parameter
//! is reached with `les di, [bp+P]` and `es:[di]`, and a Word function
//! keeps its result at `[bp-2]`. In a sum of two function calls TPC calls
//! the right operand first, keeps its result on the stack and adds it to
//! the result of the left one.

mod lookup_call;
pub(crate) mod literal_call;
mod split_index_call;
mod outer_pointer_call;
mod captured_flag;
mod signed_field_call;
mod masked_wait;
mod scaled_bytes;
mod buffer_step;
mod indexed_word;
pub(crate) mod string_call;

use crate::s1a;
#[path = "s1b_intr.rs"]
mod intr;
use crate::s1b::{Engine, RowVerdict, STATEMENT_CAP};
use crate::s1b_help;
use crate::span::MInsn;
use crate::x86_ids::{
    X86_INS_CALL, X86_INS_JA, X86_INS_JAE, X86_INS_JB, X86_INS_JBE, X86_INS_JE, X86_INS_JNE, X86_INS_LCALL,
};

/// A word in `ax`: its Pascal text, its kind and whether a plain move row
/// could not have spelled it.
struct Word {
    text: String,
    kind: &'static str,
    special: bool,
}

fn scalar(typename: &str) -> Option<&'static str> {
    match typename {
        "Word" => Some("word"),
        "Integer" => Some("integer"),
        _ => None,
    }
}

fn word_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "word" => Some("word"),
        "integer" => Some("integer"),
        _ => None,
    }
}

/// The bp displacement of a `[bp+d]` operand after the opcode.
fn frame_disp(modrm_and_disp: &[u8]) -> Option<i64> {
    match modrm_and_disp {
        [0x46, low] => Some(i64::from(*low as i8)),
        [0x86, low, high] => Some(i64::from(i16::from_le_bytes([*low, *high]))),
        _ => None,
    }
}

#[path = "split_cells.rs"]
mod split_cells;

impl Engine {
    /// Try the rows of this module at `pos`: the moves before the row
    /// table, the tests only where no row of the table matched.
    pub fn attempt_bundle_rows(&mut self, pos: i64, tests: bool) -> RowVerdict {
        if !tests {
            if self.ctx.g_plus {
                if let Some(stop) = self.signed_byte_result(pos) { return RowVerdict::Commit(stop); }
                if let Some(stop) = self.guarded_return(pos) { return RowVerdict::Commit(stop); }
                if let Some(stop) = self.captured_flag(pos) { return RowVerdict::Commit(stop); }
                if let Some(stop) = self.flag_loop_else(pos) { return RowVerdict::Commit(stop); }
                if let Some(stop) = self.frame_stock_call(pos) { return RowVerdict::Commit(stop); }
                if let Some(stop) = self.directory_scan(pos) { return RowVerdict::Commit(stop); }
                if let Some(stop) = self.outer_buffer_call(pos) { return RowVerdict::Commit(stop); }
                if let Some(stop) = self.buffer_step(pos) { return RowVerdict::Commit(stop); }
                if let Some(stop) = self.indexed_word_assignment(pos) { return RowVerdict::Commit(stop); }
                if let Some(stop) = self.gap_word_store(pos) { return RowVerdict::Commit(stop); }
                if let Some(stop) = self.scaled_bytes(pos).or_else(|| self.add_word_parameter(pos))
                    .or_else(|| self.indexed_limit_loop(pos)).or_else(|| self.bounded_table_count(pos)) {
                    return RowVerdict::Commit(stop);
                }
                if let Some(stop) = self.lookup_byte_call(pos).or_else(|| self.masked_wait(pos)) {
                    return RowVerdict::Commit(stop);
                }
                if let Some(stop) = self.byte_literal_call(pos) { return RowVerdict::Commit(stop); }
                if let Some(stop) = self.outer_pointer_call(pos) {
                    return RowVerdict::Commit(stop);
                }
                if let Some(stop) = self.split_index_call(pos) { return RowVerdict::Commit(stop); }
                if self.ctx.linked_prefix_end.is_some() {
                    if let Some(stop) = self.prefix_byte_statement(pos) {
                        return RowVerdict::Commit(stop);
                    }
                }
                if let Some(stop) = self.indexed_fill_loop(pos).or_else(|| self.byte_return_move(pos)) {
                    return RowVerdict::Commit(stop);
                }
            }
            if let Some(stop) = self.string_function_call(pos) {
                return RowVerdict::Commit(stop);
            }
            if let Some(stop) = self.split_cell_move(pos) {
                return RowVerdict::Commit(stop);
            }
            if let Some(stop) = self.intr_call(pos) {
                return RowVerdict::Commit(stop);
            }
            if let Some(stop) = self.signed_field_call(pos) {
                return RowVerdict::Commit(stop);
            }
            if let Some(stop) = self.integer_plus_word_call(pos) {
                return RowVerdict::Commit(stop);
            }
        }
        if !self.ctx.bundle_rows {
            if self.ctx.compose && !self.ctx.main_body {
                let mark = self.found.order.len();
                let hit = if tests { self.byte_pair_if(pos) } else { self.stock_call(pos) };
                if let Some(stop) = hit {
                    return RowVerdict::Commit(stop);
                }
                self.found.order.truncate(mark);
            }
            return RowVerdict::Next;
        }
        let rows: &[fn(&mut Self, i64) -> Option<i64>] = if tests {
            &[Self::pair_if]
        } else {
            &[Self::stock_call, Self::call_pair_sum, Self::frame_difference_pair, Self::word_move]
        };
        for row in rows {
            let mark = self.found.order.len();
            let crossed = self.found.crossed.clone();
            let relaxed = self.ctx.vrelax.len();
            if let Some(stop) = row(self, pos) {
                return RowVerdict::Commit(stop);
            }
            self.found.order.truncate(mark);
            self.found.crossed = crossed;
            self.ctx.vrelax.truncate(relaxed);
        }
        RowVerdict::Next
    }

    /// No jump may enter the instructions after the first one.
    fn prefix_byte_statement(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let cell = |lo, hi| {
            let off = i64::from(u16::from_le_bytes([lo, hi]));
            ((2..self.ctx.linked_prefix_end?).contains(&off) && !self.ctx.variables.contains_key(&off))
                .then(|| format!("LinkedDataPrefix[{}]", off - 2))
        };
        if let Some(("frame", d)) = s1a::byte_load(code.first()?) {
            let &[0xa2, l, h] = code.get(1)?.raw.as_slice() else { return None };
            let name = self.scalar_local_text(d, &["word", "integer"])?;
            let line = format!("  {} := Byte({name});", cell(l, h)?);
            return self.commit_line(pos, self.straight_group(pos, 2)?, line);
        }
        // A far Boolean call, a masked word and a byte comparison
        // share the exit. A near back edge precedes a fresh byte test.
        let [call, test, yes, load, and, cmp, equal, local, byte, hit, retry, again, other, skip] =
            code.get(..14)? else { return None };
        let (_, args, 5, slots, function, Some(key)) = self.resolve_bool_call(pos)? else { return None };
        let &[0xa1, l, h] = load.raw.as_slice() else { return None };
        let &[0x25, a, b] = and.raw.as_slice() else { return None };
        let &[0x3a, 6, lo, hi] = byte.raw.as_slice() else { return None };
        let ("frame", d) = s1a::byte_load(local)? else { return None };
        let mask = u16::from_le_bytes([a,b]);
        let (word, kind) = s1b_help::word_ref_entry(&self.ctx, "mem", u16::from_le_bytes([l,h]).into())?;
        let top = retry.branch_target?;
        if !args.is_empty() || !slots.is_empty() || test.raw != [8, 0xc0] || yes.raw[0] != 0x75
            || mask == 0 || !(kind == "word" || kind == "integer" && mask < 32768)
            || cmp.raw != [0x3d, a, b] || equal.raw[0] != 0x74 || hit.raw[0] != 0x74
            || [yes, equal, hit].iter().any(|j| j.branch_target != Some(again.addr))
            || retry.raw[0] != 0xe9 || s1a::shortenable_jump(retry)
            || again.raw != local.raw || other.raw != byte.raw || skip.raw[0] != 0x75
            || !self.loop_ok(top, pos, again.addr) || self.straight_group(pos, 11)? != pos + 11
            || self.jumpers.get(&again.addr)?.iter().any(|a| ![yes.addr, equal.addr, hit.addr].contains(a))
        {
            return None;
        }
        let check = format!("{} = {}", self.scalar_local_text(d, &["byte"])?, cell(lo,hi)?);
        let line = format!("  until {function} or (({word} and {mask}) = {mask}) or ({check});");
        if line.len() > STATEMENT_CAP { return None; }
        let header = ("byte".into(), 0, 0, true, 0, "jne".into(), skip.branch_target?, skip.end() - again.addr);
        let (start, exit) = (call.addr, again.addr);
        let stop = self.commit_cond_scoped(Some(header), pos + 11, Some(&check), true, false)?;
        self.found.repeats.insert(start, (top, exit, line));
        self.found.crossed.insert(key);
        self.consumed.extend(pos..pos + 11);
        Some(stop)
    }

    fn indexed_fill_loop(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 8)?;
        let (depth, counter, bound, value) = crate::frame_layout::indexed_fill(code)?;
        let (name, size) = self.ctx.frame_buffers.get(&depth)?;
        let (index, ty) = self.ctx.frame_locals.get(&counter)?;
        if *size != bound + 1 || ty != "word" || code[1..].iter().any(|i| {
            self.ctx.unlifted_sites.contains(&i.addr) || self.jumpers.get(&i.addr).is_some_and(|sources|
                sources.iter().any(|&a| !(code[0].addr..code[7].end()).contains(&a)))
        }) {
            return None;
        }
        let line = format!("  for {index} := 0 to {bound} do {name}[{index}] := {value};");
        let stop = self.take(pos, code[7].end() - code[0].addr)?;
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    /// A parameterless child receives just the caller's frame and returns AL.
    pub(crate) fn child_byte_function(&self, pos: i64) -> Option<String> {
        self.child_function(pos, "Byte")
    }

    fn child_function(&self, pos: i64, kind: &str) -> Option<String> {
        let [push, call] = self.insns.get(pos as usize..pos as usize + 2)? else { return None };
        let target = call.branch_target?;
        let [link] = self.ctx.params.get(&target)?.as_slice() else { return None };
        if push.raw != [0x55] || !matches!(call.raw.as_slice(), [0xe8, _, _])
            || push.reloc || call.reloc || self.ctx.results.get(&target)? != kind
            || !link.is_link || link.offset != 4 || link.size != 2 || link.is_var || link.is_result
            || self.ctx.nested_owners.get(&target) != Some(&self.own_start()?)
        {
            return None;
        }
        Some(s1b_help::own_name(&self.ctx, target))
    }

    fn guarded_return(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let (count, test, skip) = match code.first()?.raw.as_slice() {
            [0x55] if code.get(2)?.raw == [0x08, 0xc0] =>
                (3, self.child_function(pos, "Boolean")?, 0x74),
            [0x80, mode @ (0x7e | 0xbe), disp @ .., 0] => {
                let offset = crate::frame_layout::displacement(disp)?;
                if offset >= 0 || (*mode == 0x7e) != (disp.len() == 1)
                    || i8::try_from(offset).is_ok() != (disp.len() == 1) { return None }
                let (_, name) = self.frame_string(-offset)?;
                (1, format!("{name} = ''"), 0x75)
            }
            _ => return None,
        };
        let [branch, jump] = code.get(count..count + 2)? else { return None };
        if branch.raw != [skip, 3] || branch.branch_target != Some(jump.end())
            || !matches!(jump.raw.as_slice(), [0xe9, _, _]) || jump.branch_target != Some(self.ctx.body_end)
            || self.ctx.body_end - jump.end() <= 127
        {
            return None;
        }
        let stop = self.straight_group(pos, count + 2)?;
        self.commit_line(pos, stop, format!("  if {test} then Exit;"))
    }

    fn byte_return_move(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if code.first()?.far_call.is_some() {
            // TPC stores AL unchanged for a Byte cast of a Boolean call.
            // The destination may be a local used before returning it.
            let store = code.get(1)?;
            let depth = self.frame_disp(pos + 1, 0x88, 0)?;
            if (depth <= 128) != (store.raw.len() == 3) { return None; }
            let name = if depth == 1 {
                if !self.has_link() || self.ctx.frame_locals.contains_key(&1)
                    || s1a::frame_temp_bytes(&self.ctx.slots) != 0 { return None; }
                self.unit_result_name(pos, "Byte")?
            } else {
                self.scalar_local_text(-depth, &["byte"])?
            };
            let (_, args, 5, slots, function, Some(key)) = self.resolve_bool_call(pos)? else { return None };
            if !args.is_empty() || !slots.is_empty() { return None; }
            let line = format!("  {name} := Byte({function});");
            let stop = self.commit_line(pos, self.straight_group(pos, 2)?, line)?;
            self.found.crossed.insert(key);
            return Some(stop);
        }
        if self.ctx.funct.as_deref() == Some("Boolean") && !self.ctx.frame_locals.contains_key(&1)
            && code.get(1)?.raw == [0x88, 0x46, 0xff] {
            let name = self.unit_result_name(pos, "Boolean")?;
            let (function, _) = self.byte_set_call(code.first()?)?;
            let stop = self.straight_group(pos, 2)?;
            return self.commit_line(pos, stop, format!("  {name} := Boolean({function});"));
        }
        let (lhs, rhs, count) = if code.first()?.raw == [0x55] {
            let function = self.child_byte_function(pos)?;
            let depth = self.frame_disp(pos + 2, 0x88, 0)?;
            let (name, kind) = self.ctx.frame_locals.get(&depth)?;
            if kind != "byte" { return None; }
            (name.clone(), function, 3)
        } else {
            let name = self.unit_result_name(pos, "Byte")?;
            if s1a::frame_temp_bytes(&self.ctx.slots) != 0 { return None; }
            if let [0xc6, 0x46, 0xff, value] = code.first()?.raw.as_slice() {
                if self.ctx.frame_locals.contains_key(&1) { return None; }
                let stop = self.straight_group(pos, 1)?;
                return self.commit_line(pos, stop, format!("  {name} := {value};"));
            }
            let (rhs, store) = match s1a::byte_load(&code[0])? {
                ("mem", offset) if code[0].raw[0] == 0xa0 => {
                    let entry = self.ctx.variables.get(&offset)?;
                    if entry.1 != "byte" { return None; }
                    (s1b_help::var_text(&self.ctx, offset, entry), 1)
                }
                ("frame", d) if d < -1 && code.get(1)?.raw == [0x88, 0x46, 0xff]
                    && (d >= -128) == (code[0].raw.len() == 3) && !self.ctx.frame_locals.contains_key(&1) =>
                    (self.scalar_local_text(d, &["byte"])?, 1),
                ("frame", d) if d < -1 && code.get(1)?.raw == [0x30, 0xe4] => {
                    let [0x05, n @ 3..=255, 0] = code.get(2)?.raw.as_slice() else { return None };
                    let local = self.scalar_local_text(d, &["byte"])?;
                    (format!("{local} + {n}"), 3)
                }
                _ => return None,
            };
            if code.get(store)?.raw != [0x88, 0x46, 0xff] { return None; }
            (name, rhs, store + 1)
        };
        let stop = self.straight_group(pos, count)?;
        self.commit_line(pos, stop, format!("  {lhs} := {rhs};"))
    }

    fn closed(&self, pos: i64, stop: i64) -> bool {
        (pos + 1..stop).all(|at| !self.jumpers.contains_key(&self.insns[at as usize].addr))
            && (pos..stop).all(|at| !self.consumed.contains(&at))
    }

    fn insn(&self, at: i64) -> Option<&MInsn> {
        self.insns.get(usize::try_from(at).ok()?).filter(|insn| !insn.reloc)
    }

    /// The `var` parameter behind `les di, [bp+P]`.
    fn var_param(&self, at: i64) -> Option<(String, &'static str)> {
        let [0xC4, 0x7E, disp] = self.insn(at)?.raw.as_slice() else { return None };
        let depth = i64::from(*disp as i8);
        let slot = self.ctx.slots.iter().find(|slot| slot.offset == depth && slot.is_var && !slot.is_link)?;
        Some((s1b_help::far_param_name(&self.ctx, depth)?, scalar(&slot.typename)?))
    }

    /// The name of this Word function, whose result lives at `[bp-2]`.
    fn result_name(&self, at: i64) -> Option<String> {
        self.unit_result_name(at, "Word")
    }

    pub(crate) fn unit_result_name(&self, at: i64, kind: &str) -> Option<String> {
        if self.ctx.funct.as_deref() != Some(kind) {
            return None;
        }
        let addr = self.insns.get(at as usize)?.addr;
        let start = self.ctx.spans.iter().copied().filter(|&start| start <= addr).max()?;
        // A private routine can be absent from the public entry map.
        // Use the declaration's generated name only for a known
        // function, keeping any explicit entry rename.
        let public = self.ctx.entries.get(&self.ctx.paragraph).is_some_and(|e| e.contains_key(&start));
        if !public && self.ctx.results.get(&start).map(String::as_str) != Some(kind) {
            return None;
        }
        Some(s1b_help::own_name(&self.ctx, start))
    }

    /// A load into `ax` at `pos`, and the position after it.
    fn word_source(&mut self, pos: i64) -> Option<(Word, i64)> {
        let first = self.insn(pos)?;
        match first.raw.as_slice() {
            [0x8B, rest @ ..] => {
                let disp = frame_disp(rest)?;
                let (text, kind) = if disp > 0 {
                    let (name, slot) = s1b_help::value_param(&self.ctx, disp)?;
                    (name, scalar(&slot.typename)?)
                } else {
                    let entry = self.ctx.frame_locals.get(&-disp)?;
                    (entry.0.clone(), word_kind(&entry.1)?)
                };
                return Some((Word { text, kind, special: false }, pos + 1));
            }
            [0xA1, low, high] => {
                let offset = i64::from(u16::from_le_bytes([*low, *high]));
                let entry = self.ctx.variables.get(&offset)?;
                let kind = word_kind(&entry.1)?;
                let text = s1b_help::var_text(&self.ctx, offset, entry);
                return Some((Word { text, kind, special: false }, pos + 1));
            }
            [0xC4, 0x7E, _] => {
                let (text, kind) = self.var_param(pos)?;
                if self.insn(pos + 1)?.raw != [0x26, 0x8B, 0x05] {
                    return None;
                }
                return Some((Word { text, kind, special: true }, pos + 2));
            }
            _ => {}
        }
        if let Some((offset, 3)) = crate::m1::text_file_arm(&self.insns, pos) {
            let text = self.file_size_text(offset, pos + 3)?;
            return Some((Word { text, kind: "longint", special: true }, pos + 4));
        }
        self.word_call(pos)
    }

    fn file_size_text(&self, offset: i64, at: i64) -> Option<String> {
        if !self.is_runtime(self.insns.get(at as usize)?, "file_size") {
            return None;
        }
        let file = s1b_help::untyped_file_name(&self.ctx, offset)?;
        Some(format!("FileSize({file})"))
    }

    /// FileSize already returns DX:AX. The unchecked file call goes straight
    /// to the Real conversion, with no CWD, zero extension or I/O check.
    pub(crate) fn file_size_sqrt(&self, pos: i64) -> Option<(String, i64, i64)> {
        if !self.ctx.bundle_rows {
            return None;
        }
        let (offset, count) = crate::m1::text_file_arm(&self.insns, pos)?;
        let call = pos + count;
        let text = self.file_size_text(offset, call)?;
        let convert = self.insns.get((call + 1) as usize)?;
        if s1b_help::real_helper(&self.ctx, convert).as_deref() != Some("int_to_real")
            || !self.is_runtime(self.insns.get((call + 2) as usize)?, "real_sqrt")
            || !self.is_runtime(self.insns.get((call + 3) as usize)?, "real_round")
        {
            return None;
        }
        Some((format!("Sqrt({text})"), call + 3, 0))
    }

    fn is_runtime(&self, call: &MInsn, name: &str) -> bool {
        call.id == X86_INS_LCALL && call.far_call.is_some_and(|(segment, offset)| {
            self.ctx.system_seg == Some(segment) && self.ctx.helpers.get(&offset).is_some_and(|shape| shape.name == name)
        })
    }

    /// A call of a Word or Integer function with its arguments.
    fn word_call(&mut self, pos: i64) -> Option<(Word, i64)> {
        let first = self.insns.get(pos as usize)?;
        if first.reloc && first.id != X86_INS_LCALL {
            return None;
        }
        let paragraph = self.ctx.paragraph;
        let (target, args, length) = std::panic::catch_unwind(|| {
            crate::m1::typed_call_args(&self.insns, &self.probe_ctx, pos, paragraph)
        }).ok()??;
        let stop = self.take(pos, length)?;
        let call = &self.insns[stop as usize - 1];
        if call.id != X86_INS_LCALL && call.id != X86_INS_CALL {
            return None;
        }
        let (slots, callee, result) = if target >= 1 << 16 {
            let key = (target >> 16, target & 0xffff);
            if !self.ctx.entries.get(&key.0).is_some_and(|names| names.contains_key(&key.1)) {
                return None;
            }
            (self.ctx.cross_slots.get(&key)?.clone(), self.ctx.cross_names.get(&key)?.clone(),
                self.ctx.cross_results.get(&key)?.clone())
        } else {
            let seen = self.ctx.entries.get(&paragraph).is_some_and(|names| names.contains_key(&target));
            if !seen && target >= self.ctx.body_start - 3 {
                return None;
            }
            (self.ctx.params.get(&target)?.clone(), s1b_help::own_name(&self.ctx, target),
                self.ctx.results.get(&target)?.clone())
        };
        let kind = scalar(&result)?;
        let declarable: Vec<_> = slots.iter().filter(|slot| !slot.is_link && !slot.is_result).collect();
        if declarable.len() != args.len() {
            return None;
        }
        let mut items = Vec::new();
        for (slot, &(arg, pushes, start)) in declarable.into_iter().zip(&args) {
            let fits = match slot.size {
                2 => (arg, pushes) == ("word", 1),
                4 | 6 => pushes == 2 && matches!(arg, "far" | "frame" | "table" | "long"),
                _ => false,
            };
            if !fits {
                return None;
            }
            items.push(s1b_help::param_arg_text(
                &self.insns, start, slot, &self.ctx.variables, &self.ctx.record_text, &self.ctx.prefix,
                &mut self.found.order, Some(&self.ctx.frame_locals), &self.ctx.slots, Some(&self.ctx.table_layouts),
                Some(&self.ctx.frame_caps), Some(&self.ctx.string_caps), Some(&mut self.ctx.vrelax), None,
                Some(&self.ctx.param_temps),
            )?);
        }
        if target >= 1 << 16 {
            self.found.crossed.insert((target >> 16, target & 0xffff));
        }
        let text = if items.is_empty() { callee } else { format!("{callee}({})", items.join(", ")) };
        Some((Word { text, kind, special: true }, stop))
    }

    /// A store of `ax` at `at`: its target, its kind and the position after it.
    fn word_target(&self, at: i64) -> Option<(Word, i64)> {
        let first = self.insn(at)?;
        match first.raw.as_slice() {
            [0x89, rest @ ..] => {
                let disp = frame_disp(rest)?;
                if disp == -2 {
                    if let Some(name) = self.result_name(at) {
                        return Some((Word { text: name, kind: "word", special: true }, at + 1));
                    }
                }
                let (text, kind) = if disp > 0 {
                    let (name, slot) = s1b_help::value_param(&self.ctx, disp)?;
                    (name, scalar(&slot.typename)?)
                } else {
                    let entry = self.ctx.frame_locals.get(&-disp)?;
                    (entry.0.clone(), word_kind(&entry.1)?)
                };
                Some((Word { text, kind, special: false }, at + 1))
            }
            [0xA3, low, high] => {
                let offset = i64::from(u16::from_le_bytes([*low, *high]));
                let entry = self.ctx.variables.get(&offset)?;
                let kind = word_kind(&entry.1)?;
                Some((Word { text: s1b_help::var_text(&self.ctx, offset, entry), kind, special: false }, at + 1))
            }
            [0xC4, 0x7E, _] => {
                let (text, kind) = self.var_param(at)?;
                (self.insn(at + 1)?.raw == [0x26, 0x89, 0x05]).then_some((Word { text, kind, special: true }, at + 2))
            }
            _ => None,
        }
    }

    pub(crate) fn commit_line(&mut self, pos: i64, stop: i64, line: String) -> Option<i64> {
        if line.len() > STATEMENT_CAP || !self.closed(pos, stop) {
            return None;
        }
        let first_addr = self.insns[pos as usize].addr;
        let end = self.insns[stop as usize - 1].end();
        self.consumed.extend(pos..stop);
        self.found.flats.insert(first_addr, (end, vec![line]));
        Some(stop)
    }

    /// `T := A - K; C := Integer(B) - T`. TPC widens Word minus
    /// Integer to DX:AX without the cast (see the byte fixture below).
    fn frame_difference_pair(&mut self, pos: i64) -> Option<i64> {
        let frame = |at, opcode| {
            let (op, rest) = self.insn(at)?.raw.split_first()?;
            if *op != opcode { return None; }
            frame_disp(rest)
        };
        let a = frame(pos, 0x8b)?;
        let [0x2d, lo, hi] = self.insn(pos + 1)?.raw.as_slice() else { return None };
        let k = u16::from_le_bytes([*lo, *hi]);
        let temp = frame(pos + 2, 0x89)?;
        let b = frame(pos + 3, 0x8b)?;
        if !(3..=32767).contains(&k) || temp >= 0 || frame(pos + 4, 0x2b)? != temp {
            return None;
        }
        let (left, first) = s1b_help::value_param(&self.ctx, a)?;
        let (right, second) = s1b_help::value_param(&self.ctx, b)?;
        let (local, kind) = self.ctx.frame_locals.get(&-temp)?;
        let (dest, target_kind) = self.var_param(pos + 5)?;
        if first.typename != "Integer" || second.typename != "Word" || kind != "integer"
            || target_kind != "word" || self.insn(pos + 6)?.raw != [0x26, 0x89, 0x05]
            || !self.closed(pos, pos + 7)
        {
            return None;
        }
        let init = format!("  {local} := {left} - {k};");
        let store = format!("  {dest} := Integer({right}) - {local};");
        if init.len() > STATEMENT_CAP || store.len() > STATEMENT_CAP {
            return None;
        }
        self.commit_line(pos, pos + 3, init)?;
        self.commit_line(pos + 3, pos + 7, store)
    }

    /// `T := A`, `A := B`, `F := FileSize(F)`, `G := F(X)` when a side is
    /// a `var` parameter, the function result, FileSize or a call.
    fn word_move(&mut self, pos: i64) -> Option<i64> {
        let (source, next) = self.word_source(pos)?;
        let (target, stop) = self.word_target(next)?;
        if !source.special && !target.special {
            return None;
        }
        // A LongInt is truncated: TPC stores its low word.
        if source.kind == "longint" && !matches!(target.kind, "word" | "integer") {
            return None;
        }
        self.commit_line(pos, stop, format!("  {} := {};", target.text, source.text))
    }

    // A global flag, optionally ORed with a Boolean parameter, selects
    // a counted loop. The short jump over the alternative can land on
    // the epilogue, which has no instruction in the body.
    fn flag_loop_else(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let &[0x80, 0x3e, lo, hi, 0] = code.first()?.raw.as_slice() else { return None };
        let offset = i64::from(u16::from_le_bytes([lo, hi]));
        let entry = self.ctx.variables.get(&offset)?;
        let mut text = s1b_help::var_text(&self.ctx, offset, entry);
        match entry.1.as_str() {
            "boolean" => (),
            "byte" | "shortint" => text = format!("({text} <> 0)"),
            _ => return None,
        }
        let count = match code.get(1)?.raw.as_slice() {
            [0x74, _] => 2,
            [0x75, 6] => {
                let &[0x80, 0x7e, d @ 4..=127, 0] = code.get(2)?.raw.as_slice() else { return None };
                let (name, slot) = s1b_help::value_param(&self.ctx, i64::from(d))?;
                if slot.typename != "Boolean" || slot.size != 2 || slot.is_link
                    || code.get(3)?.raw.first() != Some(&0x74) || code[1].branch_target != Some(code[3].end())
                {
                    return None;
                }
                text.push_str(&format!(" or {name}"));
                4
            }
            _ => return None,
        };
        let jump = &code[count - 1];
        let alt = jump.branch_target?;
        let tail = self.by_addr.get(&alt)?.checked_sub(1)?;
        let skip = self.insns.get(tail as usize)?;
        let join = skip.branch_target?;
        let [zero, store, over, step] = code.get(count..count + 4)? else { return None };
        if zero.raw != [0x31, 0xc0] || !matches!(store.raw.as_slice(), [0x89, 0x86, _, _])
            || over.raw != [0xeb, 4] || step.raw.strip_prefix(&[0xff])? != &store.raw[1..]
            || skip.raw.first() != Some(&0xeb) || (count == 2 && join != self.ctx.body_end)
            || self.straight_group(pos, count)? != pos + count as i64
            || self.insns.iter().any(|i| (zero.addr..skip.addr).contains(&i.addr)
                && i.branch_target.is_some_and(|t| (alt..join).contains(&t)) && i.id != X86_INS_CALL)
        {
            return None;
        }
        let got = ("mem".into(), offset, 0, true, 1, "je".into(), alt, jump.end() - code[0].addr);
        self.commit_cond_else(pos, &got, &text)
    }

    /// `if X < Y then` for two words of the frame or the data segment.
    fn pair_if(&mut self, pos: i64) -> Option<i64> {
        let [load, compare, jump] = self.insns.get(pos as usize..pos as usize + 3)? else { return None };
        if load.reloc || compare.reloc || jump.reloc || jump.raw.len() != 2 {
            return None;
        }
        if let (&[0x8A, ..], &[0x3A, ..]) = (load.raw.as_slice(), compare.raw.as_slice()) {
            return self.byte_pair_if(pos);
        }
        let operand = |raw: &[u8]| -> Option<(&'static str, i64)> {
            match raw {
                [low, high] => Some(("mem", i64::from(u16::from_le_bytes([*low, *high])))),
                _ => None,
            }
        };
        let first = match load.raw.as_slice() {
            [0xA1, rest @ ..] => operand(rest)?,
            [0x8B, rest @ ..] => ("frame", frame_disp(rest)?),
            _ => return None,
        };
        let second = match compare.raw.as_slice() {
            [0x3B, 0x06, rest @ ..] => operand(rest)?,
            [0x3B, rest @ ..] => ("frame", frame_disp(rest)?),
            _ => return None,
        };
        // Two globals are the `num_if` row's.
        if first.0 == "mem" && second.0 == "mem" {
            return None;
        }
        let entry = |(space, value): (&str, i64)| s1b_help::word_ref_entry(&self.ctx, space, value);
        let names = std::collections::HashMap::from([(0, entry(first)?), (1, entry(second)?)]);
        let target = jump.branch_target?;
        let length = (load.raw.len() + compare.raw.len() + jump.raw.len()) as i64;
        let got = ("reg".to_owned(), 0, 1, false, 0, jump.mnemonic.clone(), target, length);
        let text = s1a::if_cond_text(got.clone(), &names, "")?;
        if let Some(stop) = self.if_else(pos, length, target, &text) {
            return Some(stop);
        }
        self.commit_cond(Some(got), pos, Some(&text))
    }

    /// `if A < B then` between two Byte or Char locals or value parameters
    /// of a program procedure: `mov al, A; cmp al, B; jcc`.
    fn byte_pair_if(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.compose || self.ctx.main_body {
            return None;
        }
        self.byte_pair_guard(pos, false)
    }

    pub(crate) fn byte_pair_guard(&mut self, pos: i64, exit_ok: bool) -> Option<i64> {
        let [load, compare, jump] = self.insns.get(pos as usize..pos as usize + 3)? else { return None };
        if load.reloc || compare.reloc || jump.reloc || jump.raw.len() != 2
            || load.raw.first() != Some(&0x8A) || compare.raw.first() != Some(&0x3A)
        {
            return None;
        }
        let operand = |raw: &[u8]| -> Option<(String, String)> {
            let disp = frame_disp(raw)?;
            if disp > 0 {
                let (name, slot) = s1b_help::value_param(&self.ctx, disp)?;
                let kind = match slot.typename.as_str() { "Byte" => "byte", "Char" => "char", _ => return None };
                Some((name, kind.into()))
            } else {
                self.ctx.frame_locals.get(&-disp).cloned()
            }
        };
        let (left, left_kind) = operand(&load.raw[1..])?;
        let (right, right_kind) = operand(&compare.raw[1..])?;
        if left_kind != right_kind || !matches!(left_kind.as_str(), "byte" | "char") {
            return None;
        }
        // The jump skips the then part: it takes the negated relation.
        let relation = match jump.id {
            X86_INS_JE => "<>",
            X86_INS_JNE => "=",
            X86_INS_JA => "<=",
            X86_INS_JAE => "<",
            X86_INS_JB => ">=",
            X86_INS_JBE => ">",
            _ => return None,
        };
        let target = jump.branch_target?;
        let length = (load.raw.len() + compare.raw.len() + jump.raw.len()) as i64;
        let got = ("reg".to_owned(), 0, 1, false, 0, jump.mnemonic.clone(), target, length);
        let text = format!("{left} {relation} {right}");
        if exit_ok {
            // A failed bound check can return from inside a counted loop.
            // The near Exit belongs to the then arm.
            let tail = self.by_addr.get(&target)?.checked_sub(1)?;
            let exit = self.insn(tail)?;
            if left_kind != "byte" || frame_disp(&load.raw[1..])? >= -128
                || frame_disp(&compare.raw[1..])? >= -128
                || !matches!(jump.raw.as_slice(), [0x76, 1..=127])
                || !matches!(exit.raw.as_slice(), [0xe9, _, _]) || exit.end() != target
                || exit.branch_target != Some(self.ctx.body_end) || self.ctx.body_end - target <= 127
                || self.straight_group(pos, 3)? != pos + 3
            {
                return None;
            }
            return self.commit_cond_scoped(Some(got), pos, Some(&text), true, false);
        }
        if let Some(stop) = self.if_else(pos, length, target, &text) {
            return Some(stop);
        }
        self.commit_cond(Some(got), pos, Some(&text))
    }

    /// `if I < Length(S) then ... else ...` reads the live length byte,
    /// even inside a loop with a separate saved upper bound.
    pub(crate) fn byte_length_else(&mut self, pos: i64) -> Option<i64> {
        let jump = self.insn(pos + 2)?;
        if !matches!(jump.raw.as_slice(), [0x73, _]) || !self.closed(pos, pos + 3) {
            return None;
        }
        let index = self.frame_disp(pos, 0x8a, 0)?;
        let depth = self.frame_disp(pos + 1, 0x3a, 0)?;
        let (name, kind) = self.ctx.frame_locals.get(&index)?;
        if kind != "byte" || index == depth {
            return None;
        }
        let (_, string) = self.frame_string(depth)?;
        let text = format!("{name} < Length({string})");
        let length = jump.end() - self.insns[pos as usize].addr;
        self.if_else(pos, length, jump.branch_target?, &text)
    }

    /// `if C then S else T` whose then branch ends with a short jump past
    /// the else branch, also to the end of the body.
    fn if_else(&mut self, pos: i64, length: i64, target: i64, text: &str) -> Option<i64> {
        let stop = self.take(pos, length)?;
        let header_stop = self.insns[stop as usize - 1].end();
        let else_pos = *self.by_addr.get(&target)?;
        if target <= header_stop || else_pos <= stop {
            return None;
        }
        let tail_pos = else_pos - 1;
        let tail = self.insn(tail_pos)?;
        let [0xEB, _] = tail.raw.as_slice() else { return None };
        let join = tail.branch_target?;
        let join_pos = match self.by_addr.get(&join) {
            Some(&at) => at,
            None if join == self.ctx.body_end => self.insns.len() as i64,
            None => return None,
        };
        if join <= target || self.consumed.contains(&tail_pos) || self.jumpers.get(&target).is_none_or(|from| from.len() != 1) {
            return None;
        }
        // Nothing else may enter either branch or leave them.
        for at in stop..join_pos {
            let insn = &self.insns[at as usize];
            if at != tail_pos && insn.branch_target.is_some() && insn.id != X86_INS_LCALL && insn.id != X86_INS_CALL {
                return None;
            }
            if at != else_pos && self.jumpers.contains_key(&insn.addr) {
                return None;
            }
        }
        let header = format!("  if {text} then");
        if header.len() > STATEMENT_CAP || self.cond_crossed(self.insns[pos as usize].addr, join) {
            return None;
        }
        let first_addr = self.insns[pos as usize].addr;
        let tail_addr = tail.addr;
        self.consumed.extend(pos..stop);
        self.consumed.insert(tail_pos);
        self.found.conds.insert(first_addr, (join, header, header_stop));
        self.found.elses.insert(first_addr, (target, join, tail_addr));
        Some(stop)
    }

    /// `Intr($21, R)`, `GetDate(Y, M, D, Q)`, `FindFirst('*.*', AnyFile, S)`:
    /// a stock procedure whose interface has `var` or string parameters.
    fn stock_call(&mut self, pos: i64) -> Option<i64> {
        let procedures = self.ctx.stock_procedures.clone()?;
        let (key, args, stop) = crate::stock_calls::parse_call(&self.insns, pos as usize, &procedures)?;
        let procedure = &procedures[&key];
        let mut items = Vec::new();
        for (param, arg) in procedure.params.iter().zip(args) {
            use crate::stock_calls::StockArg;
            let text = match arg {
                StockArg::Frame(depth) if !param.var && param.kind == "string" =>
                    self.ctx.param_temps.get(&depth)?.clone(),
                StockArg::Frame(depth) => {
                    let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                    if kind != &param.kind || !kind.starts_with("type:") { return None; }
                    name.clone()
                }
                StockArg::Data(offset) => {
                    let entry = self.ctx.variables.get(&offset)?;
                    let fits = match param.kind.as_str() {
                        "word" | "integer" => entry.1 == param.kind,
                        "byte" => matches!(entry.1.as_str(), "byte" | "shortint"),
                        "string" => entry.1 == "string",
                        kind => entry.1 == kind,
                    };
                    if !fits {
                        return None;
                    }
                    s1b_help::var_text(&self.ctx, offset, entry)
                }
                StockArg::Code(offset) => {
                    let text = self.ctx.record_text.get(&offset)?.clone();
                    if !self.note_literal(offset) {
                        return None;
                    }
                    s1b_help::pas_string_literal(&text)
                }
                StockArg::Word(offset) => {
                    let entry = self.ctx.variables.get(&offset)?;
                    if !matches!(entry.1.as_str(), "word" | "integer") {
                        return None;
                    }
                    s1b_help::var_text(&self.ctx, offset, entry)
                }
                StockArg::Byte(offset) => {
                    let entry = self.ctx.variables.get(&offset)?;
                    if !matches!(entry.1.as_str(), "byte" | "shortint") {
                        return None;
                    }
                    s1b_help::var_text(&self.ctx, offset, entry)
                }
                StockArg::Number(value) => match param.kind.as_str() {
                    "integer" if value >= 0x8000 => (value - 0x10000).to_string(),
                    _ => value.to_string(),
                },
            };
            items.push(text);
        }
        let name = self.ctx.entries.get(&key.0)?.get(&key.1)?.clone();
        // An own procedure of the same name would shadow it.
        if self.ctx.spans.iter().any(|&start| s1b_help::own_name(&self.ctx, start).eq_ignore_ascii_case(&name)) {
            return None;
        }
        self.commit_line(pos, stop as i64, format!("  {name}({});", items.join(", ")))
    }

    /// `D := I + F(I)` with I: Integer and F: Word. TPC preserves
    /// the zero-extended result in BX:CX, reloads I after the call,
    /// sign-extends it and stores only the low word of the sum.
    fn integer_plus_word_call(&mut self, pos: i64) -> Option<i64> {
        let push = self.insn(pos)?.raw.as_slice();
        let (space, offset, load) = match push {
            [0xff, 0x36, lo, hi] => ("mem", i64::from(u16::from_le_bytes([*lo, *hi])), 0xa1),
            [0xff, 0x76, d] if (*d as i8) < 0 => ("frame", i64::from(*d as i8), 0x46),
            [0xff, 0xb6, lo, hi] => {
                let disp = i64::from(i16::from_le_bytes([*lo, *hi]));
                if disp >= -128 {
                    return None;
                }
                ("frame", disp, 0x86)
            }
            _ => return None,
        };
        let call = self.insns.get(pos as usize + 1)?;
        let key = call.far_call?;
        if call.id != X86_INS_LCALL || !call.reloc || call.raw.len() != 5
            || self.ctx.cross_results.get(&key)? != "Word"
        {
            return None;
        }
        let [slot] = self.ctx.cross_slots.get(&key)?.as_slice() else { return None };
        if slot.size != 2 || slot.is_var || slot.is_result || slot.is_link || slot.typename != "Word" {
            return None;
        }
        let reload = self.insn(pos + 5)?.raw.as_slice();
        let addr = if space == "mem" { reload.strip_prefix(&[load])? }
                   else { reload.strip_prefix(&[0x8b, load])? };
        if addr != &push[2..]
            || self.insn(pos + 2)?.raw != [0x31, 0xd2]
            || self.insn(pos + 3)?.raw != [0x8b, 0xc8]
            || self.insn(pos + 4)?.raw != [0x8b, 0xda]
            || self.insn(pos + 6)?.raw != [0x99]
            || self.insn(pos + 7)?.raw != [0x03, 0xc1]
            || self.insn(pos + 8)?.raw != [0x13, 0xd3]
        {
            return None;
        }
        let arg = s1b_help::word_ref_text(&self.ctx, space, offset, "integer")?;
        let callee = self.ctx.cross_names.get(&key)?;
        let (target, stop) = self.word_target(pos + 9)?;
        let line = format!("  {} := {arg} + {callee}({arg});", target.text);
        self.commit_line(pos, stop, line)?;
        self.found.crossed.insert(key);
        Some(stop)
    }

    /// `X := F(A) + G(B)`: G first, its result pushed, then F.
    fn call_pair_sum(&mut self, pos: i64) -> Option<i64> {
        let (right, next) = self.word_call(pos)?;
        if self.insn(next)?.raw != [0x50] {
            return None;
        }
        let (left, after) = self.word_call(next + 1)?;
        if self.insn(after)?.raw != [0x5A] || left.kind != right.kind {
            return None;
        }
        let operator = match self.insn(after + 1)?.raw.as_slice() {
            [0x03, 0xC2] => "+",
            [0x2B, 0xC2] => "-",
            _ => return None,
        };
        let (target, stop) = self.word_target(after + 2)?;
        self.commit_line(pos, stop, format!("  {} := {} {operator} {};", target.text, left.text, right.text))
    }
}

#[cfg(test)]
mod byte_return_tests {
    use super::*;
    use crate::s1b::SpanCtx;

    #[test]
    fn far_boolean_saved_as_byte_then_returned() {
        let code = b"\x9a\0\0\x01\0\x88\x46\xf8\x8a\x46\xf8\x88\x46\xff";
        let insns = crate::s6::disassemble_rs(code, 0, &[3].into_iter().collect());
        let mut ctx = SpanCtx {
            g_plus: true, body_end: code.len() as i64, spans: vec![0],
            funct: Some("Byte".into()), ..Default::default()
        };
        ctx.results.insert(0, "Byte".into());
        ctx.entries.entry(1).or_default().insert(0, "ReadValue".into());
        ctx.cross_names.insert((1, 0), "U.ReadValue".into());
        ctx.cross_results.insert((1, 0), "Boolean".into());
        ctx.cross_bytes.insert(1 << 16, 0);
        ctx.cross_slots.insert((1, 0), vec![]);
        ctx.frame_locals.insert(8, ("Value".into(), "boolean".into()));
        let mut e = Engine::new(insns, ctx, false);
        assert_eq!(e.byte_return_move(0), None);
        assert_eq!(e.byte_return_move(2), None);
        e.ctx.frame_locals.get_mut(&8).unwrap().1 = "byte".into();
        e.jumpers.insert(5, vec![0]);
        assert_eq!(e.byte_return_move(0), None);
        assert!(e.found.crossed.is_empty());
        e.jumpers.remove(&5);
        assert_eq!(e.byte_return_move(0), Some(2));
        assert!(e.found.crossed.contains(&(1, 0)));
        assert_eq!(e.found.flats[&0].1, ["  Value := Byte(U.ReadValue);"]);
        assert_eq!(e.byte_return_move(2), Some(4));
        assert_eq!(e.found.flats[&8].1, ["  P0000 := Value;"]);
    }

    #[test]
    fn final_zero_needs_a_private_word_result_store() {
        let code = [0x31, 0xc0, 0x89, 0x46, 0xfe];
        let sample = || {
            let mut ctx = SpanCtx {
                g_plus: true, body_end: 5, spans: vec![0], funct: Some("Word".into()),
                ..Default::default()
            };
            ctx.results.insert(0, "Word".into());
            Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
        };
        let mut e = sample();
        assert_eq!(e.attempt_word_zero_local(0), RowVerdict::Commit(2));
        assert_eq!(e.found.flats[&0].1, ["  P0000 := 0;"]);
        for case in 0..4 {
            let mut e = sample();
            match case {
                0 => e.ctx.funct = None,
                1 => e.ctx.body_end += 1,
                2 => e.insns[1].raw[2] = 0xfc,
                _ => { e.jumpers.insert(2, vec![0]); }
            }
            assert_eq!(e.attempt_word_zero_local(0), RowVerdict::Skip);
            assert!(e.found.flats.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn constant_and_al_returns_share_the_reloaded_slot() {
        for (disp, value, kind) in [(0xff, 2, "Byte"), (0xff, 1, "Boolean"), (0xfe, 2, "Boolean")] {
            let code = [0x88, 0x46, 0xff, 0xc6, 0x46, disp, value, 0x8a, 0x46, 0xff];
            let mut insns = crate::s6::disassemble_rs(&code, 0, &Default::default());
            assert_eq!(crate::exe::result_type(&insns, &[]), Some(kind));
            insns.pop();
            let mut ctx = SpanCtx {
                bundle_rows: true, g_plus: true, body_end: 7, spans: vec![0],
                funct: Some(kind.into()), ..Default::default()
            };
            ctx.results.insert(0, kind.into());
            let mut e = Engine::new(insns, ctx, false);
            if kind == "Byte" {
                assert_eq!(e.byte_return_move(1), Some(2));
                assert_eq!(e.found.flats[&3].1, ["  P0000 := 2;"]);
            } else {
                assert_eq!(e.byte_return_move(1), None);
            }
        }
    }
}

#[cfg(test)]
mod frame_difference_tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    #[test]
    fn flag_or_parameter_enters_loop_or_takes_final_arm() {
        let code = b"\x80\x3e\x20\0\0\x75\x06\x80\x7e\x06\0\x74\x16\
            \x31\xc0\x89\x86\x00\xff\xeb\x04\xff\x86\x00\xff\x90\
            \x83\xbe\x00\xff\x3f\x75\xf4\xeb\x01\x90";
        let mut ctx = SpanCtx { body_end: code.len() as i64, ..Default::default() };
        ctx.variables.insert(32, ("Flag".into(), "boolean".into()));
        ctx.slots.push(ParamSlotMirror {
            offset: 6, size: 2, typename: "Boolean".into(), capacity: None,
            is_link: false, is_result: false, is_var: false,
        });
        let mut e = Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false);
        e.ctx.slots[0].is_var = true;
        assert_eq!(e.flag_loop_else(0), None);
        e.ctx.slots[0].is_var = false;
        assert_eq!(e.flag_loop_else(0), Some(4));
        assert_eq!(e.found.conds[&0].1, "  if Flag or A0 then");
        assert_eq!(e.found.elses[&0], (35, 36, 33));
    }

    fn engine() -> Engine {
        // Static TPC 7.01, far procedure P(a: Integer; b: Word; var c: Word);
        // var pad: array[1..1026] of Byte; t: Integer;
        // begin t := a - 100; c := Integer(b) - t end;
        let code = [
            0x8b, 0x46, 0x0c, 0x2d, 0x64, 0, 0x89, 0x86, 0xfc, 0xfb,
            0x8b, 0x46, 0x0a, 0x2b, 0x86, 0xfc, 0xfb, 0xc4, 0x7e, 6, 0x26, 0x89, 5,
        ];
        let mut ctx = SpanCtx { bundle_rows: true, body_end: code.len() as i64, ..Default::default() };
        ctx.frame_locals.insert(1028, ("T".into(), "integer".into()));
        for (offset, typename, is_var) in [(12, "Integer", false), (10, "Word", false), (6, "Word", true)] {
            ctx.slots.push(ParamSlotMirror {
                offset, size: if is_var { 4 } else { 2 }, typename: typename.into(),
                is_var, capacity: None, is_link: false, is_result: false,
            });
        }
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn signed_difference_preserves_word_cast() {
        let mut e = engine();
        assert!(matches!(e.attempt_bundle_rows(0, false), RowVerdict::Commit(7)));
        assert_eq!(e.found.flats[&0].1[0], "  T := A0 - 100;");
        assert_eq!(e.found.flats[&10].1[0], "  A2 := Integer(A1) - T;");
    }

    #[test]
    fn requires_same_integer_local_and_closed_pair() {
        let mut e = engine();
        e.insns[4].raw[2] = 0xfe;
        assert_eq!(e.frame_difference_pair(0), None);
        let mut e = engine();
        e.ctx.frame_locals.get_mut(&1028).unwrap().1 = "word".into();
        assert_eq!(e.frame_difference_pair(0), None);
        let mut e = engine();
        e.consumed.insert(5);
        assert_eq!(e.frame_difference_pair(0), None);
        assert!(e.found.flats.is_empty());
    }
}
