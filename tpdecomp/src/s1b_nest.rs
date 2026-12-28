//! S1b-2: nested-helper twins (`_span_shapes` closures).
//!
//! These twin the nested functions as `Engine` methods: every
//! cell the closures capture (instructions, ctx, found,
//! consumed, addr maps, prologue hoists) is an engine field,
//! so the twins read and mutate exactly like the originals.

use indexmap::IndexMap;
use num_traits::ToPrimitive;

use crate::model::ParamSlotMirror;
use crate::s1a;
use crate::s1b::Engine;
use crate::s1b_help;
use crate::span::has_pfx;
use crate::x86_ids::{X86_INS_CALL, X86_INS_IRET, X86_INS_JA, X86_INS_JAE, X86_INS_JB, X86_INS_JBE, X86_INS_JCXZ, X86_INS_JE, X86_INS_JG, X86_INS_JGE, X86_INS_JL, X86_INS_JLE, X86_INS_JMP, X86_INS_JNE, X86_INS_JNO, X86_INS_JNP, X86_INS_JNS, X86_INS_JO, X86_INS_JP, X86_INS_JS, X86_INS_LCALL, X86_INS_LEA, X86_INS_MOV, X86_INS_PUSH, X86_INS_RET, X86_INS_RETF};

/// A string-operand value: a plain offset, or a scaled-table
/// part (six fields, plus the pointer field for ptable).
#[derive(Clone, Debug)]
pub enum StrOperand {
    Int(i64),
    Part(TablePart),
}

/// The six scaled-table part fields plus the optional
/// pointer field (`_table_source_text` ignores the field,
/// `_ptr_table_text` requires it).
#[derive(Clone, Debug)]
pub struct TablePart {
    pub space: String,
    pub ident: i64,
    pub adjust: i64,
    pub factor: i64,
    pub base: i64,
    pub field: Option<i64>,
}

impl Engine {
    /// Twin of the nested `_helper_named`: whether `ins` is
    /// an lcall to the named helper.
    pub fn helper_named(&self, pos: i64, name: &str) -> bool {
        let ins = crate::span::at(&self.insns, pos);
        ins.id == X86_INS_LCALL
            && ins.far_call.is_some_and(|far| {
                Some(far.0) == self.ctx.system_seg
                    && self
                        .ctx
                        .helpers
                        .get(&far.1)
                        .is_some_and(|shape| shape.name == name)
            })
    }

    /// Twin of the nested `note_literal`: note a literal use
    /// into found.order (False for unknown offsets).
    pub fn note_literal(&mut self, offset: i64) -> bool {
        if !self.ctx.record_text.contains_key(&offset) {
            return false;
        }
        if !self.found.order.contains(&offset) {
            self.found.order.push(offset);
        }
        true
    }

    /// Twin of the nested `slot_of`: (name, capacity) for a
    /// value-string slot at `param`.
    pub fn slot_of(&self, param: i64) -> Option<(String, Option<i64>)> {
        for (n, slot) in self.ctx.slots.iter().enumerate() {
            if slot.offset == param
                && !slot.is_var
                && slot.typename == "string"
                && !slot.is_link
                && !slot.is_result
            {
                return Some((
                    s1b_help::param_slot_name(n as i64),
                    slot.capacity,
                ));
            }
        }
        None
    }

    /// Twin of the nested `want_depth`: temp depth for a
    /// clamped capacity (plus the Word-result word above).
    pub fn want_depth(&self, capacity: i64) -> i64 {
        let mut temp = (capacity + 2).div_euclid(2) * 2;
        if self.ctx.funct.as_deref() == Some("Word") {
            temp += 2;
        }
        temp
    }

    /// Twin of the nested `_frame_string`: ("temp"/"local",
    /// name) for a frame-tier string operand.
    pub fn frame_string(&self, depth: i64) -> Option<(String, String)> {
        if let Some(temp) = self.ctx.param_temps.get(&depth) {
            return Some(("temp".to_string(), temp.clone()));
        }
        let entry = self.ctx.frame_locals.get(&depth)?;
        if entry.1 != "string" {
            return None;
        }
        Some(("local".to_string(), entry.0.clone()))
    }

    /// Twin of the nested `_counter_text`: index-counter
    /// spelling for the indexed rows.
    pub fn counter_text(
        &self,
        space: &str,
        ident: i64,
    ) -> Option<String> {
        if space == "local" {
            let entry = self.ctx.frame_locals.get(&ident)?;
            if entry.1 != "byte"
                && entry.1 != "word"
                && entry.1 != "integer"
            {
                return None;
            }
            return Some(entry.0.clone());
        }
        let var = self.ctx.variables.get(&ident)?;
        if var.1 != "byte" && var.1 != "word" && var.1 != "integer" {
            return None;
        }
        Some(format!("{}{}", self.ctx.prefix, var.0))
    }

    /// Twin of the nested `_pointer_dest`: through-pointer
    /// destination spelling for a carved layout.
    pub fn pointer_dest(
        &self,
        pointer: &str,
        layout: &IndexMap<i64, (String, Option<i64>)>,
        field: i64,
    ) -> Option<String> {
        if field == 0
            && layout.len() == 1
            && layout.contains_key(&0)
            && layout.get(&0).is_some_and(|cell| cell.0 == "string")
        {
            return Some(format!("{pointer}^"));
        }
        if layout.contains_key(&field) {
            return Some(format!("{pointer}^.F{field:04X}"));
        }
        None
    }

    /// Twin of the nested `frame_disp`: depth N of a plain
    /// `OP r, [bp-N]` form, else None.
    pub fn frame_disp(&self, pos: i64, opcode: i64, reg: i64) -> Option<i64> {
        let ins = crate::span::at(&self.insns, pos);
        if ins.reloc
            || ![3, 4].contains(&ins.raw.len())
            || ins.raw[0] as i64 != opcode
        {
            return None;
        }
        let modrm = ins.raw[1];
        if (modrm >> 3) & 7 != reg as u8 || modrm & 0xc7 != 0x46 && modrm & 0xc7 != 0x86
        {
            return None;
        }
        let size = if modrm & 0xc0 == 0x40 { 3 } else { 4 };
        if ins.raw.len() != size {
            return None;
        }
        let disp = if size == 3 {
            ins.raw[2] as i8 as i64
        } else {
            i16::from_le_bytes([ins.raw[2], ins.raw[3]]) as i64
        };
        if disp < 0 {
            Some(-disp)
        } else {
            None
        }
    }

    /// Twin of the nested `_random_self_acc`: accumulator
    /// text for a Random self-op.
    pub fn random_self_acc(
        &self,
        space: &str,
        ident: i64,
        kind: &str,
    ) -> Option<String> {
        if space == "global" {
            let entry = self.ctx.variables.get(&ident)?;
            if entry.1 != kind {
                return None;
            }
            return Some(format!("{}{}", self.ctx.prefix, entry.0));
        }
        let entry = self.ctx.frame_locals.get(&ident)?;
        if entry.1 != kind {
            return None;
        }
        Some(entry.0.clone())
    }

    /// Twin of the nested `_str_dst_text`: destination
    /// spelling with capacity agreement.
    pub fn str_dst_text(
        &self,
        kind: &str,
        val: i64,
        maxlen: i64,
    ) -> Option<String> {
        if kind == "mov" {
            let var = self.ctx.variables.get(&val)?;
            if var.1 != "string"
                || self.ctx.string_caps.get(&val).copied().unwrap_or(0xff)
                    != maxlen
            {
                return None;
            }
            return Some(format!("{}{}", self.ctx.prefix, var.0));
        }
        let resolved = self.frame_string(val)?;
        if resolved.0 == "temp" {
            if maxlen != 0xff {
                return None;
            }
        } else if self.ctx.frame_caps.get(&val).copied().unwrap_or(0xff)
            != maxlen
        {
            return None;
        }
        Some(resolved.1)
    }

    /// Twin of the nested `_frame_file_arm`: (depth, next)
    /// for `lea REG,[bp-N]; push ss; push REG`.
    pub fn frame_file_arm(&self, pos: i64) -> Option<(i64, i64)> {
        if pos + 3 > self.insns.len() as i64 {
            return None;
        }
        let lea = crate::span::at(&self.insns, pos);
        let push_ss = crate::span::at(&self.insns, pos + 1);
        let push_reg = crate::span::at(&self.insns, pos + 2);
        if lea.id != X86_INS_LEA
            || lea.reloc
            || ![3, 4].contains(&lea.raw.len())
            || lea.raw[..1] != [0x8d]
        {
            return None;
        }
        let modrm = lea.raw[1];
        if modrm & 0xc7 != 0x46 && modrm & 0xc7 != 0x86 {
            return None;
        }
        let reg = (modrm >> 3) & 7;
        if ![3, 6, 7].contains(&reg)
            || push_ss.raw != [0x16]
            || push_ss.reloc
            || push_reg.raw != [0x50 + reg]
            || push_reg.reloc
        {
            return None;
        }
        let depth = -match lea.raw.len() {
            4 => i16::from_le_bytes([lea.raw[2], lea.raw[3]]) as i64,
            _ => lea.raw[2] as i8 as i64,
        };
        if depth > 0 {
            Some((depth, pos + 3))
        } else {
            None
        }
    }

    /// Twin of the nested `_temp_scratch_free`: whether a
    /// chain temp is scratch (optionally past `stop`).
    pub fn temp_scratch_free(
        &self,
        depth: i64,
        stop: Option<i64>,
    ) -> bool {
        if self.ctx.param_temps.contains_key(&depth)
            || self.ctx.frame_locals.contains_key(&depth)
        {
            return false;
        }
        for (base, (_, kind)) in self.ctx.frame_locals.iter() {
            if kind == "string" && base - 255 <= depth && depth <= *base {
                return false;
            }
        }
        let Some(stop) = stop else {
            return true;
        };
        // Python slice clamp (negatives wrap, over-range
        // clamps), exactly like instructions[stop:].
        let total = self.insns.len() as i64;
        let from = (if stop < 0 { total + stop } else { stop })
            .clamp(0, total) as usize;
        for ins in self.insns.iter().skip(from) {
            for (off, _) in s1a::bp_operands(ins.id, &ins.op_str) {
                if off == -depth {
                    return false;
                }
            }
        }
        true
    }

    /// Twin of the nested `_str_src_text`: source-operand
    /// spelling for the string statement rows.
    pub fn str_src_text(
        &mut self,
        kind: &str,
        val: &StrOperand,
    ) -> Option<String> {
        if kind == "lit" {
            let StrOperand::Int(off) = val else {
                return None;
            };
            if !self.note_literal(*off) {
                return None;
            }
            let literal = self.ctx.record_text.get(off)?;
            return Some(s1b_help::pas_string_literal(literal));
        }
        if kind == "mov" {
            let StrOperand::Int(off) = val else {
                return None;
            };
            let var = self.ctx.variables.get(off)?;
            if var.1 != "string" {
                return None;
            }
            return Some(format!("{}{}", self.ctx.prefix, var.0));
        }
        if kind == "ptable" {
            let StrOperand::Part(part) = val else {
                return None;
            };
            let field = part.field?;
            return s1b_help::ptr_table_text(
                &self.ctx,
                &part.space,
                part.ident,
                part.adjust,
                part.factor,
                part.base,
                field,
                None,
            );
        }
        if kind == "ptr" {
            let StrOperand::Int(depth) = val else {
                return None;
            };
            return s1b_help::far_string_param(&self.ctx, *depth, false);
        }
        let StrOperand::Int(depth) = val else {
            return None;
        };
        let resolved = self.frame_string(*depth)?;
        Some(resolved.1)
    }

    /// Twin of the nested `_str_side_text`: one side of a
    /// two-variable string compare.
    pub fn str_side_text(
        &self,
        kind: &str,
        val: &StrOperand,
    ) -> Option<String> {
        if kind == "mov" {
            let StrOperand::Int(off) = val else {
                return None;
            };
            if let Some(var) = self.ctx.variables.get(off) {
                if var.1 == "string" {
                    return Some(format!("{}{}", self.ctx.prefix, var.0));
                }
            }
            let record = s1b_help::record_field_at(&self.ctx, *off)?;
            if record.1 != "string" {
                return None;
            }
            return Some(record.0);
        }
        if kind == "ptr" {
            let StrOperand::Int(depth) = val else {
                return None;
            };
            return s1b_help::far_string_param(&self.ctx, *depth, false);
        }
        if kind == "table" {
            let StrOperand::Part(part) = val else {
                return None;
            };
            return s1b_help::table_source_text(
                &self.ctx,
                &part.space,
                part.ident,
                part.adjust,
                part.factor,
                part.base,
                None,
            );
        }
        if kind == "ptable" {
            let StrOperand::Part(part) = val else {
                return None;
            };
            let field = part.field?;
            return s1b_help::ptr_table_text(
                &self.ctx,
                &part.space,
                part.ident,
                part.adjust,
                part.factor,
                part.base,
                field,
                None,
            );
        }
        if kind != "lea" {
            return None;
        }
        let StrOperand::Int(depth) = val else {
            return None;
        };
        let resolved = self.frame_string(*depth)?;
        Some(resolved.1)
    }

    /// Twin of the nested `render_bool_call`: call text, or
    /// None after rolling back noted literals. Like the
    /// original, only found.order rewinds (vrelax stays).
    pub fn render_bool_call(
        &mut self,
        callee: &str,
        args: &[(&str, i64, i64)],
        declarable: &[ParamSlotMirror],
    ) -> Option<String> {
        let mark = self.found.order.len();
        let mut items = Vec::new();
        if let [("scaled_outer", 1, start), ("scaled_outer", 1, _), ..] = args {
            items.extend(self.scaled_outer_args(*start, declarable)?);
        }
        for (slot, (kind, pushes, start)) in
            declarable.iter().zip(args.iter()).skip(items.len())
        {
            if self.ctx.g_plus && (*kind, *pushes) == ("immediate", 1) {
                let value = self.insns.get(*start as usize).and_then(s1b_help::push_immediate);
                let Some(text) = value.and_then(|n| s1b_help::immediate_argument(n, slot)) else {
                    self.found.order.truncate(mark);
                    return None;
                };
                items.push(text);
                continue;
            }
            if (slot.size == 2 && (*kind, *pushes) != ("word", 1))
                || ((slot.size == 4 || slot.size == 6)
                    && (*kind, *pushes) != ("far", 2)
                    && (*kind, *pushes) != ("frame", 2)
                    && (*kind, *pushes) != ("table", 2)
                    && (*kind, *pushes) != ("long", 2))
            {
                self.found.order.truncate(mark);
                return None;
            }
            let text = match s1b_help::param_arg_text(
                &self.insns,
                *start,
                slot,
                &self.ctx.variables,
                &self.ctx.record_text,
                &self.ctx.prefix,
                &mut self.found.order,
                Some(&self.ctx.frame_locals),
                &self.ctx.slots,
                Some(&self.ctx.table_layouts),
                Some(&self.ctx.frame_caps),
                Some(&self.ctx.string_caps),
                Some(&mut self.ctx.vrelax),
                None,
                None,
            ) {
                Some(text) => text,
                None => {
                    self.found.order.truncate(mark);
                    return None;
                }
            };
            items.push(text);
        }
        if items.is_empty() {
            return Some(callee.to_owned());
        }
        Some(format!("{callee}({})", items.join(", ")))
    }

    /// Twin of the nested `_temp_slot_write`: whether the
    /// use at n redefines the scratch slot.
    pub fn temp_slot_write(&self, n: i64, depth: i64) -> bool {
        if self.param_str_result(n).is_some_and(|(temp, _)| temp == depth) {
            return true;
        }
        if self.outer_concat_redefines(n, depth) {
            return true;
        }
        let def = std::panic::catch_unwind(|| {
            crate::m1::str_expr_def(&self.insns, &self.probe_ctx, n)
        })
        .ok()
        .flatten();
        if let Some(hit) = def {
            let temp = match hit {
                crate::m1::DefHit::Copy(_, temp, _) => temp,
                crate::m1::DefHit::CopyFn(_, _, _, temp, _) => temp,
                crate::m1::DefHit::Char(temp, _, _) => temp,
            };
            if temp == depth {
                return true;
            }
        }
        let call = std::panic::catch_unwind(|| {
            s1a::str_expr_calldef(
                &self.insns,
                n,
                &self.span_set,
                &self.ret_plus,
                &self.helper_names,
                Some(self.ctx.paragraph),
            )
        })
        .ok()
        .flatten();
        if let Some((temp, _, _, _)) = call {
            if temp == depth {
                return true;
            }
        }
        if n > 0
            && crate::span::at(&self.insns, n - 1).id != X86_INS_PUSH
        {
            let arm = std::panic::catch_unwind(|| {
                crate::m1::str_chain_arm(&self.insns, n)
            })
            .ok()
            .flatten();
            if let Some((kind, val, _)) = arm {
                if kind == "lea" && val == depth {
                    let total = self.insns.len() as i64;
                    let mut cursor = n + 3;
                    while cursor < total && cursor < n + 16 {
                        let nxt = crate::span::at(&self.insns, cursor);
                        if let Some(far) = nxt.far_call {
                            let helper = self.ctx.helpers.get(&far.1);
                            if helper.is_some_and(|shape| {
                                shape.name == "str_copy_fn"
                            }) {
                                return true;
                            }
                            break;
                        }
                        if (!has_pfx(&nxt.raw, &[0xF2])
                            && matches!(
                                nxt.id,
                                X86_INS_JMP
                                    | X86_INS_JA
                                    | X86_INS_JAE
                                    | X86_INS_JB
                                    | X86_INS_JBE
                                    | X86_INS_JCXZ
                                    | X86_INS_JE
                                    | X86_INS_JG
                                    | X86_INS_JGE
                                    | X86_INS_JL
                                    | X86_INS_JLE
                                    | X86_INS_JNE
                                    | X86_INS_JNO
                                    | X86_INS_JNP
                                    | X86_INS_JNS
                                    | X86_INS_JO
                                    | X86_INS_JP
                                    | X86_INS_JS
                            ))
                            || (nxt.id == X86_INS_CALL && !has_pfx(&nxt.raw, &[0xF2]))
                            || (nxt.id == X86_INS_RETF && !has_pfx(&nxt.raw, &[0xF2]))
                        {
                            break;
                        }
                        cursor += 1;
                    }
                }
            }
        }
        let tail = std::panic::catch_unwind(|| {
            crate::m1::str_expr_tail_for_dialect(&self.insns, &self.probe_ctx, n, self.ctx.g_plus)
        })
        .ok()
        .flatten();
        if let Some((dst, _, _)) = tail {
            if let crate::m1::TailDst::Chain(kind, val) = dst {
                if kind == "lea" && val == depth {
                    return true;
                }
            }
        }
        false
    }

    /// Twin of the nested `_temp_dead_slot`: whether a slot
    /// doubles as chain scratch.
    pub fn temp_dead_slot(&self, depth: i64, pos: i64, stop: i64) -> bool {
        if self.ctx.param_temps.contains_key(&depth) {
            return false;
        }
        for (base, (_, kind)) in self.ctx.frame_locals.iter() {
            if (kind == "string" || kind == "text")
                && depth != *base
                && base - 255 <= depth
                && depth <= *base
            {
                return false;
            }
        }
        for (n, ins) in self.insns.iter().enumerate() {
            let n = n as i64;
            if pos <= n && n < stop {
                continue;
            }
            let refs = s1a::bp_operands(ins.id, &ins.op_str);
            if !refs.iter().any(|(off, _)| *off == -depth) {
                continue;
            }
            if self.temp_slot_write(n, depth) {
                continue;
            }
            return false;
        }
        true
    }

    /// Twin of the nested `_pointer_cell`: (pointer text,
    /// field layout) for a direct or table cell.
    pub fn pointer_cell(
        &self,
        addr: i64,
    ) -> Option<(String, IndexMap<i64, (String, Option<i64>)>)> {
        if let Some(variable) = self.ctx.variables.get(&addr) {
            if variable.1 == "pointer" {
                if let Some(layout) = self.ctx.pointer_layouts.get(&addr) {
                    return Some((
                        format!("{}{}", self.ctx.prefix, variable.0),
                        layout.clone(),
                    ));
                }
            }
        }
        for (base, (count, stride, kind, _)) in
            self.ctx.table_layouts.iter()
        {
            if kind != "pointer" || *stride == 0 {
                continue;
            }
            let Some(var) = self.ctx.variables.get(base) else {
                continue;
            };
            if var.1 != "table" {
                continue;
            }
            let rel = addr - base;
            if rel < 0 || rel % stride != 0 {
                continue;
            }
            let index = rel.div_euclid(*stride);
            if index >= *count {
                continue;
            }
            let mut probe = *base;
            while probe < base + count * stride {
                if let Some(layout) = self.ctx.pointer_layouts.get(&probe) {
                    let name = if self.ctx.local_tables.contains(base) {
                        var.0.clone()
                    } else {
                        format!("{}{}", self.ctx.prefix, var.0)
                    };
                    return Some((
                        format!("{name}[{index}]"),
                        layout.clone(),
                    ));
                }
                probe += stride;
            }
        }
        None
    }

    /// Twin of the nested `_commit_upcase_indexed`:
    /// `S[I] := UpCase(S[I])` over a carved string global.
    pub fn commit_upcase_indexed(
        &mut self,
        pos: i64,
        got: (String, i64, i64, i64),
    ) -> crate::s1b::RowVerdict {
        let (kind, operand, base, byte_length) = got;
        let sentry = self.ctx.variables.get(&base);
        if sentry.is_none_or(|entry| entry.1 != "string") {
            return crate::s1b::RowVerdict::Next;
        }
        let sentry = sentry.unwrap();
        let ientry = if kind == "mem" {
            self.ctx.variables.get(&operand)
        } else {
            self.ctx.frame_locals.get(&operand)
        };
        if ientry.is_none_or(|entry| {
            entry.1 != "byte" && entry.1 != "shortint"
        }) {
            return crate::s1b::RowVerdict::Next;
        }
        let ientry = ientry.unwrap();
        let name = format!("{}[{}]", sentry.0, ientry.0);
        let statement = format!("  {name} := UpCase({name});");
        if statement.len() > crate::s1b::STATEMENT_CAP {
            return crate::s1b::RowVerdict::Next;
        }
        // Read before take, like the original (out-of-range
        // positions fail here first).
        let first_addr = crate::span::at(&self.insns, pos).addr;
        let Some(stop) = self.take_rtl(pos, byte_length) else {
            return crate::s1b::RowVerdict::Next;
        };
        for n in pos..stop {
            self.consumed.insert(n);
        }
        let end = self.insns[(stop - 1) as usize].addr
            + self.insns[(stop - 1) as usize].raw.len() as i64;
        self.found
            .flats
            .insert(first_addr, (end, vec![statement]));
        crate::s1b::RowVerdict::Commit(stop)
    }

    // A widened Byte selects an Integer field used as the next
    // record index. Both the compare and the AX read use this address.
    pub(crate) fn nested_integer_field(
        &self, pos: i64, inner: &crate::m1::ScaledInner, factor: i64, disp: i64,
    ) -> Option<String> {
        let crate::m1::ScaledInner::Ifield(("counter", "local", key, 0), stride, offset) = inner
            else { return None };
        if s1a::index_counter_load(self.insns.get(pos as usize)?)? != ("local", *key, 1)
            || self.ctx.frame_locals.get(key)?.1 != "byte"
            || s1b_help::ifield_kind(&self.ctx, *stride, *offset, 2)? != "integer"
            || s1b_help::ifield_kind(&self.ctx, factor, disp, 2)? != "integer"
        {
            return None;
        }
        let field = s1b_help::indexed_field_text(&self.ctx, &s1b_help::IfieldPart {
            counter: s1b_help::IfieldCounter::from_scaled(inner),
            factor, disp, width: 2,
        })?;
        (!field.contains(" - 1")).then_some(field)
    }

    /// Twin of the nested `_ifield_cmp_head`: (ref, field
    /// kind, imm, jcc pos) for an ifield compare head.
    pub fn ifield_cmp_head(
        &self,
        pos: i64,
        width: i64,
    ) -> Option<(String, String, i64, i64)> {
        let first = crate::span::at(&self.insns, pos);
        let got = std::panic::catch_unwind(|| {
            crate::m1::ifield_scaled(&self.insns, pos, self.insns.len() as i64)
        })
        .ok()
        .flatten()?;
        let (inner, factor, end) = got;
        let crate::m1::ScaledInner::Counter(counter) = inner else {
            let rows = self.insns.get(pos as usize..end as usize + 2)?;
            let [0x83, 0xbd, lo, hi, 0] = rows[rows.len() - 2].raw.as_slice()
                else { return None };
            if width != 2 || rows.last()?.raw.first() != Some(&0x74)
                || rows.iter().any(|i| i.reloc)
                || rows[1..].iter().any(|i| self.jumpers.contains_key(&i.addr))
            {
                return None;
            }
            let base = i64::from(u16::from_le_bytes([*lo, *hi]));
            let field = self.nested_integer_field(pos, &inner, factor, base)?;
            return Some((field, "integer".into(), 0, end));
        };
        if counter.0 != "counter" {
            return None;
        }
        if end >= self.insns.len() as i64 {
            return None;
        }
        let load = s1a::index_counter_load(first);
        let widened = load.is_some_and(|(_, _, wide)| wide == 1);
        let kind = s1b_help::counter_kind(
            &self.ctx,
            counter.0,
            counter.1,
            counter.2,
        )?;
        if kind != "byte" && kind != "word" && kind != "integer" {
            return None;
        }
        if (kind == "byte") != widened {
            return None;
        }
        let want: &[u8] = if width == 2 { b"\x83\xbd" } else { b"\x80\xbd" };
        let cmp_ = crate::span::at(&self.insns, end);
        if cmp_.reloc || cmp_.raw.len() != 5 || cmp_.raw[..2] != *want {
            return None;
        }
        let base = u16::from_le_bytes([cmp_.raw[2], cmp_.raw[3]]) as i64;
        let counter_arg = s1b_help::IfieldCounter::from_counter4(
            counter.0, counter.1, counter.2, counter.3,
        );
        let text = s1b_help::ifield_counter_text(&self.ctx, &counter_arg)?;
        let field_ref =
            s1b_help::record_field_ref(&self.ctx, &text, factor, base, width);
        if field_ref.is_none() && width == 1 && cmp_.raw[4] == 0 {
            let field = s1b_help::record_string_ref(
                &self.ctx, &text, factor, base, None, false,
            )?;
            return Some((format!("Length({field})"), "byte".into(), 0, end));
        }
        let field_ref = field_ref?;
        let fkind = s1b_help::ifield_kind(&self.ctx, factor, base, width)?;
        let mut imm = cmp_.raw[4] as i64;
        if width == 2 && imm >= 0x80 {
            imm -= 0x100;
        }
        Some((field_ref, fkind, imm, end))
    }

    /// Twin of the nested `_random_limit_text`: `Random(...)`
    /// argument text.
    pub fn random_limit_text(
        &self,
        kind: &str,
        value: i64,
        addend: i64,
        computed: i64,
    ) -> Option<String> {
        let mut base;
        if kind == "imm" {
            base = value.to_string();
        } else if kind == "mem" || kind == "varpush" {
            let entry = self.ctx.variables.get(&value)?;
            if entry.1 != "word" && entry.1 != "integer" {
                return None;
            }
            base = s1b_help::var_text(&self.ctx, value, entry);
            if computed != 0 {
                base = format!("{base} + {computed}");
            }
        } else if kind == "byte" {
            let entry = self.ctx.variables.get(&value)?;
            if entry.1 != "byte" && entry.1 != "shortint" {
                return None;
            }
            base = s1b_help::var_text(&self.ctx, value, entry);
            if entry.1 == "shortint" {
                base = format!("ShortInt({base})");
            }
        } else if kind == "cbwbyte" {
            let entry = self.ctx.variables.get(&value)?;
            if entry.1 != "byte" && entry.1 != "shortint" {
                return None;
            }
            base = format!(
                "ShortInt({})",
                s1b_help::var_text(&self.ctx, value, entry)
            );
        } else if kind == "local" {
            let (name, slot) = s1b_help::value_param(&self.ctx, value)?;
            if slot.size != 2 {
                return None;
            }
            base = name;
        } else if kind == "frame" {
            let entry = self.ctx.frame_locals.get(&value)?;
            if entry.1 != "byte"
                && entry.1 != "shortint"
                && entry.1 != "word"
                && entry.1 != "integer"
            {
                return None;
            }
            base = entry.0.clone();
        } else {
            return None;
        }
        let mut text = format!("Random({base})");
        if addend != 0 {
            text += &format!(" + {addend}");
        }
        Some(text)
    }

    /// Twin of the nested `_random_tail_text`: word-tail text
    /// for Random arithmetic ops.
    pub fn random_tail_probe(
        &self, ops: &[Vec<crate::span::Val>], dest_kind: Option<&str>,
    ) -> Result<Option<String>, crate::span::ProbeArgsError> {
        use crate::span::{ProbeArgsError, Val};
        use s1a::ArithOp;
        let mut parsed = Vec::with_capacity(ops.len());
        for op in ops {
            let Val::Str(tag) = op.first().ok_or(ProbeArgsError::Index)? else {
                return Err(ProbeArgsError::Type);
            };
            let int = |index| match op.get(index).ok_or(ProbeArgsError::Index)? {
                Val::Int(value) => Ok(*value),
                _ => Err(ProbeArgsError::Type),
            };
            parsed.push(match tag.as_str() {
                "inc" => ArithOp::Inc,
                "dec" => ArithOp::Dec,
                "shl" => ArithOp::Shl,
                "shr" => ArithOp::Shr,
                "add" | "sub" => match (tag.as_str(), op.get(1).ok_or(ProbeArgsError::Index)?) {
                    ("add", Val::None) => ArithOp::AddMem(int(2)?),
                    ("sub", Val::None) => ArithOp::SubMem(int(2)?),
                    ("add", _) => ArithOp::AddImm(int(1)?),
                    _ => ArithOp::SubImm(int(1)?),
                },
                "mul" => ArithOp::Mul(int(1)?),
                _ => return Ok(None),
            });
        }
        Ok(self.random_tail_text(&parsed, dest_kind))
    }

    pub fn random_tail_text(
        &self,
        ops: &[s1a::ArithOp],
        dest_kind: Option<&str>,
    ) -> Option<String> {
        let mut parts = String::new();
        for op in ops.iter() {
            match op {
                s1a::ArithOp::Inc => parts.push_str(" + 1"),
                s1a::ArithOp::Dec => parts.push_str(" - 1"),
                s1a::ArithOp::AddImm(val) => {
                    parts.push_str(&format!(" + {val}"))
                }
                s1a::ArithOp::SubImm(val) => {
                    parts.push_str(&format!(" - {val}"))
                }
                s1a::ArithOp::AddMem(off) => {
                    let entry = self.ctx.variables.get(off)?;
                    if entry.1 != "byte"
                        && entry.1 != "word"
                        && entry.1 != "integer"
                    {
                        return None;
                    }
                    parts.push_str(&format!(
                        " + {}",
                        s1b_help::var_text(&self.ctx, *off, entry)
                    ));
                }
                s1a::ArithOp::SubMem(off) => {
                    let entry = self.ctx.variables.get(off)?;
                    if entry.1 != "byte"
                        && entry.1 != "word"
                        && entry.1 != "integer"
                    {
                        return None;
                    }
                    parts.push_str(&format!(
                        " - {}",
                        s1b_help::var_text(&self.ctx, *off, entry)
                    ));
                }
                s1a::ArithOp::Shl => parts.push_str(" * 2"),
                s1a::ArithOp::Shr => {
                    if dest_kind != Some("word") {
                        return None;
                    }
                    parts.push_str(" div 2");
                }
                s1a::ArithOp::Mul(off) => {
                    let entry = self.ctx.variables.get(off)?;
                    if entry.1 != "word" && entry.1 != "integer" {
                        return None;
                    }
                    parts.push_str(&format!(
                        " * {}",
                        s1b_help::var_text(&self.ctx, *off, entry)
                    ));
                }
            }
        }
        Some(parts)
    }

    /// Twin of the nested `_random_sink_text`: word-sink
    /// target text.
    pub fn random_sink_text(
        &self,
        kind: &str,
        value: i64,
        width: i64,
    ) -> Option<(String, String)> {
        if kind == "global" {
            if let Some(entry) = self.ctx.variables.get(&value) {
                if entry.1 == "word" || entry.1 == "integer" {
                    return Some((
                        s1b_help::var_text(&self.ctx, value, entry),
                        entry.1.clone(),
                    ));
                }
            }
            let target = s1b_help::byte_target(&self.ctx, value)?;
            return Some((target, "byte".to_string()));
        }
        if kind == "frame" {
            let entry = self.ctx.frame_locals.get(&value)?;
            if width == 2 && (entry.1 == "word" || entry.1 == "integer") {
                return Some((entry.0.clone(), entry.1.clone()));
            }
            if width == 1 && (entry.1 == "byte" || entry.1 == "shortint") {
                return Some((entry.0.clone(), entry.1.clone()));
            }
            return None;
        }
        if kind == "far" {
            let name = s1b_help::far_param_name(&self.ctx, value)?;
            let slot = self
                .ctx
                .slots
                .iter()
                .find(|slot| slot.offset == value && slot.is_var)?;
            let want = match slot.typename.as_str() {
                "Word" => "word",
                "Integer" => "integer",
                "Byte" => "byte",
                "ShortInt" => "shortint",
                _ => return None,
            };
            if width == 2 && want != "word" && want != "integer" {
                return None;
            }
            if width == 1 && want != "byte" && want != "shortint" {
                return None;
            }
            return Some((name, want.to_string()));
        }
        None
    }

    /// Twin of the nested `resolve_bool_call`: (target, args,
    /// bytes, slots, name, crossed) for a Boolean callee.
    pub fn resolve_bool_call(
        &self,
        pos: i64,
    ) -> Option<(
        i64,
        Vec<(String, i64, i64)>,
        i64,
        Vec<ParamSlotMirror>,
        String,
        Option<(i64, i64)>,
    )> {
        if self.ctx.params.is_empty() && self.ctx.cross_slots.is_empty() {
            return None;
        }
        if pos >= self.insns.len() as i64 {
            return None;
        }
        let hit = std::panic::catch_unwind(|| {
            crate::m1::bool_call_args(
                &self.insns,
                &self.probe_ctx,
                pos,
                self.ctx.paragraph,
                self.ctx.g_plus,
            )
        })
        .ok()
        .flatten();
        let (target, raw_args, byte_length) = match hit {
            Some(hit) => hit,
            None => self.own_bare_call(pos)?,
        };
        let mut crossed = None;
        let slots;
        let callee;
        let result;
        if target >= 1 << 16 {
            let (seg, off) = (target >> 16, target & 0xffff);
            slots = self.ctx.cross_slots.get(&(seg, off))?;
            callee = self.ctx.cross_names.get(&(seg, off))?.clone();
            result = self.ctx.cross_results.get(&(seg, off))?;
            if result != "Boolean"
                || !self
                    .ctx
                    .entries
                    .get(&seg)
                    .is_some_and(|group| group.contains_key(&off))
            {
                return None;
            }
            crossed = Some((seg, off));
        } else {
            slots = self.ctx.params.get(&target)?;
            callee = s1b_help::own_name(&self.ctx, target);
            result = self.ctx.results.get(&target)?;
            let observed = self.ctx.entries.get(&self.ctx.paragraph);
            let seen =
                observed.is_some_and(|group| group.contains_key(&target));
            if result != "Boolean"
                || (!seen && target >= self.ctx.body_start - 3)
            {
                return None;
            }
        }
        let declarable: Vec<ParamSlotMirror> = slots
            .iter()
            .filter(|s| !s.is_link && !s.is_result)
            .cloned()
            .collect();
        if declarable.len() != raw_args.len() {
            return None;
        }
        // A pushed immediate describes one scalar value, never a piece
        // of a pointer, a hidden link or a split multiword argument.
        if raw_args.iter().any(|arg| matches!(arg.0, "immediate" | "scaled_outer"))
            && (slots.iter().any(|s| s.is_link || s.is_var || s.is_result || s.size != 2)
                || raw_args.iter().any(|&(kind, count, _)| {
                    count != 1 || !matches!(kind, "word" | "immediate" | "scaled_outer")
                }))
        {
            return None;
        }
        let args: Vec<(String, i64, i64)> = raw_args
            .iter()
            .map(|(kind, pushes, start)| {
                (kind.to_string(), *pushes, *start)
            })
            .collect();
        Some((target, args, byte_length, declarable, callee, crossed))
    }

    /// A near call of a program function without parameters, which
    /// `call_with_args` leaves out.
    fn own_bare_call(&self, pos: i64) -> Option<(i64, Vec<(&'static str, i64, i64)>, i64)> {
        let call = self.insns.get(pos as usize)?;
        if self.ctx.g_plus && call.reloc && call.raw.first() == Some(&0x9a) {
            let (seg, off) = call.far_call?;
            let target = (seg << 16) | off;
            return (seg != 0 && seg != self.ctx.paragraph && call.raw.len() == 5
                && self.ctx.cross_bytes.get(&target) == Some(&0)
                && self.ctx.cross_slots.get(&(seg, off))?.is_empty())
                .then_some((target, Vec::new(), 5));
        }
        let target = call.branch_target.filter(|_| {
            self.ctx.compose && !call.reloc && call.raw.len() == 3 && call.raw[0] == 0xe8
        })?;
        (self.span_set.contains(&target) && self.ret_of.get(&target) == Some(&0)
            && self.ctx.params.get(&target).is_none_or(|slots| slots.is_empty()))
            .then_some((target, Vec::new(), 3))
    }

    /// Twin of the nested `_alloc_element`: Pascal
    /// pointer-table element for a New/Dispose pair.
    pub fn alloc_element(
        &self,
        kind: &str,
        value: i64,
        factor: i64,
        base: i64,
        size: i64,
    ) -> Option<String> {
        let layout = self.ctx.table_layouts.get(&base)?;
        let var = self.ctx.variables.get(&base)?;
        if var.1 != "table" || layout.2 != "pointer" || layout.1 != factor {
            return None;
        }
        let index;
        if kind == "local" {
            let entry = self.ctx.frame_locals.get(&value)?;
            if entry.1 != "word" && entry.1 != "integer" {
                return None;
            }
            index = entry.0.clone();
        } else if kind == "global" {
            let entry = self.ctx.variables.get(&value)?;
            if entry.1 != "word" && entry.1 != "integer" {
                return None;
            }
            index = format!("{}{}", self.ctx.prefix, entry.0);
        } else {
            return None;
        }
        let mut fields = None;
        let mut probe = base;
        while probe < base + layout.0 * layout.1 {
            if let Some(got) = self.ctx.pointer_layouts.get(&probe) {
                fields = Some(got);
                break;
            }
            probe += layout.1;
        }
        let fields = fields?;
        if fields.is_empty() {
            return None;
        }
        let mut extent = 0i64;
        for (off, (field_kind, cap)) in fields.iter() {
            let length;
            if field_kind == "string" {
                length = (*cap)? + 1;
            } else if field_kind == "byte" {
                length = 1;
            } else if field_kind == "word" {
                length = 2;
            } else {
                return None;
            }
            extent = extent.max(off + length);
        }
        if extent != size {
            return None;
        }
        let name = if self.ctx.local_tables.contains(&base) {
            var.0.clone()
        } else {
            format!("{}{}", self.ctx.prefix, var.0)
        };
        Some(format!("{name}[{index}]"))
    }

    /// Twin of the nested `_alloc_shape`: (element, stop) for
    /// a New/Dispose pointer-table call.
    pub fn alloc_shape(
        &self,
        pos: i64,
        dispose: bool,
    ) -> Option<(String, i64)> {
        let total = self.insns.len() as i64;
        let (counter, factor, end, base, size_ins, push_size, call);
        if dispose {
            let scaled =
                s1a::scaled_index(&self.insns, pos, Some("unit".to_string()))?;
            let (got_counter, got_factor, got_end) = scaled;
            if got_end + 5 > total {
                return None;
            }
            let push_hi = crate::span::at(&self.insns, got_end);
            let push_lo = crate::span::at(&self.insns, got_end + 1);
            let size = crate::span::at(&self.insns, got_end + 2);
            let push = crate::span::at(&self.insns, got_end + 3);
            let got_call = crate::span::at(&self.insns, got_end + 4);
            if push_hi.reloc
                || push_hi.raw.len() < 2
                || push_hi.raw[..2] != [0xff, 0xb5]
                || push_hi.raw.len() != 4
            {
                return None;
            }
            if push_lo.reloc
                || push_lo.raw.len() < 2
                || push_lo.raw[..2] != [0xff, 0xb5]
                || push_lo.raw.len() != 4
            {
                return None;
            }
            let got_base =
                u16::from_le_bytes([push_lo.raw[2], push_lo.raw[3]]) as i64;
            if u16::from_le_bytes([push_hi.raw[2], push_hi.raw[3]]) as i64
                != (got_base + 2) & 0xffff
            {
                return None;
            }
            counter = got_counter;
            factor = got_factor;
            end = got_end + 5;
            base = got_base;
            size_ins = size;
            push_size = push;
            call = got_call;
        } else {
            if pos + 3 > total {
                return None;
            }
            let size = crate::span::at(&self.insns, pos);
            let push = crate::span::at(&self.insns, pos + 1);
            let got_call = crate::span::at(&self.insns, pos + 2);
            if size.reloc || size.raw.first() != Some(&0xb8) || size.raw.len() != 3
            {
                return None;
            }
            if push.reloc || push.raw != [0x50] {
                return None;
            }
            let scaled = s1a::scaled_index(
                &self.insns,
                pos + 3,
                Some("unit".to_string()),
            )?;
            let (got_counter, got_factor, got_end) = scaled;
            if got_end + 2 > total {
                return None;
            }
            let store_lo = crate::span::at(&self.insns, got_end);
            let store_hi = crate::span::at(&self.insns, got_end + 1);
            if store_lo.reloc
                || store_lo.raw.len() < 2
                || store_lo.raw[..2] != [0x89, 0x85]
                || store_lo.raw.len() != 4
            {
                return None;
            }
            if store_hi.reloc
                || store_hi.raw.len() < 2
                || store_hi.raw[..2] != [0x89, 0x95]
                || store_hi.raw.len() != 4
            {
                return None;
            }
            let got_base =
                u16::from_le_bytes([store_lo.raw[2], store_lo.raw[3]]) as i64;
            if u16::from_le_bytes([store_hi.raw[2], store_hi.raw[3]]) as i64
                != (got_base + 2) & 0xffff
            {
                return None;
            }
            counter = got_counter;
            factor = got_factor;
            end = got_end + 2;
            base = got_base;
            size_ins = size;
            push_size = push;
            call = got_call;
        }
        if size_ins.reloc || size_ins.raw.len() != 3 {
            return None;
        }
        if push_size.reloc || push_size.raw != [0x50] {
            return None;
        }
        if call.id != X86_INS_LCALL || call.far_call.is_none() {
            return None;
        }
        let (seg, off) = call.far_call.unwrap();
        let shape = if Some(seg) == self.ctx.system_seg {
            self.ctx.helpers.get(&off)
        } else {
            None
        };
        let want = if dispose { "freemem" } else { "getmem" };
        if shape.is_none_or(|shape| shape.name != want) {
            return None;
        }
        let size = u16::from_le_bytes([size_ins.raw[1], size_ins.raw[2]]) as i64;
        let element = self.alloc_element(
            counter.1,
            counter.2,
            factor,
            base,
            size,
        )?;
        Some((element, end))
    }

    pub fn checked_loop_ok(
        &self, top: i64, test_pos: i64, stop_addr: i64,
    ) -> Result<bool, crate::span::ProbeArgsError> {
        if test_pos > self.insns.len() as i64 {
            return Err(crate::span::ProbeArgsError::Index);
        }
        Ok(self.loop_ok(top, test_pos, stop_addr))
    }

    /// Twin of the nested `loop_ok` (plus its `stop_addr`
    /// closing `_loop_exit_ok`): top/body sanity for repeats.
    pub fn loop_ok(&self, top: i64, test_pos: i64, stop_addr: i64) -> bool {
        self.loop_ok_with_entry(top, test_pos, stop_addr, false)
    }

    pub(crate) fn loop_ok_with_entry(
        &self, top: i64, test_pos: i64, stop_addr: i64, allow_entry: bool,
    ) -> bool {
        let top_pos = match self.by_addr.get(&top) {
            Some(pos) => *pos,
            None => return false,
        };
        if top_pos >= test_pos {
            return false;
        }
        let in_starts = self.found.flats.contains_key(&top)
            || self.found.conds.contains_key(&top)
            || self.found.ors.contains_key(&top)
            || self.ctx.profile.version != crate::compiler_profile::CompilerVersion::Tp70
                && (self.found.cases.contains_key(&top) || self.found.fors.contains_key(&top));
        if !in_starts && self.consumed.contains(&top_pos) {
            return false;
        }
        for m in top_pos..test_pos {
            let ins = crate::span::at(&self.insns, m);
            if let Some(target) = ins.branch_target {
                if (ins.id != X86_INS_CALL || has_pfx(&ins.raw, &[0xF2]))
                    && (target < top || target > stop_addr)
                    && target != self.ctx.body_end
                    && !(target > stop_addr && self.by_addr.contains_key(&target))
                {
                    return false;
                }
            }
            if let Some(origins) = self.jumpers.get(&ins.addr) {
                for origin in origins.iter() {
                    if origin < &top || origin >= &stop_addr {
                        match self.by_addr.get(origin) {
                            Some(opos) if self.consumed.contains(opos) => {}
                            // A preceding sentinel can jump to the first
                            // statement inside repeat. The flat statement
                            // retains its Pascal label for the assembler.
                            Some(&opos) if allow_entry && m == top_pos && *origin < top
                                && self.found.flats.contains_key(&top)
                                && matches!(self.insns[opos as usize].raw.as_slice(), [0xeb, _])
                                && !self.insns[opos as usize].reloc => {}
                            // A short JE can enter a repeat whose first
                            // statement is an if ending at the until test.
                            Some(&opos) if allow_entry && m == top_pos && *origin < top
                                && self.found.conds.get(&top).is_some_and(|row| {
                                    self.insns.get(test_pos as usize).is_some_and(|test| row.0 == test.addr)
                                })
                                && matches!(self.insns[opos as usize].raw.as_slice(), [0x74, _])
                                && !self.insns[opos as usize].reloc => {}
                            _ => return false,
                        }
                    }
                }
            }
        }
        let mut crossed = false;
        for (addr, (stop, _)) in self.found.flats.iter() {
            if top < *addr && *addr < stop_addr && stop_addr < *stop
                || *addr < top && top < *stop && *stop < stop_addr
            {
                crossed = true;
                break;
            }
        }
        if !crossed {
            for (addr, (target, _, _)) in self.found.conds.iter() {
                if top < *addr && *addr < stop_addr && stop_addr < *target
                    || *addr < top && top < *target && *target < stop_addr
                {
                    crossed = true;
                    break;
                }
            }
        }
        if !crossed {
            for (addr, (_, target, _)) in self.found.ors.iter() {
                if top < *addr && *addr < stop_addr && stop_addr < *target
                    || *addr < top && top < *target && *target < stop_addr
                {
                    crossed = true;
                    break;
                }
            }
        }
        if !crossed {
            for (_, (top2, stop2, _)) in self.found.repeats.iter() {
                if top < *top2 && *top2 < stop_addr && stop_addr < *stop2
                    || *top2 < top && top < *stop2 && *stop2 < stop_addr
                {
                    crossed = true;
                    break;
                }
            }
        }
        !crossed
    }

    /// Twin of the nested `_param_cond_text`: condition text
    /// for `cmp [bp+OFF], IMM ; jcc` on a parameter.
    pub fn param_cond_text(
        &self,
        first_pos: i64,
        jump_pos: i64,
    ) -> Option<String> {
        let jump = crate::span::at(&self.insns, jump_pos);
        let (rel, signed) = s1b_help::jcc_skip(jump.id, &jump.raw)?;
        let first = crate::span::at(&self.insns, first_pos);
        let text = format!("{} {}", first.mnemonic, first.op_str);
        let text = text.trim_end();
        let matched = s1b_help::param_cmp_pattern().captures(text)?;
        let width_s = matched.get(1).unwrap().as_str();
        let off_s = matched.get(2).unwrap().as_str();
        let neg_s = matched.get(3).map(|m| m.as_str());
        let imm_s = matched.get(4).unwrap().as_str();
        let off: i64 = if let Some(hex) = off_s.strip_prefix("0x") {
            i64::from_str_radix(hex, 16).ok()?
        } else {
            off_s.parse::<i64>().ok()?
        };
        let mut imm = if let Some(hex) = imm_s.strip_prefix("0x") {
            num_bigint::BigInt::parse_bytes(hex.as_bytes(), 16)?
        } else {
            num_bigint::BigInt::parse_bytes(imm_s.as_bytes(), 10)?
        };
        if neg_s.is_some() {
            imm = -imm;
        }
        let index = self
            .ctx
            .slots
            .iter()
            .enumerate()
            .find(|(_, slot)| {
                slot.offset == off && !slot.is_link && !slot.is_result
            })
            .map(|(k, _)| k)?;
        let slot = &self.ctx.slots[index];
        let name = s1b_help::param_slot_name(index as i64);
        if width_s == "byte" && slot.size != 2 {
            return None;
        }
        if width_s == "word" && slot.size != 2 {
            return None;
        }
        let zero = num_bigint::BigInt::from(0);
        if slot.typename == "Boolean" && imm == zero && signed.is_none() {
            if jump.id == X86_INS_JE && !has_pfx(&jump.raw, &[0xF2]) {
                return Some(name);
            }
            return Some(format!("not {name}"));
        }
        if slot.typename == "Char" && width_s == "byte" {
            if imm > num_bigint::BigInt::from(0xff) || signed == Some("s") {
                return None;
            }
            // Negative immediates raise in the original
            // (bytes() rejects them); Capstone renders
            // immediates unsigned, so real texts never reach
            // it - decline instead of raising here.
            let byte: u8 = imm.to_u8()?;
            return Some(format!(
                "{name} {rel} {}",
                s1b_help::pas_string_literal(&[byte])
            ));
        }
        if slot.typename == "Byte" && width_s == "byte" {
            if signed == Some("s") {
                // ShortInt changes the branch and the immediate's sign,
                // without widening the comparison or retyping the formal.
                let (_, disp, value, _, width, _, _, len) =
                    s1a::param_cmp_cond(&self.insns, first_pos)?;
                // A clamp stores the same bound back to the same byte.
                let store = self.insns.get(jump_pos as usize + 1)?;
                if slot.is_var || jump_pos != first_pos + 1 || disp != off
                    || jump.branch_target != Some(store.end()) || store.reloc
                    || store.raw.first() != Some(&0xc6) || store.raw[1] != first.raw[1] & 0xc7
                    || store.raw[2..] != first.raw[2..]
                    || width != 0 || (off <= 127) != (len == 6)
                {
                    return None;
                }
                return Some(format!("ShortInt({name}) {rel} {}", value as i8));
            }
            return Some(format!("{name} {rel} {imm}"));
        }
        if slot.typename == "Word" && width_s == "word" {
            if signed == Some("s") {
                return None;
            }
            return Some(format!("{name} {rel} {imm}"));
        }
        if slot.typename == "Integer" && width_s == "word" {
            if signed == Some("u") {
                return None;
            }
            if first.raw.len() == 4 && imm >= num_bigint::BigInt::from(0x80) {
                imm -= num_bigint::BigInt::from(0x100);
            } else if first.raw.len() == 5
                && imm >= num_bigint::BigInt::from(0x8000)
            {
                imm -= num_bigint::BigInt::from(0x10000);
            }
            return Some(format!("{name} {rel} {imm}"));
        }
        None
    }

    /// Twin of the nested `_real_store_at`: (ref, kind,
    /// length) for a word/byte/LongInt store.
    pub fn real_store_at(
        &self,
        pos: i64,
    ) -> Option<((String, i64), String, i64)> {
        if pos >= self.insns.len() as i64 {
            return None;
        }
        let ins = crate::span::at(&self.insns, pos);
        if ins.reloc {
            return None;
        }
        let raw = &ins.raw;
        let mut found: Option<((String, i64), i64)> = None;
        if raw.len() == 3 && raw[0] == 0xa3 {
            found = Some((
                ("mem".to_string(), u16::from_le_bytes([raw[1], raw[2]]) as i64),
                2,
            ));
        } else if raw.len() == 3 && raw[0] == 0xa2 {
            found = Some((
                ("mem".to_string(), u16::from_le_bytes([raw[1], raw[2]]) as i64),
                1,
            ));
        } else if raw.len() == 4 && (raw[..2] == [0x89, 0x06] || raw[..2] == [0x88, 0x06]) {
            found = Some((
                ("mem".to_string(), u16::from_le_bytes([raw[2], raw[3]]) as i64),
                if raw[0] == 0x89 { 2 } else { 1 },
            ));
        } else if raw.len() == 3 && (raw[..2] == [0x89, 0x46] || raw[..2] == [0x88, 0x46]) {
            found = Some((
                ("frame".to_string(), raw[2] as i8 as i64),
                if raw[0] == 0x89 { 2 } else { 1 },
            ));
        } else if raw.len() == 4 && (raw[..2] == [0x89, 0x86] || raw[..2] == [0x88, 0x86]) {
            found = Some((
                (
                    "frame".to_string(),
                    i16::from_le_bytes([raw[2], raw[3]]) as i64,
                ),
                if raw[0] == 0x89 { 2 } else { 1 },
            ));
        } else if raw.len() >= 2 && raw[..2] == [0xc4, 0x7e] && raw.len() == 3 {
            found = Some((("far".to_string(), raw[2] as i8 as i64), 2));
        } else if raw.len() >= 2 && raw[..2] == [0xc4, 0xbe] && raw.len() == 4 {
            found = Some((
                (
                    "far".to_string(),
                    i16::from_le_bytes([raw[2], raw[3]]) as i64,
                ),
                2,
            ));
        }
        let ((tag, val), width) = found?;
        if tag == "far" {
            if pos + 1 >= self.insns.len() as i64 {
                return None;
            }
            let st = crate::span::at(&self.insns, pos + 1);
            if st.reloc || st.raw != [0x26, 0x89, 0x05] {
                return None;
            }
            if pos + 2 < self.insns.len() as i64
                && crate::span::at(&self.insns, pos + 2).raw
                    == [0x26, 0x89, 0x55, 0x02]
            {
                return Some(((tag, val), "longint".to_string(), 3));
            }
            return Some(((tag, val), "word".to_string(), 2));
        }
        if width == 2 && pos + 1 < self.insns.len() as i64 {
            let hi = crate::span::at(&self.insns, pos + 1);
            if !hi.reloc
                && (hi.raw.len() >= 2
                    && (hi.raw[..2] == [0x89, 0x16]
                        || hi.raw[..2] == [0x89, 0x56]
                        || hi.raw[..2] == [0x89, 0x96]))
            {
                let hraw = &hi.raw;
                let href: (String, i64);
                if hraw[..2] == [0x89, 0x16] && hraw.len() == 4 {
                    href = (
                        "mem".to_string(),
                        u16::from_le_bytes([hraw[2], hraw[3]]) as i64,
                    );
                } else if hraw[..2] == [0x89, 0x56] && hraw.len() == 3 {
                    href = ("frame".to_string(), hraw[2] as i8 as i64);
                } else {
                    // No length gate in the original: short
                    // raws pad with zeros like from_bytes.
                    let lo = *hraw.get(2).unwrap_or(&0);
                    let hi_byte = *hraw.get(3).unwrap_or(&0);
                    href = (
                        "frame".to_string(),
                        i16::from_le_bytes([lo, hi_byte]) as i64,
                    );
                }
                if href.0 == tag && href.1 == val + 2 {
                    return Some(((tag, val), "longint".to_string(), 2));
                }
            }
        }
        Some((
            (tag, val),
            if width == 2 { "word".to_string() } else { "byte".to_string() },
            1,
        ))
    }

    /// Twin of the nested `else_tail_ok`: (else_start, join,
    /// tail_start) for a then-tail plus single else.
    pub fn else_tail_ok(
        &self,
        _first_addr: i64,
        body_start: i64,
        else_start: i64,
    ) -> Option<(i64, i64, i64)> {
        if else_start == self.ctx.body_end {
            return None;
        }
        let tail_pos = *self.by_addr.get(&else_start)?;
        if tail_pos == 0 {
            return None;
        }
        let tail_pos = tail_pos - 1;
        let tail = crate::span::at(&self.insns, tail_pos);
        if tail.addr < body_start
            || (tail.id != X86_INS_JMP || has_pfx(&tail.raw, &[0xF2]))
            || tail.reloc
            || tail.branch_target.is_none()
        {
            return None;
        }
        let join = tail.branch_target.unwrap();
        if join == else_start
            || join == self.ctx.body_end
            || !self.by_addr.contains_key(&join)
        {
            return None;
        }
        let disp = join - (tail.addr + tail.raw.len() as i64);
        if tail.raw.first() == Some(&0xeb) {
            if disp.abs() > 127 {
                return None;
            }
        } else if disp.abs() <= 127 {
            return None;
        }
        if self.consumed.contains(&tail_pos)
            || self.found.flats.contains_key(&tail.addr)
            || self.found.conds.contains_key(&tail.addr)
            || self.found.ors.contains_key(&tail.addr)
            || self.found.gotos.contains_key(&tail.addr)
            || self.found.repeats.contains_key(&tail.addr)
        {
            return None;
        }
        let epos = *self.by_addr.get(&else_start)?;
        let jpos = self.by_addr.get(&join).copied().unwrap_or(self.insns.len() as i64);
        if !(epos < jpos) {
            return None;
        }
        for m in epos..jpos {
            let ins = crate::span::at(&self.insns, m);
            if (ins.id == X86_INS_RET && !has_pfx(&ins.raw, &[0xF2, 0xF3]))
                || (ins.id == X86_INS_RETF && !has_pfx(&ins.raw, &[0xF2]))
                || ins.id == X86_INS_IRET
            {
                return None;
            }
            if ins.branch_target.is_some()
                && (ins.id != X86_INS_CALL || has_pfx(&ins.raw, &[0xF2]))
                && ins.id != X86_INS_LCALL
            {
                return None;
            }
            if ins.addr != else_start && self.jumpers.contains_key(&ins.addr) {
                return None;
            }
        }
        Some((else_start, join, tail.addr))
    }

    /// Twin of the nested `or_chain_ok`: edge rules for a
    /// committed or-style header.
    pub fn or_chain_ok(
        &self,
        pos: i64,
        stop: i64,
        _body: i64,
        join: i64,
        header_stop: i64,
    ) -> bool {
        let mut taken = Vec::new();
        for k in pos..stop {
            taken.push(crate::span::at(&self.insns, k).addr);
        }
        for addr in taken.iter().skip(1) {
            if let Some(origins) = self.jumpers.get(addr) {
                for origin in origins.iter() {
                    let opos = self.by_addr.get(origin).copied();
                    if opos.is_some_and(|p| pos <= p && p < stop) {
                        continue;
                    }
                    if opos.is_some_and(|p| self.consumed.contains(&p)) {
                        continue;
                    }
                    return false;
                }
            }
        }
        let join_pos =
            self.by_addr.get(&join).copied().unwrap_or(self.insns.len() as i64);
        let mut m = stop;
        while m < join_pos {
            if m >= self.insns.len() as i64 {
                break;
            }
            let ins = crate::span::at(&self.insns, m);
            if ins.addr >= join {
                break;
            }
            if let Some(target) = ins.branch_target {
                if (ins.id != X86_INS_CALL || has_pfx(&ins.raw, &[0xF2]))
                    && (target < header_stop || target > join)
                    && !((ins.id == X86_INS_JMP && !has_pfx(&ins.raw, &[0xF2]))
                        && ins.addr + ins.raw.len() as i64 == join
                        && target > join)
                {
                    return false;
                }
            }
            if let Some(origins) = self.jumpers.get(&ins.addr) {
                let first_addr = crate::span::at(&self.insns, pos).addr;
                for origin in origins.iter() {
                    if origin < &first_addr || origin >= &join {
                        return false;
                    }
                }
            }
            m += 1;
        }
        let first_addr = crate::span::at(&self.insns, pos).addr;
        for (addr, (stop, _)) in self.found.flats.iter() {
            if first_addr < *addr && *addr < join && join < *stop
                || *addr < first_addr && first_addr < *stop && *stop < join
            {
                return false;
            }
        }
        for (addr, (target, _, _)) in self.found.conds.iter() {
            if first_addr < *addr && *addr < join && join < *target
                || *addr < first_addr && first_addr < *target && *target < join
            {
                return false;
            }
        }
        for (addr, (_, target, _)) in self.found.ors.iter() {
            if first_addr < *addr && *addr < join && join < *target
                || *addr < first_addr && first_addr < *target && *target < join
            {
                return false;
            }
        }
        for (_, (top2, stop2, _)) in self.found.repeats.iter() {
            if first_addr < *top2 && *top2 < join && join < *stop2
                || *top2 < first_addr && first_addr < *stop2 && *stop2 < join
            {
                return false;
            }
        }
        true
    }

    /// Twin of the nested `_calldef_chain`: (temp, parts,
    /// dst kind, dst, maxlen, length) for a call-opened
    /// string chain. Parts ride as a Val list (tag-headed
    /// tuples, exactly like the original).
    pub fn calldef_chain(
        &mut self,
        pos: i64,
    ) -> Option<(i64, crate::span::Val, String, crate::span::Val, i64, i64)>
    {
        use crate::span::Val;
        if self.ret_plus.is_empty() {
            return None;
        }
        let hit = std::panic::catch_unwind(|| {
            s1a::str_expr_calldef(
                &self.insns,
                pos,
                &self.span_set,
                &self.ret_plus,
                &self.helper_names,
                Some(self.ctx.paragraph),
            )
        })
        .ok()
        .flatten()?;
        let (temp, target, args, deflen) = hit;
        let slots = self.ctx.params.get(&target)?;
        if slots.iter().find(|s| s.is_result).is_none_or(|s| {
            s.typename != "string"
        }) {
            return None;
        }
        let declarable: Vec<ParamSlotMirror> = slots
            .iter()
            .filter(|s| !s.is_link && !s.is_result)
            .cloned()
            .collect();
        if args.len() as i64 - 1 != declarable.len() as i64 {
            return None;
        }
        let mut texts = Vec::new();
        let mut cursor = pos + 3;
        for (slot, (kind, pushes, _)) in
            declarable.iter().zip(args.iter().skip(1))
        {
            if (slot.size == 2 && (*kind, *pushes) != ("word", 1))
                || ((slot.size == 4 || slot.size == 6)
                    && (*kind, *pushes) != ("far", 2)
                    && (*kind, *pushes) != ("long", 2))
            {
                return None;
            }
            let text = s1b_help::param_arg_text(
                &self.insns,
                cursor,
                slot,
                &self.ctx.variables,
                &self.ctx.record_text,
                &self.ctx.prefix,
                &mut self.found.order,
                Some(&self.ctx.frame_locals),
                &self.ctx.slots,
                Some(&self.ctx.table_layouts),
                Some(&self.ctx.frame_caps),
                Some(&self.ctx.string_caps),
                Some(&mut self.ctx.vrelax),
                None,
                None,
            )?;
            texts.push(Val::Str(text));
            if *kind == "word" {
                if crate::span::at(&self.insns, cursor).id == X86_INS_MOV {
                    cursor += 2;
                } else {
                    cursor += 1;
                }
            } else {
                cursor += 3;
            }
        }
        let mut parts = vec![Val::Tuple(vec![
            Val::Str("call".to_string()),
            Val::Int(target),
            Val::Tuple(texts),
        ])];
        let mut apos = crate::m1::adv_chain(&self.insns, pos, deflen)?;
        loop {
            let got = std::panic::catch_unwind(|| {
                crate::m1::str_expr_append(
                    &self.insns,
                    &self.probe_ctx,
                    apos,
                )
            })
            .ok()
            .flatten();
            let Some((part, alen)) = got else {
                break;
            };
            apos = crate::m1::adv_chain(&self.insns, apos, alen)?;
            parts.push(part.val());
        }
        let (dst, maxlen, taillen) = std::panic::catch_unwind(|| {
            crate::m1::str_expr_tail_for_dialect(&self.insns, &self.probe_ctx, apos, self.ctx.g_plus)
        })
        .ok()
        .flatten()?;
        let stop = crate::m1::adv_chain(&self.insns, apos, taillen)?;
        let (dst_kind, dst_val) = match dst {
            crate::m1::TailDst::Chain(kind, value) => {
                (kind.to_string(), Val::Int(value))
            }
            crate::m1::TailDst::Table(part) => (
                "table".to_string(),
                crate::m1::table_part_val("table", part),
            ),
            crate::m1::TailDst::Farray(folded, stride, (space, ident)) => (
                "farray".to_string(),
                Val::Tuple(vec![
                    Val::Int(folded),
                    Val::Int(stride),
                    Val::Tuple(vec![
                        Val::Str(space.to_string()),
                        Val::Int(ident),
                    ]),
                ]),
            ),
            crate::m1::TailDst::Ptable(part) => (
                "ptable".to_string(),
                crate::m1::ptable7_val(part),
            ),
        };
        let length: i64 = self.insns[pos as usize..stop as usize]
            .iter()
            .map(|ins| ins.raw.len() as i64)
            .sum();
        Some((temp, Val::List(parts), dst_kind, dst_val, maxlen, length))
    }

    /// Twin of the nested `_index_text`: copy index/count
    /// operand spelling. Values ride as Vals (the shapes are
    /// genuinely heterogeneous: nested minu pairs, farray
    /// idents); malformed shapes decline.
    pub fn index_text(
        &self,
        kind: &str,
        val: &crate::span::Val,
        length_ok: bool,
    ) -> Option<String> {
        use crate::span::Val;
        fn as_int(val: &Val) -> Option<i64> {
            match val {
                Val::Int(n) => Some(*n),
                _ => None,
            }
        }
        fn as_str(val: &Val) -> Option<&str> {
            match val {
                Val::Str(s) => Some(s.as_str()),
                _ => None,
            }
        }
        fn as_tuple(val: &Val) -> Option<&Vec<Val>> {
            match val {
                Val::Tuple(items) => Some(items),
                _ => None,
            }
        }
        if kind == "imm" {
            return Some(as_int(val)?.to_string());
        }
        if kind == "adj2" {
            let items = as_tuple(val)?;
            if items.len() != 5 {
                return None;
            }
            let base = self.index_text(
                "adj",
                &Val::Tuple(vec![
                    items[0].clone(),
                    items[1].clone(),
                    items[2].clone(),
                    items[4].clone(),
                ]),
                length_ok,
            )?;
            let steps = as_int(&items[3])?;
            if steps > 0 {
                return Some(format!(
                    "{}{}{}",
                    "Succ(".repeat(steps as usize),
                    base,
                    ")".repeat(steps as usize)
                ));
            }
            if steps < 0 {
                return Some(format!(
                    "{}{}{}",
                    "Pred(".repeat((-steps) as usize),
                    base,
                    ")".repeat((-steps) as usize)
                ));
            }
            return Some(base);
        }
        if kind == "sub2" || kind == "sub2a" {
            let items = as_tuple(val)?;
            let (minu, rest, adjust) = if kind == "sub2" {
                if items.len() != 2 {
                    return None;
                }
                (&items[0], &items[1], None)
            } else {
                if items.len() != 3 {
                    return None;
                }
                (&items[0], &items[1], Some(as_int(&items[2])?))
            };
            let minu_items = as_tuple(minu)?;
            if minu_items.len() != 2 {
                return None;
            }
            let minuend = self.index_text(
                as_str(&minu_items[0])?,
                &minu_items[1],
                length_ok,
            )?;
            let sub_items = as_tuple(rest)?;
            if sub_items.len() != 2 {
                return None;
            }
            let subtrahend = self.index_text(
                "adj",
                &Val::Tuple(vec![
                    sub_items[0].clone(),
                    sub_items[1].clone(),
                    Val::Int(0),
                    Val::Str("byte".to_string()),
                ]),
                length_ok,
            )?;
            if kind == "sub2" {
                return Some(format!("{minuend} - {subtrahend}"));
            }
            return Some(format!("{minuend} - {subtrahend} + {}", adjust?));
        }
        if kind == "local" {
            let entry = self.ctx.frame_locals.get(&as_int(val)?)?;
            if entry.1 != "word" && entry.1 != "integer" {
                return None;
            }
            return Some(entry.0.clone());
        }
        if kind == "adj" {
            let items = as_tuple(val)?;
            if items.len() != 4 {
                return None;
            }
            let space = as_str(&items[0])?;
            let adjust = as_int(&items[2])?;
            let cell = as_str(&items[3])?;
            let name;
            if space == "farray" {
                if !length_ok || cell != "byte" {
                    return None;
                }
                let ident = as_tuple(&items[1])?;
                if ident.len() != 3 {
                    return None;
                }
                let counter_items = as_tuple(&ident[2])?;
                if counter_items.len() != 2 {
                    return None;
                }
                let elem = s1b_help::frame_array_element(
                    &self.ctx,
                    as_int(&ident[0])?,
                    as_int(&ident[1])?,
                    as_str(&counter_items[0])?,
                    as_int(&counter_items[1])?,
                )?;
                name = format!("Length({elem})");
            } else if space == "local" {
                let ident = as_int(&items[1])?;
                match self.ctx.frame_locals.get(&ident) {
                    Some(entry) if entry.1 == cell => {
                        name = entry.0.clone();
                    }
                    _ => {
                        if !length_ok || cell != "byte" {
                            return None;
                        }
                        let resolved = self.frame_string(ident)?;
                        name = format!("Length({})", resolved.1);
                    }
                }
            } else {
                let ident = as_int(&items[1])?;
                match self.ctx.variables.get(&ident) {
                    Some(var) if var.1 == cell => {
                        name = format!("{}{}", self.ctx.prefix, var.0);
                    }
                    _ => {
                        let var = self.ctx.variables.get(&ident)?;
                        if !length_ok || var.1 != "string" || cell != "byte" {
                            return None;
                        }
                        name = format!("Length({}{})", self.ctx.prefix, var.0);
                    }
                }
            }
            if adjust > 0 {
                return Some(format!("{name} + {adjust}"));
            }
            if adjust < 0 {
                return Some(format!("{name} - {}", -adjust));
            }
            return Some(name);
        }
        let var = self.ctx.variables.get(&as_int(val)?)?;
        if var.1 != "word" && var.1 != "integer" {
            return None;
        }
        Some(format!("{}{}", self.ctx.prefix, var.0))
    }

    /// Twin of the nested `far_then_body_ok`: straight-line
    /// far body for a guard-to-then flip.
    pub fn far_then_body_ok(
        &self,
        first_addr: i64,
        body_start: i64,
        join: i64,
    ) -> bool {
        if !(body_start < join) {
            return false;
        }
        if join != self.ctx.body_end && !self.by_addr.contains_key(&join) {
            return false;
        }
        let start_pos = match self.by_addr.get(&body_start) {
            Some(pos) => *pos,
            None => return false,
        };
        let stop_pos =
            self.by_addr.get(&join).copied().unwrap_or(self.insns.len() as i64);
        let mut m = start_pos;
        while m < stop_pos {
            if m >= self.insns.len() as i64 {
                break;
            }
            let ins = crate::span::at(&self.insns, m);
            if ins.addr >= join {
                break;
            }
            if (ins.id == X86_INS_RET && !has_pfx(&ins.raw, &[0xF2, 0xF3]))
                || (ins.id == X86_INS_RETF && !has_pfx(&ins.raw, &[0xF2]))
                || ins.id == X86_INS_IRET
            {
                return false;
            }
            if let Some(target) = ins.branch_target {
                if (ins.id != X86_INS_CALL || has_pfx(&ins.raw, &[0xF2]))
                    && ins.id != X86_INS_LCALL
                    && (target < body_start || target > join)
                    && Some(target) != Some(self.ctx.body_end)
                    && !(target > join && self.by_addr.contains_key(&target))
                {
                    return false;
                }
            }
            if let Some(origins) = self.jumpers.get(&ins.addr) {
                for origin in origins.iter() {
                    if origin < &first_addr || origin >= &join {
                        return false;
                    }
                }
            }
            m += 1;
        }
        let end_pos =
            self.by_addr.get(&join).copied().unwrap_or(self.insns.len() as i64);
        let mut m = start_pos;
        while m < end_pos {
            if m >= self.insns.len() as i64 {
                break;
            }
            if crate::span::at(&self.insns, m).addr >= join {
                break;
            }
            let mut ochain = std::panic::catch_unwind(|| {
                s1a::or_chain(&self.insns, m, &self.helper_names, false)
            })
            .ok()
            .flatten();
            if ochain.is_none()
                && (!self.ctx.frame_locals.is_empty()
                    || !self.ctx.param_temps.is_empty())
            {
                ochain = std::panic::catch_unwind(|| {
                    s1a::or_chain(&self.insns, m, &self.helper_names, true)
                })
                .ok()
                .flatten();
            }
            if let Some((_, ohead, otarget, _)) = ochain {
                if ohead > join || otarget > join {
                    return false;
                }
            }
            let nchain = std::panic::catch_unwind(|| {
                s1a::num_or_chain(&self.insns, m)
            })
            .ok()
            .flatten();
            if let Some((_, obody, ojoin, _)) = nchain {
                if obody > join || ojoin > join {
                    return false;
                }
            }
            m += 1;
        }
        for (addr, (stop, _)) in self.found.flats.iter() {
            if first_addr < *addr && *addr < join && join < *stop
                || *addr < first_addr && first_addr < *stop && *stop < join
            {
                return false;
            }
        }
        for (addr, (target, _, _)) in self.found.conds.iter() {
            if first_addr < *addr && *addr < join && join < *target
                || *addr < first_addr && first_addr < *target && *target < join
            {
                return false;
            }
        }
        for (addr, (_, target, _)) in self.found.ors.iter() {
            if first_addr < *addr && *addr < join && join < *target
                || *addr < first_addr && first_addr < *target && *target < join
            {
                return false;
            }
        }
        for (_, (top2, stop2, _)) in self.found.repeats.iter() {
            if first_addr < *top2 && *top2 < join && join < *stop2
                || *top2 < first_addr && first_addr < *stop2 && *stop2 < join
            {
                return false;
            }
        }
        true
    }

    /// Twin of the nested `_longexpr_text`: statement source
    /// for one long_expr_chain tree.
    pub fn longexpr_text(
        &mut self,
        node: &s1a::LongNode,
    ) -> Option<String> {
        match node {
            s1a::LongNode::Mem(off, op, konst, widen) => {
                let entry = self.ctx.variables.get(off)?;
                if widen == "cwd" {
                    if entry.1 != "word" && entry.1 != "integer" {
                        return None;
                    }
                    let value = if *konst >= 0x8000 {
                        konst - 0x10000
                    } else {
                        *konst
                    };
                    let mut text =
                        s1b_help::var_text(&self.ctx, *off, entry);
                    if !op.is_empty() {
                        text += &format!(" {op} {value}");
                    }
                    if entry.1 == "word" {
                        text = format!("Integer({text})");
                    }
                    return Some(text);
                }
                if entry.1 != "word" {
                    return None;
                }
                Some(s1b_help::var_text(&self.ctx, *off, entry))
            }
            s1a::LongNode::Const(value) => Some(
                if *value >= 0x8000 {
                    (value - 0x10000).to_string()
                } else {
                    value.to_string()
                },
            ),
            s1a::LongNode::Random(kind, value, shl, computed, addend) => {
                let mut limit;
                if kind == "imm" {
                    limit = value.to_string();
                } else {
                    let entry = self.ctx.variables.get(value)?;
                    if entry.1 != "word" && entry.1 != "integer" {
                        return None;
                    }
                    limit = s1b_help::var_text(&self.ctx, *value, entry);
                    if *shl != 0 {
                        limit += " * 2";
                    }
                    if *computed != 0 {
                        limit += &format!(" + {computed}");
                    }
                }
                let mut text = format!("Random({limit})");
                if *addend != 0 {
                    text = format!("({text} + {addend})");
                }
                Some(text)
            }
            s1a::LongNode::HelperCall(name) => Some(name.clone()),
            s1a::LongNode::FMem(off) => {
                let entry = self.ctx.variables.get(off)?;
                if entry.1 != "integer" {
                    return None;
                }
                Some(s1b_help::var_text(&self.ctx, *off, entry))
            }
            s1a::LongNode::Param(disp, op, konst) => {
                let (mut text, slot) = s1b_help::value_param(&self.ctx, *disp)?;
                if slot.size != 2 {
                    return None;
                }
                if !op.is_empty() {
                    let value = if *konst >= 0x8000 {
                        konst - 0x10000
                    } else {
                        *konst
                    };
                    text += &format!(" {op} {value}");
                }
                if slot.typename.to_lowercase() == "word" {
                    text = format!("Integer({text})");
                }
                Some(text)
            }
            s1a::LongNode::ByteProd(off, factor, signed) => {
                let entry = self.ctx.variables.get(off)?;
                if *signed {
                    if entry.1 != "byte" && entry.1 != "shortint" {
                        return None;
                    }
                    let mut base =
                        s1b_help::var_text(&self.ctx, *off, entry);
                    if entry.1 == "byte" {
                        base = format!("ShortInt({base})");
                    }
                    Some(format!("{factor} * {base}"))
                } else {
                    if entry.1 != "byte" {
                        return None;
                    }
                    let base = s1b_help::var_text(&self.ctx, *off, entry);
                    Some(format!("{factor} * {base}"))
                }
            }
            s1a::LongNode::FuncCall(target, args) => {
                let slots = self.ctx.params.get(target)?;
                let declarable: Vec<ParamSlotMirror> = slots
                    .iter()
                    .filter(|s| !s.is_link && !s.is_result)
                    .cloned()
                    .collect();
                if declarable.len() != args.len() {
                    return None;
                }
                let mark = self.found.order.len();
                let mut items = Vec::new();
                for (slot, (kind, pushes, start)) in
                    declarable.iter().zip(args.iter())
                {
                    // A direct word push to a Word formal reads two bytes.
                    // A named Byte here would recompile with a widening load.
                    if let Some([0xff, 0x36, lo, hi]) = self.insns.get(*start as usize).map(|i| i.raw.as_slice()) {
                        let off = i64::from(u16::from_le_bytes([*lo, *hi]));
                        if slot.typename == "Word" && self.ctx.variables.get(&off)
                            .is_none_or(|(_, ty)| !matches!(ty.as_str(), "integer" | "word"))
                        {
                            self.found.order.truncate(mark);
                            return None;
                        }
                    }
                    if slot.size != 2
                        || kind.as_str() != "word"
                        || *pushes != 1
                    {
                        self.found.order.truncate(mark);
                        return None;
                    }
                    let text = match s1b_help::param_arg_text(
                        &self.insns,
                        *start,
                        slot,
                        &self.ctx.variables,
                        &self.ctx.record_text,
                        &self.ctx.prefix,
                        &mut self.found.order,
                        Some(&self.ctx.frame_locals),
                        &self.ctx.slots,
                        Some(&self.ctx.table_layouts),
                        Some(&self.ctx.frame_caps),
                        Some(&self.ctx.string_caps),
                        Some(&mut self.ctx.vrelax),
                        None,
                        None,
                    ) {
                        Some(text) => text,
                        None => {
                            self.found.order.truncate(mark);
                            return None;
                        }
                    };
                    items.push(text);
                }
                let name = s1b_help::own_name(&self.ctx, *target);
                if items.is_empty() {
                    return Some(name);
                }
                Some(format!("{name}({})", items.join(", ")))
            }
            s1a::LongNode::Bin(op, left, right) => {
                let ltext = self.longexpr_text(left)?;
                let mut rtext = self.longexpr_text(right)?;
                if matches!(
                    right.as_ref(),
                    s1a::LongNode::Bin(_, _, _) | s1a::LongNode::Adj(_, _, _)
                ) {
                    rtext = format!("({rtext})");
                }
                Some(format!("{ltext} {op} {rtext}"))
            }
            s1a::LongNode::Adj(op, konst, sub) => {
                let stext = self.longexpr_text(sub)?;
                let value = if *konst >= 0x8000 {
                    konst - 0x10000
                } else {
                    *konst
                };
                Some(format!("{stext} {op} {value}"))
            }
        }
    }

    /// Twin of the nested `_frame_upcase_text`: upcase source
    /// spelling for a frame byte cell.
    pub fn frame_upcase_text(&self, depth: i64) -> Option<String> {
        if let Some(entry) = self.ctx.frame_locals.get(&depth) {
            if entry.1 == "byte" || entry.1 == "shortint" {
                return s1a::upcase_text(Some((
                    entry.0.clone(),
                    entry.1.clone(),
                )));
            }
        }
        let mut best: Option<(i64, String, i64)> = None;
        for (cell, (name, kind)) in self.ctx.frame_locals.iter() {
            if kind != "string" {
                continue;
            }
            let index = cell - depth;
            let cap =
                self.ctx.frame_caps.get(cell).copied().unwrap_or(0xff).min(255);
            if (1..=cap).contains(&index)
                && best.as_ref().map_or(true, |(best_cell, _, _)| {
                    *cell < *best_cell
                })
            {
                best = Some((*cell, name.clone(), index));
            }
        }
        for (cell, name) in self.ctx.param_temps.iter() {
            let index = cell - depth;
            if (1..=255).contains(&index)
                && best.as_ref().map_or(true, |(best_cell, _, _)| {
                    *cell < *best_cell
                })
            {
                best = Some((*cell, name.clone(), index));
            }
        }
        let (_, name, index) = best?;
        let full = format!("{name}[{index}]");
        Some(format!("  {full} := UpCase({full});"))
    }
}

#[cfg(all(test, not(feature = "python")))]
#[path = "../../tests/native_helpers/nested.rs"]
mod native_nested_helpers;
