//! TPC 7.0 G+: a var Byte also indexes three-byte rows at its own address.
//! See tests/native_self_index_call.rs for the two static-link sequences.
use crate::s1b::{Engine, SpanCtx, STATEMENT_CAP};
use crate::s1b_help::{own_name, param_slot_name};
use crate::s6::MInsn;

#[path = "self_index_words.rs"]
mod self_index_words;
#[path = "guarded_sibling.rs"]
mod guarded_sibling;
#[path = "sibling_word.rs"]
mod sibling_word;

const PARENT: [u8; 3] = [0x8b, 0x7e, 4];

fn field(code: &[MInsn], outer: bool) -> Option<(i64, u8)> {
    let [les, index, clear, save, shift, add, base, load, push] = code else { return None };
    let offset = match (outer, les.raw.as_slice()) {
        (false, [0xc4, 0x7e, d]) | (true, [0x36, 0xc4, 0x7d, d]) if *d < 128 => i64::from(*d),
        _ => return None,
    };
    if index.raw != [0x26, 0x8a, 5] || clear.raw != [0x30, 0xe4]
        || save.raw != [0x8b, 0xf0] || shift.raw != [0xd1, 0xe0]
        || add.raw != [1, 0xf0] || base.raw != [3, 0xf8] || push.raw != [0x50]
    {
        return None;
    }
    let column = match load.raw.as_slice() {
        [0x26, 0x8a, 5] => 0,
        [0x26, 0x8a, 0x45, d @ 1..=2] => *d,
        _ => return None,
    };
    Some((offset, column))
}

// LEA contributes a word to the frame inventory, even when it passes
// the address to a var Byte sibling. Require signed byte consumers and
// reject any independent read of the high byte or the whole slot.
fn signed_byte_body(code: &[MInsn], owner: i64, ctx: &SpanCtx) -> bool {
    let mut signed = false;
    for (i, ins) in code.iter().enumerate() {
        for (off, width) in crate::param_recovery::parameter_operands(ins) {
            if off >= 8 || off + width <= 6 { continue; }
            if off != 6 || ins.reloc { return false; }
            if width == 1 {
                signed |= ins.raw == [0x8a, 0x46, 6] && code.get(i + 1).is_some_and(|n| n.raw == [0x98]);
                continue;
            }
            let Some([lea, ss, di, parent, link, call]) = code.get(i..i + 6) else { return false };
            let Some(target) = call.branch_target else { return false };
            if lea.raw != [0x8d, 0x7e, 6] || ss.raw != [0x16] || di.raw != [0x57]
                || parent.raw != PARENT || link.raw != [0x57] || call.raw.first() != Some(&0xe8)
                || ctx.nested_owners.get(&target) != Some(&owner)
                || !matches!(ctx.params.get(&target).map(Vec::as_slice), Some([arg, hidden])
                    if arg.is_var && arg.typename == "Byte" && arg.size == 4 && hidden.is_link)
            {
                return false;
            }
        }
    }
    signed
}

impl Engine {
    // The owner pushes AL without widening, then BP. Reconcile this
    // with the child's byte-only frame accesses before rendering either.
    pub(crate) fn refine_row_parameters(bodies: &[crate::exe::LinkedProcedureBody], ctx: &mut SpanCtx) {
        for caller in bodies {
            for w in caller.instructions.windows(11) {
                if w[9].raw != [0x55] || w[10].raw.first() != Some(&0xe8) { continue; }
                let Some(target) = w[10].branch_target else { continue };
                if ctx.nested_owners.get(&target) != Some(&caller.start) || ctx.results.contains_key(&target)
                    || !matches!(ctx.params.get(&target).map(Vec::as_slice), Some([arg, link])
                        if link.is_link && link.offset == 4 && arg.offset == 6 && arg.size == 2
                            && !arg.is_var && !arg.is_result && !arg.is_link && arg.typename == "Integer")
                {
                    continue;
                }
                let Some((offset, _)) = field(&w[..9], false) else { continue };
                if w.iter().any(|i| i.reloc) || !ctx.params.get(&caller.start).is_some_and(|slots| {
                    slots.iter().any(|s| s.offset == offset && s.is_var && s.size == 4 && s.typename == "Byte")
                }) { continue; }
                let Some(child) = bodies.iter().find(|b| b.start == target) else { continue };
                if signed_byte_body(&child.instructions, caller.start, ctx) {
                    ctx.params[&target][0].typename = "ShortInt".into();
                }
            }
        }
    }

    fn row_callee(&self, call: &MInsn, owner: i64, inner: bool, arity: usize) -> Option<String> {
        self.row_target(call, owner, inner.then_some("Boolean"), arity, None)
    }

    fn row_target(&self, call: &MInsn, owner: i64, result: Option<&str>, arity: usize, last: Option<&str>) -> Option<String> {
        let target = call.branch_target?;
        let slots = self.ctx.params.get(&target)?;
        let (link, args) = slots.split_last()?;
        if !matches!(call.raw.as_slice(), [0xe8, _, _])
            || self.ctx.nested_owners.get(&target) != Some(&owner)
            || !self.span_set.contains(&target) || target >= self.own_start()?
            || self.ctx.results.get(&target).map(String::as_str) != result
            || self.ctx.declined_calls.contains_key(&call.addr)
            || !link.is_link || link.offset != 4 || link.size != 2 || link.is_result || link.is_var
            || args.len() != arity || args.iter().rev().enumerate().any(|(i, s)| {
                s.offset != 6 + 2 * i as i64 || s.size != 2 || s.is_var || s.is_result || s.is_link
                    || match (i, last) {
                        (0, Some(kind)) => s.typename != kind,
                        _ => !matches!(s.typename.as_str(), "Byte" | "ShortInt"),
                    }
            })
        {
            return None;
        }
        Some(own_name(&self.ctx, target))
    }

    // Adjacent field reads can leave the parent's var parameter in ES:DI.
    // Only consume the new expression when the load was shared.
    fn sibling_row_store(&mut self, pos: i64, retained: bool) -> Option<i64> {
        let base = if retained { self.live_far_base(pos)? } else { self.far_base(pos)? };
        if base.hops != 1 || retained && base.end >= pos {
            return None;
        }
        if retained {
            // An intervening asm block makes TPC reload the pointer.
            let addr = self.insns[base.start as usize].addr;
            if self.found.flats.get(&addr)?.0 != self.insns[pos as usize].addr {
                return None;
            }
        }
        let field = self.triple_member_at(&base, if retained { pos } else { base.end })?;
        let (name, view) = field.view?;
        let at = field.load + 1;
        let [push, parent, link, call, next, ..] = self.insns.get(at..)? else { return None };
        if push.raw != [0x50] || parent.raw != PARENT || link.raw != [0x57] {
            return None;
        }
        let owner = *self.ctx.nested_owners.get(&self.own_start()?)?;
        let function = self.row_callee(call, owner, true, 1)?;
        let (store, opcode, cast, kinds) = if next.raw == [0x98] {
            (at + 5, 0x89, "ShortInt", &["integer", "word"])
        } else {
            (at + 4, 0x88, "Ord", &["byte", "shortint"])
        };
        let mut value = format!("{cast}({function}({}))", field.text);
        let mut store = store;
        if opcode == 0x89 && self.insns.get(store)?.raw.first() == Some(&3) {
            let depth = self.frame_disp(store as i64, 3, 0)?;
            // ADD alone leaves the frame slot typed as Word. Keep the sum
            // at Integer width even before later declaration refinement.
            let addend = self.scalar_local_text(-depth, &["integer"])
                .or_else(|| self.scalar_local_text(-depth, &["word"]).map(|s| format!("Integer({s})")))?;
            value.push_str(&format!(" + {addend}"));
            store += 1;
        }
        self.insns.get(store)?;
        let depth = self.frame_disp(store as i64, opcode, 0)?;
        let local = self.scalar_local_text(-depth, kinds)?;
        let line = format!("  {local} := {value};");
        let stop = store as i64 + 1;
        self.far_span(pos, stop)?;
        if line.len() > STATEMENT_CAP || self.straight_group(pos, (stop - pos) as usize)? != stop {
            return None;
        }
        self.ctx.index_views.insert(name, view);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    pub(super) fn self_index_call(&mut self, pos: i64) -> Option<i64> {
        let rest = self.insns.get(pos as usize..)?;
        // G+ pushes a Word local directly before the child's static link,
        // without the AX widening used for a byte from a row.
        if rest.first()?.raw.first() == Some(&0xff) && rest.get(1)?.raw == [0x55] {
            let depth = self.frame_disp(pos, 0xff, 6)?;
            if depth <= 128 && rest[0].raw.len() != 3
                || pos > 0 && !self.consumed.contains(&(pos - 1))
                    && self.insns[pos as usize - 1].id == crate::x86_ids::X86_INS_PUSH
            {
                return None;
            }
            let local = self.scalar_local_text(-depth, &["word"])?;
            let procedure = self.row_target(rest.get(2)?, self.own_start()?, None, 1, Some("Word"))?;
            let stop = self.straight_group(pos, 3)?;
            self.far_span(pos, stop)?;
            return self.commit_line(pos, stop, format!("  {procedure}({local});"));
        }
        if rest.first()?.raw.first() == Some(&0x8a) {
            return self.self_index_words(pos);
        }
        let outer = rest.first()?.raw == PARENT;
        if outer && rest.get(2)?.raw.starts_with(&[0x26, 0x80]) {
            return self.guarded_sibling(pos);
        }
        if outer && (rest.get(1)?.raw == [0x57] || rest.get(4)?.raw == [0x40]) {
            return self.sibling_word(pos);
        }
        if rest[0].raw == [0x26, 0x8a, 5] {
            return self.sibling_row_store(pos, true);
        }
        if !outer && !rest[0].raw.starts_with(&[0xc4, 0x7e]) {
            return None;
        }
        if !outer && rest.get(8)?.raw == [0x30, 0xe4] {
            let (field, at, (name, view)) = self.widened_row_field(pos)?;
            let [clear, push, link, call, ..] = self.insns.get(at as usize..)? else { return None };
            if clear.raw != [0x30, 0xe4] || push.raw != [0x50] || link.raw != [0x55] {
                return None;
            }
            let procedure = self.row_target(call, self.own_start()?, None, 1, Some("Word"))?;
            let stop = at + 4;
            self.far_span(pos, stop)?;
            let line = format!("  {procedure}({field});");
            if line.len() > STATEMENT_CAP || self.take(pos, call.end() - rest[0].addr)? != stop {
                return None;
            }
            self.ctx.index_views.insert(name, view);
            self.commit_flat(pos, stop, line);
            return Some(stop);
        }
        let count = if !outer {
            if rest.get(9)?.raw.first() == Some(&0x6a) { 12 } else { 11 }
        } else if rest.get(10)?.raw != PARENT {
            15 // second argument from a local
        } else if rest.get(11)?.raw == [0x57] {
            return self.sibling_row_store(pos, false);
        } else if rest.get(13)?.raw == [0x50] {
            17 // second argument from a fixed byte in the same record
        } else if rest.get(23)?.raw == [0x98] {
            if rest.get(24)?.raw == [0x50] { 30 } else { 31 }
        } else {
            27
        };
        let code = rest.get(..count)?;
        let stop = pos + code.len() as i64;
        if count == 30 {
            // Only the intervening far call carries a relocation.
            self.straight_group(pos, count)?;
            if code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
                || code.iter().enumerate().any(|(i, ins)| ins.reloc != (i == 25)) { return None }
        } else {
            self.far_span(pos, stop)?;
        }
        if self.take(pos, code.last()?.end() - code[0].addr)? != stop {
            return None;
        }
        let caller = self.own_start()?;
        let owner = if outer {
            if !self.has_link() { return None; }
            *self.ctx.nested_owners.get(&caller)?
        } else {
            caller
        };
        let start = usize::from(outer);
        let (offset, column) = field(&code[start..start + 9], outer)?;
        let slots = self.ctx.params.get(&owner)?;
        let index = slots.iter().position(|s| s.offset == offset && s.is_var && s.size == 4
            && s.typename == "Byte" && !s.is_link && !s.is_result)?;
        // A sibling can force the owner to qualify this parameter even
        // when this particular caller has no parameters of its own.
        let anchor = if outer {
            self.ancestor_far(1, offset)?.0
        } else {
            param_slot_name(index as i64)
        };
        let name = format!("Rows{anchor}");
        let arg = |col| format!("{name}[{anchor}, {col}]");
        let line = if outer && code[10].raw != PARENT {
            if code[11].raw != [0x50] || code[12].raw != PARENT || code[13].raw != [0x57] {
                return None;
            }
            let depth = self.frame_disp(pos + 10, 0x8a, 0)?;
            let local = self.scalar_local_text(-depth, &["byte", "shortint", "word", "integer"])?;
            let procedure = self.row_callee(&code[14], owner, false, 2)?;
            format!("  {procedure}({}, Byte({local}));", arg(column))
        } else if outer && count == 17 {
            let base = self.far_base(pos + 10)?;
            let leaf = self.far_leaf_at(&base, base.end)?;
            if base.hops != 1 || base.offset != offset || leaf.index.is_some()
                || leaf.reg != 0 || leaf.width != 1 || !(1..32767).contains(&leaf.disp)
                || code[14].raw != PARENT || code[15].raw != [0x57]
            {
                return None;
            }
            let procedure = self.row_callee(&code[16], owner, false, 2)?;
            format!("  {procedure}({}, Ord(PChar(@{anchor})[{}]));", arg(column), leaf.disp)
        } else if outer {
            // Both arguments reload the same far pointer. TPC either pushes
            // the AL result directly or sign extends it for integer Abs.
            if code[10].raw != PARENT || code[20].raw != PARENT || code[21].raw != [0x57]
                || code[count - 4].raw != [0x50] || code[count - 3].raw != PARENT || code[count - 2].raw != [0x57]
            {
                return None;
            }
            let (other, second) = field(&code[11..20], true)?;
            if other != offset { return None; }
            let function = self.row_callee(&code[22], owner, true, 1)?;
            let procedure = self.row_callee(code.last()?, owner, false, 2)?;
            let result = format!("{function}({})", arg(second));
            let value = if count == 30 {
                format!("{}(ShortInt({result}))", self.integer_to_byte_call(&code[25])?)
            } else if count == 31 {
                if code[24].raw != [0x99] || code[25].raw != [0x31, 0xd0] || code[26].raw != [0x29, 0xd0] {
                    return None;
                }
                format!("Abs(ShortInt({result}))")
            } else {
                format!("Ord({result})")
            };
            format!("  {procedure}({}, {value});", arg(column))
        } else if count == 12 {
            if code[10].raw != [0x55] { return None; }
            let procedure = self.row_target(&code[11], owner, None, 2, Some("Boolean"))?;
            let slots = self.ctx.params.get(&code[11].branch_target?)?;
            let flag = crate::s1b_help::immediate_argument(crate::s1b_help::push_immediate(&code[9])?, &slots[1])?;
            format!("  {procedure}({}, {flag});", arg(column))
        } else {
            if code[9].raw != [0x55] { return None; }
            let procedure = self.row_callee(&code[10], owner, false, 1)?;
            format!("  {procedure}({});", arg(column))
        };
        let view = format!("array[0..255, 0..2] of Byte absolute {anchor}");
        if line.len() > STATEMENT_CAP || self.ctx.index_views.get(&name).is_some_and(|v| v != &view) {
            return None;
        }
        self.ctx.index_views.insert(name, view);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}
