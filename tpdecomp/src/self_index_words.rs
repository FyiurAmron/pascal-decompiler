//! A captured byte indexes an Integer array in the same record.
use super::{Engine, PARENT, STATEMENT_CAP};
use crate::far_record::disp;

impl Engine {
    pub(super) fn self_index_words(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let [load, push, next, ..] = code else { return None };
        if push.raw != [0x50] { return None }
        let ("param", offset, 1) = crate::s1a::index_counter_load(load)? else { return None };
        let arg = self.byte_value_slot(offset, load.raw.len())?;
        let owner = *self.ctx.nested_owners.get(&self.own_start()?)?;
        let store = next.raw == PARENT;
        let (base, at, callee, count) = if store {
            // TPC saves the signed function result in DX before reloading
            // the parent's pointer and computing the subscript in AX.
            let [link, call, extend, save, ..] = code.get(3..)? else { return None };
            if link.raw != [0x57] || extend.raw != [0x98] || save.raw != [0x8b, 0xd0] {
                return None;
            }
            let function = self.row_callee(call, owner, true, 1)?;
            (self.far_base(pos + 7)?, 9, function, 14)
        } else {
            // Only reuse ES:DI from an adjacent lifted statement.
            let base = self.live_far_base(pos)?;
            let start = self.insns[base.start as usize].addr;
            if self.found.flats.get(&start)?.0 != load.addr { return None }
            let [push, parent, link, call, ..] = code.get(7..)? else { return None };
            if push.raw != [0x50] || parent.raw != PARENT || link.raw != [0x57] {
                return None;
            }
            let procedure = self.row_callee(call, owner, false, 2)?;
            (base, 2, procedure, 11)
        };
        if base.hops != 1 || !base.is_var || base.typename != "Byte" { return None }
        let [index, clear, shift, add, access, ..] = code.get(at..)? else { return None };
        let [0x26, 0x8a, src @ ..] = index.raw.as_slice() else { return None };
        let [0x26, op, dst @ ..] = access.raw.as_slice() else { return None };
        let field = disp(src)?;
        let bias = disp(dst)?;
        if src[0] & 0x38 != 0 || clear.raw != [0x30, 0xe4] || shift.raw != [0xd1, 0xe0]
            || add.raw != [3, 0xf8] || (*op, dst[0] & 0x38) != if store { (0x89, 0x10) } else { (0x8a, 0) }
            || !(0..bias).contains(&field) || bias + 512 > 32767
        {
            return None;
        }
        let stop = pos + count;
        self.far_span(pos, stop)?;
        if self.take(pos, code[count as usize - 1].end() - load.addr)? != stop { return None }
        let anchor = base.name;
        let name = format!("Words{anchor}");
        let view = format!("packed record Prefix: array[0..{}] of Byte; Items: array[0..255] of Integer end absolute {anchor}", bias - 1);
        let cell = format!("{name}.Items[Ord(PChar(@{anchor})[{field}])]");
        let line = if store {
            format!("  {cell} := ShortInt({callee}({arg}));")
        } else {
            format!("  {callee}({arg}, Byte({cell}));")
        };
        if line.len() > STATEMENT_CAP || self.ctx.index_views.get(&name).is_some_and(|old| old != &view) {
            return None;
        }
        self.ctx.index_views.insert(name, view);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}
