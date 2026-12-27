//! A nested procedure receives Mem[segment:offset] followed by the static link.
use super::{Engine, LinkedProcedureBody, MInsn, SpanCtx};

fn call(code: &[MInsn], ctx: &SpanCtx) -> Option<(i64, i64, i64)> {
    let [seg, save, off, pop, load, push, bp, call] = code else { return None };
    let &[0xa1, a, b] = seg.raw.as_slice() else { return None };
    let &[0x8b, 0x3e, c, d] = off.raw.as_slice() else { return None };
    if save.raw != [0x50] || pop.raw != [7] || load.raw != [0x26, 0x8a, 5]
        || push.raw != [0x50] || bp.raw != [0x55] || !matches!(call.raw.as_slice(), [0xe8, _, _])
        || code.iter().any(|i| i.reloc || ctx.unlifted_sites.contains(&i.addr))
        || code.windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    let target = call.branch_target?;
    let [arg, link] = ctx.params.get(&target)?.as_slice() else { return None };
    if arg.offset != 6 || arg.size != 2 || arg.is_var || arg.is_result || arg.is_link
        || arg.typename != "Byte" || link.offset != 4 || link.size != 2 || link.is_var || link.is_result
        || ctx.results.contains_key(&target) || ctx.constructors.contains(&target)
    {
        return None;
    }
    Some((target, u16::from_le_bytes([a, b]).into(), u16::from_le_bytes([c, d]).into()))
}

pub(super) fn source(
    owner: &LinkedProcedureBody, child: &LinkedProcedureBody, ctx: &SpanCtx,
) -> Option<(i64, i64)> {
    if !ctx.g_plus || child.return_bytes != 4
        || !child.instructions.iter().any(|i| !i.reloc && i.raw == [0x8a, 0x46, 6])
    {
        return None;
    }
    let code = &owner.instructions;
    let at = code.iter().position(|i| i.branch_target == Some(child.start) && i.raw.first() == Some(&0xe8))?;
    let seq = &code[at.checked_sub(7)?..=at];
    let (_, seg, off) = call(seq, ctx)?;
    if code.iter().any(|i| i.branch_target.is_some_and(|t| seq[0].addr < t && t < code[at].end())) {
        return None;
    }
    Some((seg, off))
}

impl Engine {
    pub(crate) fn nested_memory_call(&mut self, pos: i64) -> Option<i64> {
        if self.ctx.nested_owners.is_empty() {
            return None;
        }
        let code = self.insns.get(pos as usize..)?.get(..8)?;
        let (target, seg, off) = call(code, &self.ctx)?;
        if self.ctx.nested_owners.get(&target) != Some(&self.own_start()?)
            || !self.ctx.params[&target][1].is_link
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let name = crate::s1b_help::own_name(&self.ctx, target);
        let seg = self.array_gap_word(seg)?;
        let off = self.array_gap_word(off)?;
        let stop = self.straight_group(pos, code.len())?;
        self.commit_line(pos, stop, format!("  {name}(Mem[{seg}:{off}]);"))
    }
}
