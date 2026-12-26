//! G+ nested calls passing a byte by reference and another byte's address.

use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::own_name;

impl Engine {
    fn buffer_element(&self, pos: i64, outer: bool) -> Option<String> {
        let (depth, buffers) = if outer {
            let caller = self.own_start()?;
            if !self.has_link() || !self.ctx.nested_owners.contains_key(&caller) {
                return None;
            }
            (-self.outer_address_disp(pos)?, self.ctx.outer_buffers.get(&caller)?)
        } else {
            let (depth, len) = crate::m1::lea_str_arm(&self.insns, pos)?;
            if len != if depth <= 128 { 5 } else { 6 } {
                return None;
            }
            (depth, &self.ctx.frame_buffers)
        };
        let mut elements = buffers.iter().filter_map(|(&base, (name, width))| {
            let index = base - depth;
            (0..*width).contains(&index).then(|| format!("{name}[{index}]"))
        });
        let element = elements.next()?;
        elements.next().is_none().then_some(element)
    }

    pub(super) fn linked_buffer_call(&mut self, pos: i64) -> Option<i64> {
        let rest = self.insns.get(pos as usize..)?;
        let outer = rest.first()?.raw == [0x8b, 0x7e, 4];
        if !outer && rest[0].raw.first() != Some(&0x8d) {
            return None;
        }
        let width = if outer { 4 } else { 3 };
        let code = rest.get(..2 * width + 3)?;
        let [value, link, call] = &code[2 * width..] else { return None };
        let target = call.branch_target?;
        let stop = pos + code.len() as i64;
        if link.raw != [0x55] || !matches!(call.raw.as_slice(), [0xe8, _, _])
            || self.ctx.nested_owners.get(&target) != Some(&self.own_start()?)
            || !self.span_set.contains(&target) || self.ctx.results.contains_key(&target)
            || self.ctx.constructors.contains(&target) || self.ctx.declined_calls.contains_key(&call.addr)
            || self.take(pos, call.end() - code[0].addr)? != stop
            || code.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || code.windows(2).any(|p| p[0].end() != p[1].addr
                || self.label_addrs.contains(&p[1].addr) || self.jumpers.contains_key(&p[1].addr))
        {
            return None;
        }
        let slots = self.ctx.params.get(&target)?;
        if !slots.iter().map(|s| (s.offset, s.size, s.typename.as_str(), s.is_var, s.is_link)).eq([
            (12, 4, "Byte", true, false), (8, 4, "Pointer", false, false),
            (6, 2, "Byte", false, false), (4, 2, "Word", false, true),
        ]) || slots.iter().any(|s| s.is_result) {
            return None;
        }
        let number = super::literal_call::argument(value, &slots[2])?;
        let first = self.buffer_element(pos, outer)?;
        let second = self.buffer_element(pos + width as i64, outer)?;
        let name = own_name(&self.ctx, target);
        let line = format!("  {name}({first}, @{second}, {number});");
        if line.len() > STATEMENT_CAP {
            return None;
        }
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}
