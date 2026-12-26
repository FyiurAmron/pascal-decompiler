//! G+ stack buffer addresses followed by literal Boolean arguments.

use crate::s1b::{Engine, STATEMENT_CAP};
use crate::{m1, s1b_help};

impl Engine {
    pub(super) fn buffer_flag_call(&mut self, pos: i64) -> Option<i64> {
        let ctx = &self.ctx;
        if !ctx.g_plus {
            return None;
        }
        let mut tail = pos;
        let mut buffers = Vec::new();
        while let Some((depth, bytes)) = m1::lea_str_arm(&self.insns, tail) {
            if buffers.len() == 2 || bytes != if depth <= 128 { 5 } else { 6 } {
                return None;
            }
            buffers.push(("far", 2, tail));
            tail += 3;
        }
        if buffers.is_empty() {
            return None;
        }
        let mut flags = Vec::new();
        while let Some(value) = s1b_help::push_immediate(self.insns.get(tail as usize)?) {
            if flags.len() == 2 {
                return None;
            }
            flags.push(match value {
                0 => "False",
                1 => "True",
                _ => return None,
            });
            tail += 1;
        }
        if flags.is_empty() {
            return None;
        }

        // Let the ordinary call scanner verify the entry and cleanup size.
        let pushed = (buffers.len() * 4 + flags.len() * 2) as i64;
        let (target, extra, len) = m1::call_with_args(
            &self.insns, &self.probe_ctx, tail, Some(ctx.paragraph), false, pushed,
        )?;
        let first = &self.insns[tail as usize];
        let stop = self.take(pos, first.addr - self.insns[pos as usize].addr + len)?;
        if !extra.is_empty() || self.insns[pos as usize + 1..stop as usize].iter()
            .any(|i| self.jumpers.contains_key(&i.addr) || self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let (key, slots, name) = if first.raw == [0x0e] && stop == tail + 2 {
            if ctx.results.contains_key(&target) || ctx.constructors.contains(&target) {
                return None;
            }
            ((ctx.paragraph, target), ctx.params.get(&target)?, s1b_help::own_name(ctx, target))
        } else {
            let key = first.far_call?;
            if !first.reloc || key.0 == ctx.paragraph || target != (key.0 << 16 | key.1)
                || ctx.cross_results.contains_key(&key)
            {
                return None;
            }
            (key, ctx.cross_slots.get(&key)?, ctx.cross_names.get(&key)?.clone())
        };
        if Some(key.0) == ctx.system_seg || ctx.far_funcs.contains_key(&key)
            || !ctx.entries.get(&key.0)?.contains_key(&key.1)
            || slots.len() != buffers.len() + flags.len()
            || slots.iter().any(|s| s.is_link || s.is_result)
        {
            return None;
        }
        let (addresses, booleans) = slots.split_at(buffers.len());
        if addresses.iter().any(|s| s.size != 4 || !(s.is_var || s.typename == "Pointer"))
            || booleans.iter().any(|s| s.size != 2 || s.is_var || s.typename != "Boolean")
        {
            return None;
        }
        // The formal determines whether to spell @Local or pass a var
        // argument. Keep string capacity votes local until the row commits.
        let mut relax = Vec::new();
        let mut args = s1b_help::call_args_text(
            &self.insns, addresses, &buffers, &ctx.variables, &ctx.record_text, &ctx.prefix,
            &mut Vec::new(), &ctx.frame_locals, &ctx.slots, &ctx.table_layouts, &ctx.frame_caps,
            &ctx.string_caps, &mut relax,
        )?;
        args.extend(flags.into_iter().map(String::from));
        let line = format!("  {name}({});", args.join(", "));
        if line.len() > STATEMENT_CAP {
            return None;
        }
        if key.0 != ctx.paragraph {
            self.found.crossed.insert(key);
        }
        self.ctx.vrelax.extend(relax);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}
