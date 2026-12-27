//! Signed comparison of a scaled product of two widened byte successors.
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{self, imul_immediate, ImulSource};
use crate::s6::MInsn;

impl Engine {
    fn byte_successor(&self, code: &[MInsn]) -> Option<String> {
        let [load, zero, inc] = code else { return None };
        let &[0xa0, lo, hi] = load.raw.as_slice() else { return None };
        if zero.raw != [0x30, 0xe4] || inc.raw != [0x40] {
            return None;
        }
        let key = i64::from(u16::from_le_bytes([lo, hi]));
        let name = s1b_help::widen_name(&self.ctx, "global", key, &["byte", "shortint"])?;
        Some(format!("(Byte({name}) + 1)"))
    }

    pub(super) fn scaled_product_exit(&mut self, pos: i64) -> Option<i64> {
        let c = self.insns.get(pos as usize..)?;
        if !self.ctx.g_plus || c.first()?.raw.first() != Some(&0xa0) || !self.has_link() {
            return None;
        }
        let start = self.own_start()?;
        // A private nested function has no public entry name. Require
        // the recovered result slot and lexical owner before naming it.
        let result = self.boolean_result_name().map(str::to_owned).or_else(|| {
            (self.ctx.bundle_rows && !self.ctx.main_body && self.ctx.funct.as_deref() == Some("Boolean")
                && !self.ctx.frame_locals.contains_key(&1) && self.ctx.nested_owners.contains_key(&start))
                .then(|| s1b_help::own_name(&self.ctx, start))
        })?;
        let left = self.byte_successor(c.get(..3)?)?;
        let right = self.byte_successor(c.get(4..7)?)?;
        let (0, ImulSource::Register(0), factor) = imul_immediate(c.get(8)?)? else { return None };
        let &[0xb9, lo, hi] = c.get(10)?.raw.as_slice() else { return None };
        let divisor = i16::from_le_bytes([lo, hi]);
        let &[0x3b, 0x46, disp] = c.get(12)?.raw.as_slice() else { return None };
        let depth = -i64::from(disp as i8);
        let local = s1b_help::widen_name(&self.ctx, "local", depth, &["word", "integer"])?;
        if depth <= 1 || factor <= 2 || (factor as u64).is_power_of_two()
            || divisor <= 2 || (divisor as u16).is_power_of_two()
            || c[3].raw != [0x8b, 0xd0] || c[7].raw != [0xf7, 0xe2]
            || c[9].raw != [0x99] || c[11].raw != [0xf7, 0xf9]
            || c.get(13)?.raw.first() != Some(&0x7d)
        {
            return None;
        }
        // The nested function's return register is discarded immediately.
        let hops = super::matrix_call::link(c.get(17..)?)?;
        let [push, call, yes, exit, no] = c.get(17 + hops..)? else { return None };
        let target = call.branch_target?;
        let owner = crate::nested::parameters::owners(&self.ctx, start).nth(hops - 1)?;
        if push.raw != [0x57] || call.raw.first() != Some(&0xe8)
            || !self.span_set.contains(&target) || self.ctx.nested_owners.get(&target) != Some(&owner)
            || self.ctx.results.get(&target)? != "Boolean" || self.ctx.constructors.contains(&target)
            || yes.raw != [0xc6, 0x46, 0xff, 1] || exit.raw != [0xeb, 4]
            || no.raw != [0xc6, 0x46, 0xff, 0] || no.end() != self.ctx.body_end
            || exit.branch_target != Some(no.end()) || c[13].branch_target != Some(no.addr)
            || self.jumpers.get(&no.addr)?.as_slice() != [c[13].addr]
            || c.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || c[1..c.len()-1].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let ([], string) = crate::nested::literal_links::signature(
            self.ctx.params.get(&target)?, *self.ret_of.get(&target)?, true,
        )? else { return None };
        let (offset, text, next) = self.cs_literal_arg(pos + 14, string.capacity)?;
        let first = c[0].addr;
        let end = no.end();
        let stop = self.take(pos, end - first)?;
        if next != pos + 17 || stop != pos + c.len() as i64
            || (!self.ctx.run_order.is_empty() && !self.ctx.run_order.contains(&offset))
        {
            return None;
        }
        let name = s1b_help::own_name(&self.ctx, target);
        let lines = vec![
            format!("  if {left} * {right} * {factor} div {divisor} < Integer({local}) then begin"),
            format!("    {name}({text});"),
            format!("    {result} := True;"),
            "    Exit;".into(),
            "  end;".into(),
            format!("  {result} := False;"),
        ];
        if lines.iter().any(|s| s.len() > STATEMENT_CAP) || !self.note_literal(offset) {
            return None;
        }
        self.consumed.extend(pos..stop);
        self.found.flats.insert(first, (end, lines));
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::ParamSlotMirror, s1b::SpanCtx, s6::disassemble_rs};

    #[test]
    fn signed_product_requires_private_false_arm_and_matching_owner() {
        let mut code = b"\xa0\x20\0\x30\xe4\x40\x8b\xd0\xa0\x20\0\x30\xe4\x40\
            \xf7\xe2\x6b\xc0\x5a\x99\xb9\x64\0\xf7\xf9\x3b\x46\xfa\x7d\x16\
            \xbf\x40\0\x0e\x57\x8b\x7e\x04\x36\x8b\x7d\x04\x57\xe8".to_vec();
        code.extend((-258i16 - code.len() as i16).to_le_bytes());
        code.extend_from_slice(b"\xc6\x46\xff\x01\xeb\x04\xc6\x46\xff\0");
        let mut ctx = SpanCtx {
            g_plus: true, bundle_rows: true, body_start: 256, body_end: 256 + code.len() as i64,
            funct: Some("Boolean".into()), ..Default::default()
        };
        ctx.spans.extend([0, 256]);
        ctx.entries.entry(ctx.paragraph).or_default().insert(256, "Check".into());
        ctx.nested_owners.extend([(256, 400), (400, 500), (0, 400)]);
        ctx.variables.insert(32, ("Bound".into(), "shortint".into()));
        ctx.frame_locals.insert(6, ("Count".into(), "word".into()));
        ctx.results.insert(0, "Boolean".into());
        ctx.record_text.insert(64, b"warn".to_vec());
        let link = ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), is_link: true,
            is_result: false, is_var: false, capacity: None,
        };
        ctx.slots.push(link.clone());
        ctx.params.insert(0, vec![ParamSlotMirror {
            offset: 6, size: 4, typename: "string".into(), is_link: false, ..link.clone()
        }, link]);
        let mut e = Engine::new(disassemble_rs(&code, 256, &Default::default()), ctx, false);
        assert_eq!(e.scaled_product_exit(0), None);
        e.ctx.nested_owners.insert(0, 500);
        let join = e.ctx.body_end - 4;
        e.jumpers.get_mut(&join).unwrap().push(123);
        assert_eq!(e.scaled_product_exit(0), None);
        e.jumpers.get_mut(&join).unwrap().pop();
        assert!(e.found.order.is_empty() && e.consumed.is_empty());
        e.ctx.entries.clear();
        assert_eq!(e.scaled_product_exit(0), Some(24));
        assert_eq!(e.found.flats[&256].1[2], "    P0100 := True;");
        assert_eq!(e.found.order, [64]);
        assert!(e.found.flats[&256].1[0].contains("* 90 div 100 < Integer(Count)"));
    }
}
