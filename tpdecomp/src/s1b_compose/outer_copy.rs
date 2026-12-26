//! G+ Copy into a string in the enclosing frame. See native_outer_copy.

use super::{displacement, Engine, STATEMENT_CAP};
use crate::m1::lea_str_arm;
use crate::s1b_help::{imul_immediate, push_immediate, ImulSource};
use crate::s6::MInsn;

impl Engine {
    fn copy_bounds(&self, code: &[MInsn], depth: i64, source: &str) -> Option<(String, usize)> {
        match code {
            [first, load, widen, sub, push, ..] if push.raw == [0x50] => {
                let start = push_immediate(first)?;
                let [0x2d, trim @ 2..=255, 0] = sub.raw.as_slice() else { return None };
                if !matches!(load.raw.as_slice(), [0x8a, 0x46, _] | [0x8a, 0x86, _, _])
                    || displacement(&load.raw, 2)? != -depth || widen.raw != [0x30, 0xe4]
                {
                    return None;
                }
                Some((format!("{start}, Length({source}) - {trim}"), 5))
            }
            [link, first, wide, save, again, extend, dx, last, widen, sub, push, ..]
                if link.raw == [0x8b, 0x7e, 4] && first.raw == again.raw
                    && wide.raw == [0x30, 0xe4] && extend.raw == wide.raw && widen.raw == wide.raw
                    && save.raw == [0x50] && dx.raw == [0x8b, 0xd0] && sub.raw == [0x2b, 0xc2]
                    && push.raw == [0x50] =>
            {
                let byte = |load: &MInsn| {
                    let [0x36, 0x8a, 0x45, d] = load.raw.as_slice() else { return None };
                    let (name, kind) = self.outer_local(i64::from(*d as i8))?;
                    (kind == "byte").then_some(name)
                };
                let start = byte(first)?;
                let end = byte(last)?;
                Some((format!("{start}, {end} - {start}"), 11))
            }
            _ => None,
        }
    }

    // The folded displacement includes the lower bound times the stride.
    // Require one unshadowed declaration with that exact address.
    fn copy_target(&self, code: &[MInsn]) -> Option<(String, usize)> {
        let [link, rest @ ..] = code else { return None };
        if link.raw != [0x8b, 0x7e, 4] || !self.has_link() {
            return None;
        }
        let (index, tail) = match rest {
            [mul, add, tail @ ..] if add.raw == [0x03, 0xf8] => {
                let (0, ImulSource::Outer(offset), stride) = imul_immediate(mul)? else { return None };
                let (name, kind) = self.outer_local(offset)?;
                if !matches!(kind.as_str(), "integer" | "word") {
                    return None;
                }
                (Some((name, stride)), tail)
            }
            _ => (None, rest),
        };
        let [bias, ss, di, size, _, ..] = tail else { return None };
        if !matches!(bias.raw.as_slice(), [0x81, 0xc7, _, _]) || ss.raw != [0x16] || di.raw != [0x57] {
            return None;
        }
        let base = displacement(&bias.raw, 2)?;
        let cap = push_immediate(size)?;
        if !(1..=255).contains(&cap) {
            return None;
        }
        let target = if let Some((index, stride)) = index {
            if stride != cap + 1 {
                return None;
            }
            let array = self.outer_string_array(1, -base, stride)?;
            format!("{array}[{index}]")
        } else {
            let (name, capacity) = self.outer_string_slot(base)?;
            if capacity != cap {
                return None;
            }
            name
        };
        Some((target, code.len() - tail.len() + 5))
    }

    pub(super) fn outer_copy(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let (temp, _) = lea_str_arm(code, 0)?;
        let (depth, _) = lea_str_arm(code, 3)?;
        if temp != self.ctx.sub_sp || depth > temp - 256 || !self.temp_scratch_free(temp, None)
            || self.ctx.frame_locals.keys().any(|&d| d > temp - 256)
        {
            return None;
        }
        let (_, source) = self.frame_string(depth)?;
        let (bounds, args) = self.copy_bounds(&code[6..], depth, &source)?;
        let dest = code.get(7 + args..)?;
        if !self.helper_named(pos + 6 + args as i64, "str_copy_fn") {
            return None;
        }
        let (target, length) = self.copy_target(dest)?;
        let count = 7 + args + length;
        let stop = self.straight_group(pos, count)?;
        if !self.helper_named(stop - 1, "str_insert")
            || code[1..count].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let line = format!("  {target} := Copy({source}, {bounds});");
        if line.len() > STATEMENT_CAP {
            return None;
        }
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(1);
        self.ctx.chain_temps.push((temp, 1));
        self.consumed.extend(pos..stop);
        self.found.flats.insert(code[0].addr, (code[count - 1].end(), vec![line]));
        Some(stop)
    }
}
