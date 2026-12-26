//! G+ Copy into a string in the enclosing frame. See native_outer_copy.

use super::{displacement, Engine, STATEMENT_CAP};
use crate::m1::lea_str_arm;
use crate::s1b_help::{imul_immediate, push_immediate, ImulSource};
use crate::s6::MInsn;

impl Engine {
    // Copy the suffix to the next row and delete it from the current row.
    // Both calls recompute the identical source address and bounds.
    fn split_outer_row(&mut self, pos: i64, temp: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 74)?;
        let stop = self.straight_group(pos, code.len())?;
        if !self.has_link() || !self.helper_named(pos + 31, "str_copy_fn")
            || !self.helper_named(pos + 44, "str_insert") || !self.helper_named(pos + 73, "str_delete")
            || code[1..].iter().any(|i| self.label_addrs.contains(&i.addr))
            || !same_ops(&code[3..31], &code[45..73])
            || !same_ops(&code[3..6], &code[32..35]) || code[35].raw != [0x40]
            || !same_ops(&code[6..13], &code[36..43])
            || !same_ops(&code[4..10], &code[20..26])
        {
            return None;
        }
        let raw = |i: usize| code[i].raw.as_slice();
        let link = [0x8b, 0x7e, 4];
        let (0, ImulSource::Register(0), stride) = imul_immediate(&code[6])? else { return None };
        if raw(3) != link || raw(5) != [0x98] || raw(7) != link || raw(8) != [0x36,0x8b,0x7d,4]
            || raw(9) != [3,0xf8] || !matches!(raw(10), [0x81,0xc7,_,_])
            || raw(11) != [0x16] || raw(12) != [0x57] || raw(13) != link
            || raw(14) != raw(17) || raw(15) != [0x98] || raw(16) != [0x50]
            || raw(18) != [0x98] || raw(19) != [0x8b,0xd0]
            || !matches!(raw(26), [0x36,0x8a,0x85,_,_]) || raw(26)[3..] != raw(10)[2..]
            || raw(27) != [0x30,0xe4] || raw(28) != [0x2b,0xc2] || raw(29) != [0x40]
            || raw(30) != [0x50] || push_immediate(&code[43])? != stride - 1
        {
            return None;
        }
        let signed = |i| {
            let &[0x36,0x8a,0x45,d] = raw(i) else { return None };
            let (name, kind) = self.outer_local(i64::from(d as i8))?;
            (kind == "byte").then(|| format!("ShortInt({name})"))
        };
        let row = signed(4)?;
        let start = signed(14)?;
        let array = self.outer_string_array(2, -displacement(raw(10), 2)?, stride)?;
        let source = format!("{array}[{row}]");
        let args = format!("{source}, {start},");
        let count = format!("    Length({source}) - {start} + 1);");
        let lines = vec![format!("  {array}[{row} + 1] := Copy({args}"), count.clone(),
            format!("  Delete({args}"), count];
        if lines.iter().any(|s| s.len() > STATEMENT_CAP) { return None; }
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(1);
        self.ctx.chain_temps.push((temp, 1));
        self.consumed.extend(pos..stop);
        self.found.flats.insert(code[0].addr, (code[73].end(), lines));
        Some(stop)
    }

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

    // Linked units skip the composition scan. Only admit the paired
    // Copy/Delete here; the ordinary Copy rows have separate unit gates.
    pub(crate) fn unit_row_split(&mut self, pos: i64) -> Option<i64> {
        let temp = self.outer_copy_temp(pos)?;
        self.split_outer_row(pos, temp)
    }

    fn outer_copy_temp(&self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let (temp, _) = lea_str_arm(code, 0)?;
        if temp != self.ctx.sub_sp || !self.temp_scratch_free(temp, None)
            || self.ctx.frame_locals.keys().any(|&d| d > temp - 256)
        {
            return None;
        }
        Some(temp)
    }

    pub(super) fn outer_copy(&mut self, pos: i64) -> Option<i64> {
        let temp = self.outer_copy_temp(pos)?;
        let code = self.insns.get(pos as usize..)?;
        let Some((depth, _)) = lea_str_arm(code, 3) else { return self.split_outer_row(pos, temp) };
        if depth > temp - 256 { return None; }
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

fn same_ops(a: &[MInsn], b: &[MInsn]) -> bool {
    a.iter().map(|i| &i.raw).eq(b.iter().map(|i| &i.raw))
}

#[test]
fn repeated_row_load_requires_matching_displacement() {
    let code = crate::s6::disassemble_rs(
        &[0x36,0x8a,0x45,0xfd, 0x36,0x8a,0x45,0xfd, 0x36,0x8a,0x45,0xfc],
        0, &Default::default());
    assert!(same_ops(&code[..1], &code[1..2]));
    assert!(!same_ops(&code[..1], &code[2..]));
}
