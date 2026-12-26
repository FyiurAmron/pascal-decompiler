//! G+ indexed operands for the software Real comparison parser.
use crate::s1b::Engine;
use crate::s1b_help::{real_cmp_with_leaves, real_helper, var_text};
use indexmap::IndexMap;
use std::collections::HashMap;

impl Engine {
    fn signed_index(&self, at: usize, outer: bool) -> Option<String> {
        let load = self.insns.get(at)?;
        let (name, kind) = match (outer, load.raw.as_slice()) {
            (false, [0x8a, 0x46, disp @ 128..=255]) => {
                self.ctx.frame_locals.get(&(256 - i64::from(*disp)))?.clone()
            }
            (true, [0x36, 0x8a, 0x45, disp]) => self.outer_local(i64::from(*disp as i8))?,
            _ => return None,
        };
        if self.insns.get(at + 1)?.raw != [0x98] {
            return None;
        }
        match kind.as_str() {
            "byte" => Some(format!("ShortInt({name})")),
            "shortint" => Some(name),
            _ => None,
        }
    }

    fn indexed_operand(&self, start: usize) -> Option<(String, usize, String, String)> {
        let raw = |i: usize| self.insns.get(i).filter(|ins| !ins.reloc).map(|ins| ins.raw.as_slice());
        let outer = raw(start)? == [0x8b, 0x7e, 4];
        if outer && !self.has_link() {
            return None;
        }
        let mut at = start + usize::from(outer);
        let mut index = self.signed_index(at, outer)?;
        at += 2;
        let &[0x6b, dest, stride @ 1..=127] = raw(at)? else { return None };
        at += 1;
        let mut bounds = "0..127".to_string();
        let mut scale = stride;
        match dest {
            0xf8 => {}
            0xc0 if raw(at)? == [0x8b, 0xd0] => {
                let row = self.signed_index(at + 1, outer)?;
                let &[0x6b, 0xf8, pitch @ 1..=127] = raw(at + 3)? else { return None };
                if pitch <= stride || pitch % stride != 0 || raw(at + 4)? != [0x03, 0xfa] {
                    return None;
                }
                scale = pitch;
                bounds.push_str(&format!(",0..{}", pitch / stride - 1));
                index = format!("{row},{index}");
                at += 5;
            }
            _ => return None,
        }

        let &[op, 0x85, lo, hi] = raw(at)? else { return None };
        let base = i64::from(u16::from_le_bytes([lo, hi]));
        let (ty, width) = match op {
            0x8b => {
                for (n, reg) in [(1, 0x9d), (2, 0x95)] {
                    let [l, h] = u16::try_from(base + 2 * n as i64).ok()?.to_le_bytes();
                    if raw(at + n)? != [op, reg, l, h] {
                        return None;
                    }
                }
                at += 3;
                ("Real", 6)
            }
            0x8a if raw(at + 1)? == [0x98] && raw(at + 2)? == [0x99]
                && real_helper(&self.ctx, self.insns.get(at + 3)?).as_deref() == Some("int_to_real") =>
            {
                at += 4;
                ("ShortInt", 1)
            }
            _ => return None,
        };
        if self.insns[start..at - 1].iter().any(|ins| ins.reloc)
            || base + 128 * i64::from(scale) > 65536
        {
            return None;
        }

        // A packed absolute view gives the exact displacement even when the
        // field starts inside an unnamed gap following a known DS variable.
        let (&anchor, entry) = self.ctx.variables.iter()
            .filter(|(off, _)| **off <= base).max_by_key(|(off, _)| **off)?;
        let storage = var_text(&self.ctx, anchor, entry);
        let pad = match base - anchor {
            0 => String::new(),
            n => format!("P: array[1..{n}] of Byte; "),
        };
        let tail = match stride.checked_sub(width)? {
            0 => String::new(),
            n => format!("; T: array[1..{n}] of Byte"),
        };
        let name = format!("R{base:04X}");
        let view = format!(
            "packed record {pad}\n    A: array[{bounds}] of packed record V: {ty}{tail} end\n  end absolute {storage}"
        );
        Some((format!("{name}.A[{index}].V"), at, name, view))
    }

    pub(crate) fn indexed_real_cmp(
        &mut self,
        pos: i64,
        views: &mut IndexMap<String, String>,
    ) -> Option<(String, String, String, i64, i64)> {
        if !self.ctx.g_plus {
            return None;
        }
        let mut at = usize::try_from(pos).ok()?;
        let mut leaves = HashMap::new();
        loop {
            if let Some((text, end, name, view)) = self.indexed_operand(at) {
                if views.get(&name).or_else(|| self.ctx.index_views.get(&name))
                    .is_some_and(|prior| prior != &view)
                {
                    return None;
                }
                views.insert(name, view);
                leaves.insert(at as i64, (text, end as i64));
                at = end;
                continue;
            }
            let ins = self.insns.get(at)?;
            if leaves.is_empty() || ins.branch_target.is_some() || (ins.reloc && ins.far_call.is_none()) {
                return None;
            }
            if ins.far_call.is_some() {
                match real_helper(&self.ctx, ins)?.as_str() {
                    "real_compare" => break,
                    "real_add" | "real_sub" | "real_mul" | "real_div" | "int_to_real" => {}
                    _ => return None,
                }
            }
            at += 1;
        }
        let jump = self.insns.get(at + 1)?;
        if jump.reloc || jump.raw.len() != 2
            || self.insns[pos as usize + 1..=at + 1].iter()
                .any(|i| self.jumpers.contains_key(&i.addr) || self.label_addrs.contains(&i.addr))
            || self.take(pos, jump.end() - self.insns[pos as usize].addr)? != at as i64 + 2
        {
            return None;
        }
        real_cmp_with_leaves(&mut self.ctx, &self.insns, pos, &self.helper_names, &leaves)
            .filter(|cmp| cmp.3 == at as i64 + 2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::HelperMirror;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn example(mask: bool) -> Engine {
        // Static TPC 7.0 G+: packed rows at B+100 and B+200, strides 7
        // and 13. The second probe compares Abs(matrix[j,i]-row[i])
        // with row[i], then increments B.
        let row = [
            0x8a, 0x46, 0xff, 0x98, 0x6b, 0xf8, 7,
            0x8b, 0x85, 0xb4, 0, 0x8b, 0x9d, 0xb6, 0, 0x8b, 0x95, 0xb8, 0,
            0x52, 0x53, 0x50,
        ];
        let mut code = row.to_vec();
        if mask {
            code.extend(row);
        }
        code.extend([0x8a, 0x46, 0xff, 0x98, 0x6b]);
        if mask {
            code.extend([0xc0, 13, 0x8b, 0xd0, 0x8a, 0x46, 0xfe, 0x98, 0x6b, 0xf8, 117, 3, 0xfa]);
        } else {
            code.extend([0xf8, 13]);
        }
        code.extend([0x8b, 0x85, 0x18, 1, 0x8b, 0x9d, 0x1a, 1, 0x8b, 0x95, 0x1c, 1]);
        if mask {
            code.extend([0x59, 0x5e, 0x5f, 0x9a, 0x9b, 8, 9, 0, 0x80, 0xe6, 0x7f]);
        }
        code.extend([0x59, 0x5e, 0x5f, 0x9a, 0xb7, 8, 9, 0, if mask { 0x72 } else { 0x73 }, 4, 0xfe, 6, 0x50, 0]);
        let mut ctx = SpanCtx::default();
        ctx.g_plus = true;
        ctx.rtl_safe = true;
        ctx.system_seg = Some(9);
        ctx.helpers.insert(0x8a7, HelperMirror {
            name: "real_mul".into(), pops: 0, framed: false, note: String::new(),
        });
        ctx.body_end = code.len() as i64;
        ctx.variables.insert(0x50, ("B".into(), "byte".into()));
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn compares_reversed_operands_and_stops_before_action() {
        for (mask, text) in [
            (false, "  if R0118.A[ShortInt(I)].V < R00B4.A[ShortInt(I)].V then"),
            (true, "  if Abs(R0118.A[ShortInt(J),ShortInt(I)].V - R00B4.A[ShortInt(I)].V) >= R00B4.A[ShortInt(I)].V then"),
        ] {
            let mut e = example(mask);
            let end = e.insns.len() as i64 - 1;
            assert!(matches!(e.attempt_real_if(0), RowVerdict::Commit(stop) if stop == end));
            assert_eq!(e.found.conds[&0].1, text);
            assert_eq!(e.ctx.index_views.len(), 2);
            assert!(!e.consumed.contains(&end));
        }
    }

    #[test]
    fn rejects_split_triple_or_wrong_dialect_without_views() {
        for broken in [true, false] {
            let mut e = example(false);
            e.ctx.g_plus = broken;
            if broken {
                e.insns[4].raw[2] += 1;
            }
            assert!(matches!(e.attempt_real_if(0), RowVerdict::Next));
            assert!(e.ctx.index_views.is_empty());
            assert!(e.consumed.is_empty());
        }
    }
}
