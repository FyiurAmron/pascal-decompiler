//! G+ scalar arguments before a verified static link.

use super::literal_call;
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{imul_immediate, own_name, push_immediate, ImulSource};
use crate::s6::MInsn;

enum Argument<'a> {
    Immediate(&'a MInsn),
    Product(String),
}

impl Engine {
    fn pushed_product(&self, pos: i64) -> Option<(Argument<'_>, i64)> {
        let code = self.insns.get(pos as usize..)?;
        let widened = code.first()?.raw.first() == Some(&0x8a);
        let at = if widened { 2 } else { 0 };
        let (0, source, factor) = imul_immediate(code.get(at)?)? else { return None };
        // TPC uses shifts and adds for small factors and powers of two.
        if factor < 7 || (factor as u16).is_power_of_two() || code.get(at + 1)?.raw != [0x50] {
            return None;
        }
        let value = match (widened, source) {
            (true, ImulSource::Register(0)) if code[1].raw == [0x30, 0xe4] => {
                let depth = self.frame_disp(pos, 0x8a, 0)?;
                self.scalar_local_text(-depth, &["byte"])?
            }
            (false, ImulSource::Frame(offset)) => self.scalar_local_text(offset, &["word", "integer"])?,
            _ => return None,
        };
        Some((Argument::Product(format!("{value} * {factor}")), pos + at as i64 + 2))
    }

    /// Validate each load against the proven chain of lexical owners.
    fn scalar_link_target(&self, mut at: usize) -> Option<(i64, i64)> {
        let mut owner = self.own_start()?;
        if self.insns.get(at)?.raw != [0x55] {
            if !self.has_link() || self.insns[at].raw != [0x8b, 0x7e, 4] {
                return None;
            }
            loop {
                owner = *self.ctx.nested_owners.get(&owner)?;
                at += 1;
                match self.insns.get(at)?.raw.as_slice() {
                    [0x36, 0x8b, 0x7d, 4] => continue,
                    [0x57] => break,
                    _ => return None,
                }
            }
        }
        let call = self.insns.get(at + 1)?;
        let target = call.branch_target?;
        if !matches!(call.raw.as_slice(), [0xe8, _, _]) || self.ctx.nested_owners.get(&target)? != &owner {
            return None;
        }
        Some((target, call.end()))
    }

    pub(super) fn linked_scalar_call(&self, pos: i64) -> Option<(i64, String)> {
        if !self.ctx.g_plus || self.ctx.nested_owners.is_empty() {
            return None;
        }
        let mut args = Vec::new();
        let mut at = pos;
        loop {
            let insn = self.insns.get(at as usize)?;
            if push_immediate(insn).is_some() {
                args.push(Argument::Immediate(insn));
                at += 1;
            } else if let Some((arg, next)) = self.pushed_product(at) {
                args.push(arg);
                at = next;
            } else {
                break;
            }
        }
        if args.is_empty() {
            return None;
        }
        let (target, end) = self.scalar_link_target(at as usize)?;
        let (link, slots) = self.ctx.params.get(&target)?.split_last()?;
        if !link.is_link || link.offset != 4 || link.size != 2 || link.is_result || link.is_var
            || slots.len() != args.len() || self.ctx.results.contains_key(&target)
            || self.ctx.constructors.contains(&target)
        {
            return None;
        }
        let start = self.insns[pos as usize].addr;
        let stop = self.take(pos, end - start)?;
        let code = &self.insns[pos as usize..stop as usize];
        if code.iter().any(|i| i.reloc) || code.windows(2).any(|p| {
            p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr)
        }) {
            return None;
        }
        let mut items = Vec::new();
        for (i, (arg, slot)) in args.into_iter().zip(slots).enumerate() {
            if slot.size != 2 || slot.offset != 4 + 2 * (slots.len() - i) as i64
                || slot.is_var || slot.is_link || slot.is_result
            {
                return None;
            }
            items.push(match arg {
                Argument::Immediate(insn) => literal_call::argument(insn, slot)?,
                Argument::Product(text) if matches!(slot.typename.as_str(), "Word" | "Integer") => text,
                _ => return None,
            });
        }
        let line = format!("  {}({});", own_name(&self.ctx, target), items.join(", "));
        (line.len() <= STATEMENT_CAP).then_some((stop, line))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    // TPC 7.0 {$G+,S-}: Owner declares P(a,b:Word;c:Byte) followed by
    // Q with locals L1:Byte and L4:Word. Q calls P through its owner.
    fn scan(base: i64, code: &[u8]) -> Engine {
        let slot = |offset, kind: &str| ParamSlotMirror {
            offset, size: 2, typename: kind.into(), capacity: None,
            is_var: false, is_link: offset == 4, is_result: false,
        };
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 0x1d, 0x72], body_start: base, body_end: base + code.len() as i64,
            ..Default::default()
        };
        ctx.nested_owners.extend([(0, 0x72), (0x1d, 0x72)]);
        ctx.params.insert(0, vec![slot(10, "Word"), slot(8, "Word"), slot(6, "Byte"), slot(4, "Word")]);
        ctx.slots.push(slot(4, "Word"));
        ctx.frame_locals.insert(1, ("L1".into(), "byte".into()));
        ctx.frame_locals.insert(4, ("L4".into(), "word".into()));
        Engine::new(disassemble_rs(code, base, &Default::default()), ctx, true)
    }

    #[test]
    fn compiler_scalar_calls() {
        let mut e = scan(0x21, &[
            0x6a, 0, 0x68, 0xb8, 0, 0x6a, 0x97, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xd1, 0xff,
            0x8a, 0x46, 0xff, 0x30, 0xe4, 0x6b, 0xc0, 10, 0x50, 0x6a, 0, 0x6a, 0x93,
            0x8b, 0x7e, 4, 0x57, 0xe8, 0xbd, 0xff,
            0x69, 0x46, 0xfc, 0x40, 1, 0x50, 0x6a, 0, 0x6a, 0x80, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xac, 0xff,
        ]);
        for (pos, stop, addr, line) in [
            (0, 6, 0x21, "  P0000(0, 184, 151);"),
            (6, 15, 0x2f, "  P0000(L1 * 10, 0, 147);"),
            (15, 22, 0x43, "  P0000(L4 * 320, 0, 128);"),
        ] {
            assert_eq!(e.attempt_param_call(pos), RowVerdict::Commit(stop));
            assert_eq!(e.found.flats[&addr].1[0], line);
        }
        let mut owner = scan(0x7a, &[0x6a, 1, 0x6a, 2, 0x6a, 3, 0x55, 0xe8, 0x7c, 0xff]);
        owner.ctx.slots.clear();
        assert_eq!(owner.linked_scalar_call(0), Some((5, "  P0000(1, 2, 3);".into())));
    }

    #[test]
    fn mismatches_stay_unconsumed() {
        for case in 0..8 {
            let mut e = scan(0x2f, &[
                0x8a, 0x46, 0xff, 0x30, 0xe4, 0x6b, 0xc0, 10, 0x50, 0x6a, 0, 0x6a, 0x93,
                0x8b, 0x7e, 4, 0x57, 0xe8, 0xbd, 0xff,
            ]);
            match case {
                0 => e.ctx.g_plus = false,
                1 => e.insns[2].reloc = true,
                2 => e.insns[2].raw[1] = 0xc1,
                3 => e.ctx.params.get_mut(&0).unwrap()[2].is_var = true,
                4 => e.ctx.params.get_mut(&0).unwrap()[3].is_link = false,
                5 => { e.ctx.nested_owners.insert(0, 0x1d); }
                6 => { e.label_addrs.insert(e.insns[2].addr); }
                _ => { e.ctx.results.insert(0, "Byte".into()); }
            }
            assert_eq!(e.linked_scalar_call(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn signed_and_canonical_imul_operands() {
        let decode = |bytes: &[u8]| imul_immediate(&disassemble_rs(bytes, 0, &Default::default())[0]);
        assert_eq!(decode(&[0x6b, 0xd0, 0x80]), Some((2, ImulSource::Register(0), -128)));
        assert_eq!(decode(&[0x69, 0x06, 0, 2, 0x80, 0]), Some((0, ImulSource::Global(512), 128)));
        assert_eq!(decode(&[0x36, 0x6b, 0x85, 0, 0xff, 9]), Some((0, ImulSource::Outer(-256), 9)));
        assert_eq!(decode(&[0x69, 0xc0, 0x80, 0xff]), None);
        assert_eq!(decode(&[0x6b, 0x86, 0xff, 0xff, 10]), None);
        assert_eq!(decode(&[0x6b, 0x40, 2, 10]), None);
    }
}
