//! Byte for loops with a single saved upper bound. The common frame
//! loop matcher owns branch targets, the skipped step and the latch.

use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b::Engine;
use crate::s1b_help::value_param;
use crate::s6::MInsn;

#[path = "filtered_prefix.rs"]
mod filtered_prefix;

pub(super) struct Bounds {
    pub save: i64,
    pub compare: i64,
    pub lower: String,
    pub upper: String,
    pub prefix: Option<filtered_prefix::Prefix>,
}

fn touches(ins: &MInsn, depth: i64) -> bool {
    crate::param_recovery::parameter_operands(ins).iter().any(|&(off, width)| {
        off <= -depth && -depth < off + width.max(1)
    })
}

fn changes_counter(ins: &MInsn, depth: i64) -> bool {
    touches(ins, depth) && !matches!(ins.mnemonic.as_str(), "cmp" | "test")
        && !(ins.mnemonic == "mov" && !ins.op_str.split(',').next().unwrap_or("").contains('['))
}

impl Engine {
    // A previous concatenation can occupy the full scratch string.
    // Its last character then hides the next loop's saved byte from
    // partition_locals. saved_byte_edges checks the byte's lifetime.
    pub(super) fn expired_string_bound(&self, depth: i64) -> bool {
        let temp = self.ctx.sub_sp;
        depth + 255 == temp && self.ctx.frame_ws.first() == Some(&1)
            && self.ctx.chain_temps.contains(&(temp, 1))
            && self.ctx.frame_locals.get(&temp).is_some_and(|(_, kind)| kind == "string")
            && !self.ctx.frame_locals.contains_key(&depth)
    }

    // TPC 7 G+ saves the length byte directly from this or an enclosing frame.
    // The JG guard selects ShortInt for both the counter and Length.
    pub(super) fn signed_length_bound(&self, pos: i64) -> Option<(i64, String)> {
        let code = self.insns.get(pos as usize..)?;
        if !self.ctx.g_plus || code.len() < 5 {
            return None;
        }
        let (hops, name) = if let Some(depth) = self.frame_disp(pos, 0x8a, 0) {
            if depth >= self.frame_disp(pos + 1, 0x88, 0)? {
                return None;
            }
            (0, self.frame_string(depth)?.1)
        } else {
            let hops = super::matrix_call::link(code)?;
            let disp = super::matrix_call::ss(code.get(hops)?, 0x8a, 0x45)?;
            if !self.has_link() {
                return None;
            }
            (hops, self.ancestor_string_slot(hops, disp)?.0)
        };
        if !matches!(code.get(hops + 4)?.raw.as_slice(), [0x7f, _]) {
            return None;
        }
        Some((pos + hops as i64 + 1, format!("Length({name})")))
    }

    // TPC widens the captured byte before adding one, then saves only
    // AL. The signed guard selects ShortInt for the loop counter too.
    pub(super) fn captured_successor_bound(&self, pos: i64) -> Option<String> {
        let [link, load, widen, inc, _, _, _, guard, ..] = self.insns.get(pos as usize..)? else {
            return None;
        };
        if link.raw != [0x8b, 0x7e, 4] || widen.raw != [0x98] || inc.raw != [0x40]
            || !matches!(guard.raw.as_slice(), [0x7c, _])
            || !self.ctx.g_plus || !self.has_link()
        {
            return None;
        }
        let (name, kind) = self.outer_local(super::matrix_call::ss(load, 0x8a, 0x45)?)?;
        match kind.as_str() {
            "byte" => Some(format!("ShortInt({name}) + 1")),
            "shortint" => Some(format!("{name} + 1")),
            _ => None,
        }
    }

    // Length of a captured string-array element. TPC leaves the length
    // in AL for a saved Byte bound, but widens it before adding one.
    fn row_length_bound(&self, pos: i64) -> Option<(i64, String)> {
        let code = self.insns.get(pos as usize..)?;
        if !self.ctx.g_plus || code.first()?.raw.first() != Some(&0x8a)
            || code.get(1)?.raw != [0x30, 0xe4]
        {
            return None;
        }
        let load = 4 + super::matrix_call::link(code.get(3..)?)?;
        let folded = -super::matrix_call::ss(code.get(load)?, 0x8a, 0x45)?;
        let (row, _) = self.local_indexed_outer_row(&code[..load], folded)?;
        Some((pos + load as i64 + 1, format!("Length({row})")))
    }

    pub(crate) fn row_length_start(&self, pos: i64) -> Option<(usize, String, u8, i64)> {
        let (next, length) = self.row_length_bound(pos)?;
        let start = next as usize + 4;
        let [widen, inc, cmp, guard] = self.insns.get(next as usize..start)? else { return None };
        let &[0x3c, limit] = cmp.raw.as_slice() else { return None };
        if widen.raw != [0x30, 0xe4] || inc.raw != [0x40]
            || !matches!(guard.raw.as_slice(), [0x77, _])
        {
            return None;
        }
        Some((start, format!("{length} + 1"), limit, guard.branch_target?))
    }

    // G+ loads a byte field of a power-of-two row into AL before saving
    // the loop limit. CBW signs the row index independently of the JLE.
    pub(super) fn signed_row_bound(&self, pos: i64) -> Option<(String, String, String)> {
        let code = self.insns.get(pos as usize..)?.get(..9)?;
        let &[0x8a, 0x85, lo, hi] = code[4].raw.as_slice() else { return None };
        if !self.ctx.g_plus || code[2].raw != [0x8b, 0xf8]
            || !code[3].raw.starts_with(&[0xc1, 0xe7]) || code[8].raw != [0x7e, 3]
            || self.straight_group(pos, 5)? != pos + 5
        {
            return None;
        }
        let parsed = parse(&code[..4], LiveDi::None)?;
        let Expr::Scale(index, stride) = parsed.expr else { return None };
        let Expr::Leaf(Source::Frame(d), Widen::Signed) = *index else { return None };
        if parsed.end != 4 || parsed.reg != 7 || d >= 0 || -d >= self.frame_disp(pos + 5, 0x88, 0)? {
            return None;
        }
        let (name, kind) = self.ctx.frame_locals.get(&-d)?;
        let index = match kind.as_str() {
            "byte" => format!("ShortInt({name})"),
            "shortint" => name.clone(),
            _ => return None,
        };
        if i8::try_from(i16::from_le_bytes([lo, hi])).is_ok() { return None }
        self.ds_index_view(i64::from(u16::from_le_bytes([lo, hi])), stride, 1, &index, "Byte", true)
    }

    // The outer byte loop skips its INC on entry. Its body consists
    // of one saved-bound loop, whose zero-trip edge reaches our CMP.
    pub(crate) fn byte_row_for(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let [init, skip, step, load, ..] = code else { return None };
        let &[0xc6, 0x46, disp @ 128..=255, first] = init.raw.as_slice() else { return None };
        if skip.raw != [0xeb, 3] || step.raw != [0xfe, 0x46, disp]
            || load.raw != [0x8a, 0x46, disp] || skip.branch_target != Some(load.addr)
            || self.jumpers.get(&load.addr)?.as_slice() != [skip.addr]
            || self.label_addrs.contains(&skip.addr)
        {
            return None;
        }
        self.signed_row_bound(pos + 3)?;
        let depth = 256 - i64::from(disp);
        let (counter, kind) = self.ctx.frame_locals.get(&depth)?;
        let &[origin] = self.jumpers.get(&step.addr)?.as_slice() else { return None };
        let back = *self.by_addr.get(&origin)?;
        let tail = back - 2;
        if tail <= pos + 16 { return None }
        let [cmp, done, jump] = self.insns.get(tail as usize..=back as usize)? else { return None };
        let &[0x80, 0x7e, d, limit] = cmp.raw.as_slice() else { return None };
        if kind != "byte" || d != disp || first > limit || code[12].branch_target != Some(cmp.addr)
            || done.raw != [0x74, 3] || done.branch_target != Some(jump.end())
            || jump.raw.first() != Some(&0xe9) || done.end() - step.addr <= 128
            || self.label_addrs.contains(&done.addr) || self.label_addrs.contains(&jump.addr)
            || self.take(pos, step.end() - init.addr)? != pos + 3
            || self.take(tail, jump.end() - cmp.addr)? != back + 1
            || [init, skip, step, cmp, done, jump].iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || self.insns[pos as usize..=back as usize].windows(2).any(|p| p[0].end() != p[1].addr)
        {
            return None;
        }
        for ins in &self.insns[pos as usize + 3..=tail as usize] {
            if self.jumpers.get(&ins.addr).is_some_and(|sources| sources.iter().any(|&a| {
                !(load.addr..cmp.addr).contains(&a) && !(ins.addr == load.addr && a == skip.addr)
            })) || changes_counter(ins, depth)
            {
                return None;
            }
        }
        let header = format!("  for {counter} := {first} to {limit} do");
        if header.len() > crate::s1b::STATEMENT_CAP { return None }
        let start = init.addr;
        self.found.fors.insert(start, (load.addr, cmp.addr, jump.end(), header, Some(depth), false, None));
        // The frame matcher accepts the skipped increment only from an
        // enclosing for. Roll back that provisional row if the latch fails.
        let crate::s1b::RowVerdict::Commit(body) = self.frame_for_with_bounds(pos + 3, None) else {
            self.found.fors.shift_remove(&start);
            return None;
        };
        self.consumed.extend(pos..pos + 3);
        self.consumed.extend(tail..=back);
        Some(body)
    }

    pub(super) fn unsigned_byte_bounds(&self, pos: i64) -> Option<Bounds> {
        let code = self.insns.get(pos as usize..)?;
        if !self.ctx.g_plus || code.first()?.raw.first() != Some(&0x8a) {
            return None;
        }
        if matches!(code.get(2)?.raw.as_slice(), [0x2d, _, _]) {
            return filtered_prefix::bounds(self, pos, code);
        }
        if let Some((save, upper)) = self.row_length_bound(pos) {
            let &[0xb0, lower] = self.insns.get(save as usize + 1)?.raw.as_slice() else { return None };
            self.frame_disp(save, 0x88, 0)?;
            return Some(Bounds {
                save, compare: save + 2, lower: lower.to_string(), upper, prefix: None,
            });
        }
        if let [_, save, first, _, _, ..] = code {
            if save.raw.first() == Some(&0x88) {
                let depth = self.frame_disp(pos, 0x8a, 0)?;
                let (upper, kind) = self.ctx.frame_locals.get(&depth)?;
                let &[0xb0, lower] = first.raw.as_slice() else { return None };
                if kind != "byte" || depth >= self.frame_disp(pos + 1, 0x88, 0)? {
                    return None;
                }
                return Some(Bounds {
                    save: pos + 1, compare: pos + 3, lower: lower.to_string(), upper: upper.clone(), prefix: None,
                });
            }
        }
        // TPC evaluates the right operand first. Both limits narrow to
        // AL only after signed Integer arithmetic on the Byte parameters.
        let v = code.get(..14)?;
        if v[1].raw != [0x98] || v[6].raw != [0x48] || v[7].raw != [0x48]
            || v[9].raw != v[3].raw || v[10].raw != [0x98] || v[11].raw != [0x40]
        {
            return None;
        }
        let parsed = parse(&v[..8], LiveDi::None)?;
        if parsed.end != 8 || parsed.reg != 0 { return None }
        let Expr::Offset(sum, -2) = parsed.expr else { return None };
        let Expr::Add(left, right) = *sum else { return None };
        let param = |expr| {
            let Expr::Leaf(Source::Frame(off), Widen::Signed) = expr else { return None };
            let (name, slot) = value_param(&self.ctx, off)?;
            (off > 0 && slot.size == 2 && slot.typename == "Byte").then_some(name)
        };
        let a = param(*left)?;
        let b = param(*right)?;
        Some(Bounds {
            save: pos + 8, compare: pos + 12,
            lower: format!("Byte(ShortInt({a}) + 1)"),
            upper: format!("Byte(ShortInt({a}) + ShortInt({b}) - 2)"),
            prefix: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn saved_byte_edges(
        &self, pos: i64, body: i64, tail: i64, end: i64, compare: i64,
        counter: i64, bound: i64, unsigned: bool,
    ) -> bool {
        let at = |i: i64| &self.insns[i as usize];
        let guard = at(compare + 1);
        let back = at(end - 1);
        let step = at(body - 1);
        let exit = back.end();
        if crate::frame_layout::saved_bound_span(&self.insns, at(tail).addr, bound) != 1
            || self.ctx.param_temps.contains_key(&bound)
            || self.insns[pos as usize..end as usize].windows(2).any(|p| p[0].end() != p[1].addr)
        {
            return false;
        }
        match (unsigned, guard.raw.as_slice(), back.raw.as_slice()) {
            (true, [0x77, _], [0x75, _]) | (false, [0x7f | 0x7c, _], [0x75, _])
                if guard.branch_target == Some(exit) => {}
            (true, [0x76, 3], [0xe9, _, _]) | (false, [0x7e, 3], [0xe9, _, _]) => {
                let escape = at(compare + 2);
                // A short latch would end three bytes before this E9.
                if escape.branch_target != Some(exit) || exit - escape.end() <= 127
                    || step.addr - back.addr >= -128 || at(end - 2).raw != [0x74, 3]
                {
                    return false;
                }
            }
            _ => return false,
        }
        // The frame matcher checks bound aliases in the body. Permit
        // counter reads, but no store, address escape or second step.
        for i in body..tail {
            if changes_counter(at(i), counter) {
                return false;
            }
        }
        if !unsigned {
            return self.private_signed_bound(pos, end, bound);
        }
        // A later loop may reuse this byte, but it must overwrite AL's
        // saved value before any further use of the slot.
        for i in end..self.insns.len() as i64 {
            if touches(at(i), bound) {
                return self.frame_disp(i, 0x88, 0) == Some(bound);
            }
        }
        true
    }

    // P153C shares one temporary across short and near loops. Trimming
    // that byte also affects statements outside the current loop.
    fn private_signed_bound(&self, pos: i64, end: i64, bound: i64) -> bool {
        let at = |i: i64| &self.insns[i as usize];
        for ins in &self.insns[..pos as usize] {
            if touches(ins, bound) && !self.found.fors.iter().any(|(&head, row)| {
                row.6 == Some(bound) && row.2 <= at(pos).addr
                    && ((head..row.0).contains(&ins.addr) || (row.1..row.2).contains(&ins.addr))
                    && crate::frame_layout::saved_bound_span(&self.insns, row.1, bound) == 1
            }) {
                return false;
            }
        }
        // Each subsequent lifetime has exactly three accesses: the save,
        // the zero-trip comparison and the comparison at the equality latch.
        let mut uses = (end..self.insns.len() as i64).filter(|&i| touches(at(i), bound));
        while let Some(save) = uses.next() {
            if save == end || self.frame_disp(save, 0x88, 0) != Some(bound)
                || uses.next() != Some(save + 2) || self.frame_disp(save + 2, 0x3a, 0) != Some(bound)
                || !matches!(at(save - 1).raw.as_slice(), [0xa0, _, _])
                || !matches!(at(save + 1).raw.as_slice(), [0xb0, _])
            {
                return false;
            }
            let Some(latch) = uses.next() else { return false };
            let code = &self.insns;
            let (exit, back) = match code.get(save as usize + 3).map(|ins| ins.raw.as_slice()) {
                Some([0x7f, _]) => (save + 3, latch + 1),
                Some([0x7e, 3]) => (save + 4, latch + 2),
                _ => return false,
            };
            if back >= code.len() as i64 || latch <= exit + 4 {
                return false;
            }
            let Some(counter) = self.frame_disp(exit + 1, 0x88, 0) else { return false };
            if self.frame_disp(exit + 3, 0xfe, 0) != Some(counter)
                || at(exit + 2).branch_target != Some(at(exit + 4).addr)
                || self.frame_disp(latch - 1, 0x8a, 0) != Some(counter)
                || self.frame_disp(latch, 0x3a, 0) != Some(bound)
                || at(exit).branch_target != Some(at(back).end())
                || at(back).branch_target != Some(at(exit + 3).addr)
                || !matches!((at(latch + 1).raw.as_slice(), at(back).raw.as_slice()),
                    ([0x75, _], [0x75, _]) | ([0x74, 3], [0xe9, _, _]))
            {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame_layout::{partition_locals, trim_local_declarations, FrameEvidence};
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn scan(code: &[u8], size: i64) -> Engine {
        let body = crate::s6::disassemble_rs(code, 0, &Default::default());
        let ctx = SpanCtx {
            sub_sp: size, body_end: code.len() as i64, allow_for: true, g_plus: true,
            frame_locals: partition_locals(&body, size, 0, &FrameEvidence::default()).unwrap().1,
            variables: [(0x50, ("Max".into(), "byte".into()))].into(),
            slots: [12, 10, 8, 6].into_iter().map(|offset| ParamSlotMirror {
                offset, size: 2, typename: "Byte".into(), is_var: false, is_link: false,
                is_result: false, capacity: None,
            }).collect(),
            ..Default::default()
        };
        Engine::new(body, ctx, false)
    }

    #[test]
    fn signed_length_can_reuse_the_last_byte_of_a_concat_temp() {
        let code = b"\x8d\xbe\xf8\xfe\x16\x57\
                     \x8a\x46\xf8\x88\x46\xf7\xb0\x01\
                     \x3a\x46\xf7\x7f\x16\x88\x46\xff\xeb\x03\xfe\x46\xff\
                     \x8a\x46\xff\xa2\x50\x00\x8a\x46\xff\x3a\x46\xf7\x75\xef";
        let mut e = scan(code, 264);
        let mut evidence = FrameEvidence::default();
        evidence.operations.insert(264);
        evidence.caps.insert(8, 6);
        e.ctx.frame_locals = partition_locals(&e.insns, 264, 0, &evidence).unwrap().1;
        assert!(!e.ctx.frame_locals.contains_key(&9));
        e.ctx.frame_ws = vec![1];
        assert_eq!(e.attempt_for_local(3), RowVerdict::Next);
        e.ctx.chain_temps.push((264, 1));
        assert_eq!(e.attempt_for_local(3), RowVerdict::Commit(11));
        let mut decls = vec![];
        trim_local_declarations(&e.insns, &e.ctx, &e.found, &[], 0, &mut decls, true, &evidence).unwrap();
        assert_eq!(decls, vec![("L1".into(), "Byte".into(), 1), ("L8".into(), "string[6]".into(), 7)]);
    }

    #[test]
    fn signed_local_length_requires_a_string_and_clean_load() {
        let code = b"\x8a\x46\xf8\x88\x46\xf7\xb0\x01\
                     \x3a\x46\xf7\x7f\x16\x88\x46\xff\xeb\x03\xfe\x46\xff\
                     \x8a\x46\xff\xa2\x50\x00\x8a\x46\xff\x3a\x46\xf7\x75\xef";
        let mut e = scan(code, 9);
        assert_eq!(e.attempt_for_local(0), RowVerdict::Next);
        e.ctx.frame_locals.insert(8, ("S".into(), "string".into()));
        e.insns[0].reloc = true;
        assert_eq!(e.attempt_for_local(0), RowVerdict::Next);
        e.insns[0].reloc = false;
        assert_eq!(e.attempt_for_local(0), RowVerdict::Commit(8));
        assert_eq!(e.found.fors[&0].3, "  for ShortInt(L1) := 1 to ShortInt(Length(S)) do");
        assert_eq!(e.found.fors[&0].6, Some(9));
        assert!(!e.consumed.contains(&8));
    }

    #[test]
    fn signed_captured_length_preserves_string_workspace() {
        // G+ saves the loop limit above a 256-byte Copy workspace.
        // Abbreviate the body to a read of the counter and a byte store.
        let code = b"\x8b\x7e\x04\x36\x8a\x85\x00\xff\x88\x46\xfe\xb0\x01\
                     \x3a\x46\xfe\x7f\x16\x88\x46\xff\xeb\x03\xfe\x46\xff\
                     \x8a\x46\xff\xa2\x50\x00\x8a\x46\xff\x3a\x46\xfe\x75\xef";
        let mut e = scan(code, 258);
        e.ctx.spans = vec![0];
        e.ctx.frame_ws = vec![1];
        e.ctx.slots = vec![ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), is_var: false, is_link: true,
            is_result: false, capacity: None,
        }];
        e.ctx.outer_frames.insert(0, crate::nested::frame_of(&[("L256".into(), "Byte".into(), 1)]));
        assert_eq!(e.attempt_for_local(0), RowVerdict::Next);
        e.ctx.outer_frames.insert(0, crate::nested::frame_of(&[("L256".into(), "string".into(), 256)]));
        e.insns[1].reloc = true;
        assert_eq!(e.attempt_for_local(0), RowVerdict::Next);
        e.insns[1].reloc = false;
        assert_eq!(e.attempt_for_local(0), RowVerdict::Commit(9));
        assert_eq!(e.found.fors[&0].3, "  for ShortInt(L1) := 1 to ShortInt(Length(L256)) do");
        assert!(!e.consumed.contains(&9));
        let mut decls = vec![];
        trim_local_declarations(&e.insns, &e.ctx, &e.found, &[], 0, &mut decls, true,
            &FrameEvidence::default()).unwrap();
        assert_eq!(decls, vec![("L1".into(), "Byte".into(), 1)]);
    }

    // TPC 7 G+ signed DS limit, abbreviated body padded to require
    // both near transfers. The following unconditional jump is separate.
    fn signed() -> Vec<u8> {
        let mut code = vec![
            0xa0, 0x50, 0, 0x88, 0x46, 0xed, 0xb0, 2, 0x3a, 0x46, 0xed,
            0x7e, 3, 0xe9, 0, 0, 0x88, 0x46, 0xfe, 0xeb, 3, 0xfe, 0x46, 0xfe,
        ];
        code.extend([0x8a, 0x46, 0xfe, 0x98, 0xe8, 0, 1]);
        code.extend([0x90; 128]);
        code.extend([0x8a, 0x46, 0xfe, 0x3a, 0x46, 0xed, 0x74, 3, 0xe9]);
        let exit = code.len() as i16 + 2;
        code.extend((21 - exit).to_le_bytes());
        code[14..16].copy_from_slice(&(exit - 16).to_le_bytes());
        code.extend([0xe9, 0, 1]);
        code
    }

    #[test]
    fn signed_row_limit_keeps_the_outer_and_inner_latches_separate() {
        let mut code = vec![
            0xc6, 0x46, 0xff, 1, 0xeb, 3, 0xfe, 0x46, 0xff,
            0x8a, 0x46, 0xff, 0x98, 0x8b, 0xf8, 0xc1, 0xe7, 4, 0x8a, 0x85, 0x64, 1,
        ];
        let inner = signed();
        code.extend_from_slice(&inner[3..inner.len() - 3]);
        let latch = code.len() as i64;
        code.extend([0x80, 0x7e, 0xff, 6, 0x74, 3, 0xe9]);
        code.extend((6 - code.len() as i16 - 2).to_le_bytes());
        let make = || {
            let mut e = scan(&code, 20);
            e.ctx.variables.insert(0x150, ("Data".into(), "byte".into()));
            e.ctx.arrays.insert(0x150, ("Data".into(), 128));
            e
        };
        let mut e = make();
        assert_eq!(e.byte_row_for(0), Some(16));
        assert_eq!(e.found.fors[&0].3, "  for L1 := 1 to 6 do");
        assert_eq!(e.found.fors[&9].3, "  for ShortInt(L2) := 2 to ShortInt(Rows0150_16_1[ShortInt(L1),4]) do");
        assert_eq!((e.found.fors[&0].1, e.found.fors[&9].2), (latch, latch));
        assert_eq!(e.ctx.index_views.len(), 1);
        for case in 0..5 {
            let mut bad = make();
            match case {
                0 => bad.insns[4].raw = vec![0x30, 0xe4],
                1 => bad.insns[7].reloc = true,
                2 => bad.ctx.arrays.clear(),
                3 => bad.insns[13].raw[2] = 0xff,
                _ => bad.insns[10].raw[2] += 1,
            }
            assert_eq!(bad.byte_row_for(0), None);
            assert!(bad.found.fors.is_empty() && bad.ctx.index_views.is_empty() && bad.consumed.is_empty());
        }
    }

    #[test]
    fn signed_long_loop_leaves_call_exit_and_byte_declaration() {
        let mut e = scan(&signed(), 20);
        let exit = e.insns.len() as i64 - 1;
        assert_eq!(e.attempt_for_byte(0), RowVerdict::Commit(9));
        let row = &e.found.fors[&0];
        assert_eq!(row.3, "  for ShortInt(L2) := 2 to ShortInt(Max) do");
        assert_eq!((row.4, row.5, row.6), (Some(2), false, Some(19)));
        assert_eq!(row.2, e.insns[exit as usize].addr);
        assert!(!e.consumed.contains(&11) && !e.consumed.contains(&exit));
        let mut decls = vec![];
        trim_local_declarations(&e.insns, &e.ctx, &e.found, &[], 0, &mut decls, true,
            &FrameEvidence::default()).unwrap();
        assert_eq!(decls.iter().map(|d| d.2).sum::<i64>(), 18);
        assert!(decls.contains(&("L2".into(), "Byte".into(), 1)));
    }

    #[test]
    fn signed_slot_reuse_across_short_and_near_arms() {
        // P153C guard displacements in instruction order. Keep the jumps
        // to the common join distinct from the equality latches.
        let mut code = Vec::new();
        let mut starts = Vec::new();
        let template = signed();
        for size in [0x6e_i16, 0x6e, 0xf8, 0xa8, 0x109, 0x58, 0x70, 0x139] {
            starts.push(code.len() as i64);
            code.extend_from_slice(&template[..11]);
            let near = size > 127;
            if near {
                code.extend([0x7e, 3, 0xe9]);
                code.extend(size.to_le_bytes());
            } else {
                code.extend([0x7f, size as u8]);
            }
            let exit = code.len() + size as usize;
            code.extend_from_slice(&template[16..31]);
            code.resize(exit - if near { 11 } else { 8 }, 0x90);
            code.extend([0x8a, 0x46, 0xfe, 0x3a, 0x46, 0xed]);
            if near {
                code.extend([0x74, 3, 0xe9]);
                code.extend((5 - size).to_le_bytes());
            } else {
                code.extend([0x75, (5 - size) as u8]);
            }
            code.extend([0xe9, 0, 0x30]);
        }
        let mut e = scan(&code, 20);
        for start in starts {
            let pos = e.by_addr[&start];
            let RowVerdict::Commit(body) = e.attempt_for_local(pos) else { panic!("at {start}") };
            let row = &e.found.fors[&start];
            assert_eq!(row.6, Some(19));
            assert!(!e.consumed.contains(&(body + 2)));
            assert!(!e.consumed.contains(&e.by_addr[&row.2]));
        }
    }

    #[test]
    fn signed_bound_must_be_private_to_loop_setups_and_latches() {
        for case in 0..5 {
            let mut code = signed();
            let mut pos = 0;
            match case {
                0 => {
                    code.splice(..0, [0x8a, 0x46, 0xed]);
                    pos = 1;
                }
                1 => code.extend([0x88, 0x46, 0xed]),
                2 => code.extend_from_slice(&signed()[..11]),
                3 => code[14] -= 1,
                _ => code[24..27].copy_from_slice(&[0x88, 0x46, 0xfe]),
            }
            let mut e = scan(&code, 20);
            assert_eq!(e.attempt_for_byte(pos), RowVerdict::Next, "case {case}");
            assert!(e.found.fors.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn unsigned_wide_frame_uses_physical_byte_depth() {
        let mut e = scan(&[
            0x8a, 0x86, 4, 0xfd, 0x88, 0x86, 9, 0xe6, 0xb0, 1, 0x3a, 0x86, 9, 0xe6,
            0x77, 23, 0x88, 0x86, 1, 0xfd, 0xeb, 4, 0xfe, 0x86, 1, 0xfd,
            0xe8, 0, 1, 0x8a, 0x86, 1, 0xfd, 0x3a, 0x86, 9, 0xe6, 0x75, 0xef, 0x90,
        ], 6648);
        assert_eq!(e.attempt_for_local(0), RowVerdict::Commit(8));
        let row = &e.found.fors[&0];
        assert_eq!(row.3, "  for L767 := 1 to L764 do");
        assert_eq!(row.6, Some(6647));
        assert!(!e.consumed.contains(&8) && !e.consumed.contains(&12));
    }

    // TPC 7 G+: Byte(ShortInt(A0) + 1) through
    // Byte(ShortInt(A0) + ShortInt(A2) - 2).
    fn sum_loop() -> Vec<u8> {
        vec![
            0x8a, 0x46, 8, 0x98, 0x8b, 0xd0, 0x8a, 0x46, 12, 0x98, 3, 0xc2, 0x48, 0x48,
            0x88, 0x46, 0xfd, 0x8a, 0x46, 12, 0x98, 0x40, 0x3a, 0x46, 0xfd, 0x77, 19,
            0x88, 0x46, 0xff, 0xeb, 3, 0xfe, 0x46, 0xff, 0xe8, 0, 1,
            0x8a, 0x46, 0xff, 0x3a, 0x46, 0xfd, 0x75, 0xf2,
        ]
    }

    #[test]
    fn narrow_once_after_signed_arithmetic() {
        let mut e = scan(&sum_loop(), 4);
        assert_eq!(e.attempt_for_byte(0), RowVerdict::Commit(17));
        assert_eq!(e.found.fors[&0].3,
            "  for L1 := Byte(ShortInt(A0) + 1) to Byte(ShortInt(A0) + ShortInt(A2) - 2) do");
        assert_eq!(e.found.fors[&0].6, Some(3));
        assert!(!e.consumed.contains(&17));
    }

    #[test]
    fn adjacent_nested_bounds_leave_two_declared_bytes() {
        // As in P3F1E, the long outer loop saves its limit at BP-3,
        // the short inner loop at BP-4. Each body remains independently liftable.
        let mut inner = sum_loop();
        for i in [16, 24, 43] { inner[i] = 0xfc; }
        let mut code = sum_loop()[..25].to_vec();
        code[2] = 6;
        code[8] = 10;
        code[19] = 10;
        code.extend([0x76, 3, 0xe9, 0, 0, 0x88, 0x46, 0xfe, 0xeb, 3, 0xfe, 0x46, 0xfe]);
        code.extend([0x90; 100]);
        let inner_at = code.len() as i64;
        code.extend(inner);
        code.extend([0x8a, 0x46, 0xfe, 0x3a, 0x46, 0xfd, 0x74, 3, 0xe9]);
        let exit = code.len() as i16 + 2;
        code.extend((35 - exit).to_le_bytes());
        code[28..30].copy_from_slice(&(exit - 30).to_le_bytes());
        let mut e = scan(&code, 4);
        let inner_pos = e.by_addr[&inner_at];
        assert_eq!(e.attempt_for_local(0), RowVerdict::Commit(18));
        assert_eq!(e.attempt_for_local(inner_pos), RowVerdict::Commit(inner_pos + 17));
        assert_eq!(e.found.fors[&0].6, Some(3));
        assert_eq!(e.found.fors[&inner_at].6, Some(4));
        let mut decls = vec![];
        trim_local_declarations(&e.insns, &e.ctx, &e.found, &[], 0, &mut decls, true,
            &FrameEvidence::default()).unwrap();
        assert_eq!(decls.iter().map(|d| d.0.as_str()).collect::<Vec<_>>(), ["L1", "L2"]);
    }

    #[test]
    fn reject_changed_sources_edges_and_intervening_writes() {
        for case in 0..8 {
            let mut code = sum_loop();
            match case {
                0 => code[19] = 10,
                1 => code[25] = 0x7f,
                2 => code[43] = 0xfc,
                3 => code[45] -= 1,
                4 => code[35..38].copy_from_slice(&[0x88, 0x46, 0xfd]),
                5 => code[35..38].copy_from_slice(&[0xfe, 0x46, 0xff]),
                6 => code[26] -= 1,
                _ => code.extend([0x8a, 0x46, 0xfd]),
            }
            let mut e = scan(&code, 4);
            assert_eq!(e.attempt_for_byte(0), RowVerdict::Next, "case {case}");
            assert!(e.found.fors.is_empty() && e.consumed.is_empty());
        }
        let mut e = scan(&signed(), 20);
        e.jumpers.get_mut(&21).unwrap().push(0);
        assert_eq!(e.attempt_for_byte(0), RowVerdict::Next);
        let mut code = signed();
        code[11] = 0x76;
        assert_eq!(scan(&code, 20).attempt_for_local(0), RowVerdict::Next);
    }
}
