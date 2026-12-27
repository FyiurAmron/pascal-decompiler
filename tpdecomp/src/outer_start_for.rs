//! A captured signed byte can initialize a ShortInt loop directly or
//! a Word loop after scaling. TPC tests the accumulator before storing it.
use super::matrix_call::ss;
use crate::s1b::{Engine, STATEMENT_CAP};

impl Engine {
    pub(super) fn outer_start_for(&mut self, pos: i64) -> Option<i64> {
        let p = pos as usize;
        let [link, load, rest @ ..] = self.insns.get(p..)? else { return None };
        if link.raw != [0x8b, 0x7e, 4] || !self.has_link() {
            return None;
        }
        let byte = rest.first()?.raw.first() == Some(&0x3c);
        let head = if byte { 7 } else { 10 };
        let [test, guard, store, skip, step] = self.insns.get(p + head - 5..p + head)? else { return None };
        let (source, ty) = self.outer_local(ss(load, 0x8a, 0x45)?)?;
        let signed = |name: &str, ty: &str| match ty {
            "byte" => Some(format!("ShortInt({name})")),
            "shortint" => Some(name.to_owned()),
            _ => None,
        };
        let mut initial = signed(&source, &ty)?;
        let width = if byte { 1 } else { 2 };
        let depth = self.frame_disp((p + head - 3) as i64, 0x87 + width, 0)?;
        let (counter, kind) = self.ctx.frame_locals.get(&depth)?;
        let (counter, limit, branch, inc, compare) = if byte {
            let &[0x3c, limit @ 1..=127] = test.raw.as_slice() else { return None };
            (signed(counter, kind)?, limit, 0x7f, 0xfe, 0x80)
        } else {
            let [widen, scale, add, ..] = rest else { return None };
            let &[0x05, lo, hi] = add.raw.as_slice() else { return None };
            let bias = i16::from_le_bytes([lo, hi]);
            let &[0x3d, limit @ 1..=127, 0] = test.raw.as_slice() else { return None };
            if widen.raw != [0x98] || scale.raw != [0xd1, 0xe0] || bias < 3 || kind != "word" {
                return None;
            }
            initial.push_str(&format!(" * 2 + {bias}"));
            (counter.clone(), limit, 0x77, 0xff, 0x83)
        };
        if depth < width || (depth <= 128) != (store.raw.len() == 3)
            || guard.raw.len() != 2 || guard.raw[0] != branch
            || skip.raw != [0xeb, store.raw.len() as u8] || skip.branch_target != Some(step.end())
            || step.raw.strip_prefix(&[inc])? != &store.raw[1..]
            || self.jumpers.get(&step.end())?.as_slice() != [skip.addr]
        {
            return None;
        }
        let &[origin] = self.jumpers.get(&step.addr)?.as_slice() else { return None };
        let back = *self.by_addr.get(&origin)? as usize;
        if back <= p + head + 1 { return None; }
        let [cmp, jump] = self.insns.get(back - 1..=back)? else { return None };
        if cmp.raw.strip_prefix(&[compare, store.raw[1] | 0x38])?.strip_suffix(&[limit])? != &store.raw[2..]
            || !matches!(jump.raw.as_slice(), [0x75, _]) || jump.branch_target != Some(step.addr)
            || guard.branch_target != Some(jump.end())
            || self.take(pos, jump.end() - link.addr)? != back as i64 + 1
            || self.insns[p..=back].windows(2).any(|w| w[0].end() != w[1].addr)
            || self.insns[p..p + head].iter().chain([cmp, jump]).any(|i| i.reloc)
            || self.insns[p..=back].iter().any(|i| self.ctx.unlifted_sites.contains(&i.addr))
            || self.insns[p + 1..p + head - 1].iter().chain([cmp, jump]).any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        // Nested loops are independent. Require their branches to stay
        // inside the body and allow only reads of this counter.
        let body = step.end()..cmp.addr;
        for i in &self.insns[p + head..back - 1] {
            let copy = byte && self.is_helper(i, "str_insert");
            if !copy && (i.reloc || i.branch_target.is_some_and(|target| !body.contains(&target)))
                || self.jumpers.get(&i.addr).is_some_and(|from| from.iter()
                    .any(|&a| a != skip.addr && !body.contains(&a)))
                || !(matches!(i.raw.first(), Some(0x8b | 0x03 | 0x69 | 0x6b))
                    || byte && i.raw.first() == Some(&0x8a))
                    && crate::s1a::bp_operands(i.id, &i.op_str).iter().any(|&(off, size)| {
                        off < width - depth && off + size.max(1) > -depth
                    })
            {
                return None;
            }
        }
        let header = format!("  for {counter} := {initial} to {limit} do");
        if header.len() > STATEMENT_CAP { return None; }
        self.found.fors.insert(link.addr, (body.start, body.end, jump.end(), header,
            Some(depth), false, None));
        self.consumed.extend(pos..pos + head as i64);
        self.consumed.extend(back as i64 - 1..=back as i64);
        Some(pos + head as i64)
    }
}

#[cfg(test)]
#[test]
fn direct_signed_start_requires_same_byte_and_limit() {
    use crate::s1b::{RowVerdict, SpanCtx};
    let bytes = b"\x8b\x7e\x04\x36\x8a\x45\xfe\x3c\x06\x7f\x11\
        \x88\x46\xff\xeb\x03\xfe\x46\xff\x8a\x46\xff\x80\x7e\xff\x06\x75\xf4";
    let mut ctx = SpanCtx {
        allow_for: true, g_plus: true, sub_sp: 2, spans: vec![0],
        body_end: bytes.len() as i64, ..Default::default()
    };
    ctx.slots.push(crate::model::ParamSlotMirror {
        offset: 4, size: 2, typename: "Word".into(), is_link: true,
        is_var: false, is_result: false, capacity: None,
    });
    ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
    ctx.outer_frames.insert(0, crate::nested::frame_of(&[("L2".into(), "Byte".into(), 1)]));
    for (at, changed) in [(9, 0x77), (18, 0xfe), (19, 0x88), (24, 0xfe), (25, 5)] {
        let mut bad = bytes.to_vec();
        bad[at] = changed;
        let mut e = Engine::new(crate::s6::disassemble_rs(&bad, 0, &Default::default()), ctx.clone(), false);
        assert_eq!(e.outer_start_for(0), None);
        assert!(e.consumed.is_empty());
    }
    let mut e = Engine::new(crate::s6::disassemble_rs(bytes, 0, &Default::default()), ctx, false);
    assert_eq!(e.attempt_for_local(0), RowVerdict::Commit(7));
    assert_eq!(e.found.fors[&0].3, "  for ShortInt(I) := ShortInt(L2) to 6 do");
    assert!(!e.consumed.contains(&7));
}

#[cfg(test)]
#[test]
fn signed_start_requires_unsigned_guard_and_matching_word_latch() {
    use crate::s1b::{RowVerdict, SpanCtx};
    let bytes = [
        0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xff, 0x98, 0xd1, 0xe0,
        0x05, 8, 0, 0x3d, 15, 0, 0x77, 17, 0x89, 0x46, 0xfe,
        0xeb, 3, 0xff, 0x46, 0xfe, 0x03, 0x46, 0xfe, 0x83, 0x7e, 0xfe, 15, 0x75, 0xf4,
    ];
    let mut ctx = SpanCtx {
        allow_for: true, g_plus: true, sub_sp: 2, spans: vec![0],
        body_end: bytes.len() as i64, ..Default::default()
    };
    ctx.slots.push(crate::model::ParamSlotMirror {
        offset: 4, size: 2, typename: "Word".into(), is_link: true,
        is_var: false, is_result: false, capacity: None,
    });
    ctx.frame_locals.insert(2, ("I".into(), "word".into()));
    ctx.outer_frames.insert(0, crate::nested::frame_of(&[("L1".into(), "Byte".into(), 1)]));
    let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
    e.insns[6].raw[0] = 0x7f;
    assert_eq!(e.outer_start_for(0), None);
    e.insns[6].raw[0] = 0x77;
    e.insns[11].raw[3] = 14;
    assert_eq!(e.outer_start_for(0), None);
    e.insns[11].raw[3] = 15;
    assert_eq!(e.attempt_for_local(0), RowVerdict::Commit(10));
    assert_eq!(e.found.fors[&0].3, "  for I := ShortInt(L1) * 2 + 8 to 15 do");
    assert!(!e.consumed.contains(&10));
}
