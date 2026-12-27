//! A FOR body can start by saving the address of an indexed five-byte
//! record. TPC keeps ES:DI live across the field comparison in a WITH;
//! reading the same field via a PChar variable would reload the pointer.
use super::{Engine, Matrix, STATEMENT_CAP};
use crate::far_record::disp;
use std::collections::HashSet;

impl Engine {
    pub(crate) fn indexed_with(&mut self) -> Option<i64> {
        let ctx = &self.ctx;
        if !ctx.g_plus || ctx.main_body || ctx.funct.is_some() || self.found.with_frame
            || ctx.frame_ws.first().copied().unwrap_or(0) != 0
        { return None }
        let code = &self.insns;
        let depth = crate::frame_layout::saved_bound_base(&self.found, code).unwrap_or(ctx.sub_sp);
        if depth < 4 || self.found.fors.is_empty() { return None }
        let fields = format!("Fields{depth}");
        let (lo, kind) = ctx.frame_locals.get(&depth)?;
        let (hi, upper) = ctx.frame_locals.get(&(depth - 2))?;
        if kind != "word" || upper != "word"
            || ctx.index_views.get(&fields)? != &format!("PChar absolute {lo}")
        { return None }
        let ptr = format!("Ptr{lo}");
        for (name, view) in &ctx.index_views {
            if view.ends_with(&format!(" absolute {hi}"))
                || view.ends_with(&format!(" absolute {lo}")) && name != &fields
                    && !(name == &ptr && view == &format!("Pointer absolute {lo}"))
            { return None }
        }
        let (start, tail, ..) = self.found.fors.values().find(|row| {
            row.6.is_none() && self.by_addr.get(&row.0).is_some_and(|p|
                !self.consumed.contains(p) && self.frame_disp(*p, 0x8a, 0).is_some()
                    && code.get(*p as usize + 2).is_some_and(|ins| ins.raw == [0x8b, 0xf0]))
        })?;
        let pos = self.by_addr[start];
        let body = code.get(pos as usize..*self.by_addr.get(tail)? as usize)?;
        let mut reader = Matrix { ctx, code: body, views: Default::default() };
        let col = reader.signed_index()?;
        let (cell, n, table) = self.pointer_cell_at(body, 2, col)?;
        let save = pos + n as i64;
        let stop = save + 2;
        if body.len() <= n + 2 || self.frame_disp(save, 0x89, 7)? != depth
            || self.frame_disp(save + 1, 0x8c, 0)? != depth - 2
            || self.take(pos, body[n + 2].addr - start)? != stop
        { return None }
        self.far_span(pos, stop)?;
        let inside = body[n + 2].addr..*tail;
        if self.found.fors.values().any(|row| row.6.is_some()
            && !(inside.contains(&row.0) && row.2 <= *tail))
        { return None }
        // Only LES may refer to this temporary after its initialization.
        // Reject branches into the block from outside the WITH.
        for (i, ins) in code.iter().enumerate() {
            if (save..stop).contains(&(i as i64)) { continue }
            if inside.contains(&ins.addr) {
                if ctx.unlifted_sites.contains(&ins.addr) { return None }
            } else if ins.branch_target.is_some_and(|a| inside.contains(&a)) { return None }
            if crate::param_recovery::parameter_operands(ins).into_iter().any(|(d, size)|
                d < 4 - depth && d + size.max(1) > -depth
                && !(inside.contains(&ins.addr) && self.frame_disp(i as i64, 0xc4, 7) == Some(depth)))
            { return None }
        }
        let open = format!("  with PIndexedCell(@{cell})^ do begin");
        if open.len() > STATEMENT_CAP { return None }
        let mut views = vec![table,
            ("TIndexedCell".into(), format!("type:record {fields}: array[0..4] of Char end")),
            ("PIndexedCell".into(), "type:^TIndexedCell".into())];
        let mut flats = self.found.flats.clone();
        let valid = |line: &str| !line.contains(&ptr)
            && line.split(fields.as_str()).skip(1).all(|s|
                matches!(s.as_bytes(), [b'[', b'0'..=b'4', b']', ..]));
        let mut closed = false;
        for (&addr, (end, lines)) in &mut flats {
            if !inside.contains(&addr) { continue }
            for line in lines.iter_mut() {
                *line = line.replace(&format!("Byte({ptr}^)"), &format!("Ord({fields}[0])"));
                if !valid(line) || line.len() > STATEMENT_CAP { return None }
            }
            if *end == *tail {
                lines.push("  end;".into());
                closed = true;
            }
        }
        if !closed { return None }
        let mut copies = Vec::new();
        for (&addr, (_, header, after)) in &self.found.conds {
            if !valid(header) { return None }
            if !inside.contains(&addr) || !header.starts_with(&format!("  if Ord({fields}[")) { continue }
            let p = *self.by_addr.get(&addr)?;
            let [0x26, 0x80, operand @ .., _] = code.get(p as usize + 1)?.raw.as_slice() else { continue };
            let field = disp(operand)?;
            if self.frame_disp(p, 0xc4, 7)? != depth || !(0..5).contains(&field) { continue }
            let Some(&arm) = self.by_addr.get(after) else { continue };
            let Some((end, line, aliases)) = self.matrix_field_copy_arm(p, arm, field, &fields) else { continue };
            if line.len() > STATEMENT_CAP || (arm..end).any(|i| self.consumed.contains(&i)) { continue }
            views.extend(aliases);
            copies.push(arm..end);
            flats.insert(*after, (code[end as usize].addr, vec![line]));
        }
        if views.iter().any(|(name, ty)| !self.available_index_view(name, ty)) {
            return None;
        }
        flats.insert(*start, (inside.start, vec![open]));
        let last = *self.by_addr.get(&inside.end)?;
        let previous = std::mem::replace(&mut self.found.flats, flats);
        let dispatch = (stop..last).any(|p| {
            self.insns[p as usize].raw.first() == Some(&0xc4)
                && self.saved_field_dispatch(p, inside.end, depth, &fields).is_some()
        });
        if !dispatch && copies.is_empty() {
            self.found.flats = previous;
            return None;
        }
        self.consumed.extend(pos..stop);
        self.consumed.extend(copies.into_iter().flatten());
        self.ctx.index_views.shift_remove(&fields);
        self.ctx.index_views.shift_remove(&ptr);
        self.ctx.index_views.extend(views);
        self.initial_field_guard(stop, inside.end, &fields);
        for at in stop..last {
            if self.frame_disp(at, 0xc4, 7) != Some(depth) { continue }
            if self.consumed.contains(&at) {
                self.extend_field_stores(at, last, &fields);
            } else {
                self.guarded_field_case(at, inside.end, &fields);
            }
        }
        Some(depth)
    }

    // ES:DI still points at the WITH cell across a direct Boolean test.
    // Restrict the nested guard to the fall-through from the pointer save.
    fn initial_field_guard(&mut self, start: i64, tail: i64, fields: &str) -> Option<()> {
        let [test, skip, load, cmp, jump, ..] = self.insns.get(start as usize..)? else { return None };
        let (outer, _, body) = self.found.conds.get(&test.addr)?;
        let &[0xa0, lo, hi] = load.raw.as_slice() else { return None };
        let [0x26, 0x3a, operand @ ..] = cmp.raw.as_slice() else { return None };
        let field = disp(operand)?;
        let (op, Some("u")) = crate::s1b_help::jcc_skip(jump.id, &jump.raw)? else { return None };
        let join = jump.branch_target?;
        if !matches!(test.raw.as_slice(), [0x80, 0x3e, _, _, 0])
            || skip.branch_target? != *outer || *body != load.addr || *outer > tail
            || operand[0] & 56 != 0 || !(0..5).contains(&field)
            || jump.raw.len() != 2 || join <= jump.end() || join >= *outer
            || !self.found.flats.contains_key(&join)
            || (start + 2..start + 5).any(|p| self.consumed.contains(&p))
        { return None }
        self.far_span(start - 1, start + 5)?;
        let addr = i64::from(u16::from_le_bytes([lo, hi]));
        let entry = self.ctx.variables.get(&addr)?;
        if entry.1 != "byte" { return None }
        let lhs = crate::s1b_help::var_text(&self.ctx, addr, entry);
        let header = format!("  if {lhs} {op} Ord({fields}[{field}]) then");
        if header.len() > STATEMENT_CAP { return None }
        self.found.conds.insert(load.addr, (join, header, jump.end()));
        self.consumed.extend(start + 2..start + 5);
        Some(())
    }

    // The standalone pointer recognizer stops after one assignment. WITH
    // lets TPC reuse the same LES for consecutive immediate stores.
    fn extend_field_stores(&mut self, at: i64, last: i64, fields: &str) {
        let addr = self.insns[at as usize].addr;
        let Some((end, _)) = self.found.flats.get(&addr) else { return };
        if at + 2 >= last || self.insns[at as usize + 1].end() != *end { return }
        for p in at + 1..last {
            let ins = &self.insns[p as usize];
            let [0x26, 0xc6, operand @ .., value] = ins.raw.as_slice() else { break };
            let Some(field @ 0..=4) = disp(operand) else { break };
            if operand[0] & 56 != 0 { break }
            if p == at + 1 { continue }
            if self.consumed.contains(&p) || self.far_span(p - 1, p + 1).is_none() { break }
            let line = format!("  {fields}[{field}] := #{value};");
            self.found.flats.insert(ins.addr, (ins.end(), vec![line]));
            self.consumed.insert(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::SpanCtx;

    #[test]
    fn with_keeps_di_across_boolean_test_and_neighboring_stores() {
        let make = || {
            let code = [
                0x8c, 0x46, 0xfc, 0x80, 0x3e, 0x20, 1, 0, 0x74, 26,
                0xa0, 0x50, 4, 0x26, 0x3a, 0x45, 1, 0x73, 4, 0xc6, 0x46, 0xfe, 0,
                0xc4, 0x7e, 0xfa, 0x26, 0xc6, 0x45, 2, 8, 0x26, 0xc6, 0x45, 3, 7, 0x90,
            ];
            let mut ctx = SpanCtx { body_end: 37, ..Default::default() };
            ctx.variables.insert(0x450, ("Limit".into(), "byte".into()));
            let mut e = Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, false);
            e.found.conds.insert(3, (36, "  if Flag then".into(), 10));
            e.found.flats.insert(23, (31, vec!["  Fields6[2] := #8;".into()]));
            e.consumed.extend([1, 2, 7, 8]);
            e
        };
        let mut e = make();
        e.initial_field_guard(1, 36, "Fields6").unwrap();
        e.extend_field_stores(7, 10, "Fields6");
        assert_eq!(e.found.conds[&10], (23, "  if Limit < Ord(Fields6[1]) then".into(), 19));
        assert_eq!(e.found.flats[&31].1, ["  Fields6[3] := #7;"]);
        for bad in 0..3 {
            let mut e = make();
            match bad {
                0 => { e.label_addrs.extend([10, 31]); }
                1 => { e.insns[4].raw[3] = 5; e.insns[9].raw[3] = 5; }
                _ => { e.insns[1].raw[1] = 0x3d; e.insns[9].reloc = true; }
            }
            assert_eq!(e.initial_field_guard(1, 36, "Fields6"), None);
            e.extend_field_stores(7, 10, "Fields6");
            assert!(!e.consumed.contains(&3) && !e.consumed.contains(&9));
        }
    }

    fn example() -> Engine {
        example_with_arm(false)
    }

    fn example_with_arm(shifted: bool) -> Engine {
        let mut bytes = vec![
            0x8a, 0x46, 0xff, 0x98, 0x8b, 0xf0, 0xd1, 0xe0, 0xd1, 0xe0, 1, 0xf0, 0x8b, 0xc8,
            0xa0, 0x51, 4, 0x98, 0x6b, 0xc0, 45, 0x8b, 0xd0, 0xa0, 0x50, 4, 0x98, 0x8b, 0xf8,
            0xc1, 0xe7, 2, 0xc4, 0xbd, 0x60, 2, 3, 0xfa, 3, 0xf9, 0x89, 0x7e, 0xfa, 0x8c, 0x46, 0xfc,
        ];
        let guard = bytes.len() as i64;
        if shifted {
            bytes.extend([
                0xc4, 0x7e, 0xfa, 0x26, 0x80, 0x3d, 200, 0x72, 3, 0xe9, 128, 0,
                0x26, 0x8a, 5, 0x30, 0xe4, 0xc1, 0xe8, 3, 0x8a, 0xd0,
                0x8a, 0x46, 0xff, 0x98, 0x6b, 0xf8, 13, 0x88, 0x95, 7, 1,
            ]);
            bytes.resize(guard as usize + 12 + 126, 0x90);
        } else {
            bytes.extend([
                0xc4, 0x7e, 0xfa, 0x26, 0x80, 0x7d, 3, 255, 0x73, 28, 0x26, 0x8a, 0x4d, 3,
                0x8a, 0x46, 0xff, 0x98, 0x6b, 0xc0, 13, 0x8b, 0xd0, 0x8a, 0x46, 0xfe, 0x98,
                0x6b, 0xf8, 117, 3, 0xfa, 0x88, 0x8d, 7, 1,
            ]);
        }
        bytes.extend([0xeb, 4, 0xc6, 0x46, 0xfe, 0]);
        let last = bytes.len() as i64;
        bytes.extend([0xc4, 0x7e, 0xfa, 0x26, 0x8a, 5, 0x88, 0x46, 0xfe, 0x90]);
        let end = bytes.len() as i64;
        let mut ctx = SpanCtx { g_plus: true, sub_sp: 6, body_end: end, ..Default::default() };
        ctx.program_gaps.insert(256, 234);
        ctx.program_gaps.insert(512, 512);
        ctx.variables.insert(0x450, ("X".into(), "byte".into()));
        ctx.variables.insert(0x451, ("Y".into(), "byte".into()));
        for (d, name, ty) in [(1, "I", "byte"), (2, "J", "byte"), (4, "Hi", "word"), (6, "Lo", "word")] {
            ctx.frame_locals.insert(d, (name.into(), ty.into()));
        }
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        e.found.fors.insert(-1, (0, end - 1, end, String::new(), Some(1), false, None));
        e.ctx.index_views.insert("PtrLo".into(), "Pointer absolute Lo".into());
        e.found.flats.insert(last, (end - 1, vec!["  J := Byte(PtrLo^);".into()]));
        e.matrix_field_transfer(e.by_addr[&guard]).unwrap();
        e
    }

    #[test]
    fn shifted_field_store_requires_the_single_live_pointer_edge() {
        for case in 0..5 {
            let mut e = example_with_arm(true);
            let after = e.found.conds.values().next().unwrap().2;
            let arm = e.by_addr[&after];
            match case {
                0 => {
                    assert_eq!(e.indexed_with(), Some(6));
                    assert_eq!(e.found.flats[&after].1, ["  M0100_13[ShortInt(I),7] := Ord(Fields6[0]) shr 3;"]);
                    assert!((arm..arm + 8).all(|p| e.consumed.contains(&p)));
                    assert!(!e.consumed.contains(&(arm + 8)));
                    continue;
                }
                1 => e.jumpers.get_mut(&after).unwrap().push(0),
                2 => e.insns[arm as usize + 1].raw[1] = 0xc0,
                3 => e.insns[arm as usize + 3].raw[1] = 0xc8,
                _ => { e.label_addrs.insert(e.insns[arm as usize + 5].addr); }
            }
            assert_eq!(e.indexed_with(), None);
            assert!(!e.consumed.contains(&arm));
            assert!(!e.ctx.index_views.contains_key("M0100_13"));
        }
    }

    #[test]
    fn with_reuses_the_saved_pointer_only_inside_the_loop() {
        let mut e = example();
        assert_eq!(e.indexed_with(), Some(6));
        assert!(e.found.flats[&0].1[0].starts_with("  with PIndexedCell(@PChar("));
        let after = e.found.conds.values().next().unwrap().2;
        assert_eq!(e.found.flats[&after].1, ["  M0100_117_13[ShortInt(J),ShortInt(I),7] := Ord(Fields6[3]);"]);
        assert!(e.found.flats.values().any(|(_, lines)| lines == &["  J := Ord(Fields6[0]);", "  end;"]));
        assert!(!e.ctx.index_views.contains_key("PtrLo") && !e.ctx.index_views.contains_key("Fields6"));
        for bad in 0..3 {
            let mut e = example();
            match bad {
                0 => e.ctx.sub_sp += 2,
                1 => e.insns[19].raw[2] += 1,
                _ => { e.label_addrs.insert(e.insns[23].addr); }
            }
            let before = e.ctx.index_views.clone();
            assert_eq!(e.indexed_with(), None);
            assert_eq!(e.ctx.index_views, before);
            assert!(!e.consumed.contains(&0));
        }
    }
}
impl Engine {
    fn field_arms(&self, selector: i64, end: i64) -> Option<(Vec<crate::s1b::CaseArm>, HashSet<i64>)> {
        let (raw, join, None, _) = crate::s1a::case_chain(&self.insns, selector + 1)? else { return None };
        if raw.len() < 2 || join != end { return None }
        let mut arms = Vec::new();
        let mut claim = HashSet::from([selector]);
        for (value, byte, test, body, stop, exit) in raw {
            if !byte { return None }
            claim.extend(*self.by_addr.get(&test)?..*self.by_addr.get(&body)?);
            if let Some(addr) = exit { claim.insert(*self.by_addr.get(&addr)?); }
            arms.push((test, body, stop, exit, value.to_string()));
        }
        self.valid_al_dispatch(selector, &arms, &claim).then_some((arms, claim))
    }

    // The branch skips a large case. The selector still uses ES:DI
    // from the comparison, so both statements must use the WITH field.
    fn guarded_field_case(&mut self, pos: i64, tail: i64, fields: &str) -> Option<()> {
        let [base, cmp, hit, miss, load, test, ..] = self.insns.get(pos as usize..)? else { return None };
        let [0x26, 0x80, operand @ .., limit] = cmp.raw.as_slice() else { return None };
        let field = disp(operand)?;
        let end = miss.branch_target?;
        if !(0..5).contains(&field) || operand[0] & 56 != 56 || hit.raw != [0x72, 3]
            || hit.branch_target? != load.addr || miss.raw.first()? != &0xe9
            || end - load.addr <= 127 || end > tail || load.raw.get(..2)? != [0x26, 0x8a]
            || disp(&load.raw[2..])? != field || load.raw[2] & 56 != 0
            || (pos..pos+4).any(|p| self.consumed.contains(&p))
        { return None }
        self.far_span(pos, pos + 4)?;
        let (arms, claim) = self.field_arms(pos + 4, end)?;
        if claim.iter().any(|&p| self.consumed.contains(&p)
            && !arms.iter().any(|a| a.3 == Some(self.insns[p as usize].addr)
                && self.found.gotos.get(&self.insns[p as usize].addr).is_some_and(|g| g.0 == end)))
        { return None }
        let name = format!("Ord({fields}[{field}])");
        for exit in arms.iter().filter_map(|a| a.3) { self.found.gotos.shift_remove(&exit); }
        self.found.conds.insert(base.addr, (end, format!("  if {name} < {limit} then"), load.addr));
        self.found.cases.insert(load.addr, (test.addr, end, format!("  case {name} of"), arms, None));
        self.consumed.extend(pos..pos + 4);
        self.consumed.extend(claim);
        Some(())
    }

    fn saved_field_dispatch(&mut self, pos: i64, tail: i64, depth: i64, fields: &str) -> Option<()> {
        let v = self.insns.get(pos as usize..pos as usize + 16)?;
        let [0x26, 0x80, operand @ .., limit] = v[1].raw.as_slice() else { return None };
        let guard = disp(operand)?;
        let [0x26, 0x8a, src @ ..] = v[3].raw.as_slice() else { return None };
        let source = disp(src)?;
        let &[0xc1, 0xe8, shift @ 2..=14] = v[5].raw.as_slice() else { return None };
        let divisor = 1u16 << shift;
        let selector = pos + 14;
        if self.far_base(pos)?.offset != -depth || operand[0] & 56 != 56
            || !matches!(v[2].raw.as_slice(), [0x73, _]) || v[4].raw != [0x30, 0xe4]
            || v[7].raw != v[3].raw || v[8].raw != v[4].raw || v[9].raw != [0x99]
            || v[10].raw != [0xb9, divisor as u8, (divisor >> 8) as u8]
            || v[11].raw != [0xf7, 0xf9] || v[12].raw != [0x92]
            || !(0..5).contains(&source) || !(0..5).contains(&guard) || src[0] & 56 != 0
            || v[14].raw.get(..2)? != [0x26, 0x8a] || disp(&v[14].raw[2..])? != guard
            || v[14].raw[2] & 56 != 0
        { return None }
        self.far_span(pos, selector + 1)?;
        let local = |at| {
            let d = self.frame_disp(at, 0x88, 0)?;
            let (name, ty) = self.ctx.frame_locals.get(&d)?;
            (ty == "byte" && d <= depth - 4).then_some(name)
        };
        let quotient = local(pos + 6)?.clone();
        let remainder = local(pos + 13)?.clone();
        let end = v[2].branch_target?;
        if end > tail { return None }
        let (arms, mut claim) = self.field_arms(selector, end)?;
        let first = *self.by_addr.get(&arms[0].1)?;
        let [load, store] = self.insns.get(first as usize..first as usize + 2)? else { return None };
        let &[0xa2, lo, hi] = store.raw.as_slice() else { return None };
        let addr = i64::from(u16::from_le_bytes([lo, hi]));
        let entry = self.ctx.variables.get(&addr)?;
        if entry.1 != "byte" || load.raw != v[3].raw || store.end() != arms[0].2
            || self.jumpers.contains_key(&load.addr)
        { return None }
        self.far_span(first, first + 2)?;
        let target = crate::s1b_help::var_text(&self.ctx, addr, entry);
        claim.extend(pos..selector);
        claim.extend(first..first + 2);
        for &at in &claim {
            let addr = self.insns[at as usize].addr;
            if self.consumed.contains(&at) && !(arms.iter().any(|a| a.3 == Some(addr))
                && self.found.gotos.get(&addr).is_some_and(|row| row.0 == end))
            { return None }
        }
        for arm in &arms {
            if let Some(exit) = arm.3 { self.found.gotos.shift_remove(&exit); }
        }
        let value = format!("Ord({fields}[{source}])");
        let key = format!("Ord({fields}[{guard}])");
        self.found.conds.insert(v[0].addr, (end, format!("  if {key} < {limit} then"), v[3].addr));
        self.found.flats.insert(v[3].addr, (v[14].addr, vec![
            format!("  {quotient} := {value} shr {shift};"),
            format!("  {remainder} := {value} mod {divisor};"),
        ]));
        self.found.flats.insert(load.addr, (store.end(), vec![format!("  {target} := {value};")]));
        self.found.cases.insert(v[14].addr, (v[15].addr, end, format!("  case {key} of"), arms, None));
        self.consumed.extend(claim);
        Some(())
    }
}

#[cfg(test)]
mod dispatch_tests {
    use super::*;
    use crate::s1b::SpanCtx;

    fn example() -> Engine {
        let mut bytes = vec![0x90];
        bytes.extend(b"\x8a\x46\xff\x98\x8b\xf0\xd1\xe0\xd1\xe0\x01\xf0\x8b\xc8");
        bytes.extend(b"\xa0\x51\x04\x98\x6b\xc0\x23\x8b\xd0\xa0\x50\x04\x98\x8b\xf8\xc1\xe7\x02");
        bytes.extend(b"\xc4\xbd\x60\x02\x03\xfa\x03\xf9\x89\x7e\xf8\x8c\x46\xfa");
        bytes.extend(b"\xc4\x7e\xf8\x26\x80\x7d\x02\xfa\x73\x35");
        bytes.extend(b"\x26\x8a\x45\x01\x30\xe4\xc1\xe8\x03\x88\x46\xfd");
        bytes.extend(b"\x26\x8a\x45\x01\x30\xe4\x99\xb9\x08\x00\xf7\xf9\x92\x88\x46\xfc");
        bytes.extend(b"\x26\x8a\x45\x02\x3c\x05\x75\x09\x26\x8a\x45\x01\xa2\x52\x04\xeb\x08");
        bytes.extend(b"\x3c\x07\x75\x04\xc6\x46\xfe\x01");
        let last = bytes.len() as i64;
        bytes.extend(b"\xc6\x46\xfe\x00\x90");
        let mut ctx = SpanCtx { body_end: last + 5, g_plus: true, sub_sp: 8, ..Default::default() };
        ctx.program_gaps.insert(80, 1024);
        for (off, name) in [(0x450, "X"), (0x451, "Y"), (0x452, "ResultByte")] {
            ctx.variables.insert(off, (name.into(), "byte".into()));
        }
        for d in [1, 2, 3, 4, 6, 8] {
            ctx.frame_locals.insert(d, (format!("L{d}"), if d > 4 { "word" } else { "byte" }.into()));
        }
        ctx.index_views.insert("Fields8".into(), "PChar absolute L8".into());
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        e.found.fors.insert(0, (1, last + 4, last + 5, "  for L1 := 0 to 6 do".into(), None, false, None));
        e.found.flats.insert(last, (last + 4, vec!["  L2 := 0;".into()]));
        e
    }

    #[test]
    fn saved_indexed_record_carries_the_dividend_into_the_first_arm() {
        let mut e = example();
        assert_eq!(e.indexed_with(), Some(8));
        assert_eq!(e.found.flats[&1].1, [
            "  with PIndexedCell(@PChar(@PChar(Ptrs0260.A[ShortInt(X)])[ShortInt(Y)*35])[ShortInt(L1)*5])^ do begin"
        ]);
        assert!(e.found.flats.values().any(|(_, lines)| lines == &[
            "  L3 := Ord(Fields8[1]) shr 3;", "  L4 := Ord(Fields8[1]) mod 8;",
        ]));
        let case = e.found.cases.values().next().unwrap();
        assert_eq!(case.2, "  case Ord(Fields8[2]) of");
        assert_eq!(e.found.flats[&case.3[0].1].1, ["  ResultByte := Ord(Fields8[1]);"]);
        assert!(!e.ctx.index_views.contains_key("Fields8"));
    }

    #[test]
    fn mismatched_divisor_or_split_load_leaves_pointer_views_intact() {
        for split in [false, true] {
            let mut e = example();
            let divisor = e.insns.iter_mut().find(|i| i.raw == [0xb9, 8, 0]).unwrap();
            if split { e.label_addrs.insert(divisor.addr); } else { divisor.raw[1] = 4; }
            assert_eq!(e.indexed_with(), None);
            assert!(e.found.cases.is_empty() && e.found.conds.is_empty());
            assert_eq!(e.ctx.index_views["Fields8"], "PChar absolute L8");
        }
    }
}
