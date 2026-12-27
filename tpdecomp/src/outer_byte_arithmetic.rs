//! Arithmetic involving captured scalars. TPC saves the right operand
//! in DX and can keep DI at the parent frame for the following division.
use super::matrix_call::ss;
use crate::s1b::Engine;
use crate::s6::MInsn;

pub(crate) fn captured_step(code: &[MInsn]) -> Option<(i64, i64)> {
    let [link, load, widen, inc, store] = code else { return None };
    if link.raw != [0x8b, 0x7e, 4] || widen.raw != [0x30, 0xe4] || inc.raw != [0x40]
        || code.iter().any(|i| i.reloc)
    {
        return None;
    }
    let src = ss(load, 0x8a, 0x45)?;
    let dst = ss(store, 0x88, 0x45)?;
    (src < 0 && dst < 0 && src != dst).then_some((src, dst))
}

impl Engine {
    pub(super) fn outer_byte_arithmetic(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if !(self.ctx.compose || self.ctx.bundle_rows) || !self.ctx.g_plus || !self.has_link() {
            return None;
        }
        if code.first()?.raw.first() == Some(&0x83) && code.get(1)?.raw == [0x7f, 3] {
            return self.guarded_outer_quotient(pos);
        }
        if code.first()?.raw == [0x8b, 0x7e, 4]
            && (code.get(1)?.raw.starts_with(&[0x36, 0x80])
                || code[1].raw.starts_with(&[0x36, 0xc4]) && code.get(2)?.raw.starts_with(&[0x26, 0x80]))
        {
            return self.outer_byte_exit(pos).or_else(|| self.prefix_append(pos));
        }
        if code.get(1)?.raw == [0x98] || code.get(3)?.raw == [0x8b, 0xd0] {
            if let Some(stop) = self.signed_local_guard(pos) {
                return Some(stop);
            }
        }
        let code = self.insns.get(pos as usize..)?;
        if code.first()?.raw.first() == Some(&0xa0) {
            return self.outer_inc_choice(pos);
        }
        if code.get(1)?.raw.first() == Some(&0x3a) {
            return self.prefix_search(pos).or_else(|| self.guarded_outer_clear(pos));
        }
        if code.get(2).is_some_and(|i| i.raw == [0x8b, 0xd0]) {
            return self.outer_sum_guard(pos);
        }
        if code.get(5).is_some_and(|i| i.raw == [0x36, 0x8b, 0x7d, 4]) {
            if let Some(stop) = self.outer_length_limit(pos) {
                return Some(stop);
            }
        }
        let code = self.insns.get(pos as usize..)?;
        let (count, line) = if code.first()?.raw.first() == Some(&0xa1) {
            self.outer_quotients(code)?
        } else if code.get(1)?.raw == [0x99] {
            (6, self.outer_quotient(code.get(..6)?)?.1)
        } else if code.first()?.raw != [0x8b, 0x7e, 4] {
            self.outer_mod_step(pos, code)?
        } else if let Some((src, dst)) = captured_step(code.get(..5)?) {
            let (a, ta) = self.outer_local(src)?;
            let (b, tb) = self.outer_local(dst)?;
            if ta != "byte" || tb != "byte" { return None }
            (5, format!("  {b} := {a} + 1;"))
        } else if let Some(disp) = ss(code.get(1)?, 0x8b, 0x45) {
            if code.get(3)?.raw.starts_with(&[0x36, 0x89]) {
                return self.outer_clamp(pos, disp);
            }
            (12, self.guarded_outer_dec(code.get(..12)?, disp)?)
        } else if let Some(line) = self.outer_dec_choice(code) {
            // Only the failed floor test may enter the second arm.
            let span = &code[..18];
            let stop = self.take(pos, span.last()?.end() - span[0].addr)?;
            if stop != pos + 18 || span.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
                || span.windows(2).any(|p| p[0].end() != p[1].addr)
                || span[1..].iter().any(|i| i.addr != span[14].addr && self.label_addrs.contains(&i.addr))
                || self.jumpers.get(&span[14].addr)?.as_slice() != [span[11].addr]
                || line.len() > crate::s1b::STATEMENT_CAP
            {
                return None;
            }
            self.consumed.extend(pos..stop);
            self.found.flats.insert(span[0].addr, (span[17].end(), vec![line]));
            return Some(stop);
        } else if let Some(line) = self.outer_counter_transfer(code) {
            (10, line)
        } else {
            (9, self.outer_byte_store(pos, code.get(..9)?)?)
        };
        let span = &code[..count];
        if span.iter().any(|i| i.reloc) || span.windows(2).any(|p| {
            p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr)
        }) {
            return None;
        }
        let stop = self.straight_group(pos, count)?;
        self.commit_line(pos, stop, line)
    }

    // IDIV yields a signed quotient even when the parent stores it as Word.
    fn outer_quotient(&self, code: &[MInsn]) -> Option<(String, String)> {
        let [load, cwd, cx, div, link, store] = code else { return None };
        let d = super::frame_scale::frame_operand(load, 0x8b)?;
        if d > -2 || cwd.raw != [0x99] || div.raw != [0xf7, 0xf9] || link.raw != [0x8b, 0x7e, 4] {
            return None;
        }
        let n = super::frame_scale::divisor(cx)?;
        let src = self.scalar_slot(d, "integer")?;
        let (dst, ty) = self.outer_local(ss(store, 0x89, 0x45)?)?;
        let line = format!("  {dst} := {src} div {n};");
        matches!(ty.as_str(), "integer" | "word").then_some((src, line))
    }

    // The positive arm begins with the division and may end in Exit.
    fn guarded_outer_quotient(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..9)?;
        let [cmp, skip, jump, load, ..] = code else { return None };
        let (src, line) = self.outer_quotient(&code[3..])?;
        let target = jump.branch_target?;
        let end = code.last()?.end();
        if cmp.raw.get(1) != Some(&(load.raw[1] + 0x38))
            || cmp.raw[2..].strip_suffix(&[0])? != &load.raw[2..]
            || skip.branch_target != Some(load.addr) || jump.raw.first() != Some(&0xe9)
            || target - load.addr <= 127 || self.jumpers.get(&load.addr)?.as_slice() != [skip.addr]
            || line.len() > crate::s1b::STATEMENT_CAP
            || code.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || code.windows(2).any(|p| p[0].end() != p[1].addr
                || p[1].addr != load.addr && (self.label_addrs.contains(&p[1].addr)
                    || self.jumpers.contains_key(&p[1].addr)))
            || self.take(pos, end - cmp.addr)? != pos + 9
        {
            return None;
        }
        let body = load.addr;
        let got = ("frame".into(), 0, 0, true, 2, "jle".into(), target, body - cmp.addr);
        self.commit_cond_scoped(Some(got), pos, Some(&format!("{src} > 0")), true, false)?;
        self.found.flats.insert(body, (end, vec![line]));
        self.consumed.extend(pos + 3..pos + 9);
        Some(pos + 9)
    }

    // The first signed comparison reuses DI from the subtraction.
    // Each else arm reloads the link, including the low-byte copy.
    fn outer_clamp(&mut self, pos: i64, disp: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..16)?;
        let [link, _, sub, save, low, ge, floor, skip, again, high, le, ceil, done,
            reload, copy, store] = code else { return None };
        let &[0x2d, lo, hi] = sub.raw.as_slice() else { return None };
        let delta = i16::from_le_bytes([lo, hi]);
        let dst = ss(store, 0x88, 0x45)?;
        let bound = |cmp: &MInsn, write: &MInsn| {
            let (&n, dest) = write.raw.strip_prefix(&[0x36, 0xc6])?.split_last()?;
            if dest != &store.raw[2..] { return None; }
            let operand = if n < 128 {
                cmp.raw.strip_prefix(&[0x36, 0x83])?.strip_suffix(&[n])?
            } else {
                cmp.raw.strip_prefix(&[0x36, 0x81])?.strip_suffix(&[n, 0])?
            };
            (matches!(operand.first(), Some(0x7d | 0xbd))
                && crate::far_record::disp(operand)? == disp).then_some(n)
        };
        let min = bound(low, floor)?;
        let max = bound(high, ceil)?;
        if delta < 3 || min >= max || ss(save, 0x89, 0x45)? != disp
            || ss(copy, 0x8a, 0x45)? != disp || again.raw != link.raw || reload.raw != link.raw
            || ge.raw.first() != Some(&0x7d) || ge.branch_target != Some(again.addr)
            || le.raw.first() != Some(&0x7e) || le.branch_target != Some(reload.addr)
            || [skip, done].iter().any(|j| j.raw.first() != Some(&0xeb)
                || j.branch_target != Some(store.end()))
            || self.jumpers.get(&again.addr)?.as_slice() != [ge.addr]
            || self.jumpers.get(&reload.addr)?.as_slice() != [le.addr]
            || code.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || code.windows(2).any(|p| p[0].end() != p[1].addr
                || p[1].addr != again.addr && p[1].addr != reload.addr
                    && (self.label_addrs.contains(&p[1].addr) || self.jumpers.contains_key(&p[1].addr)))
        {
            return None;
        }
        let (src, _) = self.outer_local(disp)?;
        let signed = self.signed_outer_bound(disp)?;
        let (out, ty) = self.outer_local(dst)?;
        let lines = vec![
            format!("  {src} := {src} - {delta};"),
            format!("  if {signed} < {min} then {out} := {min}"),
            format!("  else if {signed} > {max} then {out} := {max}"),
            format!("  else {out} := Byte({src});"),
        ];
        let stop = self.take(pos, store.end() - link.addr)?;
        if ty != "byte" || stop != pos + 16 || lines.iter().any(|s| s.len() > crate::s1b::STATEMENT_CAP) {
            return None;
        }
        self.found.flats.insert(link.addr, (store.end(), lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    // TPC keeps the static link in DI across the second unsigned DIV.
    // Match both stores together so the second never assumes a live DI.
    fn outer_quotients(&self, code: &[MInsn]) -> Option<(usize, String)> {
        let n = if code.get(1)?.raw.first() == Some(&0x2d) { 5 } else { 4 };
        if code.get(n)?.raw != [0x8b, 0x7e, 4] { return None; }
        let a = self.global_word_quotient(&code[..n])?;
        let b = self.global_word_quotient(code.get(n + 2..n + 6)?)?;
        let x = self.captured_byte(&code[n + 1], 0x88, 0x45)?;
        let y = self.captured_byte(code.get(n + 6)?, 0x88, 0x45)?;
        Some((n + 7, format!("  {x} := {a}; {y} := {b};")))
    }

    // TPC saves the unsigned byte in DX for equality. For a signed
    // bound it compares in memory and keeps DI live into the store.
    fn signed_local_guard(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let (cond, branch, store) = match code {
            [link, rhs, zero, save, _, extend, cmp, jne, ..]
                if link.raw == [0x8b, 0x7e, 4] && zero.raw == [0x30, 0xe4]
                    && save.raw == [0x8b, 0xd0] && extend.raw == [0x98]
                    && cmp.raw == [0x3b, 0xc2] && jne.raw.first() == Some(&0x75) =>
            {
                let src = self.local_al_byte(pos + 4, 0x8a)?;
                let dst = self.captured_byte(rhs, 0x8a, 0x45)?;
                (format!("ShortInt({src}) = {dst}"), jne, None)
            }
            [load, extend, link, cmp, jg, reload, dst, ..]
                if extend.raw == [0x98] && link.raw == [0x8b, 0x7e, 4]
                    && jg.raw.first() == Some(&0x7f) && load.raw == reload.raw =>
            {
                let src = self.local_al_byte(pos, 0x8a)?;
                let limit = self.signed_outer_bound(ss(cmp, 0x3b, 0x45)?)?;
                let name = self.captured_byte(dst, 0x88, 0x45)?;
                let line = format!("  {name} := {src};");
                if line.len() > crate::s1b::STATEMENT_CAP { return None }
                (format!("ShortInt({src}) <= {limit}"), jg, Some(line))
            }
            _ => return None,
        };
        let span = &code[..if store.is_some() { 7 } else { 8 }];
        let start = span[0].addr;
        let end = span.last()?.end();
        let target = branch.branch_target?;
        if target < end || span.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || span.windows(2).any(|p| p[0].end() != p[1].addr
                || self.label_addrs.contains(&p[1].addr) || self.jumpers.contains_key(&p[1].addr))
            || self.take(pos, end - start)? != pos + span.len() as i64
        {
            return None;
        }
        let body = branch.end();
        let got = ("frame".into(), 0, 0, true, 1, branch.mnemonic.clone(), target, body - start);
        if let Some(line) = store {
            let stop = self.commit_cond(Some(got), pos, Some(&cond))?;
            self.consumed.extend(stop..stop + 2);
            self.found.flats.insert(body, (end, vec![line]));
            Some(stop + 2)
        } else {
            self.commit_cond_else(pos, &got, &cond)
                .or_else(|| self.commit_cond(Some(got), pos, Some(&cond)))
        }
    }

    // The first comparison reuses DI from the captured store. Only the
    // failed first comparison enters the alternative and reloads DI.
    fn outer_inc_choice(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..11)?;
        let [load, link, store, cmp, fail, inc, skip, reload, other, done, last] = code else {
            return None;
        };
        let &[0xa0, lo, hi] = load.raw.as_slice() else { return None };
        if link.raw != [0x8b, 0x7e, 4] || reload.raw != link.raw
            || fail.raw.first() != Some(&0x73) || fail.branch_target != Some(reload.addr)
            || skip.raw.first() != Some(&0xeb) || skip.branch_target != Some(last.end())
            || done.raw.first() != Some(&0x73) || done.branch_target != skip.branch_target
            || self.jumpers.get(&reload.addr)?.as_slice() != [fail.addr]
            || code.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || code.windows(2).any(|p| p[0].end() != p[1].addr || p[1].addr != reload.addr
                && (self.label_addrs.contains(&p[1].addr) || self.jumpers.contains_key(&p[1].addr)))
        {
            return None;
        }
        let arm = |test: &MInsn, step: &MInsn| {
            let name = self.captured_byte(step, 0xfe, 0x45)?;
            let (&limit, mem) = test.raw.split_last()?;
            (mem.strip_prefix(&[0x36, 0x80, step.raw[2] + 0x38]) == Some(&step.raw[3..]))
                .then(|| format!("if {name} < {limit} then Inc({name})"))
        };
        let dst = self.captured_byte(store, 0x88, 0x45)?;
        let base = i64::from(u16::from_le_bytes([lo, hi]));
        let (cell, name, decl) = self.byte_lookup_view(base, 1, "0")?;
        let line = format!("  {dst} := {cell}; {} else {};", arm(cmp, inc)?, arm(other, last)?);
        let stop = self.take(pos, last.end() - load.addr)?;
        if stop != pos + 11 || line.len() > crate::s1b::STATEMENT_CAP
            || self.ctx.index_views.get(&name).is_some_and(|old| old != &decl)
        {
            return None;
        }
        self.commit_flat(pos, stop, line);
        self.ctx.index_views.insert(name, decl);
        Some(stop)
    }

    // Length of a grandparent string row, plus one. TPC either assigns
    // AX immediately or saves it in DX for a comparison.
    fn outer_length_limit(&mut self, pos: i64) -> Option<i64> {
        let tail = self.insns.get(pos as usize..)?;
        let code = tail.get(..11)?;
        let link = [0x8b, 0x7e, 4];
        if code[0].raw != link || code[4].raw != link || code[5].raw != [0x36, 0x8b, 0x7d, 4]
            || code[6].raw != [3, 0xf8] || code[8].raw != [0x30, 0xe4] || code[9].raw != [0x40]
        {
            return None;
        }
        let stride = super::outer_string::row_stride(&code[3])?;
        let rows = self.outer_string_array(2, -ss(&code[7], 0x8a, 0x45)?, stride)?;
        let index = self.row_index_byte(&code[1], &code[2])?;
        let rhs = format!("Length({rows}[{index}]) + 1");
        if code[10].raw == link {
            return self.outer_length_clamp(pos, &rhs);
        }

        // The comparison leaves DI on the parent, so the assignment
        // omits the first link.
        let code = tail.get(..28)?;
        let jump = &code[27];
        let target = jump.branch_target?;
        if code[10].raw != [0x8b, 0xd0] || code[11].raw != link || code[13].raw != [0x98]
            || code[14].raw != [0x3b, 0xc2] || code[15].raw.first() != Some(&0x7e)
            || code[15].branch_target != Some(jump.end())
            || code[1..10].iter().zip(&code[16..25]).any(|(a, b)| a.raw != b.raw)
            || code[25].raw != link || jump.raw.first() != Some(&0xeb)
            || target <= jump.end() || !self.by_addr.contains_key(&target)
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
            || self.cond_crossed(code[0].addr, jump.end())
        {
            return None;
        }
        let signed = self.row_index_byte(&code[12], &code[13])?;
        let dest = self.captured_byte(&code[26], 0x88, 0x45)?;
        if ss(&code[12], 0x8a, 0x45)? != ss(&code[26], 0x88, 0x45)? {
            return None;
        }
        let header = format!("  if {signed} > {rhs} then");
        let store = format!("  {dest} := {rhs};");
        let stop = self.straight_group(pos, code.len())?;
        if header.len().max(store.len()) > crate::s1b::STATEMENT_CAP {
            return None;
        }
        self.found.conds.insert(code[0].addr, (jump.end(), header, code[16].addr));
        self.found.flats.insert(code[16].addr, (jump.addr, vec![store]));
        self.found.gotos.insert(jump.addr, (target, format!("  goto L{target:04X};"), jump.end()));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    // The byte store leaves DI live for both the signed test and the
    // conditional overwrite. Keep all three accesses in one group.
    fn outer_length_clamp(&mut self, pos: i64, rhs: &str) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..15)?;
        let [store, cmp, skip, set] = &code[11..] else { return None };
        let dest = self.captured_byte(store, 0x88, 0x45)?;
        let (&limit, operand) = cmp.raw.split_last()?;
        let mode = store.raw[2];
        if limit > 127
            || operand.strip_prefix(&[0x36, 0x80, mode + 0x38]) != Some(&store.raw[3..])
            || set.raw.strip_prefix(&[0x36, 0xc6, mode]) != Some(&cmp.raw[3..])
            || skip.raw.first() != Some(&0x7e) || skip.branch_target != Some(set.end())
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let lines = vec![format!("  {dest} := {rhs};"),
            format!("  if ShortInt({dest}) > {limit} then {dest} := {limit};")];
        if lines.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) { return None; }
        let stop = self.straight_group(pos, code.len())?;
        self.found.flats.insert(code[0].addr, (set.end(), lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    // The local right operand survives the link load in DX. DI then
    // serves both the left operand and the signed upper bound.
    fn outer_sum_guard(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?.get(..11)?;
        let [load, widen, save, link, lhs, extend, add, dec, cmp, skip, jump] = code else {
            return None;
        };
        if widen.raw != [0x30, 0xe4] || save.raw != [0x8b, 0xd0]
            || link.raw != [0x8b, 0x7e, 4] || extend.raw != widen.raw
            || add.raw != [0x03, 0xc2] || dec.raw != [0x48]
            || !matches!(skip.raw.as_slice(), [0x7e, 1..=127])
            || code.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || code.windows(2).any(|p| p[0].end() != p[1].addr
                || self.label_addrs.contains(&p[1].addr) || self.jumpers.contains_key(&p[1].addr))
            || self.take(pos, jump.end() - load.addr)? != pos + 11
        {
            return None;
        }
        let right = self.local_al_byte(pos, 0x8a)?;
        let (left, ty) = self.outer_local(ss(lhs, 0x8a, 0x45)?)?;
        let bound = self.signed_outer_bound(ss(cmp, 0x3b, 0x45)?)?;
        let header = format!("  if {left} + {right} - 1 > {bound} then");
        if ty != "byte" || header.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        if jump.raw.first() == Some(&0x36) {
            // The first argument uses the same DI as the comparison.
            // Claim the guard only if the entire call lifts with it.
            let target = skip.branch_target?;
            let (start, body) = (load.addr, skip.end());
            if !self.by_addr.contains_key(&target) || self.cond_crossed(start, target) {
                return None;
            }
            let stop = self.linked_string_body(pos + 10, Some(target))?;
            self.found.conds.insert(start, (target, header, body));
            self.consumed.extend(pos..pos + 10);
            return Some(stop);
        }
        let target = jump.branch_target?;
        let text = format!("{header} goto L{target:04X};");
        if skip.raw != [0x7e, 3] || skip.branch_target != Some(jump.end())
            || !matches!(jump.raw.as_slice(), [0xe9, _, _])
            || target - jump.end() <= 127 || !self.by_addr.contains_key(&target)
            || text.len() > crate::s1b::STATEMENT_CAP
        {
            return None;
        }
        self.found.gotos.insert(load.addr, (target, text, jump.end()));
        self.consumed.extend(pos..pos + 11);
        Some(pos + 11)
    }

    // A short branch skips the near jump to the procedure epilogue.
    // For a captured var parameter, Exit forces a fresh LES on the
    // fallthrough path even if the next statement uses that same base.
    fn outer_byte_exit(&mut self, pos: i64) -> Option<i64> {
        let link = &self.insns[pos as usize];
        let base = if self.insns.get(pos as usize + 1)?.raw.starts_with(&[0x36, 0xc4]) {
            Some(self.far_base(pos)?)
        } else { None };
        let at = base.as_ref().map_or(pos + 1, |b| b.end);
        let [cmp, skip, jump, ..] = self.insns.get(at as usize..)? else { return None };
        let [segment, 0x80, operand @ .., value] = cmp.raw.as_slice() else { return None };
        let target = jump.branch_target?;
        if !matches!(operand.first(), Some(0x7d | 0xbd))
            || skip.branch_target != Some(jump.end())
            || !matches!(jump.raw.as_slice(), [0xe9, _, _])
            || target != self.ctx.body_end || target - jump.end() <= 127
            || self.take(pos, jump.end() - link.addr)? != at + 3
        {
            return None;
        }
        self.far_span(pos, at + 3)?;
        let d = crate::far_record::disp(operand)?;
        let text = match (base, *segment, skip.raw.as_slice()) {
            (None, 0x36, [0x75, 3]) => {
                let (name, ty) = self.outer_local(d)?;
                if ty != "byte" { return None }
                format!("  if {name} = {value} then Exit;")
            }
            (Some(b), 0x26, [0x74, 3]) if b.is_var && b.typename == "Byte" && d > 0 =>
                format!("  if PChar(@{})[{d}] <> #{value} then Exit;", b.name),
            _ => return None,
        };
        if text.len() > crate::s1b::STATEMENT_CAP { return None }
        self.found.gotos.insert(link.addr, (target, text, jump.end()));
        self.consumed.extend(pos..at + 3);
        Some(at + 3)
    }

    fn captured_byte(&self, ins: &MInsn, op: u8, mode: u8) -> Option<String> {
        let (name, ty) = self.outer_local(ss(ins, op, mode)?)?;
        (ty == "byte").then_some(name)
    }

    // The byte tested against the unsigned floor must be the one
    // decremented, with the same displacement as its earlier AX load.
    fn outer_floor(&self, load: &MInsn, cmp: &MInsn, dec: &MInsn) -> Option<u8> {
        let d = ss(load, 0x8a, 0x45)?;
        let (&floor, mem) = cmp.raw.split_last()?;
        (ss(dec, 0xfe, 0x4d)? == d
            && mem.strip_prefix(&[0x36, 0x80, load.raw[2] + 0x38]) == Some(&load.raw[3..]))
            .then_some(floor)
    }

    fn outer_dec_choice(&self, code: &[MInsn]) -> Option<String> {
        let [_, b, wide, save, a, extend, add, sub, cmp, le, test, be, dec, skip,
            reload, other, below, second] = code.get(..18)? else { return None };
        let end = Some(second.end());
        if wide.raw != [0x30, 0xe4] || extend.raw != wide.raw || save.raw != [0x8b, 0xd0]
            || add.raw != [3, 0xc2] || sub.raw != [0x48] || reload.raw != [0x8b, 0x7e, 4]
            || le.raw.first() != Some(&0x7e) || le.branch_target != end
            || be.raw.first() != Some(&0x76) || be.branch_target != Some(reload.addr)
            || skip.raw.first() != Some(&0xeb) || skip.branch_target != end
            || below.raw.first() != Some(&0x76) || below.branch_target != end
        {
            return None;
        }
        let left = self.captured_byte(a, 0x8a, 0x45)?;
        let right = self.captured_byte(b, 0x8a, 0x45)?;
        let limit = self.signed_outer_bound(ss(cmp, 0x3b, 0x45)?)?;
        let first = self.outer_floor(b, test, dec)?;
        let last = self.outer_floor(a, other, second)?;
        Some(format!("  if {left} + {right} - 1 > {limit} then begin if {right} > {first} then Dec({right}) else if {left} > {last} then Dec({left}); end;"))
    }

    fn outer_counter_transfer(&self, code: &[MInsn]) -> Option<String> {
        let [_, load, widen, add, cmp, le, test, be, dec, inc] = code.get(..10)? else { return None };
        let &[5, lo, hi] = add.raw.as_slice() else { return None };
        let delta = i16::from_le_bytes([lo, hi]);
        if delta < 3 || widen.raw != [0x30, 0xe4] || le.raw.first() != Some(&0x7e)
            || be.raw.first() != Some(&0x76) || le.branch_target != Some(inc.end())
            || be.branch_target != le.branch_target
        {
            return None;
        }
        let src = self.captured_byte(load, 0x8a, 0x45)?;
        let dst = self.captured_byte(inc, 0xfe, 0x45)?;
        let limit = self.signed_outer_bound(ss(cmp, 0x3b, 0x45)?)?;
        let floor = self.outer_floor(load, test, dec)?;
        Some(format!("  if ({src} + {delta} > {limit}) and ({src} > {floor}) then begin Dec({src}); Inc({dst}); end;"))
    }

    pub(super) fn signed_outer_bound(&self, disp: i64) -> Option<String> {
        let (name, ty) = self.outer_local(disp)?;
        match ty.as_str() {
            "word" => Some(format!("Integer({name})")),
            "integer" => Some(name),
            _ => None,
        }
    }

    fn local_al_byte(&self, pos: i64, opcode: i64) -> Option<&str> {
        let ins = self.insns.get(pos as usize)?;
        let depth = self.frame_disp(pos, opcode, 0)?;
        let (name, ty) = self.ctx.frame_locals.get(&depth)?;
        (ty == "byte" && (depth <= 128) == (ins.raw.len() == 3)).then_some(name)
    }

    pub(super) fn outer_mod_step(&self, pos: i64, code: &[MInsn]) -> Option<(usize, String)> {
        let src = self.local_al_byte(pos, 0x8a)?;
        if code.get(1)?.raw != [0x30, 0xe4] { return None }
        let reload = code.get(2)?.raw == [0x8b, 0x7e, 4];
        let count = 7 + usize::from(reload);
        let [cwd, div, swap, inc, _] = code.get(count - 5..count)? else { return None };
        if cwd.raw != [0x99] || swap.raw != [0x92] || inc.raw != [0x40]
            || !reload && (self.label_addrs.contains(&code[0].addr) || !self.link_in_di(pos))
        {
            return None;
        }
        let divisor = self.signed_outer_bound(ss(div, 0xf7, 0x7d)?)?;
        let dst = self.local_al_byte(pos + count as i64 - 1, 0x88)?;
        Some((count, format!("  {dst} := {src} mod {divisor} + 1;")))
    }

    fn guarded_outer_dec(&self, code: &[MInsn], disp: i64) -> Option<String> {
        let [top, _, sub, save, load, widen, cmp, le, floor, be, dec, back] = code else { return None };
        let [0x2d, lo, hi] = sub.raw.as_slice() else { return None };
        let amount = i16::from_le_bytes([*lo, *hi]);
        let byte = ss(load, 0x8a, 0x45)?;
        // The signed comparison against the computed bound and unsigned
        // comparison against the floor must leave by the same edge.
        let (&minimum, mem) = floor.raw.split_last()?;
        if amount < 3 || save.raw != [0x8b, 0xd0] || widen.raw != [0x30, 0xe4]
            || cmp.raw != [0x3b, 0xc2] || le.raw.first() != Some(&0x7e)
            || be.raw.first() != Some(&0x76) || le.branch_target != Some(back.end())
            || be.branch_target != Some(back.end()) || back.raw.first() != Some(&0xeb)
            || back.branch_target != Some(top.addr) || ss(dec, 0xfe, 0x4d)? != byte
            || mem.strip_prefix(&[0x36, 0x80, load.raw[2] + 0x38]) != Some(&load.raw[3..])
        {
            return None;
        }
        let limit = self.signed_outer_bound(disp)?;
        let (counter, ty) = self.outer_local(byte)?;
        if ty != "byte" { return None }
        Some(format!("  while ({counter} > {limit} - {amount}) and ({counter} > {minimum}) do Dec({counter});"))
    }

    fn outer_byte_store(&self, pos: i64, code: &[MInsn]) -> Option<String> {
        let [_, load, widen, save, lhs, extend, op, adjust, store] = code else { return None };
        let (right, rty) = self.outer_local(ss(load, 0x8a, 0x45)?)?;
        if rty != "byte" || widen.raw != [0x30, 0xe4] || extend.raw != widen.raw
            || save.raw != [0x8b, 0xd0]
        {
            return None;
        }
        match (op.raw.as_slice(), adjust.raw.as_slice()) {
            ([0x2b, 0xc2], [0x40]) => {
                let (dst, ty) = self.outer_local(ss(store, 0x88, 0x45)?)?;
                let left = self.local_al_byte(pos + 4, 0x8a)?;
                (ty == "byte").then(|| format!("  {dst} := {left} - {right} + 1;"))
            }
            ([0x03, 0xc2], [0x48]) => {
                let (left, ty) = self.outer_local(ss(lhs, 0x8a, 0x45)?)?;
                let dst = self.local_al_byte(pos + 8, 0x88)?;
                (ty == "byte").then(|| format!("  {dst} := {left} + {right} - 1;"))
            }
            _ => None,
        }
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::SpanCtx;

    // Static TPC 7.0, DIGIWARR P4437: equality followed by a bounded
    // update. Shorten the unrelated then arm to one byte increment.
    #[test]
    fn signed_byte_choice_keeps_link_for_store() {
        let bytes = b"\x8b\x7e\x04\x36\x8a\x85\x27\xf7\x30\xe4\x8b\xd0\
            \x8a\x46\xff\x98\x3b\xc2\x75\x05\xfe\x46\xff\xeb\x16\
            \x8a\x46\xff\x98\x8b\x7e\x04\x36\x3b\x85\x28\xf7\x7f\x08\
            \x8a\x46\xff\x36\x88\x85\x27\xf7\x90";
        let make = || {
            let mut ctx = example().ctx;
            ctx.body_end = 10 + bytes.len() as i64;
            Engine::new(crate::s6::disassemble_rs(bytes, 10, &Default::default()), ctx, false)
        };
        let mut e = make();
        assert_eq!(e.outer_byte_arithmetic(0), Some(8));
        assert_eq!(e.found.conds[&10].1, "  if ShortInt(A) = B then");
        assert!(e.found.elses.contains_key(&10));
        assert_eq!(e.outer_byte_arithmetic(10), Some(17));
        assert_eq!(e.found.conds[&35].1, "  if ShortInt(A) <= Integer(N) then");
        assert_eq!(e.found.flats[&49].1, ["  B := A;"]);

        for (index, byte, value) in [(2, 0, 0x31), (5, 0, 0x99), (12, 2, 6),
            (14, 0, 0x77), (15, 2, 0xfe), (16, 1, 0x89)]
        {
            let mut e = make();
            e.insns[index].raw[byte] = value;
            assert_eq!(e.outer_byte_arithmetic(if index < 8 { 0 } else { 10 }), None);
            assert!(e.consumed.is_empty());
        }
    }

    // Static TPC 7.0 {$G+}, long displacements. The replacements
    // together linked byte-for-byte in the DIGIWARR project.
    fn example() -> Engine {
        let bytes = [
            0x8b,0x7e,4, 0x36,0x8b,0x85,0x28,0xf7, 0x2d,16,0, 0x8b,0xd0,
            0x36,0x8a,0x85,0x27,0xf7, 0x30,0xe4, 0x3b,0xc2, 0x7e,15,
            0x36,0x80,0xbd,0x27,0xf7,1, 0x76,7, 0x36,0xfe,0x8d,0x27,0xf7, 0xeb,0xd9,
            0x8b,0x7e,4, 0x36,0x8a,0x85,0x27,0xf7, 0x30,0xe4, 0x8b,0xd0,
            0x8a,0x46,0xff, 0x30,0xe4, 0x2b,0xc2, 0x40, 0x36,0x88,0x85,0x26,0xf7,
        ];
        let ctx = SpanCtx {
            compose: true, g_plus: true, body_start: 10, body_end: 10 + bytes.len() as i64,
            spans: vec![5], nested_owners: [(5, 1)].into(),
            frame_locals: [(1, ("A".into(), "byte".into()))].into(),
            outer_frames: [(5, [
                (2264, ("N".into(), "word".into())),
                (2265, ("B".into(), "byte".into())),
                (2266, ("C".into(), "byte".into())),
            ].into())].into(),
            slots: vec![ParamSlotMirror {
                offset: 4, size: 2, is_var: false, is_link: true, is_result: false,
                typename: "Word".into(), capacity: None,
            }],
            ..Default::default()
        };
        Engine::new(crate::s6::disassemble_rs(&bytes, 10, &Default::default()), ctx, false)
    }

    #[test]
    fn captured_signed_successor_after_exit_needs_private_bound() {
        use crate::s1b::RowVerdict;
        let mut bytes = b"\x8b\x7e\x04\x36\x80\xbd\x27\xf7\x02\x75\x03\xe9\x80\x00\
            \x8b\x7e\x04\x36\x8a\x85\x27\xf7\x98\x40\x88\x46\xfe\xb0\x06\x3a\x46\xfe\
            \x7c\x14\x88\x46\xff\xeb\x03\xfe\x4e\xff\xfe\x06\x51\x00\
            \x8a\x46\xff\x3a\x46\xfe\x75\xf1".to_vec();
        bytes.resize(142, 0x90);
        let mut ctx = example().ctx;
        ctx.body_end = 152;
        ctx.allow_for = true;
        ctx.sub_sp = 2;
        ctx.frame_locals.insert(2, ("Tmp".into(), "byte".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 10, &Default::default()), ctx, false);
        assert_eq!(e.attempt_for_local(4), RowVerdict::Next);
        assert_eq!(e.outer_byte_arithmetic(0), Some(4));
        e.insns[6].raw[0] = 0x99;
        assert_eq!(e.attempt_for_local(4), RowVerdict::Next);
        e.insns[6].raw[0] = 0x98;
        e.ctx.param_temps.insert(2, Default::default());
        assert_eq!(e.attempt_for_local(4), RowVerdict::Next);
        e.ctx.param_temps.clear();
        assert_eq!(e.attempt_for_local(4), RowVerdict::Commit(15));
        assert_eq!(e.found.fors[&24].3, "  for ShortInt(A) := 6 downto ShortInt(B) + 1 do");
        assert_eq!(e.found.fors[&24].6, Some(2));
        assert!(!e.consumed.contains(&15));
    }

    #[test]
    fn captured_exit_requires_byte_and_epilogue() {
        let mut bytes = vec![
            0x8b,0x7e,4, 0x36,0x80,0xbd,0x27,0xf7,2, 0x75,3, 0xe9,128,0,
        ];
        bytes.extend([0x90; 128]);
        let make = || {
            let mut ctx = example().ctx;
            ctx.body_end = 10 + bytes.len() as i64;
            Engine::new(crate::s6::disassemble_rs(&bytes, 10, &Default::default()), ctx, false)
        };
        let mut e = make();
        assert_eq!(e.outer_byte_arithmetic(0), Some(4));
        assert_eq!(e.found.gotos[&10], (152, "  if B = 2 then Exit;".into(), 24));
        let mut e = make();
        e.ctx.body_end += 1;
        assert_eq!(e.outer_byte_arithmetic(0), None);
        let mut e = make();
        e.insns[1].raw[3] = 0x28; // parent Word
        assert_eq!(e.outer_byte_arithmetic(0), None);
        let mut e = make();
        e.label_addrs.insert(19);
        assert_eq!(e.outer_byte_arithmetic(0), None);
    }

    #[test]
    fn paired_quotients_require_unsigned_words_and_unbroken_link() {
        for bias in [ &[][..], &[0x2d, 120, 0][..] ] {
            let bytes = [
                &b"\xa1\x60\x00"[..], bias,
                b"\x31\xd2\xb9\x14\x00\xf7\xf1\x8b\x7e\x04\x36\x88\x85\x27\xf7",
                b"\xa1\x62\x00\x31\xd2\xb9\x14\x00\xf7\xf1\x36\x88\x85\x26\xf7",
            ].concat();
            let mut ctx = example().ctx;
            ctx.body_end = 10 + bytes.len() as i64;
            ctx.variables.insert(0x60, ("X".into(), "word".into()));
            ctx.variables.insert(0x62, ("Y".into(), "word".into()));
            let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 10, &Default::default()), ctx, false);
            let count = e.insns.len();
            let join = e.insns[count - 5].addr;
            e.label_addrs.insert(join);
            assert_eq!(e.outer_byte_arithmetic(0), None);
            e.label_addrs.remove(&join);
            e.ctx.variables.get_mut(&0x62).unwrap().1 = "integer".into();
            assert_eq!(e.outer_byte_arithmetic(0), None);
            e.ctx.variables.get_mut(&0x62).unwrap().1 = "word".into();
            assert_eq!(e.outer_byte_arithmetic(0), Some(count as i64));
            let x = if bias.is_empty() { "X" } else { "(X - 120)" };
            assert_eq!(e.found.flats[&10].1, [format!("  B := {x} div 20; C := Y div 20;")]);
        }
    }

    const ROW_LENGTH: &[u8] = b"\x36\x8a\x45\xfe\x98\x6b\xc0\x09\x8b\x7e\x04\
        \x36\x8b\x7d\x04\x03\xf8\x36\x8a\x45\xd9\x30\xe4\x40";

    fn row_length(tail: &[u8]) -> Engine {
        let bytes = [&b"\x8b\x7e\x04"[..], ROW_LENGTH, tail].concat();
        let mut ctx = example().ctx;
        ctx.body_end = 10 + bytes.len() as i64;
        ctx.nested_owners.insert(1, 0);
        ctx.outer_frames.insert(5, [(1, ("Col".into(), "byte".into())),
            (2, ("I".into(), "byte".into()))].into());
        ctx.outer_frames.insert(1, [(30, ("Rows".into(), "array:39:9:1".into()))].into());
        Engine::new(crate::s6::disassemble_rs(&bytes, 10, &Default::default()), ctx, false)
    }

    #[test]
    fn row_length_clamp_requires_same_byte_and_limit() {
        let make = || row_length(b"\x8b\x7e\x04\x36\x88\x45\xff\x36\x80\x7d\xff\x08\
                                   \x7e\x05\x36\xc6\x45\xff\x08");
        let mut e = make();
        assert_eq!(e.outer_byte_arithmetic(0), Some(15));
        assert_eq!(e.found.flats[&10].1, [
            "  Col := Length(Rows[ShortInt(I)]) + 1;",
            "  if ShortInt(Col) > 8 then Col := 8;",
        ]);
        for (i, j) in [(11, 3), (12, 3), (13, 0), (14, 3), (14, 4)] {
            let mut e = make();
            e.insns[i].raw[j] ^= 1;
            assert_eq!(e.outer_byte_arithmetic(0), None);
            assert!(e.consumed.is_empty());
        }
        let mut e = make();
        e.label_addrs.insert(e.insns[12].addr);
        assert_eq!(e.outer_byte_arithmetic(0), None);
    }

    #[test]
    fn row_length_limit_requires_matching_row_and_destination() {
        let tail = [&b"\x8b\xd0\x8b\x7e\x04\x36\x8a\x45\xff\x98\x3b\xc2\x7e\x21"[..],
            ROW_LENGTH, b"\x8b\x7e\x04\x36\x88\x45\xff\xeb\x01\x90\x90"].concat();
        let make = || row_length(&tail);
        let mut e = make();
        assert_eq!(e.outer_byte_arithmetic(0), Some(28));
        assert_eq!(e.found.conds[&10].1, "  if ShortInt(Col) > Length(Rows[ShortInt(I)]) + 1 then");
        assert_eq!(e.found.flats[&e.insns[16].addr].1[0], "  Col := Length(Rows[ShortInt(I)]) + 1;");
        for (i, j) in [(16, 3), (26, 3), (15, 0)] {
            let mut e = make();
            e.insns[i].raw[j] ^= 1;
            assert_eq!(e.outer_byte_arithmetic(0), None);
        }
    }

    #[test]
    fn sum_guard_requires_signed_skip_and_shared_frame() {
        let mut bytes = vec![
            0x8a,0x46,0xff, 0x30,0xe4, 0x8b,0xd0, 0x8b,0x7e,4,
            0x36,0x8a,0x85,0x27,0xf7, 0x30,0xe4, 3,0xc2, 0x48,
            0x36,0x3b,0x85,0x28,0xf7, 0x7e,3, 0xe9,128,0,
        ];
        bytes.extend([0x90; 129]);
        let make = || {
            let mut ctx = example().ctx;
            ctx.body_end = 10 + bytes.len() as i64;
            Engine::new(crate::s6::disassemble_rs(&bytes, 10, &Default::default()), ctx, false)
        };
        let mut e = make();
        assert_eq!(e.outer_byte_arithmetic(0), Some(11));
        assert_eq!(e.found.gotos[&10].1, "  if B + A - 1 > Integer(N) then goto L00A8;");
        for (index, byte, value) in [(9, 0, 0x76), (3, 2, 6), (8, 3, 0x27)] {
            let mut e = make();
            e.insns[index].raw[byte] = value;
            assert_eq!(e.outer_byte_arithmetic(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    // Static TPC 7.0 {$G+}: the long arm starts with a signed quotient.
    // Keep its Exit but replace the intervening statements with padding.
    #[test]
    fn positive_local_guard_and_captured_quotient() {
        let make = || {
            let mut bytes = vec![
                0x83,0x7e,0xfc,0, 0x7f,3, 0xe9,128,0,
                0x8b,0x46,0xfc, 0x99, 0xb9,128,0, 0xf7,0xf9,
                0x8b,0x7e,4, 0x36,0x89,0x85,0x28,0xf7,
            ];
            bytes.resize(9 + 126, 0x90);
            bytes.extend([0xeb,1,0x90]);
            let mut ctx = example().ctx;
            ctx.frame_locals.insert(4, ("I".into(), "integer".into()));
            ctx.body_end = 10 + bytes.len() as i64;
            Engine::new(crate::s6::disassemble_rs(&bytes, 10, &Default::default()), ctx, false)
        };
        let mut e = make();
        assert_eq!(e.outer_byte_arithmetic(0), Some(9));
        assert_eq!(e.found.conds[&10], (147, "  if I > 0 then".into(), 19));
        assert_eq!(e.found.flats[&19].1, ["  N := I div 128;"]);
        let mut e = make();
        assert_eq!(e.outer_byte_arithmetic(3), Some(9));
        for (index, byte, value) in [(0, 2, 0xfe), (4, 0, 0x98), (5, 1, 0),
            (6, 1, 0xf1), (7, 2, 6), (8, 3, 0x27)]
        {
            let mut e = make();
            e.insns[index].raw[byte] = value;
            assert_eq!(e.outer_byte_arithmetic(0), None);
            assert!(e.consumed.is_empty());
        }
        let mut e = make();
        e.jumpers.get_mut(&19).unwrap().push(147);
        assert_eq!(e.outer_byte_arithmetic(0), None);
        let mut e = make();
        e.ctx.frame_locals.get_mut(&4).unwrap().1 = "word".into();
        assert_eq!(e.outer_byte_arithmetic(0), None);
    }

    #[test]
    fn captured_clamp_requires_matching_bounds_and_private_arms() {
        let bytes = [
            0x8b,0x7e,4, 0x36,0x8b,0x85,0x28,0xf7, 0x2d,8,0, 0x36,0x89,0x85,0x28,0xf7,
            0x36,0x83,0xbd,0x28,0xf7,1, 0x7d,8, 0x36,0xc6,0x85,0x27,0xf7,1, 0xeb,33,
            0x8b,0x7e,4, 0x36,0x81,0xbd,0x28,0xf7,200,0, 0x7e,8,
            0x36,0xc6,0x85,0x27,0xf7,200, 0xeb,13, 0x8b,0x7e,4,
            0x36,0x8a,0x85,0x28,0xf7, 0x36,0x88,0x85,0x27,0xf7,
        ];
        let mut ctx = example().ctx;
        ctx.body_end = 10 + bytes.len() as i64;
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 10, &Default::default()), ctx, false);
        let arm = e.insns[13].addr;
        e.jumpers.get_mut(&arm).unwrap().push(0);
        assert_eq!(e.outer_byte_arithmetic(0), None);
        e.jumpers.get_mut(&arm).unwrap().pop();
        e.insns[11].raw[5] -= 1;
        assert_eq!(e.outer_byte_arithmetic(0), None);
        e.insns[11].raw[5] += 1;
        assert_eq!(e.outer_byte_arithmetic(0), Some(16));
        assert_eq!(e.found.flats[&10].1, [
            "  N := N - 8;", "  if Integer(N) < 1 then B := 1",
            "  else if Integer(N) > 200 then B := 200", "  else B := Byte(N);",
        ]);
    }

    #[test]
    fn captured_choice_and_transfer_require_exact_edges() {
        let bytes = [
            0x8b,0x7e,4, 0x36,0x8a,0x85,0x26,0xf7, 0x30,0xe4, 0x8b,0xd0,
            0x36,0x8a,0x85,0x27,0xf7, 0x30,0xe4, 3,0xc2, 0x48,
            0x36,0x3b,0x85,0x28,0xf7, 0x7e,31, 0x36,0x80,0xbd,0x26,0xf7,1,
            0x76,7, 0x36,0xfe,0x8d,0x26,0xf7, 0xeb,16, 0x8b,0x7e,4,
            0x36,0x80,0xbd,0x27,0xf7,1, 0x76,5, 0x36,0xfe,0x8d,0x27,0xf7,
            0x8b,0x7e,4, 0x36,0x8a,0x85,0x27,0xf7, 0x30,0xe4, 5,16,0,
            0x36,0x3b,0x85,0x28,0xf7, 0x7e,18, 0x36,0x80,0xbd,0x27,0xf7,1,
            0x76,10, 0x36,0xfe,0x8d,0x27,0xf7, 0x36,0xfe,0x85,0x26,0xf7,
        ];
        let mut ctx = example().ctx;
        ctx.body_end = 10 + bytes.len() as i64;
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 10, &Default::default()), ctx, false);
        let arm = e.insns[14].addr;
        e.jumpers.get_mut(&arm).unwrap().push(0);
        assert_eq!(e.outer_byte_arithmetic(0), None);
        e.jumpers.get_mut(&arm).unwrap().pop();
        assert_eq!(e.outer_byte_arithmetic(0), Some(18));
        assert!(e.found.flats[&10].1[0].contains("B + C - 1 > Integer(N)"));
        e.insns[26].raw[3] -= 1;
        assert_eq!(e.outer_byte_arithmetic(18), None);
        e.insns[26].raw[3] += 1;
        assert_eq!(e.outer_byte_arithmetic(18), Some(28));
    }

    #[test]
    fn captured_increment_choice_requires_private_reload_and_matching_counters() {
        let bytes = [
            0xa0,32,0, 0x8b,0x7e,4, 0x36,0x88,0x85,0x27,0xf7,
            0x36,0x80,0xbd,0x26,0xf7,17, 0x73,7, 0x36,0xfe,0x85,0x26,0xf7,
            0xeb,16, 0x8b,0x7e,4, 0x36,0x80,0xbd,0x27,0xf7,234,
            0x73,5, 0x36,0xfe,0x85,0x27,0xf7,
        ];
        let mut ctx = example().ctx;
        ctx.body_end = 10 + bytes.len() as i64;
        ctx.linked_prefix_end = Some(64);
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 10, &Default::default()), ctx, false);
        let arm = e.insns[7].addr;
        e.jumpers.get_mut(&arm).unwrap().push(0);
        assert_eq!(e.outer_byte_arithmetic(0), None);
        e.jumpers.get_mut(&arm).unwrap().pop();
        e.insns[5].raw[3] += 1;
        assert_eq!(e.outer_byte_arithmetic(0), None);
        assert!(e.ctx.index_views.is_empty());
        e.insns[5].raw[3] -= 1;
        assert_eq!(e.outer_byte_arithmetic(0), Some(11));
        assert!(e.found.flats[&10].1[0].ends_with("if C < 17 then Inc(C) else if B < 234 then Inc(B);"));
    }

    #[test]
    fn captured_successor_requires_unsigned_bytes() {
        let bytes = [0x8b,0x7e,4, 0x36,0x8a,0x45,0xfc, 0x30,0xe4, 0x40, 0x36,0x88,0x45,0xfb];
        let mut ctx = example().ctx;
        ctx.outer_frames.get_mut(&5).unwrap().extend([
            (4, ("I".into(), "byte".into())), (5, ("J".into(), "byte".into())),
        ]);
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 10, &Default::default()), ctx, false);
        e.insns[3].raw[0] = 0x48;
        assert_eq!(e.outer_byte_arithmetic(0), None);
        e.insns[3].raw[0] = 0x40;
        assert_eq!(e.outer_byte_arithmetic(0), Some(5));
        assert_eq!(e.found.flats[&10].1[0], "  J := I + 1;");
    }

    #[test]
    fn loop_and_store_have_independent_links() {
        let mut e = example();
        assert_eq!(e.outer_byte_arithmetic(0), Some(12));
        assert_eq!(e.outer_byte_arithmetic(12), Some(21));
        assert_eq!(e.found.flats[&10].1[0], "  while (B > Integer(N) - 16) and (B > 1) do Dec(B);");
        assert_eq!(e.found.flats[&49].1[0], "  C := A - B + 1;");
    }

    #[test]
    fn require_same_counter_common_exit_and_unsigned_local() {
        let mut e = example();
        e.insns[10].raw[3] -= 1;
        assert_eq!(e.outer_byte_arithmetic(0), None);
        let mut e = example();
        e.insns[9].branch_target = Some(10);
        assert_eq!(e.outer_byte_arithmetic(0), None);
        e.ctx.frame_locals.get_mut(&1).unwrap().1 = "shortint".into();
        assert_eq!(e.outer_byte_arithmetic(12), None);
        assert!(e.consumed.is_empty());
    }

    #[test]
    fn division_requires_a_live_or_reloaded_link() {
        let bytes = [
            0x8b,0x7e,4, 0x36,0x8a,0x85,0x26,0xf7, 0x30,0xe4, 0x8b,0xd0,
            0x36,0x8a,0x85,0x27,0xf7, 0x30,0xe4, 3,0xc2, 0x48, 0x88,0x46,0xfe,
            0x8a,0x46,0xfe, 0x30,0xe4, 0x99, 0x36,0xf7,0xbd,0x28,0xf7, 0x92,0x40, 0x88,0x46,0xff,
            0x8a,0x46,0xff, 0x30,0xe4, 0x8b,0x7e,4, 0x99, 0x36,0xf7,0xbd,0x28,0xf7,
            0x92,0x40, 0x88,0x46,0xff,
        ];
        let mut ctx = example().ctx;
        ctx.body_end = 10 + bytes.len() as i64;
        ctx.frame_locals.insert(2, ("T".into(), "byte".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 10, &Default::default()), ctx, false);
        assert_eq!(e.outer_byte_arithmetic(9), None);
        assert_eq!(e.outer_byte_arithmetic(0), Some(9));
        assert_eq!(e.outer_byte_arithmetic(9), Some(16));
        assert_eq!(e.outer_byte_arithmetic(16), Some(24));
        assert_eq!(e.found.flats[&10].1[0], "  T := B + C - 1;");
        assert_eq!(e.found.flats[&35].1[0], "  A := T mod Integer(N) + 1;");
    }
}
