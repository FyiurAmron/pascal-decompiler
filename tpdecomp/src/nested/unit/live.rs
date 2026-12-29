//! A static link can remain in DI while TPC pushes arguments, tests an
//! ancestor's storage or updates it.

use super::{path, Engine, MInsn};
use crate::s1b_help::own_name;

mod byte_guard;
mod counter_reset;

/// Return the signed displacement of an SS:[DI + disp] operand. Check
/// the complete encoding, including the optional immediate byte.
fn field(i: &MInsn, op: u8, reg: u8, immediate: bool) -> Option<i64> {
    let [0x36, opcode, mode, tail @ ..] = i.raw.as_slice() else { return None };
    if *opcode != op || (mode >> 3) & 7 != reg {
        return None;
    }
    let width = match mode & 0xc7 {
        0x45 => 1,
        0x85 => 2,
        _ => return None,
    };
    if tail.len() != width + usize::from(immediate) {
        return None;
    }
    let disp = crate::frame_layout::displacement(&tail[..width])?;
    (disp < 0 && (width == 1 || disp < -128)).then_some(disp)
}

fn store(i: &MInsn) -> Option<i64> {
    field(i, 0xc6, 0, true)
}

/// Follow only instructions whose exact opcodes preserve DI, SS and BP.
/// A conditional skip may leave the sequence but may not join it again.
/// The caller checks incoming edges against the whole instruction stream.
pub(super) fn link_push(code: &[MInsn], mut at: usize) -> Option<usize> {
    let mut skip = None;
    loop {
        let i = code.get(at)?;
        if i.far_call.is_some() {
            return None;
        }
        if i.raw == [0x57] {
            let end = code.get(at + 1)?.end();
            if skip.is_some_and(|target| target < end) {
                return None;
            }
            return Some(at);
        }
        if let [0x70..=0x7f, distance @ 1..=127] = i.raw.as_slice() {
            if skip.is_some() || i.branch_target != Some(i.end() + i64::from(*distance)) {
                return None;
            }
            skip = i.branch_target;
        } else if i.branch_target.is_some() || !(matches!(i.raw.as_slice(),
            [0x50] | [0x30, 0xe4] | [0x8b, 0xd8] | [0x8b, 0x46, _] | [0x99]
            | [0xb9, _, _] | [0xf7, 0xf9] | [0x2b, 0xc3] | [0x40] | [0x80, 0x7e, _, _])
            || field(i, 0xff, 6, false).is_some() // push word
            || field(i, 0x8a, 0, false).is_some() // mov al
            || field(i, 0x88, 0, false).is_some() // mov ..., al
            || field(i, 0x80, 7, true).is_some()  // cmp byte
            || field(i, 0xfe, 0, false).is_some() // inc byte
            || field(i, 0xfe, 1, false).is_some() // dec byte
            || store(i).is_some())
        {
            return None;
        }
        at += 1;
    }
}

impl Engine {
    // TPC folds a constant index into the displacement of the zero
    // length byte. Require both the declared stride and the owner's
    // recorded extent: a store inside a row is not a string assignment.
    fn cleared_string_row(&self, hops: usize, write: &MInsn) -> Option<String> {
        if write.raw.last() != Some(&0) { return None }
        let depth = -store(write)?;
        let owner = super::ancestor(&self.ctx.nested_owners, self.own_start()?, hops)?;
        let (&base, &size) = self.ctx.unit_arrays.get(&owner)?.5.range(depth..).next()?;
        if base - depth >= size { return None }
        let (name, kind) = self.ancestor_local(hops, -base)?;
        let (folded, rest) = kind.strip_prefix("array:")?.split_once(':')?;
        let folded = folded.parse::<i64>().ok()?;
        let stride = rest.split_once(':')?.0.parse::<i64>().ok()?;
        if !(2..=256).contains(&stride) || (base - depth) % stride != 0
            || self.outer_string_array(hops, folded, stride)? != name
        {
            return None;
        }
        Some(format!("  {name}[{}] := '';", (folded - depth) / stride))
    }

    // TPC saves or restores two bytes with one static-link load. Require
    // the first transfer to have been emitted as a single Pascal statement.
    fn continued_byte_copy(&mut self, pos: i64) -> Option<i64> {
        if pos < 3 { return None; }
        let start = pos - 3;
        let [a, b, c, load, write] = self.insns.get(start as usize..)?.get(..5)? else { return None };
        let link = [0x8b, 0x7e, 4];
        let (outer, local, saving) = if a.raw == link && field(b, 0x8a, 0, false).is_some() {
            self.frame_disp(start + 2, 0x88, 0)?;
            (field(load, 0x8a, 0, false)?, self.frame_disp(pos + 1, 0x88, 0)?, true)
        } else if b.raw == link && field(c, 0x88, 0, false).is_some() {
            self.frame_disp(start, 0x8a, 0)?;
            (field(write, 0x88, 0, false)?, self.frame_disp(pos, 0x8a, 0)?, false)
        } else {
            return None;
        };
        let (parent, ty) = self.outer_local(outer)?;
        let (child, kind) = self.ctx.frame_locals.get(&local)?;
        let (end, lines) = self.found.flats.get(&a.addr)?;
        let frame = if saving { write } else { load };
        if *end != load.addr || lines.len() != 1 || !self.link_in_di(pos)
            || ty != "byte" || kind != "byte" || (local <= 128) != (frame.raw.len() == 3)
        {
            return None;
        }
        let stop = self.straight_group(pos, 2)?;
        self.far_span(start, stop)?;
        let (dst, src) = if saving { (child, &parent) } else { (&parent, child) };
        self.commit_line(pos, stop, format!("  {dst} := {src};"))
    }

    // LES replaces the cached link. After reading the length, TPC
    // reloads the parent once for the computed byte and the constant.
    fn parent_length_pair(&mut self, pos: i64) -> Option<i64> {
        let [les, read, clear, add, link, write, set] = self.insns.get(pos as usize..)?.get(..7)? else {
            return None;
        };
        let &[0xc4, 0x7e, d @ 6..=127] = les.raw.as_slice() else { return None };
        let &[5, bias @ 3..=127, 0] = add.raw.as_slice() else { return None };
        if read.raw != [0x26, 0x8a, 5] || clear.raw != [0x30, 0xe4] || link.raw != [0x8b, 0x7e, 4] {
            return None;
        }
        let arg = crate::s1b_help::far_string_param(&self.ctx, i64::from(d), true)?;
        let (first, t) = self.outer_local(field(write, 0x88, 0, false)?)?;
        let (second, u) = self.outer_local(store(set)?)?;
        if t != "byte" || u != "byte" || first == second { return None; }
        let lines = vec![
            format!("  {first} := Length({arg}) + {bias};"),
            format!("  {second} := {};", set.raw.last()?),
        ];
        if lines.iter().any(|s| s.len() > crate::s1b::STATEMENT_CAP) { return None; }
        let stop = self.straight_group(pos, 7)?;
        self.far_span(pos, stop)?;
        self.found.flats.insert(les.addr, (set.end(), lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    /// BASM invalidates TPC's register cache. Only reuse a link after
    /// already lifted, uninterrupted Pascal writes, with no side entry.
    pub(super) fn committed_link_depth(&self, pos: i64) -> Option<usize> {
        if !self.has_link() {
            return None;
        }
        let mut start = pos as usize;
        while start > 0 && store(&self.insns[start - 1]).is_some() {
            start -= 1;
        }
        if start == pos as usize || start == 0 {
            return None;
        }
        start -= 1;
        let code = &self.insns[start..];
        let (depth, call) = path(code)?;
        if depth != 1 || start + call != pos as usize + 1
            || code[1..=call].iter().any(|i| self.label_addrs.contains(&i.addr))
            || !(start as i64..pos).all(|p| self.consumed.contains(&p))
        {
            return None;
        }
        let mut addr = code[0].addr;
        while addr < code[call - 1].addr {
            let (end, _) = self.found.flats.get(&addr)?;
            if *end <= addr {
                return None;
            }
            addr = *end;
        }
        (addr == code[call - 1].addr).then_some(depth)
    }

    // TPC reuses DI for the enclosing local and the Byte result at BP-1.
    // The final parameter copy leaves no further uses of DI in the child.
    fn parent_byte_result(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let (link, local, result, load, write) = match code {
            [link, local, result, load, write] if store(result)? == -1 =>
                (link, local, Some(result), load, write),
            [link, local, load, write] if field(write, 0x88, 0, false)? == -1 =>
                (link, local, None, load, write),
            _ => return None,
        };
        let owner = *self.ctx.nested_owners.get(&self.own_start()?)?;
        if self.ctx.results.get(&owner)? != "Byte"
            || write.end() != self.ctx.body_end || self.outer_storage(-1).is_some()
        {
            return None;
        }
        let (name, kind) = self.outer_local(store(local)?)?;
        let &[0x8a, 0x46, disp @ 6..=127] = load.raw.as_slice() else { return None };
        let (param, slot) = crate::s1b_help::value_param(&self.ctx, i64::from(disp))?;
        if kind != "byte" || slot.typename != "Byte" || slot.size != 2 { return None; }
        let function = own_name(&self.ctx, owner);
        let mut lines = vec![format!("  {name} := {};", local.raw.last()?)];
        if let Some(result) = result {
            let &[0xa2, lo, hi] = write.raw.as_slice() else { return None };
            let target = crate::s1b_help::byte_target(&self.ctx, i64::from(u16::from_le_bytes([lo, hi])))?;
            lines.push(format!("  {function} := {};", result.raw.last()?));
            lines.push(format!("  {target} := {param};"));
        } else {
            lines.push(format!("  {function} := {param};"));
        }
        let stop = self.straight_group(pos, code.len())?;
        self.far_span(pos, stop)?;
        if lines.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) { return None; }
        self.found.flats.insert(link.addr, (write.end(), lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    // The function result is the first Word below its BP. A nested
    // procedure can assign it and then exit through its own epilogue.
    fn parent_word_result(&mut self, pos: i64) -> Option<i64> {
        let owner = *self.ctx.nested_owners.get(&self.own_start()?)?;
        if self.ctx.results.get(&owner)? != "Word" { return None; }
        let code = self.insns.get(pos as usize..)?;
        let byte = |d| self.outer_local(d).filter(|(_, ty)| ty == "byte").map(|(name, _)| name);
        let mut lines = Vec::new();
        let mut at = 1;
        if let Some(d) = field(code.get(1)?, 0xfe, 0, false) {
            let counter = byte(d)?;
            let cmp = code.get(2)?;
            if field(cmp, 0x80, 7, true)? != d || code.get(3)?.raw.first() != Some(&0x76) {
                return None;
            }
            lines.push(format!("  Inc({counter});"));
            lines.push(format!("  if {counter} > {} then begin", cmp.raw.last()?));
            at = 4;
        }
        let source = byte(field(code.get(at)?, 0x8a, 0, false)?)?;
        let shift = crate::s1b_help::shift_immediate(code.get(at + 2)?)?;
        if code[at + 1].raw != [0x30, 0xe4] || shift.op != "shl" || shift.width != 2
            || shift.rm != 0xc0 || !(2..=15).contains(&shift.count) { return None; }
        let (bias, store) = match code.get(at + 3)?.raw.as_slice() {
            [0x40] if code.get(at + 4)?.raw == [0x40] => (2, at + 5),
            [0x40] => (1, at + 4),
            &[5, lo, hi] if (3..=32767).contains(&u16::from_le_bytes([lo, hi])) =>
                (u16::from_le_bytes([lo, hi]), at + 4),
            _ => return None,
        };
        if field(code.get(store)?, 0x89, 0, false)? != -2 { return None; }
        let exit = code.get(store + 1)?;
        if !matches!(exit.raw.first(), Some(0xeb | 0xe9)) || exit.branch_target != Some(self.ctx.body_end)
            || at == 4 && code[3].branch_target != Some(exit.end()) { return None; }
        let indent = if at == 4 { "    " } else { "  " };
        let name = own_name(&self.ctx, owner);
        lines.push(format!("{indent}{name} := {source} shl {} + {bias};", shift.count));
        lines.push(format!("{indent}Exit;"));
        if at == 4 { lines.push("  end;".into()); }
        let stop = pos + store as i64 + 2;
        self.far_span(pos, stop)?;
        if self.take(pos, exit.end() - code[0].addr)? != stop
            || lines.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) { return None; }
        self.found.flats.insert(code[0].addr, (exit.end(), lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    /// Preserve the field update and its guard when the shared DI load
    /// makes a split into independent BASM and Pascal rows inexact.
    pub(crate) fn unit_link_updates(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if !self.has_link() || !self.ctx.g_plus
            || pos > 0 && !self.consumed.contains(&(pos - 1))
                && self.insns[pos as usize - 1].id == crate::x86_ids::X86_INS_PUSH
        {
            return None;
        }
        match code.first()?.raw.as_slice() {
            // A for loop can enter directly at the poll's first load.
            [0xa0, _, _] => {
                let line = self.byte_poll_line(pos)?;
                return self.commit_line(pos, pos + 3, line);
            }
            [0x36, 0x8a, ..] | [0x8a, ..] => return self.continued_byte_copy(pos),
            [0xc4, ..] => return self.parent_length_pair(pos),
            [0x8b, 0x7e, 4] => {}
            _ => return None,
        }
        if let Some(stop) = self.parent_byte_result(pos) { return Some(stop); }
        if let Some(stop) = self.parent_word_result(pos) { return Some(stop); }
        if let Some(stop) = self.linked_counter_reset(pos) { return Some(stop); }
        if let Some(stop) = self.linked_byte_guard(pos) { return Some(stop); }
        let code = self.insns.get(pos as usize..)?;
        let depth = super::link_depth(code)?;
        // A long then-arm ends at the epilogue. TPC branches on the
        // source predicate over a near jump, so retain its polarity.
        if let [cmp, skip, jump, body, ..] = &code[depth..] {
            if let Some(disp) = field(cmp, 0x83, 7, true) {
                let op = match skip.raw.as_slice() {
                    [0x74, 3] => "=",
                    [0x75, 3] => "<>",
                    _ => return None,
                };
                let target = self.ctx.body_end;
                if cmp.raw.last() != Some(&0) || skip.branch_target != Some(body.addr)
                    || !matches!(jump.raw.as_slice(), [0xe9, _, _])
                    || jump.branch_target != Some(target) || target - body.addr <= 127
                    || jump.end() != body.addr
                {
                    return None;
                }
                let (name, kind) = self.ancestor_local(depth, disp)?;
                if !matches!(kind.as_str(), "word" | "integer") { return None; }
                self.far_span(pos, pos + depth as i64 + 3)?;
                let length = body.addr - code[0].addr;
                let got = ("frame".into(), 0, 0, false, 2, skip.mnemonic.clone(), target, length);
                return self.commit_cond(Some(got), pos, Some(&format!("{name} {op} 0")));
            }
        }
        // A fresh link load ends the old DI lifetime. Otherwise keep
        // the assignment with the call below when it pushes this DI.
        if let [write, next, ..] = &code[depth..] {
            if next.raw == [0x8b, 0x7e, 4] {
                if let Some(line) = self.cleared_string_row(depth, write) {
                    let stop = self.straight_group(pos, depth + 1)?;
                    self.far_span(pos, stop)?;
                    return self.commit_line(pos, stop, line);
                }
            }
        }
        // A loop's skipped INC or the next indexed load kills the cached
        // link. TPC emits the same clear and Inc for Byte and ShortInt;
        // signed index casts may refine the declaration after this scan.
        if let [change, next, rest @ ..] = &code[depth..] {
            let clear = store(change).filter(|_| change.raw.last() == Some(&0));
            let inc = field(change, 0xfe, 0, false);
            if let Some(disp) = clear.or(inc) {
                if let Some((name, kind)) = self.ancestor_local(depth, disp) {
                    // Clearing the length byte leaves DI live. A loop head
                    // with a fresh static link ends that reuse.
                    if kind == "string" && clear.is_some() && next.raw == [0x8b, 0x7e, 4]
                        && self.jumpers.get(&next.addr).is_some_and(|from| from.iter().any(|&a| a > next.addr))
                    {
                        let stop = self.straight_group(pos, depth + 1)?;
                        self.far_span(pos, stop)?;
                        return self.commit_line(pos, stop, format!("  {name}[0] := #0;"));
                    }
                    let link_killed = || if clear.is_some() {
                        matches!((next.raw.as_slice(), rest),
                            (&[0xc6, 0x46, d @ 128..=255, _], [skip, step, ..])
                            if skip.raw == [0xeb, 3] && step.raw == [0xfe, 0x46, d]
                                && skip.branch_target == Some(step.end()))
                    } else {
                        crate::index_expr::parse(&code[depth + 1..], crate::index_expr::LiveDi::None)
                            .is_some_and(|index| index.reg == 7 && index.uses_dx)
                    };
                    if matches!(kind.as_str(), "byte" | "shortint") && link_killed() {
                        let line = if clear.is_some() {
                            format!("  {name} := 0;")
                        } else {
                            format!("  Inc({name});")
                        };
                        let stop = self.straight_group(pos, depth + 1)?;
                        self.far_span(pos, stop)?;
                        return self.commit_line(pos, stop, line);
                    }
                }
            }
        }
        let byte = |disp| self.ancestor_local(depth, disp).filter(|(_, ty)| ty == "byte").map(|(name, _)| name);
        // A join starts a fresh link load. Clearing the captured flag
        // before a direct global copy does not use DI for the copy.
        if let [change, load, save, ..] = &code[depth..] {
            if self.jumpers.contains_key(&code[0].addr) && store(change).is_some()
                && change.raw.last() == Some(&0)
                && matches!(load.raw.as_slice(), [0xa0, _, _])
                && matches!(save.raw.as_slice(), [0xa2, _, _])
            {
                let name = byte(store(change)?)?;
                let stop = self.straight_group(pos, depth + 1)?;
                self.far_span(pos, stop)?;
                return self.commit_line(pos, stop, format!("  {name} := 0;"));
            }
        }
        // A join after the update ends DI reuse. So does a loop backedge
        // to a fresh link load. Leave the jump for loop recovery.
        if let [change, next, ..] = &code[depth..] {
            let reload = matches!(next.raw.as_slice(), [0xeb, _] | [0xe9, _, _])
                && !next.reloc
                && next.branch_target.and_then(|addr| self.by_addr.get(&addr))
                    .is_some_and(|&head| head < pos && self.insns[head as usize].raw == [0x8b, 0x7e, 4]);
            if change.end() == next.addr && (self.jumpers.contains_key(&next.addr) || reload) {
                for (action, reg) in [("Inc", 0), ("Dec", 1)] {
                    let Some(disp) = field(change, 0xfe, reg, false) else { continue };
                    let name = byte(disp)?;
                    let stop = self.straight_group(pos, depth + 1)?;
                    self.far_span(pos, stop)?;
                    return self.commit_line(pos, stop, format!("  {action}({name});"));
                }
            }
        }
        if let [test, skip, exit, next, ..] = &code[depth..] {
            // Exit forces a fresh link on fallthrough. An inverted if
            // around the remaining body can instead reuse DI.
            if skip.raw.len() == 2 && skip.branch_target == Some(next.addr)
                && matches!(exit.raw.first(), Some(0xeb | 0xe9))
                && exit.branch_target == Some(self.ctx.body_end) && next.addr < self.ctx.body_end
            {
                let (op, None | Some("u")) = crate::s1b_help::jcc_skip(skip.id, &skip.raw)? else {
                    return None;
                };
                let name = byte(field(test, 0x80, 7, true)?)?;
                let value = test.raw.last()?;
                let stop = self.straight_group(pos, depth + 3)?;
                self.far_span(pos, stop)?;
                return self.commit_line(pos, stop, format!("  if {name} {op} {value} then Exit;"));
            }
        }
        if let [write] = &code[depth..] {
            if write.end() != self.ctx.body_end { return None; }
            let line = if let Some(disp) = field(write, 0xfe, 1, false) {
                format!("  Dec({});", byte(disp)?)
            } else {
                format!("  {} := {};", byte(store(write)?)?, write.raw.last()?)
            };
            self.far_span(pos, pos + depth as i64 + 1)?;
            let stop = self.take(pos, write.end() - code[0].addr)?;
            return self.commit_line(pos, stop, line);
        }
        let writes = code[depth..].iter().take_while(|i| store(i).is_some()).count();
        let end = depth + writes;
        // Consume an entire assignment arm. A following guarded call
        // still needs DI and must claim the assignment with its link.
        let case_writes = writes > 0 && self.found.cases.values().any(|case| {
            case.3.iter().any(|arm| arm.1 == code[0].addr && arm.2 == code[end - 1].end())
        });
        // A local address, CS:DI literal argument or direct LES DI
        // overwrites the cached link. Indexed LES DI,[DI+disp] reads it.
        let replaces_di = writes > 0 && code.get(end).is_some_and(|next| {
            let literal = matches!(&code[end..], [load, cs, di, ..]
                if matches!(load.raw.as_slice(), [0xbf, _, _]) && !load.reloc
                    && cs.raw == [0x0e] && di.raw == [0x57]
                    && load.end() == cs.addr && cs.end() == di.addr);
            next.addr == code[end - 1].end() && (matches!(next.raw.as_slice(),
                [0x8d, 0x7e, 128..=255] | [0x8d, 0xbe, _, _])
                || literal
                || matches!(crate::s1a::les_ptr_load(code, end as i64), Some((_, _, false, _))))
        });
        // A direct Exit also ends link reuse. Leave the jump itself
        // for the control-flow pass, including inside a longer case arm.
        let before_exit = writes > 0 && code.get(end).is_some_and(|jump| {
            matches!(jump.raw.as_slice(), [0xeb, _] | [0xe9, _, _])
                && !jump.reloc && jump.addr == code[end - 1].end()
                && jump.branch_target == Some(self.ctx.body_end)
        });
        if case_writes || before_exit || replaces_di {
            let stop = self.straight_group(pos, end)?;
            self.far_span(pos, stop)?;
            let mut lines = Vec::new();
            for i in &code[depth..end] {
                let (name, kind) = self.ancestor_local(depth, store(i)?)?;
                let value = match (kind.as_str(), *i.raw.last()?) {
                    ("byte", n) => n.to_string(),
                    ("boolean", 0) => "False".into(),
                    ("boolean", 1) => "True".into(),
                    _ => return None,
                };
                let line = format!("  {name} := {value};");
                if line.len() > crate::s1b::STATEMENT_CAP { return None; }
                lines.push(line);
            }
            self.found.flats.insert(code[0].addr, (code[end - 1].end(), lines));
            self.consumed.extend(pos..stop);
            return Some(stop);
        }
        let (_, at) = path(code)?;
        let (target, args) = self.linked_routine(code, depth, at)?;
        if target >= self.own_start()? {
            return None;
        }
        let call = own_name(&self.ctx, target);
        // A sibling function takes just the common frame in DI. TPC
        // stores its byte result directly from AL into the caller's local.
        if let Some(result) = self.ctx.results.get(&target) {
            if depth != 1 || at != 2 || !args.is_empty() || result != "Byte"
                || !self.span_set.contains(&target) || self.ret_of.get(&target) != Some(&2)
                || self.ctx.declined_calls.contains_key(&code[at].addr)
            {
                return None;
            }
            let write = code.get(at + 1)?;
            let offset = self.frame_disp(pos + 3, 0x88, 0)?;
            let (local, kind) = self.ctx.frame_locals.get(&offset)?;
            if kind != "byte" || (offset <= 128) != (write.raw.len() == 3)
                || write.addr != code[at].end() || self.label_addrs.contains(&write.addr)
            {
                return None;
            }
            let stop = self.straight_group(pos, 4)?;
            return self.commit_line(pos, stop, format!("  {local} := {call};"));
        }
        // A Byte value parameter uses only AL. TPC pushes AX without
        // widening, then pushes the same DI used to read the argument.
        if let [arg] = args {
            let [load, push] = &code[depth..at - 1] else { return None };
            if arg.typename != "Byte" || arg.offset != 6 || arg.size != 2
                || arg.is_var || arg.is_result || arg.is_link || push.raw != [0x50]
                || !self.span_set.contains(&target) || self.ret_of.get(&target) != Some(&4)
                || self.ctx.declined_calls.contains_key(&code[at].addr)
            {
                return None;
            }
            let name = byte(field(load, 0x8a, 0, false)?)?;
            let stop = self.straight_group(pos, at + 1)?;
            return self.commit_line(pos, stop, format!("  {call}({name});"));
        }
        if !args.is_empty() { return None; }
        let lines = match &code[depth..at - 1] {
            // TPC retains the parent's BP in DI across a local Byte test.
            // Keep the guard open for subsequent statements in the arm.
            [write, cmp, _] if depth == 1 && store(write).is_some() => {
                let guard = pos + 2;
                let (scope, local, value, immediate, width, jump, join, len) =
                    crate::s1a::local_cmp_cond(&self.insns, guard)?;
                let (name, kind) = self.ctx.frame_locals.get(&local)?;
                let op = match jump.as_str() {
                    "jne" => "=",
                    "je" => "<>",
                    _ => return None,
                };
                let stop = pos + at as i64 + 1;
                if width != 0 || kind != "byte" || cmp.raw.len() != 4
                    || self.ctx.declined_calls.contains_key(&code[at].addr)
                    || self.take(pos, code[at].end() - code[0].addr)? != stop
                {
                    return None;
                }
                self.far_span(pos, stop)?;
                let assign = format!("  {} := {};", byte(store(write)?)?, write.raw.last()?);
                let invoke = format!("  {call};");
                if assign.len().max(invoke.len()) > crate::s1b::STATEMENT_CAP { return None; }
                let text = format!("{name} {op} {value}");
                let got = (scope.into(), local, value, immediate, width, jump, join, len);
                let body = self.commit_cond(Some(got), guard, Some(&text))?;
                self.commit_flat(pos, guard, assign);
                self.commit_flat(body, stop, invoke);
                return Some(stop);
            }
            // TPC saves the captured subtrahend in BX across signed
            // division. DI still addresses the frame for the store and call.
            [rhs, extend, save, _, cwd, divisor, div, sub, inc, dst] if depth == 1 => {
                let &[0xb9, lo, hi] = divisor.raw.as_slice() else { return None };
                let n = i16::from_le_bytes([lo, hi]);
                let (local, ty) = self.ctx.frame_locals.get(&self.frame_disp(pos + 4, 0x8b, 0)?)?;
                if ty != "integer" || n < 2 || extend.raw != [0x30, 0xe4]
                    || save.raw != [0x8b, 0xd8] || cwd.raw != [0x99] || div.raw != [0xf7, 0xf9]
                    || sub.raw != [0x2b, 0xc3] || inc.raw != [0x40]
                    || code[..=at].iter().any(|i| self.ctx.unlifted_sites.contains(&i.addr))
                {
                    return None;
                }
                let right = byte(field(rhs, 0x8a, 0, false)?)?;
                let out = byte(field(dst, 0x88, 0, false)?)?;
                vec![format!("  {out} := {local} div {n} - {right} + 1;"), format!("  {call};")]
            }
            [cmp, jump] if jump.branch_target == Some(code[at].end()) => {
                let name = byte(field(cmp, 0x80, 7, true)?)?;
                let op = match jump.raw.first()? {
                    0x74 => "<>",
                    0x75 => "=",
                    _ => return None,
                };
                vec![format!("  if {name} {op} {} then begin", cmp.raw.last()?),
                    format!("    {call};"), "  end;".into()]
            }
            [cmp, jump, change] if jump.branch_target == Some(code[at].end()) => {
                let disp = field(cmp, 0x80, 7, true)?;
                let limit = *cmp.raw.last()?;
                let (op, action, reg, signed) = match jump.raw.first()? {
                    0x73 => ("<", "Inc", 0, false),
                    0x76 => (">", "Dec", 1, false),
                    0x7d => ("<", "Inc", 0, true),
                    0x7e => (">", "Dec", 1, true),
                    _ => return None,
                };
                if field(change, 0xfe, reg, false)? != disp {
                    return None;
                }
                let name = byte(disp)?;
                let test = if signed {
                    format!("ShortInt({name}) {op} {}", limit as i8)
                } else {
                    format!("{name} {op} {limit}")
                };
                vec![format!("  if {test} then begin"), format!("    {action}({name});"),
                    format!("    {call};"), "  end;".into()]
            }
            stores @ ([_] | [_, _]) => {
                let mut lines = Vec::new();
                for i in stores {
                    if let Some(line) = self.cleared_string_row(depth, i) {
                        self.far_span(pos, pos + at as i64 + 1)?;
                        lines.push(line);
                    } else {
                        lines.push(format!("  {} := {};", byte(store(i)?)?, i.raw.last()?));
                    }
                }
                lines.push(format!("  {call};"));
                lines
            }
            _ => return None,
        };
        let stop = pos + at as i64 + 1;
        if lines.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP)
            || (pos..stop).any(|p| self.consumed.contains(&p))
        {
            return None;
        }
        self.found.flats.insert(code[0].addr, (code[at].end(), lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    // TPC 7.0 G+ sibling call: the caller at 64 reads the frame of the
    // common parent at 256. The callee at zero pops the static link.
    pub(super) fn scan(middle: &[u8]) -> Engine {
        let mut code = vec![0x8b, 0x7e, 4];
        code.extend_from_slice(middle);
        code.extend_from_slice(&[0x57, 0xe8]);
        let end = 68 + code.len() as i64 + 2;
        code.extend_from_slice(&(-(end as i16)).to_le_bytes());
        let link = ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_var: false, is_link: true, is_result: false,
        };
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 64, 256], body_start: 68, body_end: end,
            slots: vec![link.clone()], ..Default::default()
        };
        ctx.params.insert(0, vec![link]);
        ctx.nested_owners.extend([(0, 256), (64, 256)]);
        ctx.outer_frames.entry(64).or_default().extend([
            (2, ("Count".into(), "byte".into())), (3, ("Row".into(), "byte".into())),
        ]);
        Engine::new(disassemble_rs(&code, 68, &Default::default()), ctx, true)
    }

    #[test]
    fn case_arm_stores_stop_before_a_guarded_sibling_call() {
        for guarded in [false, true] {
            let mut middle = vec![0x36, 0xc6, 0x85, 0x38, 0xff, 1];
            if guarded {
                middle.extend([0x80, 0x7e, 0xff, 2, 0x75, 4]);
            } else {
                middle.extend([0x36, 0xc6, 0x45, 0xfd, 0, 0xeb, 4]);
            }
            let mut e = scan(&middle);
            e.ctx.outer_frames.get_mut(&64).unwrap().insert(200, ("Flag".into(), "byte".into()));
            let end = if guarded { e.ctx.body_end } else { e.insns[2].end() };
            let arm = (64, 68, end, (!guarded).then_some(end), "1".into());
            e.found.cases.insert(60, (64, e.ctx.body_end, "  case Key of".into(), vec![arm], None));
            e.label_addrs.insert(71);
            assert_eq!(e.unit_link_updates(0), None);
            e.label_addrs.remove(&71);
            if guarded {
                e.insns[3].branch_target = Some(end - 1);
                assert_eq!(e.unit_link_updates(0), None);
                e.insns[3].branch_target = Some(end);
                e.ctx.frame_locals.insert(1, ("Saved".into(), "byte".into()));
                assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(6));
                assert_eq!(e.found.flats[&68].1, ["  Flag := 1;"]);
                assert_eq!(e.found.flats[&83].1, ["  P0000;"]);
            } else {
                assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(3));
                assert_eq!(e.found.flats[&68].1, ["  Flag := 1;", "  Row := 0;"]);
            }
        }
    }

    #[test]
    fn sibling_call_reuses_store_link_across_local_test() {
        let sample = || {
            let mut e = scan(b"\x36\xc6\x85\x00\xff\x01\x80\x7e\xff\x03\x75\x04");
            e.ctx.outer_frames.get_mut(&64).unwrap().insert(256, ("Mode".into(), "byte".into()));
            e.ctx.frame_locals.insert(1, ("Saved".into(), "byte".into()));
            e
        };
        let mut e = sample();
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(6));
        assert_eq!(e.found.flats[&68].1, ["  Mode := 1;"]);
        assert_eq!(e.found.conds[&77].1, "  if Saved = 3 then");
        assert_eq!(e.found.flats[&83].1, ["  P0000;"]);
        for case in 0..5 {
            let mut e = sample();
            match case {
                0 => { e.label_addrs.insert(83); }
                1 => { e.ctx.nested_owners.insert(0, 64); }
                2 => e.ctx.frame_locals.clear(),
                3 => e.insns[2].raw[2] = 4,
                _ => e.insns[3].branch_target = Some(84),
            }
            assert_eq!(e.unit_link_updates(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn captured_word_guard_skips_a_long_body() {
        let sample = || {
            let mut code = b"\x36\x83\xbd\x00\xff\x00\x75\x03\xe9\x80\x00".to_vec();
            code.extend([0x90; 124]); // scan appends four call bytes
            let mut e = scan(&code);
            e.ctx.outer_frames.get_mut(&64).unwrap().insert(256, ("Size".into(), "word".into()));
            e
        };
        let mut e = sample();
        assert_eq!(e.unit_link_updates(0), Some(4));
        assert_eq!(e.found.conds[&68], (e.ctx.body_end, "  if Size <> 0 then".into(), 82));
        for case in 0..4 {
            let mut e = sample();
            match case {
                0 => e.insns[2].branch_target = None,
                1 => e.insns[3].branch_target = Some(209),
                2 => e.ctx.outer_frames.get_mut(&64).unwrap().get_mut(&256).unwrap().1 = "byte".into(),
                _ => { e.label_addrs.insert(e.insns[1].addr); }
            }
            assert_eq!(e.unit_link_updates(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn short_local_lea_ends_captured_stores() {
        let mut e = scan(b"\x36\xc6\x45\xfe\x01\x36\xc6\x45\xfd\x02\x8d\x7e\xf6");
        assert_eq!(e.unit_link_updates(0), Some(3));
        assert_eq!(e.found.flats[&68].1, ["  Count := 1;", "  Row := 2;"]);
        assert!(!e.consumed.contains(&3));
    }

    #[test]
    fn clear_declared_row_before_link_reuse_or_reload() {
        let make = |disp: u8| {
            let mut e = scan(&[0x36, 0x8b, 0x7d, 4, 0x36, 0xc6, 0x45, disp, 0]);
            e.ctx.nested_owners.extend([(256, 512), (0, 512)]);
            e.ctx.outer_frames.insert(256, crate::nested::frame_of(&[
                ("L36".into(), "array[1..4] of string[8]".into(), 36),
            ]));
            e.ctx.unit_arrays.entry(512).or_default().5.insert(36, 36);
            e
        };
        let mut e = make(0xf7);
        assert_eq!(e.unit_link_updates(0), Some(5));
        assert_eq!(e.found.flats[&68].1, ["  L36[4] := '';", "  P0000;"]);
        let mut e = make(0xee);
        e.insns[3].raw = vec![0x8b, 0x7e, 4];
        assert_eq!(e.unit_link_updates(0), Some(3));
        assert_eq!(e.found.flats[&68].1, ["  L36[3] := '';"]);
        assert_eq!(make(0xf8).unit_link_updates(0), None);
        let mut e = make(0xf7);
        e.ctx.unit_arrays.clear();
        assert_eq!(e.unit_link_updates(0), None);
    }

    #[test]
    fn signed_counter_update_needs_a_link_kill() {
        let clear = b"\x36\xc6\x45\xfe\x00\xc6\x46\xff\x01\xeb\x03\xfe\x46\xff";
        let step = b"\x36\xfe\x45\xfe\x8a\x46\xff\x98\x8b\xd0\x8a\x46\xfd\x98\x8b\xf8\xc1\xe7\x04\x03\xfa";
        for (code, line) in [(&clear[..], "  Count := 0;"), (&step[..], "  Inc(Count);")] {
            let mut e = scan(code);
            e.ctx.outer_frames.get_mut(&64).unwrap().get_mut(&2).unwrap().1 = "shortint".into();
            e.insns[2].raw[0] ^= 1;
            assert_eq!(e.unit_link_updates(0), None);
            e.insns[2].raw[0] ^= 1;
            assert_eq!(e.unit_link_updates(0), Some(2));
            assert_eq!(e.found.flats[&68].1, [line]);
        }
    }

    #[test]
    fn captured_byte_counter_before_loop_and_scaled_index() {
        let clear = b"\x36\xc6\x85\x00\xff\x00\xc6\x46\xff\x01\xeb\x03\xfe\x46\xff";
        let step = b"\x36\xfe\x85\x00\xff\x8a\x46\xfe\x98\xd1\xe0\x8b\xf0\xd1\xe0\x01\xf0\
                     \x8b\xd0\x8a\x46\xff\x98\x8b\xf8\xc1\xe7\x04\x03\xfa";
        for (code, line) in [(&clear[..], "  Total := 0;"), (&step[..], "  Inc(Total);")] {
            let mut e = scan(code);
            e.ctx.outer_frames.get_mut(&64).unwrap().insert(256, ("Total".into(), "word".into()));
            assert_eq!(e.unit_link_updates(0), None);
            e.ctx.outer_frames.get_mut(&64).unwrap().get_mut(&256).unwrap().1 = "byte".into();
            e.label_addrs.insert(71);
            assert_eq!(e.unit_link_updates(0), None);
            assert!(e.consumed.is_empty());
            e.label_addrs.remove(&71);
            assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(2));
            assert_eq!(e.found.flats[&68].1, [line]);
        }
    }

    #[test]
    fn sibling_result_needs_a_matching_local_and_link() {
        for case in 0..8 {
            let mut e = scan(&[]);
            let store = [0x88, 0x46, 0xfa];
            e.insns.extend(disassemble_rs(&store, e.ctx.body_end, &Default::default()));
            e.ctx.body_end += store.len() as i64;
            e.ctx.frame_locals.insert(6, ("Key".into(), "byte".into()));
            e.ctx.results.insert(0, "Byte".into());
            e.ret_of.insert(0, 2);
            match case {
                0 => { e.ctx.results.insert(0, "Word".into()); }
                1 => { e.ctx.nested_owners.insert(0, 64); }
                2 => e.ctx.params.get_mut(&0).unwrap()[0].is_link = false,
                3 => e.ctx.frame_locals.get_mut(&6).unwrap().1 = "word".into(),
                4 => { e.label_addrs.insert(e.insns[3].addr); }
                5 => e.insns[3].raw[1] = 0x66,
                6 => { e.ret_of.insert(0, 4); }
                _ => {
                    assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(4));
                    assert_eq!(e.found.flats[&68].1, ["  Key := P0000;"]);
                    continue;
                }
            }
            assert_eq!(e.unit_link_updates(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn captured_byte_argument_reuses_the_proven_link() {
        for case in 0..6 {
            let mut e = scan(&[0x36, 0x8a, 0x45, 0xfe, 0x50]);
            e.ctx.params.get_mut(&0).unwrap().insert(0, ParamSlotMirror {
                offset: 6, size: 2, typename: "Byte".into(), capacity: None,
                is_var: false, is_link: false, is_result: false,
            });
            e.ret_of.insert(0, 4);
            match case {
                0 => e.ctx.params.get_mut(&0).unwrap()[0].is_var = true,
                1 => e.ctx.outer_frames.clear(),
                2 => { e.ctx.nested_owners.insert(0, 64); }
                3 => { e.label_addrs.insert(e.insns[2].addr); }
                4 => { e.ret_of.insert(0, 2); }
                _ => {
                    assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(5));
                    assert_eq!(e.found.flats[&68].1, ["  P0000(Count);"]);
                    continue;
                }
            }
            assert_eq!(e.unit_link_updates(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn byte_transfers_reuse_the_link_only_in_straight_code() {
        for (code, expected) in [
            (b"\x8b\x7e\x04\x36\x8a\x45\xfe\x88\x46\xff\x36\x8a\x45\xfd\x88\x46\xfe",
                "  J := Row;"),
            (b"\x8a\x46\xff\x8b\x7e\x04\x36\x88\x45\xfe\x8a\x46\xfe\x36\x88\x45\xfd",
                "  Row := J;"),
        ] {
            let mut ctx = scan(&[]).ctx;
            ctx.body_end = ctx.body_start + code.len() as i64;
            ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
            ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
            let mut e = Engine::new(disassemble_rs(code, ctx.body_start, &Default::default()), ctx, true);
            assert_eq!(e.unit_link_updates(3), None);
            assert_eq!(e.attempt_byte_copy(0), RowVerdict::Commit(3));
            let second = e.insns[3].addr;
            e.label_addrs.insert(second);
            assert_eq!(e.unit_link_updates(3), None);
            e.label_addrs.clear();
            assert_eq!(e.unit_link_updates(3), Some(5));
            assert_eq!(e.found.flats[&second].1, [expected]);
        }
    }

    #[test]
    fn length_pair_requires_var_string_and_uninterrupted_parent_link() {
        let code = b"\xc4\x7e\x06\x26\x8a\x05\x30\xe4\x05\x05\x00\
            \x8b\x7e\x04\x36\x88\x45\xfe\x36\xc6\x45\xfd\x0a";
        let mut ctx = scan(&[]).ctx;
        ctx.body_end = ctx.body_start + code.len() as i64;
        ctx.slots.insert(0, ParamSlotMirror {
            offset: 6, size: 4, typename: "string".into(), capacity: None,
            is_var: true, is_link: false, is_result: false,
        });
        for case in 0..4 {
            let mut e = Engine::new(disassemble_rs(code, ctx.body_start, &Default::default()), ctx.clone(), true);
            match case {
                0 => e.ctx.slots[0].is_var = false,
                1 => e.insns[4].raw[2] = 8,
                2 => { e.label_addrs.insert(e.insns[6].addr); }
                _ => {
                    assert_eq!(e.unit_link_updates(0), Some(7));
                    assert_eq!(e.found.flats[&68].1, ["  Count := Length(A0) + 5;", "  Row := 10;"]);
                    continue;
                }
            }
            assert_eq!(e.unit_link_updates(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn byte_parameter_becomes_parent_result_through_retained_link() {
        let code = b"\x8b\x7e\x04\x36\xc6\x45\xfe\x01\x8a\x46\x06\x36\x88\x45\xff";
        let mut ctx = scan(&[]).ctx;
        ctx.body_end = ctx.body_start + code.len() as i64;
        ctx.results.insert(256, "Byte".into());
        ctx.slots.insert(0, ParamSlotMirror {
            offset: 6, size: 2, typename: "Byte".into(), capacity: None,
            is_var: false, is_link: false, is_result: false,
        });
        for case in 0..4 {
            let mut e = Engine::new(disassemble_rs(code, ctx.body_start, &Default::default()), ctx.clone(), true);
            match case {
                0 => e.insns[3].raw[3] = 0xfe,
                1 => e.ctx.slots[0].is_var = true,
                2 => e.ctx.body_end += 1,
                _ => {
                    assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(4));
                    assert_eq!(e.found.flats[&68].1, ["  Count := 1;", "  P0100 := A0;"]);
                    continue;
                }
            }
            assert_eq!(e.unit_link_updates(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn byte_result_and_parameter_copy_require_proven_destinations() {
        let code = [0x8b, 0x7e, 4, 0x36, 0xc6, 0x85, 0x38, 0xff, 7,
            0x36, 0xc6, 0x45, 0xff, 9, 0x8a, 0x46, 6, 0xa2, 0x34, 0x12];
        let mut ctx = scan(&[]).ctx;
        ctx.body_end = ctx.body_start + code.len() as i64;
        ctx.outer_frames.get_mut(&64).unwrap().insert(200, ("Flag".into(), "byte".into()));
        ctx.results.insert(256, "Byte".into());
        ctx.variables.insert(0x1234, ("Key".into(), "shortint".into()));
        ctx.slots.insert(0, ParamSlotMirror {
            offset: 6, size: 2, typename: "Byte".into(), capacity: None,
            is_var: false, is_link: false, is_result: false,
        });
        for case in 0..5 {
            let mut e = Engine::new(disassemble_rs(&code, ctx.body_start, &Default::default()), ctx.clone(), true);
            match case {
                0 => e.ctx.results.clear(),
                1 => e.ctx.slots[0].is_var = true,
                2 => e.ctx.variables.clear(),
                3 => e.insns[2].raw[3] = 0xfe,
                _ => {
                    assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(5));
                    assert_eq!(e.found.flats[&68].1, ["  Flag := 7;", "  P0100 := 9;", "  Key := A0;"]);
                    continue;
                }
            }
            assert_eq!(e.unit_link_updates(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn result_assignment_requires_word_owner_and_child_exit() {
        let code = [0x8b, 0x7e, 4, 0x36, 0xfe, 0x45, 0xfc, 0x36, 0x80, 0x7d, 0xfc, 9,
            0x76, 18, 0x36, 0x8a, 0x45, 0xfd, 0x30, 0xe4, 0xc1, 0xe0, 7,
            5, 6, 0, 0x36, 0x89, 0x45, 0xfe, 0xeb, 1, 0x90];
        let mut ctx = scan(&[]).ctx;
        ctx.body_end = ctx.body_start + code.len() as i64;
        ctx.outer_frames.get_mut(&64).unwrap().insert(4, ("N".into(), "byte".into()));
        let mut e = Engine::new(disassemble_rs(&code, ctx.body_start, &Default::default()), ctx, true);
        assert_eq!(e.unit_link_updates(0), None);
        e.ctx.results.insert(256, "Word".into());
        assert_eq!(e.unit_link_updates(0), Some(10));
        assert_eq!(e.found.flats[&68].1[2], "    P0100 := Row shl 7 + 6;");
    }

    #[test]
    fn ss_arguments_only_supply_provenance() {
        for (middle, depth, at) in [
            (&[0x36, 0xff, 0xb5, 0x7e, 0xff, 0x36, 0xff, 0xb5, 0x7c, 0xff][..], 1, 4),
            (&[0x36, 0x8b, 0x7d, 4, 0x36, 0xff, 0x75, 0xfa, 0x36, 0xff, 0x75, 0xf8], 2, 5),
            (&[0x36, 0x8a, 0x45, 0xfe, 0x50], 1, 4),
        ] {
            let e = scan(middle);
            assert_eq!(path(&e.insns), Some((depth, at)));
            assert!(e.unit_link_call(0).is_none());
            assert!(e.unit_link_call(at as i64 - 1).is_none());
        }
        for bad in [&[0x47][..], &[0x8b, 0xf8], &[0x36, 0xc4, 0x7d, 6], &[0xe8, 0, 0],
            &[0x36, 0x8b, 0x7d, 6], &[0x74, 1], &[0x36, 0x8a, 0x45, 0xfe, 0x5f]] {
            assert!(path(&scan(bad).insns).is_none());
        }
    }

    #[test]
    fn tested_byte_and_callee_must_share_the_walked_frame() {
        let guard = [0x36, 0x8b, 0x7d, 4, 0x36, 0x80, 0xbd, 0xfe, 0xfe, 0, 0x74, 4];
        let mut e = scan(&guard);
        assert!(e.unit_link_updates(0).is_none());
        e.ctx.nested_owners.insert(64, 128);
        e.ctx.nested_owners.insert(128, 256);
        e.ctx.outer_frames.entry(128).or_default().insert(258, ("Flag".into(), "byte".into()));
        for case in 0..4 {
            let mut bad = scan(&guard);
            bad.ctx = e.ctx.clone();
            match case {
                0 => { bad.ctx.nested_owners.insert(0, 128); }
                1 => { bad.label_addrs.insert(bad.insns[4].addr); }
                2 => bad.insns[1].raw[3] = 6,
                _ => { bad.ctx.outer_frames.get_mut(&64).unwrap().insert(5, ("Flag".into(), "byte".into())); }
            }
            assert!(bad.unit_link_updates(0).is_none());
            assert!(bad.consumed.is_empty());
        }
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(6));
        assert_eq!(e.found.flats[&68].1, ["  if Flag <> 0 then begin", "    P0000;", "  end;"]);

        let tail = [0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x36, 0xc6, 0x85, 0xfe, 0xfe, 0];
        let mut ctx = e.ctx;
        ctx.body_end = 68 + tail.len() as i64;
        let mut e = Engine::new(disassemble_rs(&tail, 68, &Default::default()), ctx, true);
        assert_eq!(e.unit_link_updates(0), Some(3));
        assert_eq!(e.found.flats[&68].1, ["  Flag := 0;"]);
    }

    #[test]
    fn signed_quotient_update_preserves_sibling_link() {
        let mut e = scan(&[
            0x36,0x8a,0x45,0xfe, 0x30,0xe4, 0x8b,0xd8, 0x8b,0x46,0xfe, 0x99,
            0xb9,128,0, 0xf7,0xf9, 0x2b,0xc3, 0x40, 0x36,0x88,0x45,0xfd,
        ]);
        e.ctx.frame_locals.insert(2, ("I".into(), "word".into()));
        assert_eq!(e.unit_link_updates(0), None);
        e.ctx.frame_locals.insert(2, ("I".into(), "integer".into()));
        e.insns[8].raw[1] = 0xc2;
        assert_eq!(e.unit_link_updates(0), None);
        e.insns[8].raw[1] = 0xc3;
        assert_eq!(e.unit_link_updates(0), Some(13));
        assert_eq!(e.found.flats[&68].1, ["  Row := I div 128 - Count + 1;", "  P0000;"]);
    }

    #[test]
    fn signed_guard_casts_only_the_tested_byte() {
        let mut dec = scan(&[0x36, 0x80, 0x7d, 0xfe, 1, 0x7e, 8, 0x36, 0xfe, 0x4d, 0xfe]);
        assert_eq!(dec.attempt_near_call(0), RowVerdict::Commit(6));
        assert_eq!(dec.found.flats[&68].1, [
            "  if ShortInt(Count) > 1 then begin", "    Dec(Count);", "    P0000;", "  end;",
        ]);
        let mut inc = scan(&[0x36, 0x80, 0x7d, 0xfe, 254, 0x7d, 8, 0x36, 0xfe, 0x45, 0xfe]);
        assert_eq!(inc.unit_link_updates(0), Some(6));
        assert_eq!(inc.found.flats[&68].1[0], "  if ShortInt(Count) < -2 then begin");
    }

    #[test]
    fn captured_update_before_a_join_rejects_an_interior_entry() {
        let mut ctx = scan(&[]).ctx;
        let code = [0x75, 7, 0x8b, 0x7e, 4, 0x36, 0xfe, 0x4d, 0xfe, 0x90];
        ctx.body_end = ctx.body_start + code.len() as i64;
        for distance in [3, 7] {
            let mut bytes = code;
            bytes[1] = distance;
            let mut e = Engine::new(disassemble_rs(&bytes, 68, &Default::default()), ctx.clone(), true);
            if distance == 7 {
                assert_eq!(e.unit_link_updates(1), Some(3));
                assert_eq!(e.found.flats[&70].1, ["  Dec(Count);"]);
            } else {
                assert_eq!(e.unit_link_updates(1), None);
                assert!(e.consumed.is_empty());
            }
        }
    }

    #[test]
    fn captured_update_leaves_backedge_to_link_reload() {
        let code = b"\x36\x8a\x45\xfd\xfe\x4e\xff\x8b\x7e\x04\x36\xfe\x45\xfe\xe9\xec\xff";
        let mut e = scan(code);
        assert_eq!(e.attempt_near_call(3), RowVerdict::Commit(5));
        assert_eq!(e.found.flats[&78].1, ["  Inc(Count);"]);
        assert!(!e.consumed.contains(&5));

        for case in 0..4 {
            let mut e = scan(code);
            match case {
                0 => e.insns[5].branch_target = Some(71), // DI still live
                1 => e.insns[5].raw[0] = 0xe8,
                2 => e.insns[4].reloc = true,
                _ => e.ctx.outer_frames.get_mut(&64).unwrap().get_mut(&2).unwrap().1 = "word".into(),
            }
            assert_eq!(e.unit_link_updates(3), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn preserve_guard_and_update_before_live_sibling_call() {
        let guard = [0x36, 0x80, 0x7d, 0xfe, 234, 0x73, 8, 0x36, 0xfe, 0x45, 0xfe];
        let mut e = scan(&guard);
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(6));
        assert_eq!(e.found.flats[&68].1, [
            "  if Count < 234 then begin", "    Inc(Count);", "    P0000;", "  end;",
        ]);
        let mut dec = scan(&[0x36, 0x80, 0x7d, 0xfe, 1, 0x76, 8, 0x36, 0xfe, 0x4d, 0xfe]);
        assert_eq!(dec.unit_link_updates(0), Some(6));
        assert_eq!(dec.found.flats[&68].1, [
            "  if Count > 1 then begin", "    Dec(Count);", "    P0000;", "  end;",
        ]);
        for case in 0..6 {
            let mut bad = scan(&guard);
            match case {
                0 => { bad.label_addrs.insert(bad.insns[3].addr); }
                1 => { bad.ctx.results.insert(0, "Byte".into()); }
                2 => { bad.ctx.nested_owners.insert(0, 300); }
                3 => bad.insns[3].reloc = true,
                4 => bad.insns[3].raw[3] = 0xfd,
                _ => bad.ctx.params.get_mut(&0).unwrap()[0].size = 4,
            }
            assert!(bad.unit_link_updates(0).is_none());
            assert!(bad.consumed.is_empty());
        }
    }

    #[test]
    fn captured_boolean_before_exit_leaves_the_jump() {
        let flag = |offset| {
            let mut e = scan(&[0x36, 0xc6, 0x85, 0x38, 0xff, 1, 0xe9, offset, 0]);
            e.ctx.outer_frames.get_mut(&64).unwrap().insert(200, ("Done".into(), "boolean".into()));
            e
        };
        let mut e = flag(4);
        assert_eq!(e.unit_link_updates(0), Some(2));
        assert_eq!(e.found.flats[&68].1, ["  Done := True;"]);
        assert!(!e.consumed.contains(&2));
        let mut live = flag(0);
        assert_eq!(live.unit_link_updates(0), None);
        assert!(live.consumed.is_empty());
    }

    #[test]
    fn single_captured_boolean_before_local_address() {
        let flag = |value| {
            let mut e = scan(&[0x36, 0xc6, 0x85, 0x38, 0xff, value, 0x8d, 0xbe, 0, 0xff]);
            e.ctx.outer_frames.get_mut(&64).unwrap().insert(200, ("Dirty".into(), "boolean".into()));
            e
        };
        for (value, line) in [(0, "  Dirty := False;"), (1, "  Dirty := True;")] {
            let mut e = flag(value);
            assert_eq!(e.unit_link_updates(0), Some(2));
            assert_eq!(e.found.flats[&68].1, [line]);
            assert!(!e.consumed.contains(&2));
        }
        let mut live = flag(0);
        live.insns[2].raw[1] = 0xb6; // LEA SI leaves DI live.
        let mut labeled = flag(0);
        labeled.label_addrs.insert(labeled.insns[1].addr);
        for mut bad in [flag(2), live, labeled] {
            assert_eq!(bad.unit_link_updates(0), None);
            assert!(bad.consumed.is_empty());
        }
    }

    #[test]
    fn captured_store_leaves_literal_argument_for_string_assignment() {
        let sample = || {
            let mut e = scan(b"\x36\xc6\x85\x00\xff\x01\xbf\x30\x00\x0e\x57\x8b\x7e\x04");
            e.ctx.outer_frames.get_mut(&64).unwrap().insert(256, ("Page".into(), "byte".into()));
            e
        };
        let mut e = sample();
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(2));
        assert_eq!(e.found.flats[&68], (e.insns[2].addr, vec!["  Page := 1;".to_owned()]));
        assert!(!e.consumed.contains(&2));
        for case in 0..6 {
            let mut e = sample();
            match case {
                0 => e.insns[2].raw[0] = 0xbe, // MOV SI leaves DI live.
                1 => e.insns[2].reloc = true,
                2 => e.insns[3].raw[0] = 0x16,
                3 => e.insns[4].raw[0] = 0x56,
                4 => e.insns[3].addr += 1,
                _ => { e.label_addrs.insert(e.insns[1].addr); }
            }
            assert_eq!(e.unit_link_updates(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn ancestor_store_stops_before_direct_pointer_load() {
        let sample = |mode| {
            let mut e = scan(&[0x36, 0x8b, 0x7d, 4, 0x36, 0xc6, 0x85, 0xfe, 0xfe, 1,
                0xc4, mode, 0x34, 0x12, 0x06]);
            e.ctx.nested_owners.extend([(64, 128), (128, 256)]);
            e.ctx.outer_frames.entry(128).or_default().insert(258, ("Flag".into(), "byte".into()));
            e
        };
        let mut e = sample(0x3e);
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(3));
        assert_eq!(e.found.flats[&68], (e.insns[3].addr, vec!["  Flag := 1;".to_owned()]));
        assert!(!e.consumed.contains(&3));

        let mut labeled = sample(0x3e);
        labeled.label_addrs.insert(labeled.insns[1].addr);
        let mut gap = sample(0x3e);
        gap.insns[3].addr += 1;
        for mut bad in [sample(0xbd), sample(0x36), labeled, gap] {
            assert_eq!(bad.unit_link_updates(0), None);
            assert!(bad.consumed.is_empty());
        }
    }

    #[test]
    fn captured_stores_stop_before_local_address() {
        let bytes = [0x36, 0xc6, 0x45, 0xfe, 4, 0x36, 0xc6, 0x45, 0xfd, 0,
            0x8d, 0xbe, 0x76, 0xff];
        let mut e = scan(&bytes);
        assert_eq!(e.unit_link_updates(0), Some(3));
        assert_eq!(e.found.flats[&68].1, ["  Count := 4;", "  Row := 0;"]);
        assert!(!e.consumed.contains(&3));
        let mut bad = scan(&bytes);
        bad.label_addrs.insert(bad.insns[2].addr);
        assert_eq!(bad.unit_link_updates(0), None);
        assert!(bad.consumed.is_empty());
    }

    #[test]
    fn reuse_only_a_link_kept_by_pascal_assignments() {
        let stores = [0x36, 0xc6, 0x45, 0xfe, 1, 0x36, 0xc6, 0x45, 0xfd, 1];
        let mut pair = scan(&stores);
        assert_eq!(pair.unit_link_updates(0), Some(5));
        assert_eq!(pair.found.flats[&68].1, ["  Count := 1;", "  Row := 1;", "  P0000;"]);
        let mut e = scan(&stores);
        assert!(e.unit_link_call(3).is_none());
        e.consumed.extend(0..3);
        assert!(e.unit_link_call(3).is_none());
        e.found.flats.insert(68, (e.insns[3].addr, vec!["  Count := 1;".into(), "  Row := 1;".into()]));
        assert_eq!(e.unit_link_call(3), Some((0, 4)));
        e.label_addrs.insert(e.insns[3].addr);
        assert!(e.unit_link_call(3).is_none());
    }
}
