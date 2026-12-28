//! Turn recovered gotos into the structured statement with the same code.
//!
//! TPC sizes every jump from its distance alone. A goto over more than a
//! short branch therefore has the bytes of the `if`, `for`, `while` or
//! `repeat` that jumps the same way, and `Break` or `Continue` equals a
//! goto to its target. A short guard
//! keeps one jump more than the structured form, so it stays a goto.

use std::collections::HashSet;

use crate::s1b::{Engine, STATEMENT_CAP};
use crate::x86_ids::{X86_INS_CALL, X86_INS_LCALL};

/// The farthest a backward near jump reaches when a short one could replace it.
const SHORT_BACK: i64 = 131;

struct Loop {
    body: i64,
    next: i64,
    exit: i64,
}

fn innermost(loops: &[Loop], at: i64) -> Option<&Loop> {
    loops.iter().filter(|row| row.body <= at && at < row.exit).max_by_key(|row| row.body)
}

/// Rewrite until no goto has a structured spelling left.
pub(crate) fn structure(engine: &mut Engine) {
    engine.guarded_jumps();
    if engine.ctx.g_plus {
        let linked = engine.has_link() && !engine.ctx.compose;
        for at in (0..engine.insns.len()).rev() {
            let raw = engine.insns[at].raw.as_slice();
            if !matches!(raw.first(), Some(0x80 | 0x83 | 0x8b)) || engine.consumed.contains(&(at as i64)) {
                continue;
            }
            let byte_compare = raw[0] == 0x80;
            let boolean = matches!(raw, [0x80, 0x7e, 1..=127, 0]);
            if matches!(raw, [0x80 | 0x83, 0x7e, _, _]) && engine.long_unsigned_guard(at).is_some() {
                continue;
            }
            if boolean && engine.boolean_assignments(at).is_some() {
                continue;
            }
            if byte_compare && engine.zero_guard(at).is_some() {
                continue;
            }
            if linked {
                engine.linked_branch(at);
            }
        }
    }
    loop {
        let mut changed = false;
        // Loops first: a guard inside a body depends on its boundaries.
        for rewrite in [Engine::counted_loop, Engine::goto_guard, Engine::goto_repeat] {
            let mut heads: Vec<_> = engine.found.gotos.keys().copied().collect();
            // Inner constructs start later than the ones around them.
            heads.sort_unstable_by(|a, b| b.cmp(a));
            for head in heads {
                changed |= engine.found.gotos.contains_key(&head) && rewrite(engine, head).is_some();
            }
        }
        changed |= engine.next_pass_jumps();
        changed |= engine.else_arms();
        if !changed {
            break;
        }
    }
    engine.loop_transfers();
}

/// The condition of `if C then goto L;`.
fn guard_text(statement: &str) -> Option<&str> {
    let (condition, target) = statement.trim_start().strip_prefix("if ")?.rsplit_once(" then ")?;
    target.starts_with("goto ").then_some(condition)
}

fn is_plain(statement: &str) -> bool {
    statement.trim_start().starts_with("goto ")
}

/// The negation of a single test. A compound condition has more jumps than
/// its negation can account for.
fn negate(condition: &str) -> Option<String> {
    let bytes = condition.as_bytes();
    let (mut depth, mut quoted) = (0, false);
    let mut relation = None;
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte == b'\'' {
            quoted = !quoted;
        } else if !quoted {
            match byte {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth -= 1,
                b' ' if depth == 0 => {
                    let word = condition[at + 1..].split(' ').next()?;
                    if matches!(word, "and" | "or" | "xor") {
                        return None;
                    }
                    if matches!(word, "=" | "<>" | "<" | ">" | "<=" | ">=" | "in") {
                        if relation.replace((at + 1, word)).is_some() {
                            return None;
                        }
                        at += word.len();
                    }
                }
                _ => {}
            }
        }
        at += 1;
    }
    if depth != 0 || quoted {
        return None;
    }
    let Some((at, word)) = relation else {
        if let Some(inner) = condition.strip_prefix("not ") {
            let bare = inner.strip_prefix('(').and_then(|text| text.strip_suffix(')'));
            return Some(bare.filter(|text| !text.contains(['(', ')'])).unwrap_or(inner).to_owned());
        }
        return Some(if condition.contains(' ') { format!("not ({condition})") } else { format!("not {condition}") });
    };
    let flipped = match word {
        "=" => "<>",
        "<>" => "=",
        "<" => ">=",
        ">=" => "<",
        ">" => "<=",
        "<=" => ">",
        _ => return Some(format!("not ({condition})")),
    };
    if condition.starts_with("not ") {
        return None;
    }
    Some(format!("{}{flipped}{}", &condition[..at], &condition[at + word.len()..]))
}

impl Engine {
    // A transfer out of the then arm can defeat the initial body check.
    // Once the statement and its trailing jump have both been recovered,
    // keep Exit inside the arm or let else_arms absorb the forward goto.
    fn zero_guard(&mut self, pos: usize) -> Option<()> {
        let [cmp, skip] = self.insns.get(pos..pos + 2)? else { return None };
        let target = skip.branch_target?;
        let tail = self.found.flats.get(&skip.end())?.0;
        let (join, text, end) = self.found.gotos.get(&tail)?;
        if *end != target || *join <= target || self.entered(skip.end(), target)
            || !self.private(cmp.addr, target, &[])
        {
            return None;
        }
        let condition = match (cmp.raw.as_slice(), skip.raw.as_slice()) {
            ([0x80, 0x3e, lo, hi, 0], [0x75, 1..=127]) if text.trim() == "Exit;" => {
                let offset = i64::from(u16::from_le_bytes([*lo, *hi]));
                let entry = self.ctx.variables.get(&offset)?;
                if entry.1 != "string" { return None }
                format!("Length({}) = 0", crate::s1b_help::var_text(&self.ctx, offset, entry))
            }
            ([0x80, 0x7e, off @ 1..=127, 0], [0x74, 1..=127]) if is_plain(text)
                && self.found.flats.get(&target)?.0 == *join => {
                let (name, slot) = crate::s1b_help::value_param(&self.ctx, i64::from(*off))?;
                if slot.size != 2 || slot.typename != "Boolean" { return None }
                name
            }
            _ => return None,
        };
        self.branch_header(pos, 2, condition, target)
    }

    // An OR of two captured byte comparisons needs just one link load.
    // A long outer test instead inverts its short branch over a near JMP.
    // Both arms have already been lifted. The jump at the end of the
    // first arm supplies the join for the normal else rewrite.
    fn boolean_assignments(&mut self, pos: usize) -> Option<()> {
        let [cmp, skip, ..] = self.insns.get(pos..)? else { return None };
        let (name, slot) = crate::s1b_help::value_param(&self.ctx, i64::from(cmp.raw[2]))?;
        // TPC 7.0 ($G+) expands JE at +125 and the jump over else at +127.
        if slot.typename != "Boolean" || slot.size != 2 || !matches!(skip.raw.as_slice(), [0x74, 1..=124]) {
            return None;
        }
        let other = skip.branch_target?;
        let tail = self.goto_ending(other)?;
        let join = self.found.gotos[&tail].0;
        let jump = &self.insns[*self.by_addr.get(&tail)? as usize];
        if jump.end() != other || jump.branch_target != Some(join) || jump.reloc
            || !matches!((jump.raw.as_slice(), join - other), ([0xeb, _], 1..=126) | ([0xe9, _, _], 127..))
        {
            return None;
        }
        let assignments = |mut at, end| {
            if at >= end { return None }
            while at < end {
                let (next, lines) = self.found.flats.get(&at)?;
                if *next <= at || !lines.iter().all(|line| line.contains(" := ")) { return None }
                at = *next;
            }
            (at == end).then_some(())
        };
        assignments(skip.end(), tail)?;
        assignments(other, join)?;
        if !self.private(cmp.addr, join, &[]) || self.cond_crossed(cmp.addr, join) { return None }
        self.straight_group(pos as i64, 2)?;
        self.found.conds.insert(cmp.addr, (other, format!("  if {name} then"), skip.end()));
        self.consumed.extend([pos as i64, pos as i64 + 1]);
        Some(())
    }

    fn linked_branch(&mut self, pos: usize) -> Option<()> {
        let code = self.insns.get(pos..)?;
        let (count, condition, target) = match code.first()?.raw.as_slice() {
            [0x8b, 0x7e, 4] => {
                let [_, first, yes, second, no, ..] = code else { return None };
                let comparison = |raw: &[u8]| {
                    let [0x36, 0x80, operand @ .., value] = raw else { return None };
                    let (name, slot) = self.ancestor_param(1, crate::far_record::disp(operand)?)?;
                    if operand[0] & 56 != 56 || slot.is_var || slot.size != 2 || slot.typename != "Byte" {
                        return None;
                    }
                    Some(format!("({name} = {value})"))
                };
                if yes.raw.first()? != &0x74 || yes.branch_target? != no.end() || no.raw.first()? != &0x75
                    || self.goto_ending(no.branch_target?).is_none() { return None }
                (5, format!("{} or {}", comparison(&first.raw)?, comparison(&second.raw)?), no.branch_target?)
            }
            [0x80, 0x7e, disp, value] => {
                let [_, skip, jump, ..] = code else { return None };
                let target = jump.branch_target?;
                if jump.raw.first()? != &0xe9 || target - jump.end() <= 127 { return None }
                let offset = i64::from(*disp as i8);
                let condition = match (*value, skip.raw.as_slice()) {
                    (0, [0x75, 3]) if offset < 0 => {
                        let name = self.ctx.param_temps.get(&-offset)?;
                        format!("{name} <> ''")
                    }
                    (1, [0x74, 3]) if offset > 0 && self.goto_ending(target).is_some() => {
                        let (name, slot) = crate::s1b_help::value_param(&self.ctx, offset)?;
                        if slot.size != 2 { return None }
                        match slot.typename.as_str() {
                            "Boolean" => format!("{name} = True"),
                            "Byte" => format!("{name} = 1"),
                            _ => return None,
                        }
                    }
                    _ => return None,
                };
                (3, condition, target)
            }
            _ => return None,
        };
        self.branch_header(pos, count, condition, target)
    }

    fn branch_header(&mut self, pos: usize, count: usize, condition: String, target: i64) -> Option<()> {
        let code = self.insns.get(pos..pos + count)?;
        let head = code.first()?.addr;
        let body = code[count - 1].end();
        if target <= body || condition.len() + 10 > STATEMENT_CAP || !self.private(head, body, &[])
            || code.iter().enumerate().any(|(i, ins)| ins.reloc
                || self.consumed.contains(&((pos + i) as i64)) || self.ctx.unlifted_sites.contains(&ins.addr))
        { return None }
        let header = pos as i64..(pos + count) as i64;
        self.consumed.extend(header.clone());
        if !self.nests(body, target, &[], true) {
            for i in header { self.consumed.remove(&i); }
            return None;
        }
        self.found.conds.insert(head, (target, format!("  if {condition} then"), body));
        Some(())
    }

    /// Name the jump that a condition guards. The renderer would spell the
    /// pair as a goto as well, but only after the blocks are laid out.
    fn guarded_jumps(&mut self) {
        let found = &self.found;
        let mut starts: HashSet<_> = found.flats.keys().chain(found.conds.keys()).chain(found.ors.keys())
            .chain(found.gotos.keys()).chain(found.fors.keys()).chain(found.cases.keys())
            .chain(found.repeats.keys()).copied().collect();
        starts.extend(found.fors.values().map(|row| row.1));
        starts.extend(found.cases.values().flat_map(|case| case.3.iter().filter_map(|arm| arm.3)));
        let guards: Vec<_> = found.conds.iter().filter_map(|(&head, (end, statement, body))| {
            let index = *self.by_addr.get(body)?;
            let jump = &self.insns[index as usize];
            let target = jump.branch_target.filter(|target| starts.contains(target))?;
            let condition = statement.trim_start().strip_prefix("if ")?.strip_suffix(" then")?;
            let text = format!("  if {condition} then goto L{target:04X};");
            (jump.end() == *end && matches!(jump.raw.as_slice(), [0xeb, _] | [0xe9, _, _]) && !jump.reloc
                && !crate::s1a::shortenable_jump(jump) && !self.consumed.contains(&index)
                && !found.elses.contains_key(&head) && !condition.contains(") or (") && text.len() <= STATEMENT_CAP)
                .then_some((head, index, (target, text, *end)))
        }).collect();
        for (head, index, row) in guards {
            self.found.conds.shift_remove(&head);
            self.found.gotos.insert(head, row);
            self.consumed.insert(index);
        }
    }

    /// Every range that must nest inside, around or beside a new block,
    /// except those of the shapes at `own`, which the block replaces. Each
    /// follows the address of its shape.
    fn block_ranges(&self, own: &[i64]) -> Vec<(i64, i64, i64)> {
        let found = &self.found;
        let kept = |at: &i64| !own.contains(at);
        let mut ranges: Vec<_> = found.flats.iter().map(|(&at, row)| (at, at, row.0)).collect();
        for (&at, &(end, _, header)) in &found.conds {
            ranges.extend([(at, at, header), (at, at, end)]);
        }
        for (&at, &(header, end, _)) in &found.ors {
            ranges.extend([(at, at, header), (at, at, end)]);
        }
        for (&at, &(otherwise, join, tail)) in &found.elses {
            ranges.extend([(at, at, tail), (at, tail, otherwise), (at, otherwise, join), (at, at, join)]);
        }
        for (&at, &(top, end, _)) in &found.repeats {
            ranges.extend([(at, top, at), (at, at, end), (at, top, end)]);
        }
        ranges.extend(found.gotos.iter().map(|(&at, row)| (at, at, row.2)));
        for (&at, row) in &found.fors {
            ranges.extend([(at, at, row.0), (at, row.0, row.1), (at, row.1, row.2), (at, at, row.2)]);
        }
        for (&at, (first, end, _, arms, otherwise)) in &found.cases {
            ranges.extend([(at, at, *first), (at, at, *end)]);
            for &(test, body, stop, _, _) in arms {
                ranges.extend([(at, test, body), (at, body, stop)]);
            }
            ranges.extend(otherwise.map(|start| (at, start, *end)));
        }
        ranges.retain(|(at, lo, hi)| kept(at) && lo < hi);
        ranges
    }

    /// Whether `[start, end)` can become a block. The shapes at `own` are
    /// replaced by it. A loop that starts at a `body` belongs inside it, but
    /// a statement cannot begin before the `repeat` on its first address.
    fn nests(&self, start: i64, end: i64, own: &[i64], body: bool) -> bool {
        if end > self.ctx.body_end || end != self.ctx.body_end && !self.by_addr.contains_key(&end) {
            return false;
        }
        let crossed = self.block_ranges(own).into_iter().any(|(at, lo, hi)| {
            lo < start && start < hi && hi < end || start < lo && lo < end && end < hi
                || lo == start && hi < end && (at < lo || at > lo && !body)
        });
        // Assembler labels are local to one statement. A goto has a Pascal one.
        let severed = self.insns.iter().enumerate().any(|(index, insn)| {
            !self.consumed.contains(&(index as i64)) && !matches!(insn.id, X86_INS_CALL | X86_INS_LCALL)
                && !self.found.gotos.iter().any(|(&at, row)| (at..row.2).contains(&insn.addr))
                && insn.branch_target.is_some_and(|to| {
                    (start..end).contains(&insn.addr) != (start..end).contains(&to)
                })
        });
        !crossed && !severed
    }

    /// Whether only `origins` jump to an address inside `(start, end)`.
    fn private(&self, start: i64, end: i64, origins: &[i64]) -> bool {
        self.jumpers.iter().filter(|&(&to, _)| start < to && to < end)
            .all(|(_, from)| from.iter().all(|at| (start..end).contains(at) || origins.contains(at)))
    }

    /// Whether a goto elsewhere enters `[start, end)`. Pascal accepts a jump
    /// into a statement, but the goto reads better without the block.
    fn entered(&self, start: i64, end: i64) -> bool {
        self.found.gotos.iter().any(|(&at, row)| {
            (start..end).contains(&row.0) && !(start..end).contains(&at)
        })
    }

    /// A test of one branch over a near jump: its negated condition.
    fn near_guard(&self, head: i64) -> Option<(i64, String, i64)> {
        let (target, statement, end) = self.found.gotos.get(&head)?;
        let condition = negate(guard_text(statement)?)?;
        let first = *self.by_addr.get(&head)? as usize;
        let last = first + self.insns[first..].iter().position(|insn| insn.end() == *end)?;
        let (jump, skip) = (&self.insns[last], &self.insns[last.checked_sub(1)?]);
        if last < first + 1 || jump.reloc || jump.raw.first() != Some(&0xe9) || jump.branch_target != Some(*target)
            || !matches!(skip.raw.as_slice(), [0x70..=0x7f, 3]) || !self.private(head, *end, &[])
            || self.insns[first..last - 1].iter().any(|insn| {
                insn.branch_target.is_some() && !matches!(insn.id, X86_INS_CALL | X86_INS_LCALL)
            })
        {
            return None;
        }
        let distance = target - end;
        (distance > 127 || distance < -SHORT_BACK).then(|| (*target, condition, *end))
    }

    // A long unsigned test can land on a for latch or an until test,
    // neither of which needs a Pascal label. Work inside out so the
    // guard and a nested while can share that destination.
    fn long_unsigned_guard(&mut self, pos: usize) -> Option<()> {
        let [cmp, skip, jump] = self.insns.get(pos..pos + 3)? else { return None };
        let head = cmp.addr;
        let end = jump.end();
        let target = jump.branch_target?;
        if !matches!(skip.raw.as_slice(), [0x72 | 0x73 | 0x76 | 0x77, 3])
            || skip.branch_target != Some(end) || !matches!(jump.raw.as_slice(), [0xe9, _, _])
            || jump.reloc || target - end <= 127 || !self.private(head, end, &[])
            || [cmp, skip, jump].iter().any(|i| self.ctx.unlifted_sites.contains(&i.addr))
        {
            return None;
        }
        let pos = pos as i64;
        let stop = self.take(pos, end - head)?;
        let got = crate::s1a::local_cmp_cond(&self.insns, pos)?;
        let entry = self.ctx.frame_locals.get(&got.1)?;
        if stop != pos + 3 || got.1 > 128 || !matches!((got.4, entry.1.as_str()), (0, "byte") | (1, "word")) {
            return None;
        }
        if self.jumpers.get(&head).is_some_and(|from| from.iter().any(|at| (end..target).contains(at))) {
            let back = self.checked_loop_back(head, end, target, Some(skip.addr))?;
            if self.ctx.unlifted_sites.contains(&self.insns[back as usize].addr) {
                return None;
            }
        }
        let single = [(got.1, entry.clone())].into_iter().collect();
        let test = (got.0.into(), got.1, got.2, got.3, got.4, got.5, got.6, got.7);
        let condition = negate(&crate::s1a::if_cond_text(test, &single, "")?)?;
        self.consumed.extend(pos..stop);
        let result = self.guard_block(head, target, condition, end);
        if result.is_none() {
            for index in pos..stop { self.consumed.remove(&index); }
        }
        result
    }

    fn goto_guard(&mut self, head: i64) -> Option<()> {
        let (target, condition, end) = self.near_guard(head)?;
        self.guard_block(head, target, condition, end)
    }

    /// `if C then goto L; S; L:` becomes `if not C then S`, or `while`
    /// when S ends with the jump back to the test.
    fn guard_block(&mut self, head: i64, target: i64, condition: String, end: i64) -> Option<()> {
        if target <= end || self.entered(end, target) || !self.nests(head, target, &[head], false) {
            return None;
        }
        // The jump back can also be one that no statement claimed.
        let back = self.by_addr.get(&target).map_or(self.insns.len(), |&index| index as usize).checked_sub(1)
            .filter(|&index| {
                let jump = &self.insns[index];
                jump.addr >= end && jump.branch_target == Some(head) && !jump.reloc
                    && matches!(jump.raw.as_slice(), [0xeb, _] | [0xe9, _, _]) && !crate::s1a::shortenable_jump(jump)
                    && if self.found.gotos.contains_key(&jump.addr) {
                        self.goto_ending(target) == Some(jump.addr)
                    } else {
                        !self.consumed.contains(&(index as i64))
                    }
            });
        let keyword = if back.is_some() { ("while", "do") } else { ("if", "then") };
        let statement = format!("  {} {condition} {}", keyword.0, keyword.1);
        if statement.len() > STATEMENT_CAP {
            return None;
        }
        if let Some(back) = back {
            self.found.gotos.shift_remove(&self.insns[back].addr);
            self.consumed.insert(back as i64);
            self.found.dropped.insert(back as i64);
        }
        self.found.gotos.shift_remove(&head);
        self.found.conds.insert(head, (target, statement, end));
        Some(())
    }

    /// The plain goto whose jump ends at `end`.
    fn goto_ending(&self, end: i64) -> Option<i64> {
        self.found.gotos.iter().find(|(_, (_, text, stop))| *stop == end && is_plain(text)).map(|(&at, _)| at)
    }

    /// `if C then begin S; goto L end; T; L:` becomes `if C then S else T`.
    fn else_arms(&mut self) -> bool {
        let mut heads: Vec<_> = self.found.conds.iter()
            .filter(|(_, row)| row.1.trim_start().starts_with("if ")).map(|(&at, row)| (at, row.0, row.2))
            .chain(self.found.ors.iter().map(|(&at, row)| (at, row.1, row.0))).collect();
        heads.sort_unstable_by(|a, b| b.cmp(a));
        let mut changed = false;
        for (head, otherwise, body) in heads {
            if self.found.elses.contains_key(&head) {
                continue;
            }
            let Some(tail) = self.goto_ending(otherwise).filter(|&tail| tail > body) else { continue };
            let join = self.found.gotos[&tail].0;
            // Adjacent tests skipping to the same alternative encode a
            // short-circuit conjunction. The jump ends their shared arm.
            let pair = self.shared_else_test(head, body, otherwise, tail);
            // The jump belongs to this arm, not to a block inside it.
            let direct = !self.block_ranges(&[]).into_iter().any(|(at, lo, hi)| {
                if pair.is_some() && at == body { return false }
                head < lo && lo < tail && hi == otherwise
            });
            if !direct || join <= otherwise || self.entered(otherwise, join) || !self.nests(head, join, &[head], false)
                || !self.nests(otherwise, join, &[], true)
            {
                continue;
            }
            if let Some((text, start)) = pair {
                self.found.conds.shift_remove(&body);
                self.found.conds.insert(head, (join, text, start));
            } else if let Some(row) = self.found.conds.get_mut(&head) {
                row.0 = join;
            } else if let Some(row) = self.found.ors.get_mut(&head) {
                row.1 = join;
            }
            self.found.gotos.shift_remove(&tail);
            self.found.elses.insert(head, (otherwise, join, tail));
            changed = true;
        }
        changed
    }

    fn shared_else_test(&self, head: i64, body: i64, other: i64, tail: i64) -> Option<(String, i64)> {
        let (_, first, _) = self.found.conds.get(&head)?;
        let (target, second, start) = self.found.conds.get(&body)?;
        if *target != other || *start >= tail || self.found.elses.contains_key(&body)
            || self.jumpers.contains_key(&body) || self.label_addrs.contains(&body)
        {
            return None;
        }
        let a = first.strip_prefix("  if ")?.strip_suffix(" then")?;
        let b = second.strip_prefix("  if ")?.strip_suffix(" then")?;
        let text = format!("  if ({a}) and ({b}) then");
        (text.len() <= STATEMENT_CAP).then_some((text, *start))
    }

    /// The closing test of a loop back to `top`: its own exit condition.
    fn latch(&self, top: i64) -> Option<(i64, i64, String)> {
        let [origin] = self.jumpers.get(&top)?.as_slice() else { return None };
        if let Some((&at, row)) = self.found.repeats.iter().find(|(&at, row)| row.0 == top && at <= *origin) {
            let condition = row.2.trim().strip_prefix("until ")?.strip_suffix(';')?;
            return Some((at, row.1, condition.to_owned()));
        }
        let (&at, _) = self.found.gotos.iter().find(|(&at, row)| row.0 == top && at <= *origin && *origin < row.2)?;
        let (_, condition, end) = self.near_guard(at)?;
        Some((at, end, condition))
    }

    /// `V := A; goto L; repeat Inc(V); L: S until V = B` is `for`.
    fn counted_loop(&mut self, entry: i64) -> Option<()> {
        let (body, statement, step_at) = self.found.gotos.get(&entry)?.clone();
        if !is_plain(&statement) || self.jumpers.contains_key(&entry) {
            return None;
        }
        let index = *self.by_addr.get(&entry)? as usize;
        let [skip, step] = self.insns.get(index..index + 2)? else { return None };
        if skip.raw.first() != Some(&0xeb) || step.addr != step_at || step.end() != body
            || step.reloc || !matches!(step.raw.as_slice(), [0xfe | 0xff, _, ..])
        {
            return None;
        }
        let (stop, lines) = self.found.flats.get(&step_at)?;
        let [line] = lines.as_slice() else { return None };
        let (counter, down) = match line.trim().strip_suffix(");")? {
            text if text.starts_with("Inc(") => (&text[4..], false),
            text if text.starts_with("Dec(") => (&text[4..], true),
            _ => return None,
        };
        if *stop != body || !counter.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_.".contains(&byte)) {
            return None;
        }
        let counter = counter.to_owned();
        let (&init, (_, lines)) = self.found.flats.iter().find(|(_, row)| row.0 == entry)?;
        let [line] = lines.as_slice() else { return None };
        let first = line.trim().strip_prefix(&counter)?.strip_prefix(" := ")?.strip_suffix(';')?.to_owned();
        let (tail, end, condition) = self.latch(step_at)?;
        let last = condition.strip_prefix(&counter)?.strip_prefix(" = ")?.to_owned();
        let bounds = (first.parse::<i64>().ok()?, last.parse::<i64>().ok()?);
        if (if down { bounds.0 <= bounds.1 } else { bounds.0 >= bounds.1 }) || tail <= body
            || !self.private(init, body, &[self.jumpers[&step_at][0]])
            || !self.nests(init, end, &[init, entry, step_at, tail], false) || !self.nests(body, tail, &[tail], true)
        {
            return None;
        }
        let direction = if down { "downto" } else { "to" };
        let header = format!("  for {counter} := {first} {direction} {last} do");
        if header.len() > STATEMENT_CAP {
            return None;
        }
        self.found.gotos.shift_remove(&entry);
        self.found.gotos.shift_remove(&tail);
        self.found.repeats.shift_remove(&tail);
        self.found.flats.shift_remove(&init);
        self.found.flats.shift_remove(&step_at);
        self.found.fors.insert(init, (body, tail, end, header, None, false, None));
        Some(())
    }

    /// `L: S; if C then goto L` is `repeat S until not C`.
    fn goto_repeat(&mut self, head: i64) -> Option<()> {
        let (target, statement, end) = self.found.gotos.get(&head)?.clone();
        if target >= head || self.found.repeats.values().any(|row| row.0 == target)
            || self.found.fors.values().any(|row| row.0 == target)
        {
            return None;
        }
        let condition = if is_plain(&statement) { "False".into() } else { self.near_guard(head)?.1 };
        // Both the whole loop and its body must be blocks.
        if !self.nests(target, end, &[head], true) || !self.nests(target, head, &[head], true) || self.enters_inner(target, head) {
            return None;
        }
        self.found.gotos.shift_remove(&head);
        self.found.repeats.insert(head, (target, end, format!("  until {condition};")));
        Some(())
    }

    /// Whether another goto still jumps back to the top of this loop.
    fn enters_inner(&self, top: i64, head: i64) -> bool {
        self.found.gotos.iter().any(|(&at, row)| at > head && row.0 == top)
    }

    fn loops(&self) -> Vec<Loop> {
        let mut loops: Vec<_> = self.found.fors.values()
            .map(|row| Loop { body: row.0, next: row.1, exit: row.2 }).collect();
        loops.extend(self.found.repeats.iter().map(|(&at, row)| Loop { body: row.0, next: at, exit: row.1 }));
        loops.extend(self.found.conds.iter().filter(|(_, row)| row.1.trim_start().starts_with("while "))
            .map(|(&at, row)| Loop { body: row.2, next: at, exit: row.0 }));
        loops
    }

    /// `if C then S else Continue`: S ends with a short jump over the near
    /// one to the next pass, which no statement row claims.
    fn next_pass_jumps(&mut self) -> bool {
        let loops = self.loops();
        let found: Vec<_> = self.found.gotos.values().filter_map(|&(join, _, at)| {
            let index = *self.by_addr.get(&at)?;
            let [skip, jump] = self.insns.get(index as usize - 1..=index as usize)? else { return None };
            let target = jump.branch_target?;
            (skip.raw == [0xeb, 3] && !skip.reloc && join == jump.end() && jump.raw.first() == Some(&0xe9)
                && !jump.reloc && target - join > 127 && !self.consumed.contains(&index)
                && self.found.fors.values().any(|row| row.1 == target)
                && innermost(&loops, at).is_some_and(|row| row.next == target))
                .then(|| (index, at, (target, format!("  goto L{target:04X};"), join)))
        }).collect();
        for (index, at, row) in &found {
            self.consumed.insert(*index);
            self.found.gotos.insert(*at, row.clone());
        }
        !found.is_empty()
    }

    /// Spell a goto to the next test or the exit of its innermost loop.
    fn loop_transfers(&mut self) {
        let loops = self.loops();
        for (&at, (target, statement, _)) in &mut self.found.gotos {
            let Some(inner) = innermost(&loops, at) else { continue };
            let transfer = if *target == inner.next {
                "Continue;"
            } else if *target == inner.exit {
                "Break;"
            } else {
                continue;
            };
            if let Some(start) = statement.rfind("goto ") {
                statement.replace_range(start.., transfer);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{negate, structure, Engine};
    use crate::s1b::SpanCtx;

    fn guards(bytes: &[u8]) -> Engine {
        let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
        ctx.frame_locals.insert(2, ("Count".into(), "word".into()));
        ctx.frame_locals.insert(4, ("Index".into(), "word".into()));
        ctx.frame_locals.insert(5, ("Tag".into(), "byte".into()));
        Engine::new(crate::s6::disassemble_rs(bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn adjacent_tests_share_a_private_else_arm() {
        let sample = || {
            let mut e = guards(&[0x90; 16]);
            e.found.conds.insert(0, (10, "  if A then".into(), 3));
            e.found.conds.insert(3, (10, "  if B then".into(), 6));
            e.found.gotos.insert(8, (16, "  goto L0010;".into(), 10));
            e
        };
        let mut e = sample();
        assert!(e.else_arms());
        assert_eq!(e.found.conds[&0], (16, "  if (A) and (B) then".into(), 6));
        assert_eq!(e.found.elses[&0], (10, 16, 8));
        assert!(!e.found.conds.contains_key(&3));
        let mut e = sample();
        e.jumpers.insert(3, vec![14]);
        assert!(!e.else_arms());
        assert!(e.found.gotos.contains_key(&8));
    }

    #[test]
    fn a_skipped_jump_to_the_next_pass_is_the_else_arm() {
        // Offsets: 6 S, 8 skip, 10 Continue, 13 rest, 160 the latch.
        let mut bytes = vec![0x90; 8];
        bytes.extend([0xeb, 3, 0xe9, 147, 0]);
        bytes.extend([0x90; 150]);
        let sample = || {
            let mut e = guards(&bytes);
            e.found.fors.insert(0, (2, 160, 162, "  for I := 1 to 9 do".into(), None, false, None));
            e.found.conds.insert(3, (10, "  if A then".into(), 6));
            e.found.gotos.insert(8, (13, "  goto L000D;".into(), 10));
            e.consumed.insert(e.by_addr[&8]);
            e
        };
        let mut e = sample();
        structure(&mut e);
        assert_eq!(e.found.elses[&3], (10, 13, 8));
        assert_eq!(e.found.gotos.values().map(|row| row.1.as_str()).collect::<Vec<_>>(), ["  Continue;"]);
        // TPC uses a short jump for up to 127 bytes, so this is no Continue.
        for (distance, count) in [(127, 0), (128, 1)] {
            let mut near = bytes.clone();
            near[11] = distance;
            let target = 13 + i64::from(distance);
            let mut e = guards(&near);
            e.found.fors.insert(0, (2, target, target + 2, "  for I := 1 to 9 do".into(), None, false, None));
            e.found.gotos.insert(8, (13, "  goto L000D;".into(), 10));
            e.next_pass_jumps();
            assert_eq!(e.found.gotos.values().filter(|row| row.0 == target).count(), count, "{distance}");
        }
        // Inside another loop the jump does not reach the next pass.
        let mut e = sample();
        e.found.repeats.insert(20, (5, 22, "  until B;".into()));
        structure(&mut e);
        assert_eq!(e.found.gotos.keys().copied().collect::<Vec<_>>(), [8]);
    }

    #[test]
    fn empty_string_guards_call_and_exit() {
        let bytes = [0x80, 0x3e, 0x20, 1, 0, 0x75, 6, 0x55, 0xe8, 0xe0, 0xff, 0xeb, 1, 0x90];
        let mut e = guards(&bytes);
        e.ctx.variables.insert(0x120, ("Path".into(), "string".into()));
        e.found.flats.insert(7, (11, vec!["  Init;".into()]));
        e.found.gotos.insert(11, (14, "  Exit;".into(), 13));
        e.consumed.extend(2..5);
        e.ctx.unlifted_sites.insert(5);
        structure(&mut e);
        assert!(e.found.conds.is_empty());
        e.ctx.unlifted_sites.clear();
        structure(&mut e);
        assert_eq!(e.found.conds[&0], (13, "  if Length(Path) = 0 then".into(), 7));
        assert_eq!(e.found.gotos[&11].1, "  Exit;");
    }

    #[test]
    fn boolean_parameter_selects_recovered_statements() {
        let bytes = [0x80, 0x7e, 6, 0, 0x74, 5, 0xe8, 0xe0, 0xff, 0xeb, 3, 0xe8, 0xd0, 0xff, 0x90];
        let mut e = guards(&bytes);
        e.ctx.slots.push(crate::model::ParamSlotMirror {
            offset: 6, size: 2, typename: "Byte".into(), is_var: false,
            is_link: false, is_result: false, capacity: None,
        });
        e.found.flats.insert(6, (9, vec!["  First;".into()]));
        e.found.gotos.insert(9, (14, "  goto L000E;".into(), 11));
        e.found.flats.insert(11, (14, vec!["  Second;".into()]));
        e.consumed.extend(2..5);
        structure(&mut e);
        assert!(e.found.conds.is_empty());
        e.ctx.slots[0].typename = "Boolean".into();
        structure(&mut e);
        assert_eq!(e.found.conds[&0], (14, "  if A0 then".into(), 6));
        assert_eq!(e.found.elses[&0], (11, 14, 9));
        assert!(e.found.gotos.is_empty());
    }

    #[test]
    fn boolean_assignments_require_tpc_branch_widths() {
        // Four-byte local and five-byte global stores vary each arm by one byte.
        fn stores(bytes: &mut Vec<u8>, size: usize) {
            let globals = size % 4;
            for _ in 0..globals { bytes.extend([0xc6, 6, 0x52, 0, 1]); }
            for _ in 0..(size - 5 * globals) / 4 { bytes.extend([0xc6, 0x46, 0xfb, 1]); }
        }
        for (skip, distance, near, accept) in [
            (124u8, 126u8, false, true),
            (125, 126, false, false),
            (126, 126, false, false),
            (127, 126, false, false),
            (124, 127, false, false),
            (124, 126, true, false),
            (124, 127, true, true),
            (124, 128, true, true),
            (125, 128, true, false),
        ] {
            let mut bytes = vec![0x80, 0x7e, 4, 0, 0x74, skip];
            stores(&mut bytes, usize::from(skip) - if near { 3 } else { 2 });
            let tail = bytes.len() as i64;
            if near { bytes.extend([0xe9, distance, 0]); } else { bytes.extend([0xeb, distance]); }
            let other = bytes.len() as i64;
            stores(&mut bytes, usize::from(distance));
            let join = bytes.len() as i64;
            bytes.push(0x90);
            let mut e = guards(&bytes);
            e.ctx.slots.push(crate::model::ParamSlotMirror {
                offset: 4, size: 2, typename: "Boolean".into(), capacity: None,
                is_var: false, is_result: false, is_link: false,
            });
            for (index, ins) in e.insns.iter().enumerate().skip(2) {
                if ins.addr == join { break }
                e.consumed.insert(index as i64);
                if ins.addr != tail {
                    let name = if ins.raw.len() == 4 { "Tag" } else { "X" };
                    e.found.flats.insert(ins.addr, (ins.end(), vec![format!("  {name} := 1;")]));
                }
            }
            e.found.gotos.insert(tail, (join, format!("  goto L{join:04X};"), other));
            structure(&mut e);
            assert_eq!(e.consumed.contains(&0), accept, "JE +{skip}, JMP +{distance}");
            assert_eq!(e.found.elses.get(&0).copied(), accept.then_some((other, join, tail)));
            assert_eq!(e.found.gotos.contains_key(&tail), !accept);
        }
    }

    #[test]
    fn long_local_guards_share_a_loop_exit_and_reach_an_until_test() {
        let mut bytes = vec![
            0x83, 0x7e, 0xfe, 0, 0x77, 3, 0xe9, 163, 0,
            0x90,
            0x83, 0x7e, 0xfc, 7, 0x76, 3, 0xe9, 153, 0,
            0x90,
            0x80, 0x7e, 0xfb, 0, 0x77, 3, 0xe9, 128, 0,
        ];
        bytes.extend([0x90; 128]);
        bytes.extend([0x80, 0x7e, 0xfb, 0, 0x74, 3, 0xe9, 0x6d, 0xff,
            0xff, 0x46, 0xfc, 0xe9, 0x5e, 0xff]);
        let mut e = guards(&bytes);
        let test = e.by_addr[&157];
        e.consumed.extend(test..test + 3);
        e.found.gotos.insert(157, (19, "  if Tag <> 0 then goto L0013;".into(), 166));
        structure(&mut e);
        assert_eq!(e.found.conds[&0], (172, "  if Count > 0 then".into(), 9));
        assert_eq!(e.found.conds[&10], (172, "  while Index <= 7 do".into(), 19));
        assert_eq!(e.found.conds[&20], (157, "  if Tag > 0 then".into(), 29));
        assert_eq!(e.found.repeats[&157], (19, 166, "  until Tag = 0;".into()));
        assert!(e.found.dropped.contains(&e.by_addr[&169]));
        assert!(e.found.gotos.is_empty());
    }

    #[test]
    fn unsigned_guard_requires_matching_width_distance_and_private_body() {
        let mut bytes = vec![0x83, 0x7e, 0xfe, 0, 0x77, 3, 0xe9, 128, 0];
        bytes.extend([0x90; 128]);
        for (index, value) in [(0, 0x80), (3, 128), (5, 2), (7, 127)] {
            let mut changed = bytes.clone();
            changed[index] = value;
            let mut e = guards(&changed);
            structure(&mut e);
            assert!(e.consumed.is_empty());
        }
        bytes.extend([0xeb, 0xf0]);
        let mut e = guards(&bytes);
        structure(&mut e);
        assert!(e.consumed.is_empty());
        assert!(e.found.conds.is_empty());
    }

    #[test]
    fn negates_one_test_and_declines_compounds() {
        for (condition, expected) in [
            ("A = 0", Some("A <> 0")),
            ("S[I] <> ' = '", Some("S[I] = ' = '")),
            ("T[I + 1].F < J", Some("T[I + 1].F >= J")),
            ("A <= Length(S)", Some("A > Length(S)")),
            ("not Eof(F)", Some("Eof(F)")),
            ("not (B in [1..2])", Some("B in [1..2]")),
            ("Flag", Some("not Flag")),
            ("C in ['a', 'b']", Some("not (C in ['a', 'b'])")),
            ("(A = 0) or (B = 0)", None),
            ("(A = 0) and (B = 0)", None),
        ] {
            assert_eq!(negate(condition).as_deref(), expected, "{condition}");
        }
    }
}
