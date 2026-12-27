//! TPC compares AL against sorted, disjoint runs of a constant set.
//! Each hit enters the same body; falling below a run fails immediately.

use crate::s1a;
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::span::MInsn;

#[path = "membership_index.rs"]
mod index;
#[path = "coordinate_guard.rs"]
mod coordinate_guard;
#[path = "matrix_membership.rs"]
mod matrix_membership;
#[path = "record_retry.rs"]
mod record_retry;

struct Test {
    text: String,
    try_else: bool,
    exit_ok: bool,
    hit: i64,
    miss: i64,
    next: usize,
    indexed: Option<index::Indexed>,
    signed_labels: Option<String>,
}

fn shared(outcome: &mut Option<i64>, jump: &MInsn) -> Option<()> {
    let dest = jump.branch_target?;
    (*outcome.get_or_insert(dest) == dest).then_some(())
}

fn near_escape(jump: &MInsn) -> bool {
    matches!(jump.raw.as_slice(), [0xe9, _, _])
        && jump.branch_target.is_some_and(|target| target - jump.end() > 127
            || target < jump.addr && !s1a::shortenable_jump(jump))
}

impl Engine {
    pub(crate) fn byte_set_call(&self, call: &MInsn) -> Option<(String, String)> {
        let target = call.branch_target?;
        if !matches!(call.raw.as_slice(), [0xe8, _, _]) || target >= self.ctx.body_start
            || !self.span_set.contains(&target) || self.ctx.declined_calls.contains_key(&target)
            || self.ctx.results.get(&target)? != "Byte" || !self.ctx.params.get(&target)?.is_empty()
            || self.ret_of.get(&target) != Some(&0)
        {
            return None;
        }
        Some((crate::s1b_help::own_name(&self.ctx, target), "byte".into()))
    }

    // A linked function can leave a byte in AL for a comparison list
    // even when its result slot was inferred as Boolean. Keep the cast
    // explicit: the original comparisons use the full byte.
    fn literal_set_exit(&mut self, pos: i64) -> Option<i64> {
        let (id, arg, at) = self.cs_literal_arg(pos, None)?;
        let (target, end) = self.scalar_link_target(at as usize)?;
        let [slot, link] = self.ctx.params.get(&target)?.as_slice() else { return None };
        if slot.offset != 6 || slot.size != 4 || slot.is_var || slot.is_link || slot.is_result
            || slot.typename != "string" || slot.capacity.is_some()
            || !link.is_link || link.offset != 4 || link.size != 2 || link.is_result || link.is_var
            || self.ctx.declined_calls.contains_key(&target)
            || !self.ctx.run_order.is_empty() && !self.ctx.run_order.contains(&id)
        {
            return None;
        }
        let name = crate::s1b_help::own_name(&self.ctx, target);
        let load = self.by_addr.get(&end)?.checked_sub(1)? as usize;
        let (stop, line) = self.call_set_exit(target, load, format!("{name}({arg})"))?;
        self.far_span(pos, load as i64 + 1)?;
        self.commit_line(pos, stop, line)?;
        self.note_literal(id);
        Some(stop)
    }

    pub(crate) fn call_set_exit(&self, target: i64, load: usize, call: String) -> Option<(i64, String)> {
        let source = match self.ctx.results.get(&target)?.as_str() {
            "Boolean" => format!("Byte({call})"),
            "Byte" => call,
            _ => return None,
        };
        let test = self.set_comparisons(load, source, "byte".into(), load, true, false, None)?;
        let jump = self.insns.get(test.next)?;
        if test.hit != jump.addr || test.miss != jump.end() || jump.branch_target != Some(self.ctx.body_end)
            || !(near_escape(jump) || matches!(jump.raw.as_slice(), [0xeb, 1..=127]))
            || self.insns[load + 1..=test.next].iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr)
                || self.jumpers.get(&i.addr).is_some_and(|from| i.addr != jump.addr
                    || from.iter().any(|&a| a <= self.insns[load].addr || a >= jump.addr)))
        {
            return None;
        }
        let stop = test.next as i64 + 1;
        Some((stop, format!("  if {} then Exit;", test.text)))
    }

    fn membership_test(&self, start: usize) -> Option<Test> {
        let code = &self.insns;
        let mut indexed = None;
        let call = code.get(start)?.raw.first() == Some(&0xe8);
        let direct = code.get(start + 1)?.raw.starts_with(&[0x3c]);
        // As in a case selector, TPC folds S[1] into the BP displacement.
        // Do not guess between a scalar and an overlapping string.
        let string = self.frame_disp(start as i64, 0x8a, 0)
            .filter(|&depth| direct && depth > 128)
            .and_then(|depth| Some((depth, self.frame_string(depth + 1)?)));
        let first_char = string.is_some();
        let (source, kind, load) = if let Some((depth, (space, name))) = string {
            if space != "local" || self.ctx.frame_locals.contains_key(&depth) {
                return None;
            }
            (format!("{name}[1]"), "char".into(), start)
        } else if direct {
            let ins = code.get(start)?;
            let (source, kind) = self.range_source(ins).or_else(|| self.byte_set_call(ins)).or_else(|| {
                let ("mem", offset) = s1a::byte_load(ins)? else { return None };
                let entry = self.ctx.variables.get(&offset)?;
                if entry.1 != "shortint" || ins.raw[0] != 0xa0 { return None; }
                let name = crate::s1b_help::var_text(&self.ctx, offset, entry);
                Some((format!("Byte({name})"), "byte".into()))
            })?;
            (source, kind, start)
        } else if let Some(source) = self.captured_selector(start) {
            (source, "byte".into(), start + 1)
        } else if let Some((source, load)) = self.mem_byte_source(start) {
            (source, "byte".into(), load)
        } else if let Some((source, name, view)) = self.frame_char_cell(code.get(start..)?) {
            let load = start + 3;
            self.straight_group(start as i64, 4)?;
            if code[start + 1..=load].iter().any(|i| self.label_addrs.contains(&i.addr)) {
                return None;
            }
            indexed = Some(index::Indexed {
                text: source.clone(), load, view: Some((name, view)), key: None,
            });
            (source, "char".into(), load)
        } else {
            let member = self.indexed_member(start)?;
            let load = member.load;
            let source = member.text.clone();
            indexed = Some(member);
            (source, "byte".into(), load)
        };
        self.set_comparisons(start, source, kind, load, call, first_char, indexed)
    }

    fn set_comparisons(&self, start: usize, source: String, kind: String, load: usize,
        call: bool, allow_exclusion: bool, indexed: Option<index::Indexed>) -> Option<Test>
    {
        let code = &self.insns;
        let mut runs = Vec::new();
        let mut signed = None;
        let mut single_range = false;
        let (mut hit, mut miss) = (None, None);
        let mut i = load + 1;
        loop {
            let &[0x3c, lo] = code.get(i)?.raw.as_slice() else { return None };
            let lower = code.get(i + 1)?;
            let range = matches!(lower.raw.as_slice(), [0x72 | 0x73 | 0x7c | 0x7d, _]);
            if range {
                if call { return None }
                let sign = lower.raw[0] >= 0x7c;
                if *signed.get_or_insert(sign) != sign || sign && (indexed.is_none() || kind == "char") {
                    return None;
                }
                i += 2;
                if lower.raw[0] & 1 == 0 {
                    shared(&mut miss, lower)?;
                } else {
                    let escape = code.get(i)?;
                    if lower.raw[1] != 3 || lower.branch_target? != escape.end() || !near_escape(escape)
                    {
                        return None;
                    }
                    shared(&mut miss, escape)?;
                    i += 1;
                }
                let &[0x3c, hi] = code.get(i)?.raw.as_slice() else { return None };
                runs.push((lo, Some(hi)));
            } else {
                runs.push((lo, None));
            }
            let branch = code.get(i + 1)?;
            i += 2;
            let accept = if !range { 0x74 } else if signed == Some(true) { 0x7e } else { 0x76 };
            match branch.raw.as_slice() {
                [op, _] if *op == accept + 1 => {
                    shared(&mut miss, branch)?;
                    // For a lone range, JB and JA skip the body.
                    // There is no earlier equality branch to establish hit.
                    if runs.len() == 1 && lower.raw[0] == 0x72
                        && *op == 0x77 && miss? > branch.end()
                    {
                        if indexed.is_none() {
                            // Leave a continued AL dispatch alone.
                            let (_, Some(hi)) = runs[0] else { return None };
                            let global = load == start && kind == "byte" && code[load].raw.first() == Some(&0xa0)
                                && lo != 0 && hi != 255 && hi.saturating_sub(lo) >= 2;
                            let captured = load == start + 1 && self.captured_selector(start).is_some()
                                && self.by_addr.contains_key(&miss?);
                            if !(global || captured)
                                || self.by_addr.get(&miss?).and_then(|&at| code.get(at as usize))
                                    .is_some_and(|ins| ins.raw.first() == Some(&0x3c))
                            {
                                return None;
                            }
                        }
                        hit = Some(branch.end());
                        single_range = true;
                    }
                    if hit? != branch.end() {
                        return None;
                    }
                    break;
                }
                [op, _] if *op == accept => shared(&mut hit, branch)?,
                _ => return None,
            }
            let next = code.get(i)?;
            match next.raw.as_slice() {
                [0x3c, _] => continue,
                [0xe9, _, _] if near_escape(next) && !(call && next.branch_target == Some(self.ctx.body_end)
                    && hit == Some(next.end()) && miss.is_none()) => {
                    shared(&mut miss, next)?;
                    if hit? != next.end() {
                        return None;
                    }
                    i += 1;
                }
                // Short-circuit OR: the miss continues to the next load.
                _ if miss == Some(next.addr) && hit? > next.addr => {}
                // In a negated list every JE skips the body. A range
                // also has an explicit lower-bound miss (checked above).
                _ if (call || allow_exclusion) && miss.is_none() && runs.len() >= 2 && hit? > next.addr => {
                    miss = Some(next.addr);
                }
                // A list of isolated values emits only JE hits. The
                // coordinate guard still has to verify the shared body.
                _ if miss.is_none() && signed.is_none() && runs.len() >= 2
                    && indexed.as_ref().is_some_and(|m| m.view.is_some() && m.key.is_none())
                    && next.raw.first() == Some(&0x8a) && hit? > next.addr =>
                {
                    miss = Some(next.addr);
                }
                _ => return None,
            }
            break;
        }
        // The frame character form is only verified with a replacement
        // on fall-through. Leave other indexed conditions to their parsers.
        if kind == "char" && indexed.is_some() && miss? != code.get(i)?.addr {
            return None;
        }
        // A single excluded range branches below Lo into the body
        // and skips it for AL <= Hi. Above Hi falls through.
        let inverted = ((call || allow_exclusion) && miss? == code.get(i)?.addr && hit? > miss?)
            || runs.len() == 1 && load == start && i == start + 5
            && runs[0].1.is_some() && miss? == code[i].addr && hit? > code[i].addr
            && !matches!(code[i].raw.as_slice(), [0x3c, _]);
        if inverted {
            std::mem::swap(&mut hit, &mut miss);
        } else if (runs.len() < 2 && !single_range) || hit? == miss? {
            return None;
        }
        let signed = signed.unwrap_or(false);
        let value = |n: u8| if signed { i64::from(n as i8) } else { i64::from(n) };
        let literal = |n| if kind == "char" { s1a::char_literal(n) } else { n.to_string() };
        let mut previous = None;
        let mut labels = Vec::new();
        for (lo, hi) in runs {
            let lo = value(lo);
            let hi = hi.map(value);
            if previous.is_some_and(|last| lo <= last + 1) || hi.is_some_and(|h| h <= lo) {
                return None;
            }
            previous = Some(hi.unwrap_or(lo));
            labels.push(match hi {
                Some(hi) => format!("{}..{}", literal(lo), literal(hi)),
                None => literal(lo),
            });
        }
        let labels = labels.join(", ");
        let text = format!("{source} in [{labels}]");
        Some(Test {
            text: if inverted { format!("not ({text})") } else { text },
            try_else: load != start || (call || allow_exclusion) && !inverted,
            exit_ok: call || allow_exclusion,
            hit: hit?,
            miss: miss?,
            next: i,
            indexed,
            signed_labels: signed.then_some(labels),
        })
    }

    // On a miss TPC recomputes the same subscript and replaces the
    // character. Every hit must skip exactly that assignment.
    fn replace_excluded_char(&mut self, start: usize, next: usize, hit: i64, test: &str) -> Option<i64> {
        let code = self.insns.get(start..next + 4)?;
        let (cell, name, view) = self.frame_char_cell(code)?;
        let body = next - start;
        let store = &code[body + 3];
        let [value] = store.raw.strip_prefix(&[0xc6, code[3].raw[1]])?.strip_prefix(&code[3].raw[2..])? else {
            return None;
        };
        if store.end() != hit || !code[..3].iter().zip(&code[body..]).all(|(a, b)| a.raw == b.raw)
            || code.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
            || code.windows(2).any(|p| p[0].end() != p[1].addr)
            || code[1..].iter().any(|i| {
                if i.addr == code[body].addr {
                    self.jumpers.get(&i.addr).is_none_or(|from| from.iter().any(|a| !(code[4].addr..i.addr).contains(a)))
                } else {
                    self.label_addrs.contains(&i.addr) || self.jumpers.contains_key(&i.addr)
                }
            })
        {
            return None;
        }
        let line = format!("  if not ({test}) then {cell} := {};", s1a::char_literal(i64::from(*value)));
        if line.len() > STATEMENT_CAP { return None }
        let pos = start as i64;
        let stop = self.take(pos, hit - code[0].addr)?;
        self.ctx.index_views.insert(name, view);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    // Inside a dispatch arm the nested success path can jump over the
    // fallback to the same join as the preceding selector mismatch.
    fn shared_arm_exit(&self, start: usize, body: usize, miss: i64) -> Option<()> {
        let guard = self.insns.get(start.checked_sub(1)?)?;
        let join = guard.branch_target?;
        if !matches!(guard.raw.as_slice(), [0x75, 1..=127]) || guard.reloc
            || guard.end() != self.insns[start].addr || join <= miss || !self.by_addr.contains_key(&join)
        {
            return None;
        }
        let (tail, inner) = self.insns.get(body..*self.by_addr.get(&miss)? as usize)?.split_last()?;
        (matches!(tail.raw.as_slice(), [0xeb, 1..=127]) && !tail.reloc
            && tail.end() == miss && tail.branch_target == Some(join)
            && inner.iter().all(|i| !matches!(i.raw.first(), Some(0xeb | 0xe9)))).then_some(())
    }

    pub(super) fn commit_membership(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus {
            return None;
        }
        let start = pos as usize;
        if self.insns.get(start)?.raw.first() == Some(&0xbf) {
            return self.literal_set_exit(pos);
        }
        if self.insns.get(start)?.raw == [0x8b, 0x7e, 4] {
            if let Some(stop) = self.captured_pair_retry(pos) {
                return Some(stop);
            }
        }
        if self.insns.get(start)?.raw.first() == Some(&0x8a) {
            if let Some(stop) = self.matrix_membership(start) {
                return Some(stop);
            }
            if let Some(stop) = self.coordinate_guard(start, start, None) {
                return Some(stop);
            }
        }
        let Test { mut text, try_else, exit_ok, hit, mut miss, mut next, indexed, signed_labels }
            = self.membership_test(start)?;
        if self.insns.get(next)?.addr == miss {
            if let Some(member) = &indexed {
                if signed_labels.is_none() {
                    if let Some((pairs, target)) = self.signed_pair_alternatives(next, hit) {
                        let prefix = self.insns.get(start..next)?;
                        if prefix.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr))
                            || self.insns[start..=next].windows(2).any(|p| p[0].end() != p[1].addr)
                        {
                            return None;
                        }
                        let header = ("set".into(), 0, 0, false, 1, "jne".into(), target, hit - prefix.first()?.addr);
                        let stop = self.commit_cond(Some(header), pos, Some(&format!("({text}) or\n    {pairs}")))?;
                        if let Some((name, view)) = member.view.clone() {
                            self.ctx.index_views.insert(name, view);
                        }
                        if let Some(key) = member.key.clone() {
                            self.found.array_refs.insert(key);
                        }
                        return Some(stop);
                    }
                }
                if signed_labels.is_none() && member.key.is_none() && member.view.is_some() {
                    if let Some(stop) = self.coordinate_guard(start, next, Some((&text, hit))) {
                        if let Some((name, view)) = member.view.clone() {
                            self.ctx.index_views.insert(name, view);
                        }
                        return Some(stop);
                    }
                }
                return self.replace_excluded_char(start, next, hit, &text);
            }
            // (X in A) or ((X in B) and (G = K))
            let right = self.membership_test(next)?;
            if right.indexed.is_some() || right.hit != self.insns.get(right.next)?.addr {
                return None;
            }
            let guard = s1a::num_cond(&self.insns, right.next as i64, false)?;
            if guard.6 != right.miss || guard.5.ends_with("-over") {
                return None;
            }
            next = self.take(right.next as i64, guard.7)? as usize;
            let check = s1a::if_cond_text(guard, &self.variables_hm, &self.ctx.prefix)?;
            text = format!("({text}) or (({}) and ({check}))", right.text);
            miss = right.miss;
        }
        if self.insns.get(next)?.addr != hit
            || self.insns[start..next].iter().any(|ins| {
                ins.reloc || self.ctx.unlifted_sites.contains(&ins.addr)
            })
        {
            return None;
        }
        let length = hit - self.insns[start].addr;
        if let Some(member) = indexed {
            let first = self.insns[start].addr;
            let stop = self.take(pos, length)?;
            // A miss that retests AL can belong to a larger dispatch.
            if stop != next as i64 || self.by_addr.get(&miss).and_then(|&at| self.insns.get(at as usize)).is_some_and(|i| {
                matches!(i.raw.as_slice(), [0x3c, _])
            }) || self.insns[start + 1..next].iter().any(|i| {
                self.jumpers.get(&i.addr).is_some_and(|from| from.iter().any(|a| !(first..hit).contains(a)))
            }) {
                return None;
            }
            if let Some(labels) = signed_labels {
                // TPC emits unsigned comparisons for `in`, even with a
                // ShortInt cast. A single case arm retains JL and JG.
                let header = format!("  case ShortInt({}) of", member.text);
                let test = self.insns[member.load + 1].addr;
                if miss <= hit || header.len() > STATEMENT_CAP || labels.len() + 12 > STATEMENT_CAP
                    || self.cond_crossed(first, miss)
                {
                    return None;
                }
                s1a::check_then_body(&self.insns, pos, stop - pos, miss, self.ctx.body_end,
                    &self.by_addr, &self.label_addrs, &self.jumpers, false, false)?;
                self.consumed.extend(pos..stop);
                self.found.cases.insert(first, (test, miss, header, vec![(test, hit, miss, None, labels)], None));
            } else if miss < first {
                let line = format!("  until {text};");
                if line.len() > STATEMENT_CAP || !self.loop_ok(miss, pos, hit)
                    || self.jumpers.get(&miss)?.iter().any(|a| !(first..hit).contains(a))
                {
                    return None;
                }
                self.consumed.extend(pos..stop);
                self.found.repeats.insert(first, (miss, hit, line));
            } else {
                if miss <= hit { return None }
                let header = ("set".into(), 0, 0, false, 1, "jne".into(), miss, length);
                let past = member.key.is_some() && self.shared_arm_exit(start, next, miss).is_some();
                self.commit_cond_scoped(Some(header), pos, Some(&text), false, past)?;
            }
            if let Some((name, view)) = member.view {
                self.ctx.index_views.insert(name, view);
            }
            if let Some(key) = member.key {
                self.found.array_refs.insert(key);
            }
            return Some(stop);
        }
        if miss <= hit { return None }
        let header = ("set".into(), 0, 0, false, 1, "jne".into(), miss, length);
        let with_else = if try_else { self.commit_cond_else(pos, &header, &text) } else { None };
        let body = with_else.or_else(|| {
            self.commit_cond_scoped(Some(header), pos, Some(&text), exit_ok, false)
        })?;
        Some(self.captured_range_update(pos, body).unwrap_or(body))
    }

    // TPC retains the static link in DI on the fallthrough of a single
    // range test. The assignment reloads the selector and narrows AX to AL.
    fn captured_range_update(&mut self, pos: i64, body: i64) -> Option<i64> {
        if body != pos + 6 { return None }
        let name = self.captured_selector(pos as usize)?;
        let stop = body + 4;
        self.far_span(pos, stop)?;
        let [link, selector, _, below, _, above, load, clear, op, store] =
            self.insns.get(pos as usize..stop as usize)? else { return None };
        let end = self.found.elses.get(&link.addr).map(|arm| arm.2)
            .unwrap_or(self.found.conds.get(&link.addr)?.0);
        let &[opcode @ (0x05 | 0x2d), amount @ 2..=255, 0] = op.raw.as_slice() else { return None };
        if below.raw.first() != Some(&0x72) || above.raw.first() != Some(&0x77)
            || load.raw != selector.raw || clear.raw != [0x30, 0xe4]
            || !store.raw.starts_with(&[0x36, 0x88]) || store.raw[2..] != load.raw[2..]
            || store.end() != end || self.take(body, end - load.addr)? != stop
        {
            return None;
        }
        let sign = if opcode == 0x05 { '+' } else { '-' };
        let line = format!("  {name} := {name} {sign} {amount};");
        if line.len() > STATEMENT_CAP { return None }
        self.commit_flat(body, stop, line);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{s1b::SpanCtx, s6::disassemble_rs};

    #[test]
    fn global_range_requires_one_join_and_preserves_unsigned_comparisons() {
        let scan = |kind: &str, below, after| {
            let code = [
                0xa0, 32, 0, 0x3c, 12, 0x72, below, 0x3c, 19, 0x77, 1,
                0x90, after, 0x90,
            ];
            let mut ctx = SpanCtx { g_plus: true, body_end: code.len() as i64, ..Default::default() };
            ctx.variables.insert(32, ("Key".into(), kind.into()));
            Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
        };
        for (kind, source) in [("byte", "Key"), ("shortint", "Byte(Key)")] {
            let mut e = scan(kind, 5, 0x90);
            assert_eq!(e.commit_membership(0), Some(5));
            assert_eq!(e.found.conds[&0], (12, format!("  if {source} in [12..19] then"), 11));
        }
        for mut e in [scan("byte", 6, 0x90), scan("byte", 5, 0x3c), scan("word", 5, 0x90)] {
            assert_eq!(e.commit_membership(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn literal_call_rejects_split_hits_and_preserves_the_byte() {
        use crate::model::ParamSlotMirror;
        // A sibling call, two JE hits over a near exit, then the body.
        let mut bytes = vec![0xbf, 16, 0, 0x0e, 0x57, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xd4, 0xff,
            0x3c, 13, 0x74, 7, 0x3c, 84, 0x74, 3, 0xe9, 128, 0];
        bytes.resize(bytes.len() + 128, 0x90);
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 32, 256], body_start: 32, body_end: 32 + bytes.len() as i64,
            nested_owners: [(0, 256), (32, 256)].into(), ..Default::default()
        };
        let link = ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false, is_var: false,
        };
        ctx.slots.push(link.clone());
        ctx.params.insert(0, vec![ParamSlotMirror {
            offset: 6, size: 4, typename: "string".into(), is_link: false, ..link.clone()
        }, link]);
        ctx.results.insert(0, "Boolean".into());
        ctx.record_text.insert(16, b"Confirm".to_vec());
        let mut e = Engine::new(disassemble_rs(&bytes, 32, &Default::default()), ctx.clone(), false);
        assert_eq!(e.commit_membership(0), Some(11));
        assert_eq!(e.found.flats[&32].1, ["  if not (Byte(P0000('Confirm')) in [13, 84]) then Exit;"]);
        assert_eq!(e.found.order, [16]);
        bytes[15] += 1;
        let mut e = Engine::new(disassemble_rs(&bytes, 32, &Default::default()), ctx, false);
        assert_eq!(e.commit_membership(0), None);
        assert!(e.found.order.is_empty() && e.consumed.is_empty());
    }

    fn string_test(tail: &[u8]) -> Engine {
        let mut code = vec![0x8a, 0x86, 1, 0xff];
        code.extend_from_slice(tail);
        let mut ctx = SpanCtx { g_plus: true, body_end: code.len() as i64, ..Default::default() };
        ctx.frame_locals.insert(256, ("S".into(), "string".into()));
        Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn first_character_exclusions_allow_exit() {
        for (tests, labels) in [
            (&[0x3c, 65, 0x72, 12, 0x3c, 69, 0x76, 10,
               0x3c, 88, 0x72, 4, 0x3c, 89, 0x76, 2], "'A'..'E', 'X'..'Y'"),
            (&[0x3c, 66, 0x74, 14, 0x3c, 70, 0x74, 10,
               0x3c, 76, 0x74, 6, 0x3c, 82, 0x74, 2], "'B', 'F', 'L', 'R'"),
        ] {
            let mut e = string_test(&[tests.as_slice(), &[0xeb, 1, 0x90]].concat());
            assert_eq!(e.commit_membership(0), Some(9));
            assert_eq!(e.found.conds[&0], (22, format!("  if not (S[1] in [{labels}]) then"), 20));
        }
    }

    #[test]
    fn captured_byte_range_updates_reuse_only_the_selector() {
        let bytes = [
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xf8,
            0x3c, 20, 0x72, 19, 0x3c, 29, 0x77, 15,
            0x36, 0x8a, 0x45, 0xf8, 0x30, 0xe4, 0x2d, 10, 0, 0x36, 0x88, 0x45, 0xf8,
            0xeb, 28,
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xf8,
            0x3c, 10, 0x72, 17, 0x3c, 19, 0x77, 13,
            0x36, 0x8a, 0x45, 0xf8, 0x30, 0xe4, 0x05, 10, 0, 0x36, 0x88, 0x45, 0xf8,
            0x90,
        ];
        let mut e = captured_range_engine(&bytes);
        assert_eq!(e.commit_membership(0), Some(10));
        assert_eq!(e.found.elses[&0], (30, 58, 28));
        assert_eq!(e.found.flats[&15].1, ["  Choice := Choice - 10;"]);
        assert_eq!(e.commit_membership(11), Some(21));
        assert_eq!(e.found.flats[&45].1, ["  Choice := Choice + 10;"]);

        for index in [18, 20, 27] {
            let mut changed = bytes;
            changed[index] ^= 1;
            let mut e = captured_range_engine(&changed);
            assert_eq!(e.commit_membership(0), Some(6));
            assert!(e.found.flats.is_empty());
        }
        let mut e = captured_range_engine(&bytes);
        e.label_addrs.insert(15);
        assert_eq!(e.commit_membership(0), Some(6));
        assert!(e.found.flats.is_empty());
    }

    fn captured_range_engine(bytes: &[u8]) -> Engine {
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0], body_end: bytes.len() as i64, ..Default::default()
        };
        ctx.slots.push(crate::model::ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false, is_var: false,
        });
        ctx.outer_frames.insert(0, [(8, ("Choice".into(), "byte".into()))].into());
        Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn captured_byte_range_requires_a_shared_miss() {
        let bytes = [
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xf8,
            0x3c, 2, 0x72, 7, 0x3c, 9, 0x77, 3,
            0x90, 0xeb, 1, 0x90, 0x90,
        ];
        let mut e = captured_range_engine(&bytes);
        e.insns[3].branch_target = Some(19);
        assert_eq!(e.commit_membership(0), None);
        e.insns[3].branch_target = Some(18);
        e.insns[8].raw = vec![0x3c, 11];
        assert_eq!(e.commit_membership(0), None);
        assert!(e.consumed.is_empty());
        e.insns[8].raw = vec![0x90];
        assert_eq!(e.commit_membership(0), Some(6));
        assert_eq!(e.found.conds[&0], (19, "  if Choice in [2..9] then".into(), 15));
        assert_eq!(e.found.elses[&0], (18, 19, 16));
    }

    #[test]
    fn first_character_ranges_keep_private_else() {
        let mut e = string_test(&[
            0x3c, 65, 0x72, 15, 0x3c, 69, 0x76, 8,
            0x3c, 88, 0x72, 7, 0x3c, 89, 0x77, 3,
            0x90, 0xeb, 1, 0x90, 0x90,
        ]);
        e.ctx.frame_locals.insert(255, ("C".into(), "byte".into()));
        assert_eq!(e.commit_membership(0), None);
        e.ctx.frame_locals.swap_remove(&255);
        assert_eq!(e.commit_membership(0), Some(9));
        assert_eq!(e.found.conds[&0], (24, "  if S[1] in ['A'..'E', 'X'..'Y'] then".into(), 20));
        assert_eq!(e.found.elses[&0], (23, 24, 21));
    }

    #[test]
    fn long_character_ranges_require_a_shared_miss() {
        // JAE skips a near escape for each lower bound. Both JBE
        // hits jump over the final escape to the same then block.
        let mut tail = vec![
            0x3c, 65, 0x73, 3, 0xe9, 146, 0, 0x3c, 69, 0x76, 14,
            0x3c, 88, 0x73, 3, 0xe9, 135, 0, 0x3c, 89, 0x76, 3,
            0xe9, 128, 0,
        ];
        tail.extend([0x90; 129]);
        let mut e = string_test(&tail);
        assert_eq!(e.commit_membership(0), Some(12));
        assert_eq!(e.found.conds[&0], (157, "  if S[1] in ['A'..'E', 'X'..'Y'] then".into(), 29));
        tail[5] += 1;
        assert_eq!(string_test(&tail).commit_membership(0), None);
    }

    fn call_engine(code: &[u8]) -> Engine {
        let mut ctx = SpanCtx {
            g_plus: true, body_start: 256, body_end: 256 + code.len() as i64, ..Default::default()
        };
        ctx.spans.push(0);
        ctx.params.insert(0, vec![]);
        ctx.results.insert(0, "Byte".into());
        Engine::new(disassemble_rs(code, 256, &Default::default()), ctx, false)
    }

    fn scan(last: u8, value: u8, skip: u8) -> Engine {
        call_engine(&[
            0xe8, 0xfd, 0xfe, 0x3c, 1, 0x74, 8 + skip, 0x3c, value, 0x74, 4 + skip,
            0x3c, 9, last, 2, 0xeb, 1, 0x90,
        ])
    }

    #[test]
    fn call_set_keeps_one_evaluation_and_allows_exit() {
        for last in [0x74, 0x75] {
            let mut e = scan(last, 5, if last == 0x74 { 2 } else { 0 });
            assert_eq!(e.commit_membership(0), Some(7));
            let text = if last == 0x74 { "not (P0000 in [1, 5, 9])" } else { "P0000 in [1, 5, 9]" };
            assert_eq!(e.found.conds[&256], (273, format!("  if {text} then"), 271));
        }
    }

    #[test]
    fn call_set_owns_the_jump_over_a_private_else_arm() {
        let code = [
            0xe8, 0xfd, 0xfe, 0x3c, 1, 0x74, 8, 0x3c, 5, 0x74, 4,
            0x3c, 9, 0x75, 3, 0x90, 0xeb, 1, 0x90, 0x90,
        ];
        let mut e = call_engine(&code);
        assert_eq!(e.commit_membership(0), Some(7));
        assert_eq!(e.found.conds[&256], (275, "  if P0000 in [1, 5, 9] then".into(), 271));
        assert_eq!(e.found.elses[&256], (274, 275, 272));
        assert!(e.consumed.contains(&8));
    }

    #[test]
    fn reject_split_hits_adjacent_values_and_wide_results() {
        let mut wide = scan(0x75, 5, 0);
        wide.ctx.results.insert(0, "Word".into());
        for mut e in [wide, scan(0x74, 5, 0), scan(0x75, 2, 0)] {
            assert_eq!(e.commit_membership(0), None);
            assert!(e.consumed.is_empty());
        }
    }
}
