//! TPC compares AL against sorted, disjoint runs of a constant set.
//! Each hit enters the same body; falling below a run fails immediately.

use crate::s1a;
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::span::MInsn;

#[path = "membership_index.rs"]
mod index;
#[path = "coordinate_guard.rs"]
mod coordinate_guard;

struct Test {
    text: String,
    memory: bool,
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
    fn membership_test(&self, start: usize) -> Option<Test> {
        let code = &self.insns;
        let mut indexed = None;
        let (source, kind, load) = if code.get(start + 1)?.raw.starts_with(&[0x3c]) {
            let ins = code.get(start)?;
            let (source, kind) = self.range_source(ins).or_else(|| {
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
                    // For a lone indexed range, JB and JA skip the body.
                    // There is no earlier equality branch to establish hit.
                    if indexed.is_some() && runs.len() == 1 && lower.raw[0] == 0x72
                        && *op == 0x77 && miss? > branch.end()
                    {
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
                [0xe9, _, _] if near_escape(next) => {
                    shared(&mut miss, next)?;
                    if hit? != next.end() {
                        return None;
                    }
                    i += 1;
                }
                // Short-circuit OR: the miss continues to the next load.
                _ if miss == Some(next.addr) && hit? > next.addr => {}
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
        let inverted = runs.len() == 1 && load == start && i == start + 5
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
            memory: load != start,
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

    pub(super) fn commit_membership(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus {
            return None;
        }
        let start = pos as usize;
        if self.insns.get(start)?.raw.first() == Some(&0x8a) {
            if let Some(stop) = self.coordinate_guard(start, start, None) {
                return Some(stop);
            }
        }
        let Test { mut text, memory, hit, mut miss, mut next, indexed, signed_labels } = self.membership_test(start)?;
        if self.insns.get(next)?.addr == miss {
            if let Some(member) = &indexed {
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
                self.commit_cond(Some(header), pos, Some(&text))?;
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
        if memory {
            if let Some(stop) = self.commit_cond_else(pos, &header, &text) {
                return Some(stop);
            }
        }
        self.commit_cond(Some(header), pos, Some(&text))
    }
}
