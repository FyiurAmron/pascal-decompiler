//! TPC compares AL against sorted, disjoint runs of a constant set.
//! Each hit enters the same body; falling below a run fails immediately.

use crate::s1a;
use crate::s1b::Engine;
use crate::span::MInsn;

struct Test {
    text: String,
    memory: bool,
    hit: i64,
    miss: i64,
    next: usize,
}

fn shared(outcome: &mut Option<i64>, jump: &MInsn) -> Option<()> {
    let dest = jump.branch_target?;
    (*outcome.get_or_insert(dest) == dest).then_some(())
}

impl Engine {
    fn membership_test(&self, start: usize) -> Option<Test> {
        let code = &self.insns;
        let (source, kind, load) = if code.get(start + 1)?.raw.starts_with(&[0x3c]) {
            let (source, kind) = self.range_source(code.get(start)?)?;
            (source, kind, start)
        } else {
            let (source, load) = self.mem_byte_source(start)?;
            (source, "byte".into(), load)
        };
        let literal = |n: u8| {
            if kind == "char" {
                s1a::char_literal(n.into())
            } else {
                n.to_string()
            }
        };
        let mut runs = Vec::new();
        let mut previous = None;
        let (mut hit, mut miss) = (None, None);
        let mut i = load + 1;
        loop {
            let &[0x3c, lo] = code.get(i)?.raw.as_slice() else { return None };
            if previous.is_some_and(|last: u8| lo <= last.saturating_add(1)) {
                return None;
            }
            let lower = code.get(i + 1)?;
            let range = matches!(lower.raw.as_slice(), [0x72 | 0x73, _]);
            if range {
                i += 2;
                if lower.raw[0] == 0x72 {
                    shared(&mut miss, lower)?;
                } else {
                    let escape = code.get(i)?;
                    if lower.raw != [0x73, 3] || !matches!(escape.raw.as_slice(), [0xe9, _, _])
                        || escape.branch_target? - escape.end() <= 127
                    {
                        return None;
                    }
                    shared(&mut miss, escape)?;
                    i += 1;
                }
                let &[0x3c, hi] = code.get(i)?.raw.as_slice() else { return None };
                if hi <= lo {
                    return None;
                }
                previous = Some(hi);
                runs.push(format!("{}..{}", literal(lo), literal(hi)));
            } else {
                previous = Some(lo);
                runs.push(literal(lo));
            }
            let branch = code.get(i + 1)?;
            i += 2;
            let accept = if range { 0x76 } else { 0x74 };
            match branch.raw.as_slice() {
                [op, _] if *op == accept + 1 => {
                    shared(&mut miss, branch)?;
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
                [0xe9, _, _] if next.branch_target? - next.end() > 127 => {
                    shared(&mut miss, next)?;
                    if hit? != next.end() {
                        return None;
                    }
                    i += 1;
                }
                // Short-circuit OR: the miss continues to the next load.
                _ if miss == Some(next.addr) && hit? > next.addr => {}
                _ => return None,
            }
            break;
        }
        if runs.len() < 2 || hit? == miss? {
            return None;
        }
        Some(Test {
            text: format!("{source} in [{}]", runs.join(", ")),
            memory: load != start,
            hit: hit?,
            miss: miss?,
            next: i,
        })
    }

    pub(super) fn commit_membership(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus {
            return None;
        }
        let start = pos as usize;
        let Test { mut text, memory, hit, mut miss, mut next } = self.membership_test(start)?;
        if self.insns.get(next)?.addr == miss {
            // (X in A) or ((X in B) and (G = K))
            let right = self.membership_test(next)?;
            if right.hit != self.insns.get(right.next)?.addr {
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
        if self.insns.get(next)?.addr != hit || miss <= hit
            || self.insns[start..next].iter().any(|ins| {
                ins.reloc || self.ctx.unlifted_sites.contains(&ins.addr)
            })
        {
            return None;
        }
        let length = hit - self.insns[start].addr;
        let header = ("set".into(), 0, 0, false, 1, "jne".into(), miss, length);
        if memory {
            if let Some(stop) = self.commit_cond_else(pos, &header, &text) {
                return Some(stop);
            }
        }
        self.commit_cond(Some(header), pos, Some(&text))
    }
}
