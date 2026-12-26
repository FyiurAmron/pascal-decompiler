//! Closed, short-branch interrupt handlers driven by unsigned modulo counters.
use crate::{s1b::SpanCtx, s6::MInsn};
use std::collections::HashMap;

type Views = Vec<(String, String, i64)>;

struct Handler<'a> {
    ctx: &'a SpanCtx,
    returns: &'a HashMap<i64, i64>,
    views: Views,
    lines: Vec<String>,
}

fn offset(lo: u8, hi: u8) -> i64 {
    u16::from_le_bytes([lo, hi]).into()
}

impl Handler<'_> {
    fn cell(&self, at: i64, types: &[&str]) -> Option<&str> {
        let (name, ty) = self.ctx.variables.get(&at)?;
        types.iter().any(|t| ty.eq_ignore_ascii_case(t)).then_some(name)
    }

    fn counter(&mut self, at: i64) -> Option<String> {
        if let Some(name) = self.cell(at, &["word"]) {
            return Some(name.to_owned());
        }
        if *self.ctx.program_gaps.get(&at)? < 2 { return None }
        let name = format!("Tick{at:04X}");
        if !self.views.iter().any(|v| v.0 == name) {
            self.views.push((name.clone(), format!("Word absolute F{at:04X}"), 0));
        }
        Some(name)
    }

    fn block(&mut self, mut code: &[u8], end: i64, depth: usize) -> Option<()> {
        if depth > 16 || code.is_empty() { return None }
        while !code.is_empty() {
            let here = end - code.len() as i64;
            let (condition, skip, rest) = match *code {
                [0xe8, l,h, ref tail @ ..] => {
                    let target = here + 3 + i16::from_le_bytes([l,h]) as i64;
                    if target >= self.ctx.body_start || self.returns.get(&target) != Some(&0)
                        || self.ctx.results.contains_key(&target)
                        || self.ctx.params.get(&target).is_some_and(|p| !p.is_empty())
                    { return None }
                    self.lines.push(format!("{};", crate::s1b_help::own_name(self.ctx, target)));
                    code = tail;
                    continue;
                }
                [0xa0,l,h,0xa2,x,y,ref tail @ ..] => {
                    let src = self.cell(offset(l,h), &["byte"])?;
                    let dst = self.cell(offset(x,y), &["byte"])?;
                    self.lines.push(format!("{dst} := {src};"));
                    code = tail;
                    continue;
                }
                [0x80,0x3e,l,h,0,0xb0,0,0x76,1,0x40,0x98,0x8b,0xd0,0xa0,a,b,
                 0x30,0xe4,0x2b,0xc2,0xa2,x,y,ref tail @ ..] if (l,h)==(a,b) && (l,h)==(x,y) => {
                    let n = self.cell(offset(l,h), &["byte"])?;
                    self.lines.push(format!("{n} := {n} - Ord({n} > 0);"));
                    code = tail;
                    continue;
                }
                [0xa0,l,h,0x98,0x40,0x99,0xb9,d,0,0xf7,0xf9,0x92,0xa2,x,y,ref tail @ ..]
                    if (l,h)==(x,y) && (2..=127).contains(&d) => {
                    let n = self.cell(offset(l,h), &["shortint"])?;
                    self.lines.push(format!("{n} := ({n} + 1) mod {d};"));
                    code = tail;
                    continue;
                }
                [0xa1,l,h,0x40,0x31,0xd2,0xb9,a,b,0xf7,0xf1,0x92,0xa3,x,y]
                    if (l,h)==(x,y) && offset(a,b)>1 => {
                    let n = self.counter(offset(l,h))?;
                    self.lines.push(format!("{n} := ({n} + 1) mod {};", offset(a,b)));
                    return Some(());
                }
                [0x80,0x3e,l,h,0,0x74,k,ref tail @ ..] => {
                    let flag = self.cell(offset(l,h), &["byte","shortint"])?;
                    (format!("{flag} <> 0"), k, tail)
                }
                [0xa1,l,h,0x31,0xd2,ref rhs @ ..] => {
                    let n = self.counter(offset(l,h))?;
                    let (d, test) = match *rhs {
                        [0xf7,0x36,a,b,ref t @ ..] => (self.cell(offset(a,b), &["word"])?.to_owned(), t),
                        [0xb9,a,b,0xf7,0xf1,ref t @ ..] if offset(a,b)>1 => (offset(a,b).to_string(), t),
                        _ => return None,
                    };
                    match *test {
                        [0x92,9,0xc0,0x75,k,ref tail @ ..] => (format!("{n} mod {d} = 0"), k, tail),
                        [0x92,9,0xc0,0x74,7,0x80,0x3e,a,b,0,0x75,k,ref tail @ ..] => {
                            let flag = self.cell(offset(a,b), &["byte","shortint"])?;
                            (format!("({n} mod {d} = 0) or ({flag} = 0)"), k, tail)
                        }
                        _ => return None,
                    }
                }
                _ => return None,
            };
            if skip > 127 { return None }
            let (yes, after) = rest.split_at_checked(skip as usize)?;
            let join = end - after.len() as i64;
            self.lines.push(format!("if {condition} then begin"));
            if let [body @ .., 0xeb, len] = yes {
                if *len > 127 { return None }
                self.block(body, join - 2, depth + 1)?;
                self.lines.push("end else begin".into());
                let (no, tail) = after.split_at_checked(*len as usize)?;
                self.block(no, join + i64::from(*len), depth + 1)?;
                code = tail;
            } else {
                self.block(yes, join, depth + 1)?;
                code = after;
            }
            self.lines.push("end;".into());
        }
        Some(())
    }
}

pub(super) fn lift(insns: &[MInsn], ctx: &SpanCtx, returns: &HashMap<i64,i64>) -> Option<(Vec<String>, Views)> {
    let code: Vec<_> = insns.iter().flat_map(|i| i.raw.iter().copied()).collect();
    if !matches!(code.as_slice(), [..,0xf7,0xf1,0x92,0xa3,_,_]) { return None }
    let mut handler = Handler {ctx, returns, views: vec![], lines: vec![]};
    handler.block(&code, insns.last()?.end(), 0)?;
    Some((handler.lines,handler.views))
}

#[test]
fn closed_counter_requires_matching_store() {
    let mut ctx = SpanCtx::default();
    ctx.program_gaps.insert(32, 4);
    let mut code = [0xa1,32,0,0x40,0x31,0xd2,0xb9,100,0,0xf7,0xf1,0x92,0xa3,32,0];
    let run = |bytes: &[u8]| lift(&crate::s6::disassemble_rs(bytes, 0, &Default::default()), &ctx, &HashMap::new());
    assert_eq!(run(&code).unwrap().0, ["Tick0020 := (Tick0020 + 1) mod 100;"]);
    code[13] += 1;
    assert!(run(&code).is_none());
}
