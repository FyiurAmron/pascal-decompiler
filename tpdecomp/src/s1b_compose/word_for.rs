//! `for` with an Integer counter as TPC 5.x compiles it.
//!
//! TPC evaluates and saves a bound that is no constant first, compares the start value in AX
//! with it, stores the counter and jumps over the increment to the body.

use super::word_scan::Scan;
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s6::MInsn;

struct Header {
    start: String,
    bound: Bound,
    down: bool,
    signed: bool,
    /// The ModRM byte and the displacement of the counter.
    counter: Vec<u8>,
    /// Where the first comparison skips the loop to.
    exit: Option<i64>,
}

enum Bound {
    Constant(i64),
    /// The displacement and the depth of the saved word.
    Saved(Vec<u8>, i64),
}

impl Bound {
    /// The bound that `insn` compares AX with.
    fn of(insn: &MInsn) -> Option<Self> {
        match insn.raw.as_slice() {
            &[0x3d, low, high] => Some(Self::Constant(i64::from(i16::from_le_bytes([low, high])))),
            _ => frame_word(insn, 0x3b).map(|depth| Self::Saved(insn.raw.clone(), depth)),
        }
    }

    /// The comparison of the counter at the end of the loop.
    fn latch(&self, counter: &[u8]) -> Vec<Vec<u8>> {
        match self {
            Self::Constant(value) => {
                let modrm = [counter[0] | 0x38];
                vec![match i8::try_from(*value) {
                    Ok(value) => [&[0x83], &modrm[..], &counter[1..], &[value as u8]].concat(),
                    Err(_) => [&[0x81], &modrm[..], &counter[1..], &(*value as i16).to_le_bytes()].concat(),
                }]
            }
            Self::Saved(compare, _) => {
                let load = if counter[0] == 6 { [&[0xa1], &counter[1..]].concat() } else { [&[0x8b], counter].concat() };
                vec![load, compare.clone()]
            }
        }
    }
}

/// The word at `[bp-depth]` that the instruction `op` accesses.
fn frame_word(insn: &MInsn, op: u8) -> Option<i64> {
    let displacement = match insn.raw.as_slice() {
        &[code, 0x46, low] if code == op => i64::from(low as i8),
        &[code, 0x86, low, high] if code == op => i64::from(i16::from_le_bytes([low, high])),
        _ => return None,
    };
    (!insn.reloc && displacement < 0).then_some(-displacement)
}

/// The conditional jump at `at` and the index behind it. TPC reaches a
/// distant target with the inverted jump over `jmp`.
fn branch(code: &[MInsn], at: usize) -> Option<(u8, i64, usize)> {
    let jump = code.get(at)?;
    let &[opcode @ 0x70..=0x7f, skip] = jump.raw.as_slice() else { return None };
    match code.get(at + 1) {
        Some(far) if skip == 3 && far.raw.first() == Some(&0xe9) => Some((opcode ^ 1, far.branch_target?, at + 2)),
        _ => Some((opcode, jump.branch_target?, at + 1)),
    }
}

impl Engine {
    /// The start value in AX is compared at `at`; `pos` begins its load.
    pub(super) fn word_for(&mut self, scan: &Scan, pos: i64, at: i64) -> Option<i64> {
        if !scan.stack.is_empty() || scan.low || scan.wide {
            return None;
        }
        let start = scan.ax.clone()?.plain();
        let bound = Bound::of(&self.insns[at as usize])?;
        let (guard, exit, next) = branch(&self.insns, at as usize + 1)?;
        let down = match guard {
            0x7f | 0x77 => false,
            0x7c | 0x72 => true,
            _ => return None,
        };
        let store = self.insns.get(next)?;
        let counter = match store.raw.as_slice() {
            [0xa3, address @ ..] => [&[0x06], address].concat(),
            [0x89, operand @ ..] if matches!(operand[0], 0x46 | 0x86) => operand.to_vec(),
            _ => return None,
        };
        if store.reloc {
            return None;
        }
        self.counted(Header { start: start.text, bound, down, signed: guard >= 0x7c, counter, exit: Some(exit) }, pos, next)
    }

    /// `for` from a constant to a constant, which needs no comparison.
    pub(super) fn constant_for(&mut self, pos: i64) -> Option<i64> {
        let [store, enter, step] = self.insns.get(pos as usize..pos as usize + 3)? else { return None };
        let [0xc7, counter @ .., low, high] = store.raw.as_slice() else { return None };
        if store.reloc || !matches!(counter, [0x06, _, _] | [0x46, _] | [0x86, _, _]) || enter.raw.first() != Some(&0xeb) {
            return None;
        }
        let down = step.raw.get(1)? & 0x38 == 8;
        let start = i64::from(i16::from_le_bytes([*low, *high]));
        // The last jump leads back to the step.
        let latch = self.jumpers.get(&step.addr)?.iter().copied().max()?;
        let latch = *self.by_addr.get(&latch)? as usize;
        let near = self.insns[latch].raw.first() == Some(&0x75);
        let compare = self.insns.get(latch.checked_sub(if near { 1 } else { 2 })?)?;
        let &[0x83, _, .., value] = compare.raw.as_slice() else { return None };
        let bound = Bound::Constant(i64::from(value as i8));
        self.counted(Header { start: start.to_string(), bound, down, signed: true, counter: counter.to_vec(), exit: None }, pos, pos as usize)
    }

    /// Commit the loop whose counter is stored at the index `next`.
    fn counted(&mut self, header: Header, pos: i64, next: usize) -> Option<i64> {
        let Header { start, bound, down, signed, counter, exit } = header;
        let [_, enter, step] = self.insns.get(next..next + 3)? else { return None };
        let count = [&[0xff, counter[0] | u8::from(down) << 3], &counter[1..]].concat();
        if enter.raw.first() != Some(&0xeb) || enter.branch_target != Some(step.end()) || step.raw != count {
            return None;
        }
        let (step, body) = (step.addr, step.end());
        // The end of the loop: compare the counter with the bound, count on.
        let end = match exit {
            Some(exit) if exit != self.ctx.body_end || self.by_addr.contains_key(&exit) => *self.by_addr.get(&exit)? as usize,
            Some(_) => self.insns.len(),
            None => {
                let latch = self.jumpers.get(&step)?.iter().copied().max()?;
                *self.by_addr.get(&latch)? as usize + 1
            }
        };
        let compare = bound.latch(&counter);
        let tail = [2, 1].into_iter().find_map(|jumps| {
            let tail = end.checked_sub(compare.len() + jumps).filter(|&tail| tail >= next + 3)?;
            let code = &self.insns[tail..tail + compare.len()];
            (code.iter().map(|insn| insn.raw.as_slice()).eq(compare.iter().map(Vec::as_slice))
                && branch(&self.insns, tail + compare.len()) == Some((0x75, step, end))).then_some(tail)
        })?;
        let exit = self.insns[end - 1].end();
        let entry = self.insns[pos as usize].addr;
        // The statement before saves a bound that is no constant.
        let (head, limit, depth) = match bound {
            Bound::Constant(value) => (entry, value.to_string(), None),
            Bound::Saved(_, depth) => {
                // A frame retry must leave the saved limit explicit.
                if self.ctx.explicit_saved_bounds { return None; }
                let (&head, (_, lines)) = self.found.flats.iter().find(|(_, (stop, _))| *stop == entry)?;
                let (name, _) = self.ctx.frame_locals.get(&depth)?;
                (head, lines.join("").strip_prefix(&format!("  {name} := "))?.strip_suffix(';')?.to_owned(), Some(depth))
            }
        };
        let control: Vec<_> = (pos..next as i64 + 3).chain(tail as i64..end as i64).collect();
        if control.iter().any(|at| self.consumed.contains(at)) || self.jumpers.iter().any(|(&target, origins)| {
            head < target && target < exit && origins.iter().any(|origin| !(head..exit).contains(origin))
        }) {
            return None;
        }
        let target = self.word_operand(&mut Scan::default(), &counter, true)?;
        let (word, tail) = (if down { "downto" } else { "to" }, self.insns[tail].addr);
        let header = format!("  for {} := {start} {word} {limit} do", target.text);
        if header.len() > STATEMENT_CAP {
            return None;
        }
        let local = match *counter.as_slice() {
            [0x46, low] => Some(-i64::from(low as i8)),
            [0x86, low, high] => Some(-i64::from(i16::from_le_bytes([low, high]))),
            _ => None,
        };
        if depth.is_some() {
            self.found.flats.shift_remove(&head);
        }
        self.found.fors.insert(head, (body, tail, exit, header, local, signed, depth));
        self.consumed.extend(control);
        Some(next as i64 + 3)
    }
}
