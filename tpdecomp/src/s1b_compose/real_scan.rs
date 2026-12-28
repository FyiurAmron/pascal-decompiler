//! Real operands of the TPC 5.x statement scan.
//!
//! A Real is three words: the first operand in AX, BX and DX, the second in
//! CX, SI and DI. System routines combine them and leave the result in the
//! first registers. `Trunc` and `Round` return a LongInt in DX:AX.

use super::word_scan::{Scan, Value, ATOM, PRODUCT, SUM};
use super::{word, Scalar, Slot};
use crate::s1b::Engine;
use crate::s1b_help;
use crate::s6::MInsn;

/// Where one word of a Real comes from or goes to.
#[derive(Clone, Copy, PartialEq)]
enum Part {
    Constant(i64),
    /// The addressing mode of a ModRM byte and the displacement.
    Memory(u8, i64),
}

/// The addressing mode and the displacement of `operand`.
fn memory(operand: &[u8]) -> Option<Part> {
    let (&modrm, displacement) = operand.split_first()?;
    let mode = modrm & 0x07;
    Some(match (modrm >> 6, mode, displacement) {
        (0, 6, &[low, high]) => Part::Memory(0xff, word(low, high)),
        (1, _, &[low]) => Part::Memory(mode, i64::from(low as i8)),
        // A global array has an unsigned address, a local one a signed offset.
        (2, 5, &[low, high]) => Part::Memory(mode, word(low, high)),
        (2, _, &[low, high]) => Part::Memory(mode, i64::from(i16::from_le_bytes([low, high]))),
        _ => return None,
    })
}

/// The general register that `insn` loads, and the source.
fn load(insn: &MInsn) -> Option<(u8, Part)> {
    if insn.reloc {
        return None;
    }
    match insn.raw.as_slice() {
        &[0xa1, low, high] => Some((0, Part::Memory(0xff, word(low, high)))),
        &[op @ 0xb8..=0xbf, low, high] => Some((op & 7, Part::Constant(word(low, high)))),
        &[0x31 | 0x33, modrm] if modrm >= 0xc0 && modrm & 7 == modrm >> 3 & 7 => Some((modrm & 7, Part::Constant(0))),
        [0x8b, operand @ ..] if operand[0] < 0xc0 => Some((operand[0] >> 3 & 7, memory(operand)?)),
        _ => None,
    }
}

/// The general register that `insn` stores, and the destination.
fn store(insn: &MInsn) -> Option<(u8, Part)> {
    if insn.reloc {
        return None;
    }
    match insn.raw.as_slice() {
        &[0xa3, low, high] => Some((0, Part::Memory(0xff, word(low, high)))),
        [0x89, operand @ ..] if operand[0] < 0xc0 => Some((operand[0] >> 3 & 7, memory(operand)?)),
        _ => None,
    }
}

const FIRST: [u8; 3] = [0, 3, 2];
const SECOND: [u8; 3] = [1, 6, 7];

fn literal(words: [i64; 3]) -> Value {
    let bytes: Vec<_> = words.iter().flat_map(|&word| (word as u16).to_le_bytes()).collect();
    let text = s1b_help::real_literal(&bytes);
    let level = if text.starts_with('-') { SUM } else { ATOM };
    Value { level, ..Value::atom(text, "real") }
}

/// An arithmetic operation on Reals. An Integer operand was converted.
fn arithmetic(left: Value, op: &str, right: Value) -> Value {
    let level = if matches!(op, "*" | "/") { PRODUCT } else { SUM };
    let text = format!("{} {op} {}", left.operand(level, false), right.operand(level, true));
    Value { level, ..Value::atom(text, "real") }
}

impl Engine {
    /// Three consecutive words of one Real, and the first of them.
    fn real_parts(&self, at: i64, registers: [u8; 3], read: fn(&MInsn) -> Option<(u8, Part)>) -> Option<Part> {
        let insns = self.insns.get(at as usize..at as usize + 3)?;
        let mut parts = Vec::new();
        for (insn, register) in insns.iter().zip(registers) {
            parts.push(read(insn).filter(|&(own, _)| own == register)?.1);
        }
        match (parts[0], parts[1], parts[2]) {
            (Part::Memory(mode, low), middle, high) => (middle == Part::Memory(mode, low + 2)
                && high == Part::Memory(mode, low + 4)).then_some(parts[0]),
            _ => None,
        }
    }

    fn real_operand(&self, scan: &mut Scan, part: Part) -> Option<Value> {
        let Part::Memory(mode, displacement) = part else { return None };
        let named = |value: Option<Scalar>| value.map(|value| Value::atom(value.text, "real"));
        match mode {
            0xff => named(self.compose_cell(displacement, &["real"])),
            6 => named(self.compose_local(displacement, &["real"])),
            5 | 3 => {
                let index = scan.di.clone()?;
                let (text, view, kind) = if mode == 5 {
                    self.word_element(&index, displacement, "real")?
                } else {
                    self.frame_element(&index, displacement, "real")?
                };
                scan.di = None;
                if !scan.views.contains(&view) {
                    scan.views.push(view);
                }
                Some(Value::atom(text, kind))
            }
            _ => None,
        }
    }

    /// Follow a Real operation at `at`: `None` if there is none, else the
    /// number of instructions, and the statement that a store completes.
    pub(super) fn real_step(&self, scan: &mut Scan, at: i64) -> Option<(i64, Option<String>)> {
        let insn = self.insns.get(at as usize)?;
        let raw = |step: i64| self.insns.get((at + step) as usize).filter(|insn| !insn.reloc).map(|insn| insn.raw.as_slice());
        for (registers, first) in [(FIRST, true), (SECOND, false)] {
            let constants: Option<Vec<_>> = (0..3).map(|step| match load(self.insns.get((at + step) as usize)?)? {
                (register, Part::Constant(value)) if register == registers[step as usize] => Some(value),
                _ => None,
            }).collect();
            let value = if let Some(words) = constants {
                Some(literal([words[0], words[1], words[2]]))
            } else {
                self.real_parts(at, registers, load).and_then(|part| self.real_operand(scan, part))
            };
            if let Some(value) = value {
                if first {
                    scan.real = Some(value);
                    (scan.ax, scan.bx, scan.dx, scan.low, scan.wide) = (None, None, None, false, false);
                } else {
                    scan.other = Some(value);
                    (scan.cx, scan.si, scan.di) = (None, None, None);
                }
                return Some((3, None));
            }
        }
        if let Some(part) = scan.real.as_ref().and_then(|_| self.real_parts(at, FIRST, store)) {
            let target = self.real_operand(scan, part)?;
            return Some((3, Some(format!("  {} := {};", target.text, scan.real.take()?.text))));
        }
        // An assigned constant needs no registers.
        if let Some(words) = (0..3).map(|step| match raw(step)? {
            [0xc7, operand @ .., low, high] if operand[0] & 0x38 == 0 => Some((memory(operand)?, word(*low, *high))),
            _ => None,
        }).collect::<Option<Vec<_>>>() {
            if let (Part::Memory(mode, low), true) = (words[0].0, scan.stack.is_empty()) {
                if words[1].0 == Part::Memory(mode, low + 2) && words[2].0 == Part::Memory(mode, low + 4) {
                    let target = self.real_operand(scan, words[0].0)?;
                    let value = literal([words[0].1, words[1].1, words[2].1]);
                    return Some((3, Some(format!("  {} := {};", target.text, value.text))));
                }
            }
        }
        match (raw(0), raw(1), raw(2)) {
            (Some([0x52]), Some([0x53]), Some([0x50])) if scan.real.is_some() => {
                scan.stack.push(Slot::Real(scan.real.take()?.text));
                return Some((3, None));
            }
            (Some([0x59]), Some([0x5e]), Some([0x5f])) | (Some([0x58]), Some([0x5b]), Some([0x5a])) => {
                if let Some(Slot::Real(text)) = scan.stack.last().cloned() {
                    scan.stack.pop();
                    let level = if super::word_scan::compound(&text) || text.starts_with('-') { SUM } else { ATOM };
                    let value = Value { level, ..Value::atom(text, "real") };
                    if insn.raw == [0x59] { scan.other = Some(value) } else { scan.real = Some(value) }
                    return Some((3, None));
                }
            }
            // Negation leaves zero alone.
            (Some([0x08 | 0x0a, 0xc0]), Some([0x74, 3]), Some([0x80, 0xf6, 0x80])) if scan.real.is_some() => {
                let value = scan.real.take()?;
                let text = format!("-{}", value.operand(ATOM, true));
                scan.real = Some(Value { level: SUM, ..Value::atom(text, "real") });
                scan.inner = self.insns[at as usize + 2].end() + 1;
                return Some((3, None));
            }
            // LongInt sums: X + Trunc(R) with the first term saved in BX:CX.
            (Some([0x8b, 0xc8]), Some([0x8b, 0xda]), _) if scan.long.is_some() => {
                scan.saved = scan.long.take();
                return Some((2, None));
            }
            (Some([0x03, 0xc1]), Some([0x13, 0xd3]), _) if scan.wide && scan.saved.is_some() => {
                let (left, right) = (scan.ax.take()?.plain(), scan.saved.take()?);
                let text = format!("{} + {}", left.operand(SUM, false), right.operand(SUM, true));
                scan.long = Some(Value { level: SUM, ..Value::atom(text, "longint") });
                scan.wide = false;
                return Some((2, None));
            }
            _ => {}
        }
        // An Integer variable takes the low word.
        if let Some((0, Part::Memory(..))) = store(insn).filter(|_| scan.long.is_some()) {
            let operand = if insn.raw[0] == 0xa3 { [&[6], &insn.raw[1..]].concat() } else { insn.raw[1..].to_vec() };
            let target = self.word_operand(scan, &operand, true)?;
            return Some((1, Some(format!("  {} := {};", target.text, scan.long.take()?.text))));
        }
        self.real_call(scan, insn).map(|()| (1, None))
    }

    /// The name of the System routine that `insn` calls.
    pub(super) fn system_routine(&self, insn: &MInsn) -> Option<&str> {
        let (segment, offset) = insn.far_call?;
        self.ctx.helpers.get(&offset).filter(|_| Some(segment) == self.ctx.system_seg).map(|helper| helper.name.as_str())
    }

    fn real_call(&self, scan: &mut Scan, insn: &MInsn) -> Option<()> {
        let operator = match self.system_routine(insn)? {
            "real_add" => "+",
            "real_sub" => "-",
            "real_mul" => "*",
            "real_div" => "/",
            "int_to_real" => {
                // DX:AX is an extended Integer or a zero-extended Word.
                let value = scan.ax.take()?.plain();
                let zero = scan.dx.take().is_some_and(|high| high.constant() == Some(0));
                if !(std::mem::take(&mut scan.wide) || zero && value.kind != "integer") {
                    return None;
                }
                scan.real = Some(Value { kind: "real".into(), ..value });
                return Some(());
            }
            name @ ("real_trunc" | "real_round") => {
                let function = if name == "real_trunc" { "Trunc" } else { "Round" };
                let value = scan.real.take()?;
                scan.long = Some(Value::atom(format!("{function}({})", value.text), "longint"));
                scan.function = true;
                return Some(());
            }
            _ => return None,
        };
        scan.real = Some(arithmetic(scan.real.take()?, operator, scan.other.take()?));
        Some(())
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use crate::compiler_profile::CompilerProfile;
    use crate::s1b::{Engine, SpanCtx};

    #[test]
    fn a_real_constant_is_three_words() {
        // mov word ptr [100],0080h; mov word ptr [102],0; mov word ptr [104],0
        let code = [0xc7, 6, 0, 1, 0x80, 0, 0xc7, 6, 2, 1, 0, 0, 0xc7, 6, 4, 1, 0, 0];
        let mut ctx = SpanCtx { profile: CompilerProfile::TP50, body_end: code.len() as i64, ..Default::default() };
        ctx.variables.insert(0x100, ("G0100".into(), "real".into()));
        let mut e = Engine::new(CompilerProfile::TP50.decode(&code, 0, &Default::default()), ctx, false);
        assert_eq!(e.word_statement(0, false), Some(3));
        assert_eq!(e.found.flats[0].1, ["  G0100 := 0.5;"]);
    }
}
