//! Text output with immediate field widths and LongInt heap queries.

use crate::s1b::Engine;
use crate::s1b_nest::StrOperand;
use crate::{m1, s1a, s1b_help};

impl Engine {
    // TPC saves the right operand in BX:CX before loading a constant
    // into DX:AX. Require both halves of the subtraction and the push.
    fn heap_output(&self, pos: i64) -> Option<(String, i64)> {
        let code = self.insns.get(pos as usize..)?;
        let mut text = if self.helper_named(pos, "mem_avail") {
            "MemAvail".to_owned()
        } else if self.helper_named(pos, "max_avail") {
            "MaxAvail".to_owned()
        } else {
            return None;
        };
        let mut push = 1;
        if code.get(1)?.raw == [0x8b, 0xc8] {
            let [_, save, low, high, sub, sbb] = code.get(1..7)? else { return None };
            let [0xb8, a, b] = low.raw[..] else { return None };
            let [0xba, c, d] = high.raw[..] else { return None };
            if save.raw != [0x8b, 0xda] || sub.raw != [0x2b, 0xc1] || sbb.raw != [0x1b, 0xd3] {
                return None;
            }
            let value = i32::from_le_bytes([a, b, c, d]);
            text = format!("{value} - {text}");
            push = 7;
        }
        let tail = code.get(1..push + 2)?;
        if tail.iter().any(|i| i.reloc) || code[push].raw != [0x52] || code[push + 1].raw != [0x50] {
            return None;
        }
        Some((text, pos + push as i64 + 2))
    }

    pub(super) fn gplus_write(&mut self, pos: i64) -> Option<i64> {
        let (file, skip) = m1::text_file_arm(&self.insns, pos)?;
        let name = s1b_help::text_file_name(&self.ctx, file)?;
        let prefix = s1a::file_argument(&self.standard_files, &name, file);
        let mut at = pos + skip;
        let mut args = Vec::new();
        let mut literals = Vec::new();
        let mut cost = 0.54;
        let title = loop {
            self.insns.get(at as usize)?;
            if self.helper_named(at, "text_writeln") {
                break "WriteLn";
            }
            if self.helper_named(at, "text_write_close") {
                break "Write";
            }
            let (mut text, width_at, helper) = if let Some((kind, key, _)) = m1::str_chain_arm(&self.insns, at) {
                let text = match kind {
                    "lit" => {
                        let bytes = self.ctx.record_text.get(&key)?;
                        literals.push(key);
                        s1b_help::pas_string_literal(bytes)
                    }
                    "mov" | "lea" => self.str_side_text(kind, &StrOperand::Int(key))?,
                    _ => return None,
                };
                cost += 7.51;
                (text, at + 3, "text_write_str")
            } else {
                let (text, next) = self.heap_output(at)?;
                cost += 9.0;
                (text, next, "text_write_long")
            };
            let width = s1b_help::push_immediate(self.insns.get(width_at as usize)?)?;
            self.insns.get(width_at as usize + 1)?;
            if !self.helper_named(width_at + 1, helper) {
                return None;
            }
            if width != 0 {
                text.push_str(&format!(":{width}"));
            }
            args.push(text);
            at = width_at + 2;
        };
        if args.is_empty() {
            return None;
        }
        at += 1;
        let checked = self.insns.get(at as usize).is_some() && self.helper_named(at, "io_check");
        if checked == self.ctx.io_bare {
            return None;
        }
        at += i64::from(checked);
        let line = format!("  {title}({prefix}{});", args.join(", "));
        if line.len() > crate::s1b::STATEMENT_CAP {
            return None;
        }
        let start = self.insns[pos as usize].addr;
        let length = self.insns[at as usize - 1].end() - start;
        if self.take_rtl(pos, length)? != at
            || self.insns[pos as usize + 1..at as usize].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        for offset in literals {
            self.note_literal(offset);
        }
        if !checked {
            self.ctx.i_minus.push(true);
        }
        self.found.write_costs.insert(start, cost);
        self.commit_flat(pos, at, line);
        Some(at)
    }
}
