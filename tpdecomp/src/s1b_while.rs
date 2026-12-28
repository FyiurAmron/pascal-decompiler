//! Recover `while` loops of the main block.
//!
//! TPC tests the condition at the top and leaves the loop with one
//! conditional jump; the body ends with a jump back to the test:
//!
//! ```text
//! top:  <test>; j<not condition> exit
//!       <body>
//!       jmp top
//! exit:
//! ```

use crate::s1a;
use crate::s1b::{Engine, RowVerdict, STATEMENT_CAP};
use crate::s1b_help;
use crate::x86_ids::{X86_INS_CALL, X86_INS_JE, X86_INS_JMP, X86_INS_JNE};

impl Engine {
    /// Commit `while C do` with the jump back as part of the loop.
    pub fn attempt_main_while(&mut self, pos: i64) -> RowVerdict {
        let Some((text, exit, length)) = self.while_condition(pos) else { return RowVerdict::Next };
        let Some(stop) = self.take(pos, length) else { return RowVerdict::Next };
        let top = self.insns[pos as usize].addr;
        let header_stop = self.insns[stop as usize - 1].end();
        let Some(back) = self.loop_back(top, header_stop, exit) else { return RowVerdict::Next };
        let statement = format!("  while {text} do");
        if statement.len() > STATEMENT_CAP || self.cond_crossed(top, exit) || self.consumed.contains(&back) {
            return RowVerdict::Next;
        }
        self.consumed.extend(pos..stop);
        self.consumed.insert(back);
        self.found.dropped.insert(back);
        self.found.conds.insert(top, (exit, statement, header_stop));
        RowVerdict::Commit(stop)
    }

    /// The test at `pos`: its condition, the exit and its length in bytes.
    fn while_condition(&self, pos: i64) -> Option<(String, i64, i64)> {
        if let Some(got) = s1a::num_cond(&self.insns, pos, false).filter(|got| !got.5.ends_with("-over")) {
            let (exit, length) = (got.6, got.7);
            let first = s1a::if_cond_text(got, &self.variables_hm, &self.ctx.prefix)?;
            // Short-circuit conjunction: both false branches leave the loop.
            if self.ctx.compose {
                let next = self.take(pos, length)?;
                if let Some(rhs) = s1a::num_cond(&self.insns, next, false)
                    .filter(|r| r.6 == exit && !r.5.ends_with("-over"))
                {
                    let length = length + rhs.7;
                    let second = s1a::if_cond_text(rhs, &self.variables_hm, &self.ctx.prefix)?;
                    return Some((format!("({first}) and ({second})"), exit, length));
                }
            }
            return Some((first, exit, length));
        }
        let local = s1a::local_cmp_cond(&self.insns, pos);
        let is_local = local.is_some();
        if let Some(got) = local.or_else(|| s1a::param_cmp_cond(&self.insns, pos)) {
            let entry = s1b_help::word_ref_entry(&self.ctx, "frame", if is_local { -got.1 } else { got.1 })?;
            let owned = (got.0.to_owned(), got.1, got.2, got.3, got.4, got.5.clone(), got.6, got.7);
            let single = [(got.1, entry)].into_iter().collect();
            return Some((s1a::if_cond_text(owned, &single, "")?, got.6, got.7));
        }
        self.eof_condition(pos)
    }

    /// `Eof(F)` of a Text file, with the check of InOutRes if `$I+`.
    pub(crate) fn eof_condition(&self, pos: i64) -> Option<(String, i64, i64)> {
        let (file, _) = crate::m1::text_file_arm(&self.insns, pos)?;
        let mut at = pos + 3;
        if !self.helper_named(at, "eof") {
            return None;
        }
        at += 1;
        if self.helper_named(at, "io_check") {
            at += 1;
        } else if !self.ctx.io_bare {
            return None;
        }
        let [test, jump] = self.insns.get(at as usize..at as usize + 2)? else { return None };
        if test.reloc || test.raw != [0x08, 0xc0] || jump.reloc || jump.raw.len() != 2 {
            return None;
        }
        let negation = match jump.id {
            X86_INS_JNE => "not ",
            X86_INS_JE => "",
            _ => return None,
        };
        if self.standard_files.contains(&file) {
            return None;
        }
        let name = s1b_help::text_file_name(&self.ctx, file)?;
        let length = jump.end() - self.insns[pos as usize].addr;
        Some((format!("{negation}Eof({name})"), jump.branch_target?, length))
    }

    /// The position of the jump back to `top` that ends the body, if the
    /// body between `header_stop` and `exit` belongs to the loop alone.
    pub(crate) fn loop_back(&self, top: i64, header_stop: i64, exit: i64) -> Option<i64> {
        self.checked_loop_back(top, header_stop, exit, None)
    }

    // A long conditional exit has one short branch over the near JMP.
    pub(crate) fn checked_loop_back(
        &self, top: i64, header_stop: i64, exit: i64, skip: Option<i64>,
    ) -> Option<i64> {
        // The loop can end the block, whose epilogue is not decoded.
        let exit_pos = match self.by_addr.get(&exit) {
            Some(&exit_pos) => exit_pos,
            None if exit == self.ctx.body_end => self.insns.len() as i64,
            None => return None,
        };
        let back = exit_pos - 1;
        let jump = self.insns.get(back as usize)?;
        let header_end = *self.by_addr.get(&header_stop)?;
        if exit <= header_stop || back < header_end || jump.reloc || jump.id != X86_INS_JMP
            || jump.branch_target != Some(top) || s1a::shortenable_jump(jump)
        {
            return None;
        }
        // The jump back enters the test, and so may jumps from earlier
        // statements that end at the loop.
        let origins = self.jumpers.get(&top).map(Vec::as_slice).unwrap_or_default();
        if !origins.contains(&jump.addr) || origins.iter().any(|&origin| origin != jump.addr && origin > top) {
            return None;
        }
        let first = self.by_addr[&top];
        for (index, ins) in self.insns.iter().enumerate().take(back as usize).skip(first as usize + 1) {
            let inside = index as i64 >= header_end;
            if let Some(target) = ins.branch_target.filter(|_| ins.id != X86_INS_CALL) {
                if inside && !(header_stop..=jump.addr).contains(&target) {
                    return None;
                }
            }
            let origins = self.jumpers.get(&ins.addr).map(Vec::as_slice).unwrap_or_default();
            if origins.iter().any(|&origin| {
                !(ins.addr == header_stop && Some(origin) == skip)
                    && (!inside || origin < header_stop || origin >= jump.addr)
            }) {
                return None;
            }
        }
        Some(back)
    }
}
