//! Unit procedures can pass consecutive Word locals directly even when
//! the full expression scan is disabled. Adjacent pushes at decreasing
//! BP displacements are separate arguments when the stock interface says so.

use super::{displacement, Engine, Machine, Scalar, Slot, Step};
use crate::x86_ids::X86_INS_LCALL;

impl Engine {
    pub(crate) fn frame_stock_call(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.rtl_safe || self.ctx.sigs.is_empty()
            || !matches!(self.insns.get(pos as usize)?.raw.as_slice(), [0xff, 0x76 | 0xb6, ..])
        {
            return None;
        }
        let mut machine = Machine::default();
        for at in pos..(pos + 48).min(self.insns.len() as i64) {
            let ins = &self.insns[at as usize];
            if ins.reloc {
                if ins.id != X86_INS_LCALL || ins.raw.len() != 5 {
                    return None;
                }
                let (segment, offset) = ins.far_call?;
                let Step::Done(line) = self.compose_stock_call(&mut machine, segment, offset)? else {
                    return None;
                };
                return self.commit_line(pos, at + 1, line);
            }
            let value = match ins.raw.as_slice() {
                [0xff, 0x76 | 0xb6, ..] => {
                    let disp = displacement(&ins.raw, 2).filter(|&d| d < 0)?;
                    self.compose_local(disp, &["word", "integer"])?
                }
                [0x6a, n] if *n < 128 => {
                    Scalar { text: n.to_string(), kind: "number".into() }
                }
                _ => return None,
            };
            machine.stack.push(Slot::Word(value));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SigMirror;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn engine() -> Engine {
        let code = [0xff, 0x76, 0xfe, 0xff, 0x76, 0xfc, 0xff, 0x76, 0xfa,
            0x6a, 0, 0x9a, 4, 0, 8, 0];
        let mut ctx = SpanCtx {
            g_plus: true, rtl_safe: true, body_end: code.len() as i64, ..Default::default()
        };
        for (depth, name) in [(2, "Hour"), (4, "Minute"), (6, "Second")] {
            ctx.frame_locals.insert(depth, (name.into(), "word".into()));
        }
        ctx.entries.entry(8).or_default().insert(4, "SetTime".into());
        ctx.sigs.entry(8).or_default().insert(4, SigMirror {
            name: "SetTime".into(), unit: "Dos".into(), entry: 7, nargs: 4,
            params: vec![(0x13e, 2); 4], arg_bytes: Some(8), result_tag: None,
            returns_bool: false, build: "7.0".into(), source: "DOS.TPU".into(),
        });
        Engine::new(crate::s6::disassemble_rs(&code, 0, &[14].into()), ctx, false)
    }

    #[test]
    fn adjacent_words_follow_stock_interface() {
        let mut e = engine();
        assert!(matches!(e.attempt_bundle_rows(0, false), RowVerdict::Commit(5)));
        assert_eq!(e.found.flats[&0], (16, vec!["  SetTime(Hour, Minute, Second, 0);".into()]));
    }

    #[test]
    fn require_closed_value_pushes() {
        for change in 0..4 {
            let mut e = engine();
            match change {
                0 => e.ctx.sigs.get_mut(&8).unwrap().get_mut(&4).unwrap().params[0].1 = 6,
                1 => e.ctx.frame_locals.get_mut(&4).unwrap().1 = "byte".into(),
                2 => e.insns[4].reloc = false,
                _ => { e.jumpers.insert(3, vec![16]); }
            }
            assert!(e.frame_stock_call(0).is_none());
            assert!(e.consumed.is_empty());
        }
    }
}
