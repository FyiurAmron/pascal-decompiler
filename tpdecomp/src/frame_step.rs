//! Inc and Dec of a frame word by another frame word or a literal.
use super::frame_scale::{frame_operand, update_flags_dead};
use crate::s1b::Engine;

impl Engine {
    pub(super) fn frame_step(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let first = code.first()?;
        let (count, dest, subtract, step) = match first.raw.as_slice() {
            [0x8b, ..] => {
                let op = code.get(1)?;
                let opcode @ (0x01 | 0x29) = *op.raw.first()? else { return None };
                let dest = frame_operand(op, opcode)?;
                let src = frame_operand(first, 0x8b)?;
                let value = self.scalar_slot(src, "word")?;
                (2, dest, opcode == 0x29, value)
            }
            // A step of one uses INC/DEC, not ADD/SUB.
            &[0x83, mode @ (0x46 | 0x6e), disp, value @ 2..=127] => {
                (1, i64::from(disp as i8), mode == 0x6e, value.to_string())
            }
            _ => return None,
        };
        if !update_flags_dead(&code[count..], true)
            || code[1..count].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let name = self.scalar_slot(dest, "word")?;
        let verb = if subtract { "Dec" } else { "Inc" };
        let stop = self.straight_group(pos, count)?;
        if stop != pos + count as i64 { return None; }
        self.commit_line(pos, stop, format!("  {verb}({name}, {step});"))
    }
}
