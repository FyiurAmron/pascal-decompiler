//! Word port transfers. TPC loads AX before DX for constant output ports.
use super::frame_scale::frame_operand;
use crate::s1b::Engine;

impl Engine {
    pub(super) fn word_port(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus { return None; }
        let code = self.insns.get(pos as usize..)?;
        let [first, second, ..] = code else { return None };
        let (count, line) = if let &[0xba, lo, hi] = first.raw.as_slice() {
            if hi == 0 || second.raw != [0xed] { return None; }
            let dest = self.scalar_slot(frame_operand(code.get(2)?, 0x89)?, "word")?;
            let port = u16::from_le_bytes([lo, hi]);
            (3, format!("  {dest} := PortW[${port:04X}];"))
        } else {
            let (count, port) = match second.raw.as_slice() {
                &[0xe7, port] => (2, u16::from(port)),
                &[0xba, lo, hi] if hi != 0 && code.get(2)?.raw == [0xef] =>
                    (3, u16::from_le_bytes([lo, hi])),
                _ => return None,
            };
            let value = match first.raw.as_slice() {
                &[0xb8, lo, hi] if lo != 0 || hi != 0 =>
                    format!("${:04X}", u16::from_le_bytes([lo, hi])),
                [0x31, 0xc0] => "0".into(),
                _ => self.scalar_slot(frame_operand(first, 0x8b)?, "word")?,
            };
            (count, format!("  PortW[${port:04X}] := {value};"))
        };
        if code[1..count].iter().any(|i| self.label_addrs.contains(&i.addr)) { return None; }
        let stop = self.straight_group(pos, count)?;
        if stop != pos + count as i64 { return None; }
        self.commit_line(pos, stop, line)
    }
}
