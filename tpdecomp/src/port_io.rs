//! Byte ports addressed by a word variable plus a register offset.
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::word_ref_entry;

impl Engine {
    pub(super) fn port_io(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus { return None; }
        let code = self.insns.get(pos as usize..)?;
        let load = code.first()?;
        let (prefix, port) = match load.raw.as_slice() {
            [0xba, lo, hi] => (1, format!("Port[{}]", u16::from_le_bytes([*lo, *hi]))),
            [0xa1, lo, hi] => {
                let &[5, a, b] = code.get(1)?.raw.as_slice() else { return None };
                let offset = u16::from_le_bytes([a, b]);
                if code.get(2)?.raw != [0x8b, 0xd0] || !(3..=32767).contains(&offset) { return None; }
                let (base, kind) = word_ref_entry(&self.ctx, "mem", u16::from_le_bytes([*lo, *hi]).into())?;
                if !matches!(kind.as_str(), "integer" | "word") { return None; }
                (3, format!("Port[{base} + {offset}]"))
            }
            _ => return None,
        };
        let tail = &code[prefix..];
        let [io, next, ..] = tail else { return None };
        let (length, line) = match (io.raw.as_slice(), next.raw.as_slice()) {
            ([0xec], [0x24, mask]) => {
                let expected = match tail.get(2)?.raw.as_slice() {
                    [0x08, 0xc0] => 0,
                    [0x3c, n] if *n != 0 && n & mask == *n => *n,
                    _ => return None,
                };
                let back = tail.get(3)?;
                if !matches!(back.raw.as_slice(), [0x75, _]) || back.branch_target? != load.addr {
                    return None;
                }
                (4, format!("  repeat until {port} and {mask} = {expected};"))
            }
            ([0xb0, value], [0xee]) => (2, format!("  {port} := {value};")),
            ([0xec], [0x88, 0x46, 0xff]) => {
                if self.ctx.main_body || self.ctx.compose || self.ctx.frame_locals.contains_key(&1) {
                    return None;
                }
                (2, format!("  {} := Boolean({port});", self.unit_result_name(pos, "Boolean")?))
            }
            ([0x8a, 0x46, d], [0xee]) if (4..=127).contains(d) => {
                let (name, kind) = word_ref_entry(&self.ctx, "frame", (*d).into())?;
                if kind != "byte" { return None; }
                (2, format!("  {port} := {name};"))
            }
            _ => return None,
        };
        let count = prefix + length;
        if line.len() > STATEMENT_CAP || code[1..count].iter().any(|i| self.label_addrs.contains(&i.addr)) {
            return None;
        }
        let stop = self.straight_group(pos, count)?;
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::SpanCtx;

    fn scan(bytes: &[u8]) -> Engine {
        let mut ctx = SpanCtx {
            g_plus: true, bundle_rows: true, body_end: bytes.len() as i64,
            funct: Some("Boolean".into()), spans: vec![0], ..Default::default()
        };
        ctx.entries.entry(0).or_default().insert(0, "ReadByte".into());
        ctx.variables.insert(512, ("Base".into(), "integer".into()));
        Engine::new(crate::s6::disassemble_rs(bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn port_poll_requires_a_complete_back_edge() {
        let mut e = scan(b"\xa1\0\x02\x05\x0e\0\x8b\xd0\xec\x24\x80\x3c\x80\x75\xf1\
            \xa1\0\x02\x05\x0a\0\x8b\xd0\xec\x88\x46\xff");
        e.insns[6].branch_target = Some(3);
        assert_eq!(e.port_io(0), None);
        e.insns[6].branch_target = Some(0);
        assert_eq!(e.port_io(0), Some(7));
        assert_eq!(e.found.flats[&0].1, ["  repeat until Port[Base + 14] and 128 = 128;"]);
        assert_eq!(e.port_io(7), Some(12));
        assert_eq!(e.found.flats[&15].1, ["  ReadByte := Boolean(Port[Base + 10]);"]);
    }

    #[test]
    fn constant_port_and_output_byte() {
        let mut e = scan(b"\xba\xda\x03\xec\x24\x08\x08\xc0\x75\xf6\xa1\0\x02\x05\x06\0\x8b\xd0\xb0\0\xee");
        assert_eq!(e.port_io(0), Some(5));
        assert_eq!(e.found.flats[&0].1, ["  repeat until Port[986] and 8 = 0;"]);
        assert_eq!(e.port_io(5), Some(10));
        assert_eq!(e.found.flats[&10].1, ["  Port[Base + 6] := 0;"]);
    }

    #[test]
    fn private_input_requires_a_known_boolean_result() {
        let mut e = scan(b"\xa1\0\x02\x05\x0a\0\x8b\xd0\xec\x88\x46\xff");
        e.ctx.entries.clear();
        assert_eq!(e.port_io(0), None);
        e.ctx.results.insert(0, "Boolean".into());
        assert_eq!(e.port_io(0), Some(5));
        assert_eq!(e.found.flats[&0].1, ["  P0000 := Boolean(Port[Base + 10]);"]);
    }

    #[test]
    fn output_requires_a_byte_value_parameter() {
        let mut e = scan(b"\xa1\0\x02\x05\x0c\0\x8b\xd0\xec\x24\x80\x08\xc0\x75\xf1\
            \xa1\0\x02\x05\x0c\0\x8b\xd0\x8a\x46\x04\xee");
        assert_eq!(e.port_io(0), Some(7));
        assert_eq!(e.found.flats[&0].1, ["  repeat until Port[Base + 12] and 128 = 0;"]);
        assert_eq!(e.port_io(7), None);
        e.ctx.slots.push(crate::model::ParamSlotMirror {
            offset: 4, size: 2, typename: "Byte".into(), is_var: false, is_link: false,
            is_result: false, capacity: None,
        });
        assert_eq!(e.port_io(7), Some(12));
        assert_eq!(e.found.flats[&15].1, ["  Port[Base + 12] := A0;"]);
    }
}
