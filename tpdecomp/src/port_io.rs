//! Byte ports addressed by constants or a word variable plus an offset.
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::word_ref_entry;

impl Engine {
    // Ports below 256 are encoded in IN/OUT itself, without loading DX.
    fn immediate_port(&mut self, pos: i64) -> Option<i64> {
        let [first, second, ..] = self.insns.get(pos as usize..)? else { return None };
        let line = match (first.raw.as_slice(), second.raw.as_slice()) {
            ([0xb0, value], [0xe6, port]) => format!("  Port[{port}] := {value};"),
            ([0xb8, lo, hi], [0xe6, port]) => {
                // TPC folds Lo(literal) to an AL load. An offset expression
                // materializes AX, keeping AH live for a later exchange.
                let value = u16::from_le_bytes([*lo, *hi]);
                if value == 0 { return None } // XOR AX,AX
                format!("  Port[{port}] := Lo(Ofs(Ptr(0, ${value:04X})^));")
            }
            ([0xa1, lo, hi], [0xe6, port]) => {
                let addr = u16::from_le_bytes([*lo, *hi]);
                let (src, kind) = word_ref_entry(&self.ctx, "mem", addr.into())?;
                if !matches!(kind.as_str(), "integer" | "word") { return None }
                // TPC narrows Lo(src) to an AL load. Dividing by one keeps
                // the AX load without emitting a divide, preserving AH.
                format!("  Port[{port}] := Lo({src} div 1);")
            }
            ([0x8a, 0x46, d], [0xe6, port]) => {
                let src = self.scalar_slot(i64::from(*d as i8), "byte")?;
                format!("  Port[{port}] := {src};")
            }
            ([0xe4, port], [0x88, 0x46, d]) => {
                let dst = self.scalar_slot(i64::from(*d as i8), "byte")?;
                format!("  {dst} := Port[{port}];")
            }
            _ => return None,
        };
        if self.label_addrs.contains(&second.addr) { return None }
        let stop = self.straight_group(pos, 2)?;
        self.commit_line(pos, stop, line)
    }

    // For a constant port TPC evaluates the source byte before loading DX.
    fn constant_output(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let (value, at) = match code.first()?.raw.as_slice() {
            [0xb0, value] => (value.to_string(), 1),
            [0x8a, ..] if code.get(1)?.raw.first() == Some(&0xba) => {
                let d = super::frame_scale::frame_operand(&code[0], 0x8a)?;
                (self.scalar_slot(d, "byte")?, 1)
            }
            [0x8b, 0xbe, lo, hi] => {
                let depth = -i64::from(i16::from_le_bytes([*lo, *hi]));
                let &[0x8a, 0x83, a, b] = code.get(1)?.raw.as_slice() else { return None };
                let base = -i64::from(i16::from_le_bytes([a, b]));
                let (counter, kind) = self.ctx.frame_locals.get(&depth)?;
                let (buffer, _) = self.ctx.frame_buffers.get(&base)?;
                if depth <= 128 || base <= 128 || kind != "word" { return None }
                (format!("{buffer}[{counter}]"), 2)
            }
            _ => return None,
        };
        let &[0xba, lo, hi] = code.get(at)?.raw.as_slice() else { return None };
        let port = u16::from_le_bytes([lo, hi]);
        if port < 256 || code.get(at + 1)?.raw != [0xee]
            || code[1..at + 2].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let stop = self.straight_group(pos, at + 2)?;
        self.commit_line(pos, stop, format!("  Port[{port}] := {value};"))
    }

    pub(super) fn port_io(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus { return None; }
        if let Some(stop) = self.immediate_port(pos) { return Some(stop) }
        if let Some(stop) = self.constant_output(pos) { return Some(stop) }
        let code = self.insns.get(pos as usize..)?;
        let (body, start) = match code.first()?.raw.as_slice() {
            [0x83, 0x06, a, b, 1] => {
                let &[0x83, 0x16, c, d, 0] = code.get(1)?.raw.as_slice() else { return None };
                let name = self.paired_long_target(
                    u16::from_le_bytes([*a, *b]).into(), u16::from_le_bytes([c, d]).into(),
                )?;
                (format!(" Inc({name})"), 2)
            }
            _ => (String::new(), 0),
        };
        let load = code.get(start)?;
        let (prefix, port) = match load.raw.as_slice() {
            [0xba, lo, hi] => {
                let port = u16::from_le_bytes([*lo, *hi]);
                if start != 0 && port < 256 { return None }
                (start + 1, format!("Port[{port}]"))
            }
            [0xa1, lo, hi] if start == 0 => {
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
                if !matches!(back.raw.as_slice(), [0x75, _]) || back.branch_target? != code[0].addr {
                    return None;
                }
                (4, format!("  repeat{body} until {port} and {mask} = {expected};"))
            }
            _ if start != 0 => return None,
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

    fn packed_input() -> Engine {
        let mut e = scan(b"\x8a\x46\x06\xe6\x28\xe4\x29\x88\x46\xfe\
            \x8a\x46\xfe\x30\xe4\x99\xb9\x10\x00\xf7\xf9\x92\x8b\xd0\
            \x8a\x46\xfe\x30\xe4\xc1\xe8\x04\x6b\xc0\x0a\x03\xc2\x88\x46\xff");
        e.ctx.funct = Some("Byte".into());
        e.ctx.entries.clear();
        e.ctx.results.insert(0, "Byte".into());
        e.ctx.frame_locals.insert(2, ("PackedValue".into(), "byte".into()));
        e.ctx.slots.push(crate::model::ParamSlotMirror {
            offset: 6, size: 2, typename: "Byte".into(), is_var: false, is_link: false,
            is_result: false, capacity: None,
        });
        e
    }

    #[test]
    fn immediate_ports_and_scaled_result_are_separate_statements() {
        use crate::s1b::RowVerdict::Commit;
        let mut e = packed_input();
        assert_eq!(e.attempt_ptr_store(0), Commit(2));
        assert_eq!(e.attempt_ptr_store(2), Commit(4));
        assert_eq!(e.attempt_word_arith(4), Commit(17));
        assert_eq!(e.found.flats[&0].1, ["  Port[40] := A0;"]);
        assert_eq!(e.found.flats[&5].1, ["  PackedValue := Port[41];"]);
        assert_eq!(e.found.flats[&10].1, ["  P0000 := (PackedValue shr 4) * 10 + PackedValue mod 16;"]);
    }

    #[test]
    fn immediate_ports_and_scaled_result_require_typed_unbroken_operands() {
        let mut e = packed_input();
        e.ctx.slots[0].is_var = true;
        e.label_addrs.insert(7);
        assert_eq!(e.port_io(0), None);
        assert_eq!(e.port_io(2), None);
        for case in 0..6 {
            let mut e = packed_input();
            match case {
                0 => e.ctx.funct = Some("Boolean".into()),
                1 => e.insns[11].raw[2] = 0xfd,
                2 => e.insns[10].raw[1] = 0xd8,
                3 => e.insns[7].raw[1] = 0,
                4 => e.insns[14].reloc = true,
                _ => { e.label_addrs.insert(e.insns[13].addr); }
            }
            assert!(e.frame_scale(4).is_none());
        }
    }

    #[test]
    fn counted_poll_uses_paired_longint_accesses() {
        let mut e = scan(b"\x31\xc0\xa3\x10\x02\xa3\x12\x02\
            \x83\x06\x10\x02\x01\x83\x16\x12\x02\0\xba\x20\x03\xec\x24\x40\x3c\x40\x75\xec");
        e.ctx.long_gaps.insert(0x210);
        assert_eq!(crate::s1b_drive::drive_scan(&mut e, true), Some(true));
        assert_eq!(e.found.flats[&0].1, ["  F0210 := 0;"]);
        assert_eq!(e.found.flats[&8].1, ["  repeat Inc(F0210) until Port[800] and 64 = 64;"]);
    }

    #[test]
    fn counted_poll_needs_the_carry_and_the_complete_loop() {
        let mut e = scan(b"\x83\x06\x10\x02\x01\x83\x16\x12\x02\0\
            \xba\x20\x03\xec\x24\x40\x08\xc0\x75\xec");
        assert_eq!(e.port_io(0), None);
        e.ctx.variables.insert(0x210, ("Ticks".into(), "longint".into()));
        e.insns[1].raw[2] = 0x14;
        assert_eq!(e.port_io(0), None);
        e.insns[1].raw[2] = 0x12;
        e.insns[6].branch_target = Some(10);
        assert_eq!(e.port_io(0), None);
        e.insns[6].branch_target = Some(0);
        assert_eq!(e.port_io(0), Some(7));
        assert_eq!(e.found.flats[&0].1, ["  repeat Inc(Ticks) until Port[800] and 64 = 0;"]);
    }

    #[test]
    fn paired_clear_rejects_split_or_relocated_stores() {
        for case in 0..6 {
            let mut e = scan(b"\x31\xc0\xa3\x10\x02\xa3\x12\x02");
            e.ctx.long_gaps.insert(0x210);
            match case {
                0 => e.insns[2].raw[1] = 0x14,
                1 => e.insns[2].reloc = true,
                2 => e.ctx.long_gaps.clear(),
                3 => e.ctx.g_plus = false,
                4 => { e.ctx.unlifted_sites.insert(5); }
                _ => { e.label_addrs.insert(5); }
            }
            assert_eq!(crate::s1b_drive::drive_scan(&mut e, true), Some(true));
            assert!(e.found.flats.is_empty());
        }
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
    fn constant_output_leaves_the_following_dx_poll_intact() {
        use crate::s1b::RowVerdict::Commit;
        let mut e = scan(b"\x8a\x46\x06\xba\x20\x03\xee\x8b\x0e\0\x02\xec\xe2\xfd");
        e.ctx.slots.push(crate::model::ParamSlotMirror {
            offset: 6, size: 2, typename: "Byte".into(), is_var: false, is_link: false,
            is_result: false, capacity: None,
        });
        assert_eq!(e.attempt_ptr_store(0), Commit(3));
        assert_eq!(e.found.flats[&0].1, ["  Port[800] := A0;"]);
        assert_eq!(e.port_io(3), None);
    }

    #[test]
    fn constant_output_requires_a_typed_byte_and_unbroken_dx_load() {
        let mut e = scan(b"\x8a\x46\xfe\xba\x20\x03\xee");
        e.ctx.frame_locals.insert(2, ("Data".into(), "word".into()));
        assert_eq!(e.port_io(0), None);
        e.ctx.frame_locals.insert(2, ("Data".into(), "byte".into()));
        e.insns[1].raw[2] = 0;
        assert_eq!(e.port_io(0), None);
        e.insns[1].raw[2] = 3;
        e.insns[1].reloc = true;
        assert_eq!(e.port_io(0), None);
        e.insns[1].reloc = false;
        e.label_addrs.insert(6);
        assert_eq!(e.port_io(0), None);
        e.label_addrs.remove(&6);
        assert_eq!(e.port_io(0), Some(3));
        assert_eq!(e.found.flats[&0].1, ["  Port[800] := Data;"]);
    }

    #[test]
    fn immediate_output_preserves_the_word_load_for_a_following_exchange() {
        use crate::s1b::RowVerdict::Commit;
        for kind in ["integer", "word"] {
            let mut e = scan(b"\xa1\0\x02\xe6\x28\x86\xc4\xe6\x28");
            e.ctx.variables.insert(512, ("Data".into(), kind.into()));
            assert_eq!(e.attempt_ptr_store(0), Commit(2));
            assert_eq!(e.found.flats[&0].1, ["  Port[40] := Lo(Data div 1);"]);
            assert_eq!(e.port_io(2), None);
        }
    }

    #[test]
    fn immediate_word_load_requires_a_typed_global_and_unbroken_byte_output() {
        for case in 0..7 {
            let mut e = scan(b"\xa1\0\x02\xe6\x28");
            match case {
                0 => e.ctx.variables.clear(),
                1 => { e.ctx.variables.insert(512, ("Data".into(), "byte".into())); }
                2 => e.insns[0].reloc = true,
                3 => { e.label_addrs.insert(3); }
                4 => { e.jumpers.insert(3, vec![8]); }
                5 => e.insns[1].raw[0] = 0xe7,
                _ => e.ctx.g_plus = false,
            }
            assert_eq!(e.port_io(0), None);
        }
    }

    #[test]
    fn constant_offset_output_preserves_the_high_byte() {
        let mut e = scan(b"\xb8\x34\x5d\xe6\x40\x86\xc4\xe6\x40");
        assert_eq!(e.port_io(0), Some(2));
        assert_eq!(e.found.flats[&0].1, ["  Port[64] := Lo(Ofs(Ptr(0, $5D34)^));"]);
        assert_eq!(e.port_io(2), None);
        assert_eq!(scan(b"\xb8\0\0\xe6\x40").port_io(0), None);
        let mut e = scan(b"\xb8\xff\xff\xe6\x40");
        e.insns[0].reloc = true;
        assert_eq!(e.port_io(0), None);
    }

    #[test]
    fn immediate_output_leaves_repeated_out_in_assembly() {
        // A second Pascal assignment would reload AL.
        let mut e = scan(b"\xb0\x00\xe6\x60\xe6\x60");
        e.jumpers.insert(2, vec![8]);
        assert_eq!(e.port_io(0), None);
        e.jumpers.clear();
        assert_eq!(e.port_io(0), Some(2));
        assert_eq!(e.found.flats[&0].1, ["  Port[96] := 0;"]);
        assert_eq!(e.port_io(2), None);
    }

    #[test]
    fn constant_output_loads_dx_after_the_byte() {
        let mut e = scan(b"\xb0\0\xba\xc8\x03\xee\x8b\xbe\xfe\xfe\x8a\x83\0\xff\xba\xc9\x03\xee");
        assert_eq!(e.port_io(0), Some(3));
        assert_eq!(e.found.flats[&0].1, ["  Port[968] := 0;"]);
        e.ctx.frame_locals.insert(258, ("I".into(), "word".into()));
        assert_eq!(e.port_io(3), None);
        e.ctx.frame_buffers.insert(256, ("Data".into(), 256));
        assert_eq!(e.port_io(3), Some(7));
        assert_eq!(e.found.flats[&6].1, ["  Port[969] := Data[I];"]);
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
