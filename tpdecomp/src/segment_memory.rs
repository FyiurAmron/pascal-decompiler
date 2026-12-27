//! TPC keeps the segment on the stack while evaluating the offset in DI.
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::word_ref_entry;
use crate::span::MInsn;

#[path = "indexed_memory.rs"]
mod indexed_memory;
#[path = "array_memory.rs"]
mod array_memory;
#[path = "long_memory.rs"]
mod long_memory;
#[path = "local_string_rows.rs"]
mod local_string_rows;

fn raw(code: &[MInsn], at: usize) -> Option<&[u8]> {
    Some(&code.get(at)?.raw)
}

fn offset_bias(bytes: &[u8]) -> Option<u16> {
    let &[5, lo, hi] = bytes else { return None };
    let bias = u16::from_le_bytes([lo, hi]);
    (128..=32767).contains(&bias).then_some(bias)
}

fn segment(code: &[MInsn], at: usize) -> Option<u16> {
    if raw(code, at + 1)? != [0x50] {
        return None;
    }
    match raw(code, at)? {
        [0x31, 0xc0] => Some(0),
        [0xb8, lo, hi] if *lo != 0 || *hi != 0 => Some(u16::from_le_bytes([*lo, *hi])),
        _ => None,
    }
}

impl Engine {
    /// Byte source for the ordinary AL set comparisons.
    pub(crate) fn mem_byte_source(&self, start: usize) -> Option<(String, usize)> {
        let (addr, load) = self.mem_address(start, true)?;
        (raw(&self.insns, load)? == [0x26, 0x8a, 5]).then(|| (format!("Mem{addr}"), load))
    }

    // Return the address and the index of the ES:[DI] operation.
    fn mem_address(&self, at: usize, computed: bool) -> Option<(String, usize)> {
        let code = &self.insns;
        let seg = segment(code, at)?;
        let (offset, pop) = match raw(code, at + 2)? {
            [0x31, 0xff] => ("0".into(), at + 3),
            [0xbf, lo, hi] if *lo != 0 || *hi != 0 => {
                (u16::from_le_bytes([*lo, *hi]).to_string(), at + 3)
            }
            [0x8b, 0x7e, 4] if computed && self.has_link() => {
                let (offset, len) = self.nested_mem_offset(&code[at + 2..])?;
                (offset, at + 2 + len)
            }
            [0x8b, ..] if computed && raw(code, at + 4)? == [0x8b, 0xf8] => {
                let depth = self.frame_disp(at as i64 + 2, 0x8b, 0)?;
                let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                if kind != "word" {
                    return None;
                }
                let offset = match raw(code, at + 3)? {
                    [0xd1, 0xe0] => format!("{name} * 2"),
                    add => format!("{name} + {}", offset_bias(add)?),
                };
                (offset, at + 5)
            }
            _ if computed => {
                let (inner, load) = self.mem_address(at + 2, false)?;
                if raw(code, load)? != [0x26, 0x8b, 5] || raw(code, load + 2)? != [0x8b, 0xf8] {
                    return None;
                }
                let bias = offset_bias(raw(code, load + 1)?)?;
                (format!("MemW{inner} + {bias}"), load + 3)
            }
            _ => return None,
        };
        (raw(code, pop)? == [7]).then(|| (format!("[${seg:04X}:{offset}]"), pop + 1))
    }

    // TPC stages the character in CL before evaluating the destination.
    fn mem_string_byte(&mut self, pos: i64) -> Option<i64> {
        use crate::index_expr::{self, LiveDi};
        let code = self.insns.get(pos as usize..)?;
        let (7, ("frame", disp)) = crate::s1a::reg_load(code.first()?)? else { return None };
        let index = self.scalar_local_text(disp, &["word", "integer"])?;
        let [0x8a, mode @ (0x4b | 0x8b), bytes @ ..] = raw(code, 1)? else { return None };
        let d = crate::frame_layout::displacement(bytes)?;
        if d >= 0 || (*mode == 0x4b) != (d >= -128) { return None; }
        let (_, text) = self.frame_string(-d)?;
        let seg = segment(code, 2)?;
        let offset = index_expr::parse(&code[4..], LiveDi::None)?;
        let pop = 4 + offset.end;
        if offset.reg != 7 || raw(code, pop)? != [7] || raw(code, pop + 1)? != [0x26, 0x88, 0x0d]
            || code[1..pop + 2].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let expr = self.render_index_expr(&offset.expr)?;
        let stop = self.straight_group(pos, pop + 2)?;
        self.commit_line(pos, stop, format!("  Mem[${seg:04X}:{expr}] := Ord({text}[{index}]);"))
    }

    pub(super) fn segment_memory(&mut self, pos: i64) -> Option<i64> {
        if !self.ctx.g_plus {
            return None;
        }
        if let Some(stop) = self.mem_string_byte(pos).or_else(|| self.mem_row_byte(pos)) {
            return Some(stop);
        }
        if let Some(stop) = self.array_memory(pos) {
            return Some(stop);
        }
        if self.has_link() && !self.ctx.outer_frames.is_empty() {
            if let Some(stop) = self.guarded_indexed_byte(pos).or_else(|| self.indexed_memory(pos))
                .or_else(|| self.long_memory(pos)) {
                return Some(stop);
            }
        }
        let start = pos as usize;
        let code = &self.insns;
        let (addr, op) = self.mem_address(start, true)?;
        let mut guard = None;
        let (line, stop) = match raw(code, op)? {
            [0x26, 0xc6, 5, n] => (format!("  Mem{addr} := {n};"), op + 1),
            [0x26, 0xc7, 5, lo, hi] => {
                let n = u16::from_le_bytes([*lo, *hi]);
                (format!("  MemW{addr} := {n};"), op + 1)
            }
            [0x26, cmp @ (0x80 | 0x83), 0x3d, limit] if *cmp == 0x80 || *limit < 128 => {
                let jump = code.get(op + 1)?;
                let store = op + 2 + (op - start);
                let (mem, n) = match (*cmp, raw(code, store)?) {
                    (0x80, [0x26, 0xc6, 5, n]) => ("Mem", u16::from(*n)),
                    (0x83, [0x26, 0xc7, 5, lo, hi]) => ("MemW", u16::from_le_bytes([*lo, *hi])),
                    _ => return None,
                };
                if !code[start..op].iter().zip(&code[op + 2..store]).all(|(a, b)| a.raw == b.raw)
                    || !matches!(jump.raw.as_slice(), [0x75, _])
                    || jump.branch_target? != code[store].end()
                {
                    return None;
                }
                guard = Some((op + 2, format!("{mem}{addr} = {limit}")));
                (format!("  {mem}{addr} := {n};"), store + 1)
            }
            [0x26, 0x8b, 5] if raw(code, op + 1)? == [0x40] => {
                let twice = raw(code, op + 2)? == [0x40];
                let save = op + 2 + usize::from(twice);
                if raw(code, save)? != [0x8b, 0xd0] {
                    return None;
                }
                let (dest, store) = self.mem_address(save + 1, false)?;
                if raw(code, store)? != [0x26, 0x89, 0x15] {
                    return None;
                }
                let n = if twice { 2 } else { 1 };
                (format!("  MemW{dest} := MemW{addr} + {n};"), store + 1)
            }
            [0x26, 0x8a, 5] if raw(code, op + 1)? == [0x30, 0xe4] => {
                raw(code, op + 2)?;
                let depth = self.frame_disp(op as i64 + 2, 0x89, 0)?;
                let (name, kind) = self.ctx.frame_locals.get(&depth)?;
                if !matches!(kind.as_str(), "integer" | "word") {
                    return None;
                }
                (format!("  {name} := Mem{addr};"), op + 3)
            }
            [0x26, load @ (0x8a | 0x8b), 5] => {
                let word = *load == 0x8b;
                let (name, kind) = match raw(code, op + 1)? {
                    [0x88, 0x46, 0xff] if !word && !self.ctx.frame_locals.contains_key(&1) => {
                        (self.boolean_result_name()?.into(), "boolean".into())
                    }
                    [store, lo, hi] if *store == 0xa2 + u8::from(word) => {
                        let offset = i64::from(u16::from_le_bytes([*lo, *hi]));
                        word_ref_entry(&self.ctx, "mem", offset)?
                    }
                    _ => {
                        let depth = self.frame_disp(op as i64 + 1, 0x88 + i64::from(word), 0)?;
                        self.ctx.frame_locals.get(&depth)?.clone()
                    }
                };
                let value = match (word, kind.as_str()) {
                    (true, "word") => format!("MemW{addr}"),
                    (false, "byte") => format!("Mem{addr}"),
                    (false, "shortint") => format!("ShortInt(Mem{addr})"),
                    (false, "boolean") => format!("Boolean(Mem{addr})"),
                    _ => return None,
                };
                (format!("  {name} := {value};"), op + 2)
            }
            _ => return None,
        };
        let length = code[stop - 1].end() - code[start].addr;
        if line.len() > STATEMENT_CAP || self.take(pos, length)? != stop as i64
            || code[start..stop].iter().any(|i| i.reloc)
            || code[start + 1..stop].iter().any(|i| self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        let body = if let Some((then, test)) = guard {
            let header = code[then].addr - code[start].addr;
            let target = code[stop - 1].end();
            let cond = ("mem".into(), 0, 0, false, 0, "jne".into(), target, header);
            self.commit_cond(Some(cond), pos, Some(&test))?
        } else {
            pos
        };
        self.commit_flat(body, stop as i64, line);
        Some(stop as i64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn engine(bytes: &[u8]) -> Engine {
        let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
        ctx.frame_locals.insert(4, ("Index".into(), "word".into()));
        ctx.variables.insert(80, ("Value".into(), "shortint".into()));
        Engine::new(crate::s6::disassemble_rs(bytes, 0, &Default::default()), ctx, false)
    }

    fn guarded_byte(old: u8, new: u8) -> Engine {
        let address = b"\xb8\x00\xb8\x50\x69\x46\xfc\xa0\x00\x8b\xd0\x8b\x7e\x04\
            \x36\x69\x85\x00\xff\xa0\x0f\x03\xc2\x03\x46\xfe\x05\x00\x02\x8b\xf8\x07";
        let mut bytes = address.to_vec();
        bytes.extend([0x26, 0x80, 0x3d, old, 0x75, 36]);
        bytes.extend(address);
        bytes.extend([0x26, 0xc6, 5, new]);
        let mut e = engine(&bytes);
        e.ctx.spans.push(0);
        e.ctx.slots.push(crate::model::ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_var: false, is_link: true, is_result: false,
        });
        e.ctx.frame_locals.insert(2, ("Col".into(), "word".into()));
        e.ctx.outer_frames.insert(0, [(256, ("Page".into(), "word".into()))].into());
        e
    }

    #[test]
    fn compare_and_replace_at_scaled_ancestor_offset() {
        for (old, new) in [(7, 250), (250, 7)] {
            let mut e = guarded_byte(old, new);
            assert_eq!(e.segment_memory(0), Some(25));
            let cell = "Mem[$B800:Page * 4000 + Index * 160 + Col + 512]";
            assert_eq!(e.found.conds[&0].1, format!("  if {cell} = {old} then"));
            assert_eq!(e.found.flats[&38].1, [format!("  {cell} := {new};")]);
            assert_eq!(e.consumed.len(), 25);
        }
    }

    #[test]
    fn guarded_byte_needs_the_same_typed_uninterrupted_address() {
        for case in 0..6 {
            let mut e = guarded_byte(1, 2);
            match case {
                0 => e.ctx.slots.clear(),
                1 => e.ctx.outer_frames.get_mut(&0).unwrap().get_mut(&256).unwrap().1 = "byte".into(),
                2 => e.insns[15].raw[3] += 1,
                3 => e.insns[12].branch_target = Some(38),
                4 => e.insns[18].reloc = true,
                _ => { e.label_addrs.insert(38); }
            }
            assert_eq!(e.segment_memory(0), None, "case {case}");
            assert!(e.consumed.is_empty());
        }
    }

    // Static TPC 7.0 {$G+}, with varied addresses and a resolved DS operand.
    #[test]
    fn indexed_character_stays_in_cl_until_the_es_store() {
        let mut e = engine(b"\x8b\xbe\xfe\xfe\x8a\x8b\x00\xff\xb8\x00\xb8\x50\
            \x8b\x86\xfe\xfe\xd1\xe0\x8b\xd0\x8a\x46\x0a\x30\xe4\x69\xc0\xa0\x00\
            \x03\xc2\x8b\xf8\x07\x26\x88\x0d");
        e.ctx.param_temps.insert(256, "S".into());
        e.ctx.frame_locals.insert(258, ("I".into(), "word".into()));
        e.ctx.slots = vec![crate::model::ParamSlotMirror {
            offset: 10, size: 2, typename: "Byte".into(), capacity: None,
            is_var: false, is_link: false, is_result: false,
        }];
        e.jumpers.insert(12, vec![0]);
        assert_eq!(e.segment_memory(0), None);
        e.jumpers.clear();
        assert_eq!(e.segment_memory(0), Some(14));
        assert_eq!(e.found.flats[&0].1, ["  Mem[$B800:A0 * 160 + I * 2] := Ord(S[I]);"]);
    }

    #[test]
    fn reads_and_computed_addresses() {
        for (code, expected) in [
            (&b"\x31\xc0\x50\xbf\x20\x04\x07\x26\x8b\x05\x89\x46\xfc"[..],
                "  Index := MemW[$0000:1056];"),
            (&b"\xb8\x00\xb8\x50\x8b\x46\xfc\xd1\xe0\x8b\xf8\x07\x26\xc6\x05\x07"[..],
                "  Mem[$B800:Index * 2] := 7;"),
            (&b"\x31\xc0\x50\x31\xc0\x50\xbf\x20\x04\x07\x26\x8b\x05\x05\x01\x04\x8b\xf8\x07\x26\x8a\x05\xa2\x50\x00"[..],
                "  Value := ShortInt(Mem[$0000:MemW[$0000:1056] + 1025]);"),
        ] {
            let mut e = engine(code);
            assert!(matches!(e.attempt_ptr_store(0), RowVerdict::Commit(_)));
            assert_eq!(e.found.flats[&0].1, [expected]);
        }
    }

    const WRAP: &[u8] = b"\x31\xc0\x50\xbf\x20\x04\x07\x26\x83\x3d\x40\x75\x0c\
        \x31\xc0\x50\xbf\x20\x04\x07\x26\xc7\x05\x10\x00";

    // TPC 7.0 {$G+}: repeat until Ready; if Mem[...] in [0,224]
    // then ... else ReadFlag := Boolean(Mem[...]).
    fn polling_function() -> Engine {
        let bytes = b"\x0e\xe8\x86\xff\x08\xc0\x74\xf8\
            \x31\xc0\x50\x31\xc0\x50\xbf\x1a\x04\x07\x26\x8b\x05\x05\x00\x04\x8b\xf8\x07\x26\x8a\x05\
            \x3c\x00\x74\x04\x3c\xe0\x75\x1f\xc6\x46\xff\x00\
            \x31\xc0\x50\x31\xc0\x50\xbf\x1a\x04\x07\x26\x8b\x05\x05\x01\x04\x8b\xf8\x07\x26\x8a\x05\
            \xa2\x50\x00\xeb\x1e\
            \x31\xc0\x50\x31\xc0\x50\xbf\x1a\x04\x07\x26\x8b\x05\x05\x00\x04\x8b\xf8\x07\x26\x8a\x05\
            \x88\x46\xff\xc6\x06\x50\x00\x00";
        let mut ctx = SpanCtx {
            g_plus: true, bundle_rows: true, body_start: 0x76, body_end: 0xd9,
            funct: Some("Boolean".into()), spans: vec![0, 0x72], ..Default::default()
        };
        ctx.entries.entry(0).or_default().insert(0, "Ready".into());
        ctx.entries.entry(0).or_default().insert(0x72, "ReadFlag".into());
        ctx.results.insert(0, "Boolean".into());
        ctx.params.insert(0, vec![]);
        ctx.variables.insert(80, ("Value".into(), "shortint".into()));
        Engine::new(crate::s6::disassemble_rs(bytes, 0x76, &Default::default()), ctx, false)
    }

    #[test]
    fn memory_membership_keeps_else_and_boolean_result() {
        let mut e = polling_function();
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(4));
        assert_eq!(e.found.flats[&0x76].1, ["  repeat until Ready;"]);
        assert_eq!(e.attempt_range_test(4), RowVerdict::Commit(19));
        assert_eq!(e.found.conds[&0x7e].1, "  if Mem[$0000:MemW[$0000:1050] + 1024] in [0, 224] then");
        assert_eq!(e.found.elses[&0x7e], (0xbb, 0xd9, 0xb9));
        assert_eq!(e.segment_memory(33), Some(45));
        assert_eq!(e.found.flats[&0xbb].1, ["  ReadFlag := Boolean(Mem[$0000:MemW[$0000:1050] + 1024]);"]);
    }

    #[test]
    fn reject_entry_into_address_and_untyped_results() {
        let mut e = polling_function();
        e.jumpers.insert(e.insns[6].addr, vec![0x76]);
        e.label_addrs.insert(e.insns[6].addr);
        assert_eq!(e.attempt_range_test(4), RowVerdict::Next);
        e.ctx.funct = None;
        assert_eq!(e.segment_memory(33), None);
        e.ctx.results.clear();
        assert_eq!(e.attempt_near_call(0), RowVerdict::Commit(2));
    }

    #[test]
    fn nested_guard_recomputes_the_same_scaled_address() {
        let address = b"\xb8\x00\xb8\x50\x8b\x7e\x04\x36\x8a\x45\xf8\x30\xe4\x6b\xc0\x0a\
            \x8b\xc8\x69\x46\xfc\x40\x01\x8b\xd0\x36\x8a\x45\xf9\x30\xe4\x69\xc0\x80\x0c\
            \x03\xc2\x03\x46\xfe\x05\x00\x02\x03\xc1\x8b\xf8\x07";
        let mut bytes = address.to_vec();
        bytes.extend([0x26, 0x80, 0x3d, 201, 0x75, address.len() as u8 + 4]);
        let body = bytes.len() as i64;
        bytes.extend_from_slice(address);
        bytes.extend([0x26, 0xc6, 5, 202]);
        let example = || {
            let mut e = engine(&bytes);
            e.ctx.spans = vec![0];
            e.ctx.slots.push(crate::model::ParamSlotMirror {
                offset: 4, size: 2, typename: "Word".into(), capacity: None,
                is_var: false, is_link: true, is_result: false,
            });
            e.ctx.frame_locals.insert(2, ("I".into(), "word".into()));
            e.ctx.outer_frames.insert(0, [
                (7, ("Y".into(), "byte".into())),
                (8, ("X".into(), "byte".into())),
            ].into());
            e
        };
        let mut e = example();
        assert_eq!(e.segment_memory(0), Some(e.insns.len() as i64));
        let cell = "Mem[$B800:(((Y * 3200 + Index * 320) + I) + 512) + X * 10]";
        assert_eq!(e.found.conds[&0].1, format!("  if {cell} = 201 then"));
        assert_eq!(e.found.flats[&body].1, [format!("  {cell} := 202;")]);
        for case in 0..4 {
            let mut e = example();
            let store = e.by_addr[&body] as usize;
            match case {
                0 => e.ctx.slots.clear(),
                1 => e.ctx.outer_frames.clear(),
                2 => e.insns[store + 5].raw[2] += 1,
                _ => { e.label_addrs.insert(e.insns[store + 2].addr); }
            }
            assert_eq!(e.segment_memory(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn word_update_and_wrap() {
        let mut e = engine(b"\x31\xc0\x50\xbf\x20\x04\x07\x26\x8b\x05\x40\x40\x8b\xd0\
            \x31\xc0\x50\xbf\x22\x04\x07\x26\x89\x15");
        assert_eq!(e.segment_memory(0), Some(13));
        assert_eq!(e.found.flats[&0].1, ["  MemW[$0000:1058] := MemW[$0000:1056] + 2;"]);
        let mut e = engine(WRAP);
        assert_eq!(e.segment_memory(0), Some(11));
        assert_eq!(e.found.conds[&0], (25, "  if MemW[$0000:1056] = 64 then".into(), 13));
        assert_eq!(e.found.flats[&13].1, ["  MemW[$0000:1056] := 16;"]);
    }

    #[test]
    fn reject_wrong_segment_join_destination_or_external_entry() {
        for index in [6, 12, 17] {
            let mut bytes = WRAP.to_vec();
            bytes[index] ^= 1;
            assert_eq!(engine(&bytes).segment_memory(0), None);
        }
        let mut e = engine(WRAP);
        e.label_addrs.insert(13);
        assert_eq!(e.segment_memory(0), None);
        assert!(e.consumed.is_empty());
    }
}
