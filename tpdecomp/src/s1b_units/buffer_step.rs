//! Byte stores and conditional steps indexed by a local Word. TPC reloads
//! DI for each access, including the write in the taken arm.
use crate::s1b::{Engine, STATEMENT_CAP};

impl Engine {
    // TPC evaluates the right operand first, saving the remainder in DX
    // while scaling the left operand in AX.
    fn interleaved_index(&self, pos: i64) -> Option<String> {
        let v = self.insns.get(pos as usize..pos as usize + 12)?;
        let word = |at: i64, op| {
            let depth = self.frame_disp(pos + at, op, 0)?;
            let (name, ty) = self.ctx.frame_locals.get(&depth)?;
            (depth > 128 && ty == "word").then_some(name)
        };
        let &[0xb9, divisor, 0] = v[2].raw.as_slice() else { return None };
        if divisor < 3 || divisor.is_power_of_two() || v[1].raw != [0x31, 0xd2]
            || v[3].raw != [0xf7, 0xf1] || v[4].raw != [0x92] || v[5].raw != [0x8b, 0xd0]
            || v[7].raw != [0x8b, 0xf0] || v[8].raw != [0xd1, 0xe0]
            || v[9].raw != [1, 0xf0] || v[10].raw != [3, 0xc2]
        {
            return None;
        }
        Some(format!("  {} := {} * 3 + {} mod {divisor};",
            word(11, 0x89)?, word(6, 0x8b)?, word(0, 0x8b)?))
    }

    fn outer_buffer_step(&mut self, pos: i64) -> Option<i64> {
        let v = self.insns.get(pos as usize..)?;
        let child = self.own_start()?;
        if !self.has_link() || !self.ctx.nested_owners.contains_key(&child) { return None }
        let buffers = self.ctx.outer_buffers.get(&child)?;
        let depth = self.frame_disp(pos, 0x8b, 0)?;
        let (index, ty) = self.ctx.frame_locals.get(&depth)?;
        if depth <= 128 || ty != "word" { return None }
        let (count, line) = if v.get(1)?.raw == [0x31, 0xd2] {
            (12, self.interleaved_index(pos)?)
        } else {
            if v[1].raw != [0x8b, 0x7e, 4] || v.get(2)?.raw != [3, 0xf8] { return None }
            let buffer = |a, b| {
                let base = -i64::from(i16::from_le_bytes([a, b]));
                if base <= 128 { return None }
                buffers.get(&base)
            };
            match v.get(3)?.raw.as_slice() {
                &[0x36, 0xc6, 0x85, a, b, value] => {
                    let (name, _) = buffer(a, b)?;
                    (4, format!("  {name}[{index}] := {value};"))
                }
                &[0x36, 0x8a, 0x95, a, b] => {
                    let &[0x36, 0x8a, 0x85, c, d] = v.get(7)?.raw.as_slice() else { return None };
                    let write = v.get(13)?;
                    let (rhs, width) = buffer(a, b)?;
                    let (lhs, size) = buffer(c, d)?;
                    if size != width || lhs == rhs || v[8].raw != [0x3a, 0xc2]
                        || v[9].raw != [0x73, 14] || v[9].branch_target != Some(write.end())
                        || write.raw != [0x36, 0xfe, 0x85, c, d]
                        || (0..3).any(|i| v[i].raw != v[i + 4].raw || v[i].raw != v[i + 10].raw)
                    {
                        return None;
                    }
                    let cell = format!("{lhs}[{index}]");
                    (14, format!("  if {cell} < {rhs}[{index}] then Inc({cell});"))
                }
                _ => return None,
            }
        };
        let stop = self.straight_group(pos, count)?;
        self.far_span(pos, stop)?;
        self.commit_line(pos, stop, line)
    }

    pub(super) fn buffer_step(&mut self, pos: i64) -> Option<i64> {
        if self.insns.get(pos as usize)?.raw == [0x8b, 0x7e, 4] {
            return self.captured_word_moves(pos);
        }
        if self.insns.get(pos as usize)?.raw.starts_with(&[0x8b, 0x86]) {
            return self.outer_buffer_step(pos);
        }
        let v = self.insns.get(pos as usize..)?;
        let &[0x8b, 0xbe, _, _] = v.first()?.raw.as_slice() else { return None };
        let index = self.frame_disp(pos, 0x8b, 7)?;
        let (counter, ty) = self.ctx.frame_locals.get(&index)?;
        if index <= 128 || ty != "word" { return None; }
        let depth = |a, b| -i64::from(i16::from_le_bytes([a, b]));
        let (at, base, other, literal) = match v.get(1)?.raw.as_slice() {
            // A separately recovered for loop can leave just the store.
            // Use an existing zero-based array, without inferring its extent.
            &[0xc6, 0x83, a, b, value] => {
                let base = depth(a, b);
                if base <= 128 { return None; }
                let (buffer, _) = self.ctx.frame_buffers.get(&base)?;
                let line = format!("  {buffer}[{counter}] := {value};");
                let stop = self.straight_group(pos, 2)?;
                return self.commit_line(pos, stop, line);
            }
            &[0x80, 0xbb, a, b, n] => (2, depth(a, b), None, Some(n)),
            &[0x8a, 0x83, a, b] if v.get(2)?.raw == v[0].raw => {
                let &[0x3a, 0x83, c, d] = v.get(3)?.raw.as_slice() else { return None };
                (4, depth(a, b), Some(depth(c, d)), None)
            }
            _ => return None,
        };
        let [skip, reload, write] = v.get(at..at + 3)? else { return None };
        let &[0xfe, op, lo, hi] = write.raw.as_slice() else { return None };
        let (relation, step) = match (skip.raw.as_slice(), op) {
            ([0x73, 8], 0x83) => ("<", "Inc"),
            ([0x76, 8], 0x8b) => (">", "Dec"),
            _ => return None,
        };
        if base <= 128 || depth(lo, hi) != base || reload.raw != v[0].raw
            || skip.branch_target? != write.end() { return None; }
        let (buffer, size) = self.ctx.frame_buffers.get(&base)?;
        let rhs = if let Some(second) = other {
            let (name, extent) = self.ctx.frame_buffers.get(&second)?;
            if second <= 128 || size != extent || base - second != *size { return None; }
            format!("{name}[{counter}]")
        } else { literal?.to_string() };
        let cell = format!("{buffer}[{counter}]");
        let line = format!("  if {cell} {relation} {rhs} then {step}({cell});");
        if line.len() > STATEMENT_CAP { return None; }
        let stop = self.straight_group(pos, at + 3)?;
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}

#[cfg(test)]
#[test]
fn nested_buffer_steps_require_visible_matching_buffers() {
    let locals = vec![
        ("Pad1".into(), "array[0..255] of Byte".into(), 256),
        ("L512".into(), "array[0..255] of Byte".into(), 256),
    ];
    let mut ctx = crate::s1b::SpanCtx {
        g_plus: true, spans: vec![0, 100], nested_owners: [(0, 100)].into(),
        ..Default::default()
    };
    ctx.slots.push(crate::model::ParamSlotMirror {
        offset: 4, size: 2, typename: "Word".into(), capacity: None,
        is_link: true, is_var: false, is_result: false,
    });
    ctx.outer_buffers.insert(0, crate::ancestor_arrays::byte_buffers(&locals));
    for (depth, name) in [(256, "I"), (258, "J"), (260, "K")] {
        ctx.frame_locals.insert(depth, (name.into(), "word".into()));
    }
    let load = b"\x8b\x86\x00\xff\x8b\x7e\x04\x03\xf8";
    let bytes = [
        &load[..], b"\x36\x8a\x95\x00\xfe", load, b"\x36\x8a\x85\x00\xff\x3a\xc2\x73\x0e",
        load, b"\x36\xfe\x85\x00\xff",
    ].concat();
    let scan = |bytes: &[u8]| Engine::new(
        crate::s6::disassemble_rs(bytes, 0, &Default::default()),
        crate::s1b::SpanCtx { body_end: bytes.len() as i64, ..ctx.clone() }, false,
    );
    let mut e = scan(&bytes);
    assert_eq!(e.buffer_step(0), Some(14));
    assert_eq!(e.found.flats[&0].1, ["  if Pad1[I] < L512[I] then Inc(Pad1[I]);"]);
    for (at, byte) in [(9, 1), (10, 2), (13, 4)] {
        let mut bad = scan(&bytes);
        bad.insns[at].raw[byte] ^= 1;
        assert_eq!(bad.buffer_step(0), None);
        assert!(bad.consumed.is_empty());
    }
    let mut e = scan(&[&load[..], b"\x36\xc6\x85\x00\xff\x00"].concat());
    assert_eq!(e.buffer_step(0), Some(4));
    assert_eq!(e.found.flats[&0].1, ["  Pad1[I] := 0;"]);
    let mut e = scan(b"\x8b\x86\xfe\xfe\x31\xd2\xb9\x03\x00\xf7\xf1\x92\x8b\xd0\
        \x8b\x86\xfc\xfe\x8b\xf0\xd1\xe0\x01\xf0\x03\xc2\x89\x86\x00\xff");
    assert_eq!(e.buffer_step(0), Some(12));
    assert_eq!(e.found.flats[&0].1, ["  I := K * 3 + J mod 3;"]);
}

#[cfg(test)]
#[test]
fn immediate_store_requires_a_known_buffer_and_word_index() {
    let bytes = b"\x8b\xbe\x00\xff\xc6\x83\x00\xfe\xff";
    let mut ctx = crate::s1b::SpanCtx {
        g_plus: true, body_end: bytes.len() as i64, ..Default::default()
    };
    ctx.frame_buffers.insert(512, ("Data".into(), 256));
    ctx.frame_locals.insert(256, ("I".into(), "word".into()));
    let scan = || Engine::new(crate::s6::disassemble_rs(bytes, 0, &Default::default()), ctx.clone(), false);
    let mut ok = scan();
    assert_eq!(ok.buffer_step(0), Some(2));
    assert_eq!(ok.found.flats[&0].1, ["  Data[I] := 255;"]);
    let mut interior = scan();
    interior.insns[1].raw[2] ^= 1;
    let mut narrow = scan();
    narrow.ctx.frame_locals.get_mut(&256).unwrap().1 = "byte".into();
    let mut relocated = scan();
    relocated.insns[1].reloc = true;
    for mut bad in [interior, narrow, relocated] {
        assert_eq!(bad.buffer_step(0), None);
        assert!(bad.consumed.is_empty());
    }
}

#[cfg(test)]
#[test]
fn guarded_step_needs_the_same_index_and_destination() {
    let bytes = b"\x8b\xbe\xfc\xfc\x80\xbb\x00\xfd\x3f\x73\x08\x8b\xbe\xfc\xfc\xfe\x83\x00\xfd";
    let mut ctx = crate::s1b::SpanCtx {
        g_plus: true, body_end: bytes.len() as i64, ..Default::default()
    };
    ctx.frame_buffers.insert(768, ("Data".into(), 768));
    ctx.frame_locals.insert(772, ("I".into(), "word".into()));
    let scan = || Engine::new(crate::s6::disassemble_rs(bytes, 0, &Default::default()), ctx.clone(), false);
    let mut ok = scan();
    assert_eq!(ok.buffer_step(0), Some(5));
    assert_eq!(ok.found.flats[&0].1, ["  if Data[I] < 63 then Inc(Data[I]);"]);
    for (at, byte) in [(3, 2), (4, 2), (4, 1)] {
        let mut bad = scan();
        bad.insns[at].raw[byte] ^= 1;
        assert_eq!(bad.buffer_step(0), None);
        assert!(bad.consumed.is_empty());
    }
}
