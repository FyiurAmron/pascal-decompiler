//! A length check guards both a short-string append and a byte increment.

use super::{Engine, s1b_help};

impl Engine {
    // A one-buffer call can precede a two-buffer assignment in the same
    // frame. Prove the later use of the shallow buffer without claiming it.
    pub(crate) fn shares_append_temp(&self, source: i64, depth: i64) -> bool {
        if !self.has_link() || self.ctx.sub_sp - depth != 256 {
            return false;
        }
        let Some(("ptr", slot, _)) = crate::m1::str_chain_arm(&self.insns, source) else { return false };
        let load = &self.insns[source as usize];
        self.insns.iter().enumerate().skip(source as usize + 4).any(|(i, ins)| {
            ins.raw == load.raw && !ins.reloc && self.guarded_append_lines(i as i64, slot).is_some()
        })
    }

    pub(super) fn guarded_append(&mut self, pos: i64, slot: i64) -> Option<i64> {
        let (stop, lines) = self.guarded_append_lines(pos, slot)?;
        let depth = self.ctx.sub_sp;
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(2);
        self.ctx.chain_temps.extend([(depth, 2), (depth - 256, 2)]);
        self.found.flats.insert(self.insns[pos as usize].addr, (self.insns[stop as usize - 1].end(), lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    // The caller has decoded LES DI,[BP+slot]. The copy and assignment
    // must reload exactly that pointer. The character uses the shallower temporary.
    fn guarded_append_lines(&self, pos: i64, slot: i64) -> Option<(i64, Vec<String>)> {
        let at = usize::try_from(pos).ok()?;
        let code = self.insns.get(at..)?;
        let depth = self.ctx.sub_sp;
        if code.len() < 23 || !self.ctx.g_plus || !self.ctx.allow_temps || !(514..=32768).contains(&depth)
            || code[0].raw.len() == 4 && slot <= 127
            || !self.temp_scratch_free(depth, None)
            || !self.temp_scratch_free(depth - 256, None)
        {
            return None;
        }
        let [0x26, 0x80, 0x3d, bound] = code[1].raw.as_slice() else { return None };
        let [0x8a, 0x46, ch] = code[13].raw.as_slice() else { return None };
        let local = |disp: u8| {
            let d = -i64::from(disp as i8);
            let (name, kind) = self.ctx.frame_locals.get(&d)?;
            (d > 0 && d <= depth - 512 && kind == "byte").then_some(name)
        };
        let value = local(*ch)?;
        // UpCase returns AL, pushed again for the same Char-to-string conversion.
        let (character, convert) = if self.is_helper(&code[15], "upcase") {
            if code[16].raw != [0x50] { return None; }
            (format!("UpCase(Char({value}))"), 17)
        } else {
            (format!("Chr({value})"), 15)
        };
        let increment = convert + 7;
        let (counter, len) = match code.get(increment)?.raw.as_slice() {
            [0xfe, 0x46, count] => (local(*count)?.clone(), increment + 1),
            [0x8b, 0x7e, 4] if self.has_link() => {
                let [0x36, 0xfe, operand @ ..] = code.get(increment + 1)?.raw.as_slice() else { return None };
                if !matches!(operand.first(), Some(0x45 | 0x85)) { return None; }
                let (name, kind) = self.outer_local(crate::far_record::disp(operand)?)?;
                if kind != "byte" { return None; }
                (name, increment + 2)
            }
            _ => return None,
        };
        let code = &code[..len];
        let stop = pos + len as i64;
        let name = s1b_help::far_string_param(&self.ctx, slot, true)?;
        let end = code.last()?.end();
        if !matches!(code[2].raw.as_slice(), [0x73, _]) || code[2].branch_target != Some(end)
            || code[14].raw != [0x50] || code[convert + 5].raw != [0x68, 255, 0]
            || !self.is_helper(&code[9], "str_copy") || !self.is_helper(&code[convert], "str_of_char")
            || !self.is_helper(&code[convert + 1], "str_append") || !self.is_helper(&code[convert + 6], "str_insert")
            || self.take_rtl(pos, end - code[0].addr)? != stop
            || code[1..].iter().any(|i| self.jumpers.contains_key(&i.addr) || self.label_addrs.contains(&i.addr))
        {
            return None;
        }
        for (i, temp) in [(3, depth), (10, depth - 256)] {
            let [lo, hi] = (-temp as i16).to_le_bytes();
            if code[i].raw != [0x8d, 0xbe, lo, hi] || code[i+1].raw != [0x16] || code[i+2].raw != [0x57] {
                return None;
            }
        }
        for i in [6, convert + 2] {
            if code[i].raw != code[0].raw || code[i+1].raw != [6] || code[i+2].raw != [0x57] {
                return None;
            }
        }
        let lines = vec![format!("  if Length({name}) < {bound} then begin"),
            format!("    {name} := {name} + {character};"), format!("    Inc({counter});"), "  end;".into()];
        Some((stop, lines))
    }
}

#[cfg(test)]
fn append_example(uppercase: bool) -> Engine {
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s1b::SpanCtx;
    let mut bytes = vec![
        0xc4,0x7e,6, 0x26,0x80,0x3d,9, 0x73,52,
        0x8d,0xbe,0xfc,0xfd,0x16,0x57, 0xc4,0x7e,6,6,0x57, 0x9a,1,0,8,0,
        0x8d,0xbe,0xfc,0xfe,0x16,0x57, 0x8a,0x46,0xff,0x50,
    ];
    if uppercase {
        bytes.extend([0x9a,5,0,8,0,0x50]);
    }
    bytes.extend([0x9a,2,0,8,0, 0x9a,3,0,8,0, 0xc4,0x7e,6,6,0x57, 0x68,255,0, 0x9a,4,0,8,0]);
    if uppercase {
        bytes.extend([0x8b,0x7e,4,0x36,0xfe,0x85,0,0xff]);
    } else {
        bytes.extend([0xfe,0x46,0xfe]);
    }
    bytes[8] = (bytes.len() - 9) as u8;
    let mut ctx = SpanCtx {
        g_plus: true, allow_temps: true, rtl_safe: true, sub_sp: 516,
        system_seg: Some(8), body_end: bytes.len() as i64,
        slots: vec![ParamSlotMirror {
            offset: 6, size: 4, is_var: true, typename: "string".into(),
            capacity: None, is_link: false, is_result: false,
        }],
        ..Default::default()
    };
    for (off, name) in [(1,"str_copy"), (2,"str_of_char"), (3,"str_append"), (4,"str_insert"), (5,"upcase")] {
        ctx.helpers.insert(off, HelperMirror {
            name: name.into(), pops: 0, framed: false, note: String::new(),
        });
    }
    ctx.frame_locals.insert(1, ("Key".into(), "byte".into()));
    ctx.frame_locals.insert(2, ("N".into(), "byte".into()));
    if uppercase {
        ctx.spans.push(0);
        ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(),
            capacity: None, is_link: true, is_result: false,
        });
        ctx.outer_frames.insert(0, crate::nested::frame_of(&[("L256".into(), "Byte".into(), 1)]));
    }
    Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
}

#[test]
fn sibling_call_reuses_the_guarded_character_buffer() {
    use crate::model::ParamSlotMirror;

    for pointer in [true, false] {
        let append = append_example(true);
        let mut bytes = b"\x6a\x03\x6a\x04\x8d\xbe\xfc\xfe\x16\x57\
            \xc4\x7e\x06\x06\x57\x9a\x01\x00\x08\x00\
            \xbf\x11\x00\x0e\x57\x9a\x03\x00\x08\x00".to_vec();
        let mut ctx = append.ctx;
        let link = ctx.slots[1].clone();
        let slot = |offset, size, ty: &str| ParamSlotMirror {
            offset, size, typename: ty.into(), is_link: false, ..link.clone()
        };
        let mut args = vec![slot(16, 2, "Word"), slot(14, 2, "Word"), slot(10, 4, "string")];
        let expected = if pointer {
            bytes.extend(b"\x8b\x7e\x04\x36\xff\x75\xfe\x36\xff\x75\xfc\x57\xe8\x53\x00");
            args.push(slot(6, 4, "Pointer"));
            ctx.captured_local_views = true;
            ctx.frame_locals.insert(4, ("L4".into(), "byte".into()));
            ctx.outer_frames.get_mut(&0).unwrap().insert(4, ("L4".into(), "pointer".into()));
            "  P0080(3, 4, A0 + ':', Outer0100_L4);"
        } else {
            bytes.extend(b"\x6a\x06\x6a\xfe\x8b\x7e\x04\x57\xe8\x57\x00");
            args.extend([slot(8, 2, "Byte"), slot(6, 2, "Byte")]);
            "  P0080(3, 4, A0 + ':', 6, 254);"
        };
        args.push(link);
        bytes.extend(append.insns.iter().flat_map(|ins| ins.raw.iter().copied()));
        ctx.body_end = bytes.len() as i64;
        ctx.spans.extend([128, 256]);
        ctx.span_set_memo = None;
        ctx.ret_of_memo = None;
        ctx.params.insert(128, args);
        ctx.nested_owners.extend([(0, 256), (128, 256)]);
        ctx.record_text.insert(17, b":".to_vec());
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        e.insns[28].raw[2] ^= 2;
        assert_eq!(e.linked_concat_call(0), None);
        assert!(e.found.order.is_empty() && e.ctx.chain_temps.is_empty() && e.consumed.is_empty());
        e.insns[28].raw[2] ^= 2;
        assert_eq!(e.linked_concat_call(0), Some(18));
        assert_eq!(e.found.flats[&0].1, [expected]);
        assert_eq!(e.ctx.chain_temps, [(260, 1)]);
        assert_eq!(e.guarded_append(18, 6), Some(44));
        assert!(crate::span_text::chain_temps_land(&e.ctx));
    }
}

#[test]
fn uppercase_append_requires_result_push_and_outer_increment() {
    let mut e = append_example(true);
    e.insns[16].raw[0] = 0x52;
    assert_eq!(e.guarded_append(0, 6), None);
    e.insns[16].raw[0] = 0x50;
    e.insns[25].raw[2] = 0x8d;
    assert_eq!(e.guarded_append(0, 6), None);
    assert!(e.ctx.chain_temps.is_empty() && e.consumed.is_empty());
    e.insns[25].raw[2] = 0x85;
    assert_eq!(e.guarded_append(0, 6), Some(26));
    assert_eq!(e.found.flats[&0].1, ["  if Length(A0) < 9 then begin",
        "    A0 := A0 + UpCase(Char(Key));", "    Inc(L256);", "  end;"]);
    assert_eq!(e.ctx.chain_temps, [(516, 2), (260, 2)]);
}

#[test]
fn append_requires_guarded_increment_and_matching_destination() {
    let mut e = append_example(false);
    e.insns[17].raw[2] = 10;
    assert_eq!(e.guarded_append(0, 6), None);
    e.insns[17].raw[2] = 6;
    e.insns[2].branch_target = Some(58);
    assert_eq!(e.guarded_append(0, 6), None);
    assert!(e.ctx.chain_temps.is_empty());
    e.insns[2].branch_target = Some(61);
    assert_eq!(e.guarded_append(0, 6), Some(23));
    assert_eq!(e.found.flats[&0].1, ["  if Length(A0) < 9 then begin",
        "    A0 := A0 + Chr(Key);", "    Inc(N);", "  end;"]);
}
