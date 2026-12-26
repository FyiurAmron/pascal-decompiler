//! A length check guards both a short-string append and a byte increment.

use super::{Engine, s1b_help};

impl Engine {
    // The caller has decoded LES DI,[BP+slot]. The copy and assignment
    // must reload exactly that pointer. Chr uses the shallower temporary.
    pub(super) fn guarded_append(&mut self, pos: i64, slot: i64) -> Option<i64> {
        let at = usize::try_from(pos).ok()?;
        let code = self.insns.get(at..at + 23)?;
        let depth = self.ctx.sub_sp;
        if !self.ctx.g_plus || !self.ctx.allow_temps || !(514..=32768).contains(&depth)
            || code[0].raw.len() == 4 && slot <= 127
            || !self.temp_scratch_free(depth, None)
            || !self.temp_scratch_free(depth - 256, None)
        {
            return None;
        }
        let [0x26, 0x80, 0x3d, bound] = code[1].raw.as_slice() else { return None };
        let [0x8a, 0x46, ch] = code[13].raw.as_slice() else { return None };
        let [0xfe, 0x46, count] = code[22].raw.as_slice() else { return None };
        let local = |disp: u8| {
            let d = -i64::from(disp as i8);
            let (name, kind) = self.ctx.frame_locals.get(&d)?;
            (d > 0 && d <= depth - 512 && kind == "byte").then_some(name)
        };
        let value = local(*ch)?;
        let counter = local(*count)?;
        let name = s1b_help::far_string_param(&self.ctx, slot, true)?;
        let end = code[22].end();
        if !matches!(code[2].raw.as_slice(), [0x73, _]) || code[2].branch_target != Some(end)
            || code[14].raw != [0x50] || code[20].raw != [0x68, 255, 0]
            || !self.is_helper(&code[9], "str_copy") || !self.is_helper(&code[15], "str_of_char")
            || !self.is_helper(&code[16], "str_append") || !self.is_helper(&code[21], "str_insert")
            || self.take_rtl(pos, end - code[0].addr)? != pos + 23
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
        for i in [6, 17] {
            if code[i].raw != code[0].raw || code[i+1].raw != [6] || code[i+2].raw != [0x57] {
                return None;
            }
        }
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(2);
        self.ctx.chain_temps.extend([(depth, 2), (depth - 256, 2)]);
        let lines = vec![format!("  if Length({name}) < {bound} then begin"),
            format!("    {name} := {name} + Chr({value});"), format!("    Inc({counter});"), "  end;".into()];
        self.found.flats.insert(code[0].addr, (end, lines));
        self.consumed.extend(pos..pos + 23);
        Some(pos + 23)
    }
}

#[test]
fn append_requires_guarded_increment_and_matching_destination() {
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s1b::SpanCtx;
    let bytes = [
        0xc4,0x7e,6, 0x26,0x80,0x3d,9, 0x73,52,
        0x8d,0xbe,0xfc,0xfd,0x16,0x57, 0xc4,0x7e,6,6,0x57, 0x9a,1,0,8,0,
        0x8d,0xbe,0xfc,0xfe,0x16,0x57, 0x8a,0x46,0xff,0x50, 0x9a,2,0,8,0,
        0x9a,3,0,8,0, 0xc4,0x7e,6,6,0x57, 0x68,255,0, 0x9a,4,0,8,0, 0xfe,0x46,0xfe,
    ];
    let mut ctx = SpanCtx {
        g_plus: true, allow_temps: true, rtl_safe: true, sub_sp: 516,
        system_seg: Some(8), body_end: bytes.len() as i64,
        slots: vec![ParamSlotMirror {
            offset: 6, size: 4, is_var: true, typename: "string".into(),
            capacity: None, is_link: false, is_result: false,
        }],
        ..Default::default()
    };
    for (off, name) in [(1,"str_copy"), (2,"str_of_char"), (3,"str_append"), (4,"str_insert")] {
        ctx.helpers.insert(off, HelperMirror {
            name: name.into(), pops: 0, framed: false, note: String::new(),
        });
    }
    ctx.frame_locals.insert(1, ("Key".into(), "byte".into()));
    ctx.frame_locals.insert(2, ("N".into(), "byte".into()));
    let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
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
