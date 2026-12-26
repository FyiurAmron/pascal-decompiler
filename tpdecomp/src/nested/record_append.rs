//! Append a bounded string and two byte fields to a grandparent's buffer.
//! TPC reloads the same static links and scaled index for all three fields.
use super::{ancestor, Arrays, Engine, LocalDeclarations, SpanCtx, STATEMENT_CAP};
use crate::ancestor_arrays::{absolute_view, byte_buffers, field_access};
use crate::nested::row::links;
use crate::s6::MInsn;
use std::collections::BTreeSet;

pub(super) const COUNT: usize = 34;

fn byte(ins: &MInsn, op: u8, mode: u8) -> Option<i64> {
    let (disp, 1) = field_access(ins)? else { return None };
    (ins.raw[1] == op && ins.raw[2] == mode && disp < -128).then_some(disp)
}

fn base(ins: &MInsn) -> Option<i64> {
    let &[0x81, 0xc7, a, b] = ins.raw.as_slice() else { return None };
    let d = i64::from(i16::from_le_bytes([a, b]));
    (d < -128).then_some(d)
}

pub(super) fn shape(code: &[MInsn], ctx: &SpanCtx) -> Option<(i64, i64)> {
    if code.len() != COUNT || links(code)? != 2 || links(&code[3..])? != 1
        || base(&code[4]).is_none() || code[5].raw != [0x16] || code[6].raw != [0x57]
        || links(&code[7..])? != 2 || byte(&code[2], 0xfe, 0x85)? != byte(&code[9], 0x8a, 0x85)?
        || code[10].raw != [0x30, 0xe4] || code[12].raw != [3, 0xf8]
        || code[14].raw != [0x16] || code[15].raw != [0x57]
        || !ctx.system_call(&code[17], "str_insert")
    {
        return None;
    }
    let &[0x6b, 0xc0, pitch @ 4..=127] = code[11].raw.as_slice() else { return None };
    let folded = base(&code[13])?;
    if code[16].raw != [0x6a, pitch - 3] { return None }
    let stride = i64::from(pitch);
    for (field, arm) in code[18..].chunks_exact(8).enumerate() {
        if links(arm)? != 2 || byte(&arm[2], 0x8a, 0x95).is_none()
            || arm[3..7].iter().zip(&code[9..13]).any(|(a, b)| a.raw != b.raw)
            || byte(&arm[7], 0x88, 0x95)? != folded + stride - 2 + field as i64
        {
            return None;
        }
    }
    Some((-folded - stride, stride))
}

pub(super) fn declare(arrays: &mut Arrays, locals: &mut LocalDeclarations, keys: &BTreeSet<(i64, i64)>) {
    let buffers = byte_buffers(locals);
    for &(depth, stride) in keys {
        let Some((anchor, size)) = buffers.get(&depth) else { continue };
        let name = format!("Records{depth}R{stride}");
        if *size < 2 * stride || locals.iter().any(|(id, _, _)| id.eq_ignore_ascii_case(&name)) {
            continue;
        }
        let ty = format!("array[1..{}] of packed record S: string[{}]; A,B: Byte end", size / stride, stride - 3);
        locals.push((name.clone(), absolute_view(&ty, anchor), 0));
        arrays.4.insert((depth, stride), name);
    }
}

impl Engine {
    pub(super) fn unit_record_append(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + COUNT)?;
        let shape = shape(code, &self.ctx)?;
        let owner = ancestor(&self.ctx.nested_owners, self.own_start()?, 2)?;
        let name = self.ctx.unit_arrays.get(&owner)?.4.get(&shape)?;
        let key = self.unit_array_key(2, name)?;
        let local = |disp| {
            let (id, ty) = self.ancestor_local(2, disp)?;
            (ty == "byte").then_some(id)
        };
        let index = local(byte(&code[2], 0xfe, 0x85)?)?;
        let (source, _) = self.outer_string_slot(base(&code[4])?)?;
        let a = local(byte(&code[20], 0x8a, 0x95)?)?;
        let b = local(byte(&code[28], 0x8a, 0x95)?)?;
        let lines = vec![
            format!("  Inc({index});"),
            format!("  {name}[{index}].S := {source};"),
            format!("  {name}[{index}].A := {a};"),
            format!("  {name}[{index}].B := {b};"),
        ];
        let end = code.last()?.end();
        let stop = self.take_rtl(pos, end - code[0].addr)?;
        if stop != pos + COUNT as i64 || lines.iter().any(|s| s.len() > STATEMENT_CAP)
            || code.iter().enumerate().any(|(i, ins)| i != 17 && ins.reloc)
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr)
                || self.jumpers.contains_key(&p[1].addr) || self.ctx.unlifted_sites.contains(&p[1].addr))
        {
            return None;
        }
        self.found.array_refs.insert(key);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(code[0].addr, (end, lines));
        Some(stop)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s6::disassemble_rs;

    // Static TPC 7.0 {$G+}: the four statements and the absolute view
    // reproduced DIGIWARR.EXE with the body of P1B03 replaced.
    fn example() -> Engine {
        let exe = include_bytes!("../../../corpus/DIGIWARR.EXE");
        let bytes = &exe[0xf6a6..0xf715];
        let code = disassemble_rs(bytes, 0, &Default::default());
        let mut ctx = SpanCtx {
            g_plus: true, rtl_safe: true, spans: vec![0], body_end: bytes.len() as i64,
            nested_owners: [(0, 128), (128, 256)].into(), system_seg: Some(0x1a34),
            ..Default::default()
        };
        ctx.helpers.insert(0xddb, HelperMirror {
            name: "str_insert".into(), pops: 10, framed: false, note: String::new(),
        });
        ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, is_link: true, is_var: false, is_result: false,
            typename: "Word".into(), capacity: None,
        });
        ctx.outer_frames.entry(0).or_default().insert(262, ("Text".into(), "string".into()));
        for d in [763, 764, 766] {
            ctx.outer_frames.entry(128).or_default().insert(d, (format!("L{d}"), "byte".into()));
        }
        let key = shape(&code, &ctx).unwrap();
        assert_eq!(key, (6518, 12));
        let mut locals = vec![
            ("L768".into(), "Byte".into(), 1),
            ("Pad2".into(), "array[0..5749] of Byte".into(), 5750),
        ];
        let mut arrays = Arrays::default();
        declare(&mut arrays, &mut locals, &[key].into());
        assert_eq!(locals[2].1, "array[1..479] of packed record S: string[9]; A,B: Byte end absolute Pad2");
        ctx.unit_arrays.insert(256, arrays);
        Engine::new(code, ctx, false)
    }

    #[test]
    fn append_requires_the_same_row_and_whole_private_span() {
        let mut e = example();
        assert_eq!(e.unit_array_copy(0), Some(COUNT as i64));
        assert_eq!(e.found.flats[&0].1, [
            "  Inc(L766);", "  Records6518R12[L766].S := Text;",
            "  Records6518R12[L766].A := L764;", "  Records6518R12[L766].B := L763;",
        ]);
        assert!(e.found.array_refs.contains(&(256, "Records6518R12".into())));
        for case in 0..6 {
            let mut e = example();
            match case {
                0 => e.insns[16].raw[1] += 1,
                1 => e.insns[21].raw[3] += 1,
                2 => e.insns[33].raw[3] += 1,
                3 => { e.label_addrs.insert(e.insns[18].addr); }
                4 => e.ctx.helpers.clear(),
                _ => e.ctx.unit_arrays.clear(),
            }
            assert_eq!(e.unit_record_append(0), None);
            assert!(e.found.array_refs.is_empty() && e.consumed.is_empty());
        }
    }
}
