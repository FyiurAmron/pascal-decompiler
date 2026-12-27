//! Append a bounded string and one or two byte fields to a grandparent's buffer.
//! TPC reloads the same static links and scaled index for each field.
use super::{ancestor, Arrays, Engine, LocalDeclarations, SpanCtx, STATEMENT_CAP};
use crate::ancestor_arrays::{absolute_view, byte_buffers, field_access};
use crate::nested::row::links;
use crate::s6::MInsn;
use std::collections::BTreeSet;

const PREFIX: usize = 18;
const ARM: usize = 8;

fn byte(ins: &MInsn, op: u8, mode: u8) -> Option<i64> {
    let (disp, 1) = field_access(ins)? else { return None };
    (ins.raw[1] == op && ins.raw[2] == mode && disp < -128).then_some(disp)
}

fn base(ins: &MInsn) -> Option<i64> {
    let &[0x81, 0xc7, a, b] = ins.raw.as_slice() else { return None };
    let d = i64::from(i16::from_le_bytes([a, b]));
    (d < -128).then_some(d)
}

pub(super) fn shape(code: &[MInsn], ctx: &SpanCtx) -> Option<(i64, i64, i64)> {
    if code.len() < PREFIX + ARM || links(code)? != 2 || links(&code[3..])? != 1
        || base(&code[4]).is_none() || code[5].raw != [0x16] || code[6].raw != [0x57]
        || links(&code[7..])? != 2 || byte(&code[2], 0xfe, 0x85)? != byte(&code[9], 0x8a, 0x85)?
        || code[10].raw != [0x30, 0xe4] || code[12].raw != [3, 0xf8]
        || code[14].raw != [0x16] || code[15].raw != [0x57]
        || !ctx.system_call(&code[17], "str_insert")
    {
        return None;
    }
    let &[0x6b, 0xc0, pitch @ 3..=127] = code[11].raw.as_slice() else { return None };
    let folded = base(&code[13])?;
    let &[0x6a, capacity @ 1..=127] = code[16].raw.as_slice() else { return None };
    let stride = i64::from(pitch);
    let tail = stride - i64::from(capacity) - 1;
    if !(1..=2).contains(&tail) || pitch.is_power_of_two() { return None }
    let arms = code.get(PREFIX..PREFIX + ARM * tail as usize)?;
    for (field, arm) in arms.chunks_exact(ARM).enumerate() {
        if links(arm)? != 2 || byte(&arm[2], 0x8a, 0x95).is_none()
            || arm[3..7].iter().zip(&code[9..13]).any(|(a, b)| a.raw != b.raw)
            || byte(&arm[7], 0x88, 0x95)? != folded + stride - tail + field as i64
        {
            return None;
        }
    }
    Some((-folded - stride, stride, capacity.into()))
}

pub(super) fn declare(arrays: &mut Arrays, locals: &mut LocalDeclarations, keys: &BTreeSet<(i64, i64, i64)>) {
    let buffers = byte_buffers(locals);
    for &(depth, stride, capacity) in keys {
        let tail = stride - capacity - 1;
        let Some((&start, (anchor, size))) = buffers.iter().find(|&(&start, (_, size))| {
            start >= depth && depth - (start - size) >= 2 * stride
        }) else { continue };
        let pad = start - depth;
        let rows = (size - pad) / stride;
        let (name, ty, selector) = if pad > 0 {
            // TPC folds the prefix and one-based index bias into ADD DI.
            // Keep the original buffer available to other absolute views.
            if tail != 1 { continue }
            (format!("R{depth}_{stride}"),
             format!("packed record P:array[1..{pad}] of Byte; R:array[1..{rows}] of packed record S:string[{capacity}]; A:Byte end end"),
             ".R")
        } else {
            let mut name = format!("Records{depth}R{stride}");
            let fields = match tail {
                1 => "A: Byte".to_owned(),
                2 => "A,B: Byte".to_owned(),
                _ => {
                    name.push_str(&format!("S{capacity}"));
                    format!("Rest: array[1..{tail}] of Byte")
                }
            };
            (name, format!("array[1..{rows}] of packed record S: string[{capacity}]; {fields} end"), "")
        };
        if locals.iter().any(|(id, _, _)| id.eq_ignore_ascii_case(&name)) {
            continue;
        }
        let view = absolute_view(&ty, anchor);
        if view.len() + name.len() + 5 > STATEMENT_CAP { continue }
        locals.push((name.clone(), view, 0));
        arrays.4.insert((depth, stride, capacity), (name, selector));
    }
}

impl Engine {
    pub(super) fn unit_record_append(&mut self, pos: i64) -> Option<i64> {
        let rest = self.insns.get(pos as usize..)?;
        let shape = shape(rest, &self.ctx)?;
        let count = PREFIX + ARM * (shape.1 - shape.2 - 1) as usize;
        let code = rest.get(..count)?;
        let owner = ancestor(&self.ctx.nested_owners, self.own_start()?, 2)?;
        let (name, selector) = self.ctx.unit_arrays.get(&owner)?.4.get(&shape)?;
        let key = self.unit_array_key(2, name)?;
        let local = |disp| {
            let (id, ty) = self.ancestor_local(2, disp)?;
            (ty == "byte").then_some(id)
        };
        let index = local(byte(&code[2], 0xfe, 0x85)?)?;
        let (source, _) = self.outer_string_slot(base(&code[4])?)?;
        let row = format!("{name}{selector}[{index}]");
        let mut lines = vec![
            format!("  Inc({index});"),
            format!("  {row}.S := {source};"),
        ];
        for (arm, field) in code[PREFIX..].chunks_exact(ARM).zip(["A", "B"]) {
            let value = local(byte(&arm[2], 0x8a, 0x95)?)?;
            lines.push(format!("  {row}.{field} := {value};"));
        }
        let end = code.last()?.end();
        let stop = self.take_rtl(pos, end - code[0].addr)?;
        if stop != pos + count as i64 || lines.iter().any(|s| s.len() > STATEMENT_CAP)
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

    // Static TPC 7.0 {$G+} reproduced DIGIWARR.EXE with the P1AAA
    // and P1B03 append statements sharing the same backing buffer.
    fn example(single: bool) -> Engine {
        let exe = include_bytes!("../../../corpus/DIGIWARR.EXE");
        let bytes = if single { &exe[0xf64d..0xf69f] } else { &exe[0xf6a6..0xf715] };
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
        for d in [763, 764, 765, 766] {
            ctx.outer_frames.entry(128).or_default().insert(d, (format!("L{d}"), "byte".into()));
        }
        let key = shape(&code, &ctx).unwrap();
        assert_eq!(key, if single { (3518, 11, 9) } else { (6518, 12, 9) });
        let mut locals = vec![
            ("L768".into(), "Byte".into(), 1),
            ("Pad2".into(), "array[0..5749] of Byte".into(), 5750),
        ];
        let mut arrays = Arrays::default();
        declare(&mut arrays, &mut locals, &[(3518, 11, 9), (6518, 12, 9)].into());
        assert_eq!(locals[2].1, "packed record P:array[1..3000] of Byte; R:array[1..250] of packed record S:string[9]; A:Byte end end absolute Pad2");
        assert_eq!(locals[3].1, "array[1..479] of packed record S: string[9]; A,B: Byte end absolute Pad2");
        ctx.unit_arrays.insert(256, arrays);
        Engine::new(code, ctx, false)
    }

    #[test]
    fn single_byte_append_uses_the_interior_view() {
        let mut e = example(true);
        assert_eq!(e.unit_array_copy(0), Some(26));
        assert_eq!(e.found.flats[&0].1, [
            "  Inc(L765);", "  R3518_11.R[L765].S := Text;", "  R3518_11.R[L765].A := L764;",
        ]);
        assert!(e.found.array_refs.contains(&(256, "R3518_11".into())));
        let mut e = example(true);
        e.insns[25].raw[3] += 1;
        assert_eq!(e.unit_record_append(0), None);
        assert!(e.found.array_refs.is_empty() && e.consumed.is_empty());
    }

    #[test]
    fn append_requires_the_same_row_and_whole_private_span() {
        let mut e = example(false);
        assert_eq!(e.unit_array_copy(0), Some(34));
        assert_eq!(e.found.flats[&0].1, [
            "  Inc(L766);", "  Records6518R12[L766].S := Text;",
            "  Records6518R12[L766].A := L764;", "  Records6518R12[L766].B := L763;",
        ]);
        assert!(e.found.array_refs.contains(&(256, "Records6518R12".into())));
        for case in 0..6 {
            let mut e = example(false);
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
