//! Adjacent bounded strings in an enclosing frame. TPC pushes the source
//! first, then the destination and its capacity for the bounded copy worker.

use super::{ancestor, Arrays, Engine, LocalDeclarations, SpanCtx, STATEMENT_CAP};
use crate::ancestor_arrays::{absolute_view, byte_buffers};
use crate::index_expr::{signed_byte_scale, Expr, Source, Widen};
use crate::nested::row::links;
use crate::s1b_help::push_immediate;
use crate::s6::MInsn;
use std::collections::BTreeSet;

enum Operation {
    Shift(i64),
    CopyOut { index: i64, target: i64 },
}

struct RowCopy {
    key: (i64, i64),
    operation: Operation,
    hops: usize,
    count: usize,
}

// A value Byte selects a row, and LES supplies the var string destination.
// The pushed capacity describes the destination, not the row stride.
fn copy_out(code: &[MInsn], ctx: &SpanCtx) -> Option<RowCopy> {
    use crate::s1b_help::{imul_immediate, ImulSource};
    let &[0x8a, 0x46, index @ 6..=127] = code.first()?.raw.as_slice() else { return None };
    if code.get(1)?.raw != [0x30, 0xe4] { return None }
    let (0, ImulSource::Register(0), stride) = imul_immediate(code.get(2)?)? else { return None };
    let hops = links(&code[3..])?;
    let count = 12 + hops;
    let code = code.get(..count)?;
    let [add, base, ss, di, les, es, dest, cap, call] = &code[3 + hops..] else { return None };
    let &[0x81, 0xc7, lo, hi] = base.raw.as_slice() else { return None };
    let &[0xc4, 0x7e, target @ 6..=127] = les.raw.as_slice() else { return None };
    if !(7..=255).contains(&stride) || (stride as u64).is_power_of_two()
        || add.raw != [3, 0xf8] || ss.raw != [0x16] || di.raw != [0x57]
        || es.raw != [6] || dest.raw != [0x57] || push_immediate(cap)? != 255
        || !ctx.system_call(call, "str_insert") || code[..count - 1].iter().any(|i| i.reloc)
        || code.windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    let depth = -i64::from(i16::from_le_bytes([lo, hi])) - stride;
    let operation = Operation::CopyOut { index: index.into(), target: target.into() };
    (depth >= 2 * stride).then_some(RowCopy { key: (depth, stride), operation, hops, count })
}

fn shift(code: &[MInsn], ctx: &SpanCtx) -> Option<RowCopy> {
    if code.get(2)?.raw != [0x40] || code[0].raw.first() != Some(&0x8a) {
        return None;
    }
    let hops = links(code.get(4..)?)?;
    let arm = 7 + hops;
    let count = 2 * arm + 3;
    let code = code.get(..count)?;
    let (src, rest) = code.split_at(arm + 1);
    let (dst, tail) = rest.split_at(arm);
    let (index, stride) = signed_byte_scale(dst, 0)?;
    let Expr::Leaf(Source::Frame(d), Widen::Signed) = index else { return None };
    let [add, base, ss, di] = &dst[3 + hops..] else { return None };
    let &[0x81, 0xc7, lo, hi] = base.raw.as_slice() else { return None };
    // Both arms must be identical except for INC AX before the first IMUL.
    if src[..2].iter().chain(&src[3..]).zip(dst).any(|(a, b)| a.raw != b.raw)
        || add.raw != [3, 0xf8] || ss.raw != [0x16] || di.raw != [0x57]
        || stride > 255 || push_immediate(&tail[0])? != stride - 1
        || !ctx.system_call(&tail[1], "str_insert")
        || code[..count - 1].iter().any(|i| i.reloc)
        || code.windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    let depth = -i64::from(i16::from_le_bytes([lo, hi])) - stride;
    (depth >= 2 * stride).then_some(RowCopy { key: (depth, stride), operation: Operation::Shift(-d), hops, count })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::HelperMirror;
    use crate::s6::disassemble_rs;

    #[test]
    fn copy_to_var_string_uses_row_stride_and_byte_parameter() {
        use crate::model::ParamSlotMirror;
        let bytes = b"\x8a\x46\x0a\x30\xe4\x6b\xc0\x09\x8b\x7e\x04\x36\x8b\x7d\x04\
                      \x03\xf8\x81\xc7\xd9\xff\x16\x57\xc4\x7e\x06\x06\x57\x68\xff\x00\x9a\x08\x00\x03\x00";
        let code = disassemble_rs(bytes, 0, &Default::default());
        let link = ParamSlotMirror {
            offset: 4, size: 2, is_link: true, is_var: false, is_result: false,
            typename: "Word".into(), capacity: None,
        };
        let mut ctx = SpanCtx {
            g_plus: true, rtl_safe: true, system_seg: Some(3), spans: vec![0, 64, 128], body_end: bytes.len() as i64,
            nested_owners: [(0, 64), (64, 128)].into(),
            slots: vec![
                ParamSlotMirror { offset: 10, typename: "Byte".into(), is_link: false, ..link.clone() },
                ParamSlotMirror { offset: 6, size: 4, typename: "string".into(), is_link: false,
                    is_var: true, ..link.clone() },
                link,
            ],
            ..Default::default()
        };
        ctx.helpers.insert(8, HelperMirror {
            name: "str_insert".into(), pops: 10, framed: false, note: String::new(),
        });
        assert_eq!(shape(&code, &ctx, 2), Some((30, 9)));
        assert_eq!(shape(&code, &ctx, 1), None);
        ctx.unit_arrays.entry(128).or_default().3.insert((30, 9), "Rows".into());
        let mut e = Engine::new(code, ctx, false);
        e.ctx.slots[1].is_var = false;
        assert_eq!(e.unit_string_shift(0), None);
        e.ctx.slots[1].is_var = true;
        e.ctx.slots[0].typename = "Word".into();
        assert_eq!(e.unit_string_shift(0), None);
        e.ctx.slots[0].typename = "Byte".into();
        assert_eq!(e.unit_string_shift(0), Some(14));
        assert_eq!(e.found.flats[&0].1.join("").trim(), "A1 := Rows[A0];");
    }

    #[test]
    fn adjacent_strings_require_equal_arms_and_matching_capacity() {
        // Static TPC 7.0 {$G+}: A[ShortInt(I)] := A[ShortInt(I) + 1].
        let load = b"\x8a\x46\xff\x98";
        let address = b"\x6b\xc0\x09\x8b\x7e\x04\x36\x8b\x7d\x04\x03\xf8\x81\xc7\xd9\xff\x16\x57";
        let bytes = [&load[..], b"\x40", address, load, address, b"\x6a\x08\x9a\x08\x00\x03\x00"].concat();
        let mut ctx = SpanCtx { g_plus: true, system_seg: Some(3), ..Default::default() };
        ctx.helpers.insert(8, HelperMirror {
            name: "str_insert".into(), pops: 10, framed: false, note: String::new(),
        });
        let mut code = disassemble_rs(&bytes, 0, &Default::default());
        let key = shape(&code, &ctx, 2).unwrap();
        assert_eq!(key, (30, 9));
        assert_eq!(shape(&code, &ctx, 1), None);
        for end in 0..code.len() {
            assert!(shift(&code[..end], &ctx).is_none());
        }
        let mut locals = vec![
            ("L2".into(), "Word".into(), 2),
            ("Pad1".into(), "array[0..27] of Byte".into(), 28),
        ];
        let mut arrays = Arrays::default();
        declare(&mut arrays, &mut locals, &[key].into());
        assert_eq!(locals[2].1, "array[1..3] of string[8] absolute Pad1");
        assert!(arrays.has_alias(&arrays.3[&key]));
        code[0].raw[2] = 0xfe;
        assert!(shift(&code, &ctx).is_none());
        code[0].raw[2] = 0xff;
        code[19].raw[1] = 7;
        assert!(shift(&code, &ctx).is_none());
    }
}

pub(super) fn shape(code: &[MInsn], ctx: &SpanCtx, hops: usize) -> Option<(i64, i64)> {
    if let Some(row) = crate::s1b_rows::frame_readln::row_read(code, ctx) {
        return (row.hops == hops).then_some(row.key);
    }
    let s = shift(code, ctx).or_else(|| copy_out(code, ctx))?;
    (s.hops == hops).then_some(s.key)
}

pub(super) fn declare(arrays: &mut Arrays, locals: &mut LocalDeclarations, keys: &BTreeSet<(i64, i64)>) {
    let buffers = byte_buffers(locals);
    for &(depth, stride) in keys {
        let Some((anchor, size)) = buffers.get(&depth) else { continue };
        let name = format!("Strings{depth}R{stride}");
        if *size < 2 * stride || *size % stride > 1
            || locals.iter().any(|(id, _, _)| id.eq_ignore_ascii_case(&name))
        {
            continue;
        }
        let ty = format!("array[1..{}] of string[{}]", size / stride, stride - 1);
        locals.push((name.clone(), absolute_view(&ty, anchor), 0));
        arrays.3.insert((depth, stride), name);
    }
}

impl Engine {
    pub(super) fn unit_string_shift(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let s = shift(code, &self.ctx).or_else(|| copy_out(code, &self.ctx))?;
        let owner = ancestor(&self.ctx.nested_owners, self.own_start()?, s.hops)?;
        let name = self.ctx.unit_arrays.get(&owner)?.3.get(&s.key)?;
        let key = self.unit_array_key(s.hops, name)?;
        let line = match s.operation {
            Operation::Shift(depth) => {
                let (local, kind) = self.ctx.frame_locals.get(&depth)?;
                let index = match kind.as_str() {
                    "byte" => format!("ShortInt({local})"),
                    "shortint" => local.clone(),
                    _ => return None,
                };
                format!("  {name}[{index}] := {name}[{index} + 1];")
            }
            Operation::CopyOut { index, target } => {
                let (index, slot) = crate::s1b_help::value_param(&self.ctx, index)?;
                if slot.size != 2 || !slot.typename.eq_ignore_ascii_case("byte") { return None }
                let dest = crate::s1b_help::far_string_param(&self.ctx, target, true)?;
                format!("  {dest} := {name}[{index}];")
            }
        };
        let stop = self.take_rtl(pos, code[s.count - 1].end() - code[0].addr)?;
        if stop != pos + s.count as i64 || line.len() > STATEMENT_CAP
            || code[1..s.count].iter().any(|i| self.label_addrs.contains(&i.addr)
                || self.jumpers.contains_key(&i.addr) || self.ctx.unlifted_sites.contains(&i.addr))
        {
            return None;
        }
        self.found.array_refs.insert(key);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}
