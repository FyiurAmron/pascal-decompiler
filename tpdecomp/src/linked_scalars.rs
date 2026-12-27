//! G+ scalar arguments before a verified static link.

use super::{literal_call, matrix_call};
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::{imul_immediate, own_name, push_immediate, scalar_width, shift_immediate, value_param, ImulSource};
use crate::s6::MInsn;

enum Argument<'a> {
    Immediate(&'a MInsn),
    Product(String),
    Absolute(String),
    Address(String, String),
    Scalar(String, String),
    GlobalByte(i64),
}

// TPC uses shifts and adds for small factors and powers of two.
fn multiplier(factor: i64) -> Option<i64> {
    (factor >= 7 && !(factor as u16).is_power_of_two()).then_some(factor)
}

impl Engine {
    fn pushed_scalar(&self, pos: i64) -> Option<(Argument<'_>, i64)> {
        let code = self.insns.get(pos as usize..)?;
        let first = code.first()?;
        // Forwarding a var Byte loads its far address, then pushes ES:DI
        // before DI is reused to walk the callee's static link.
        if first.raw.first() == Some(&0xc4) {
            let base = self.far_base(pos)?;
            if !base.is_var || base.typename != "Byte" || code.get(1)?.raw != [0x06]
                || code.get(2)?.raw != [0x57]
            {
                return None;
            }
            return Some((Argument::Address(base.name, "byte".into()), pos + 3));
        }
        if matches!(first.raw.first(), Some(0x69 | 0x6b)) {
            let (0, ImulSource::Frame(offset), factor) = imul_immediate(first)? else { return None };
            let value = self.scalar_local_text(offset, &["word", "integer"])?;
            let factor = multiplier(factor)?;
            return (code.get(1)?.raw == [0x50]).then(|| (Argument::Product(format!("{value} * {factor}")), pos + 2));
        }
        if let [0x8d, mode @ (0x7e | 0xbe), disp @ ..] = first.raw.as_slice() {
            let offset = crate::frame_layout::displacement(disp)?;
            if i8::try_from(offset).is_ok() != (disp.len() == 1) || (*mode == 0x7e) != (disp.len() == 1)
                || code.get(1)?.raw != [0x16] || code.get(2)?.raw != [0x57]
            {
                return None;
            }
            if offset < 0 {
                let (_, name) = self.frame_string(-offset)?;
                return Some((Argument::Address(name, "string".into()), pos + 3));
            }
            let (name, slot) = value_param(&self.ctx, offset)?;
            let kind = slot.typename.to_ascii_lowercase();
            if offset < 4 || slot.size != 2 || scalar_width(&kind).is_none() {
                return None;
            }
            return Some((Argument::Address(name, kind), pos + 3));
        }
        let hops = matrix_call::link(code).unwrap_or(0);
        let load = code.get(hops)?;
        // A captured var Byte passed by value to a Word formal. The
        // static link for the call itself is loaded again after PUSH AX.
        if hops > 0 && load.raw.starts_with(&[0x36, 0xc4]) {
            let base = self.far_base(pos)?;
            let [byte, clear, push, ..] = self.insns.get(base.end as usize..)? else { return None };
            if !base.is_var || base.typename != "Byte" || byte.raw != [0x26, 0x8a, 5]
                || clear.raw != [0x30, 0xe4] || push.raw != [0x50]
            {
                return None;
            }
            return Some((Argument::Scalar(base.name, "word".into()), base.end + 3));
        }
        let (name, kind) = if hops == 0 {
            let (scope, offset, 1) = crate::s1a::index_counter_load(load)? else { return None };
            if scope == "global" {
                return (code.get(1)?.raw == [0x50]).then_some((Argument::GlobalByte(offset), pos + 2));
            }
            if i8::try_from(offset).is_ok() != (load.raw.len() == 3) {
                return None;
            }
            if scope == "param" {
                let (name, slot) = value_param(&self.ctx, offset)?;
                if slot.size != 2 {
                    return None;
                }
                (name, slot.typename.to_ascii_lowercase())
            } else {
                self.ctx.frame_locals.get(&offset)?.clone()
            }
        } else {
            if !self.has_link() {
                return None;
            }
            let (disp, width) = if let Some(d) = matrix_call::ss(load, 0x8a, 0x45) {
                (d, 1)
            } else {
                (matrix_call::ss(load, 0xff, 0x75)?, 2)
            };
            let (name, kind) = if disp > 0 {
                self.ancestor_scalar(hops, disp, width)?
            } else {
                crate::nested::parameters::owners(&self.ctx, self.own_start()?).nth(hops - 1)?;
                self.ancestor_local(hops, disp)?
            };
            if scalar_width(&kind)? != width {
                return None;
            }
            if width == 2 {
                return Some((Argument::Scalar(name, kind), pos + hops as i64 + 1));
            }
            (name, kind)
        };
        let rest = &code[hops + 1..];
        let next = pos + hops as i64 + 1;
        if rest.first()?.raw == [0x50] && scalar_width(&kind) == Some(1) {
            return Some((Argument::Scalar(name, kind), next + 1));
        }
        // A byte load from a word-sized value slot selects its signed low byte.
        if let Some([cbw, cwd, xor, sub, push]) = rest.get(..5) {
            if cbw.raw == [0x98] && cwd.raw == [0x99] && xor.raw == [0x31, 0xd0]
                && sub.raw == [0x29, 0xd0] && push.raw == [0x50] && scalar_width(&kind).is_some()
            {
                let byte = if kind == "shortint" { name } else { format!("ShortInt({name})") };
                return Some((Argument::Absolute(format!("Abs({byte})")), next + 5));
            }
        }
        let [extend, scale, tail, ..] = rest else { return None };
        // A signed byte increment is evaluated in AX even for a Byte
        // formal. Preserve CBW when the source was declared unsigned.
        if hops == 0 && kind == "byte" && extend.raw == [0x98] && scale.raw == [0x40] && tail.raw == [0x50] {
            return Some((Argument::Scalar(format!("ShortInt({name}) + 1"), kind), next + 3));
        }
        if !matches!((kind.as_str(), extend.raw.as_slice()),
            ("byte", [0x30, 0xe4]) | ("shortint", [0x98]))
        {
            return None;
        }
        // A character of an enclosing short-string array. TPC saves the
        // column in DX before computing the row offset and loading the link.
        if hops == 0 && kind == "byte" && scale.raw == [0x8b, 0xd0] {
            let [row, clear, mul, link, add_row, add_col, read, push] = rest.get(2..10)? else { return None };
            let (0, ImulSource::Register(0), stride) = imul_immediate(mul)? else { return None };
            let ("param", offset, 1) = crate::s1a::index_counter_load(row)? else { return None };
            let (index, slot) = value_param(&self.ctx, offset)?;
            if !self.has_link() || slot.size != 2 || slot.typename != "Byte"
                || (offset <= 127) != (row.raw.len() == 3) || clear.raw != extend.raw
                || link.raw != [0x8b, 0x7e, 4] || add_row.raw != [3, 0xf8]
                || add_col.raw != [3, 0xfa] || push.raw != [0x50] || stride > 256
            {
                return None;
            }
            let folded = -matrix_call::ss(read, 0x8a, 0x45)?;
            let array = self.outer_string_array(1, folded, multiplier(stride)?)?;
            let text = format!("Ord({array}[{index}][{name}])");
            return Some((Argument::Scalar(text, kind), next + 10));
        }
        let factor = if let Some((0, ImulSource::Register(0), n)) = imul_immediate(scale) {
            multiplier(n)?
        } else {
            let shift = shift_immediate(scale)?;
            if shift.op != "shl" || shift.rm != 0xc0 || shift.width != 2 || !(2..=14).contains(&shift.count) {
                return None;
            }
            1 << shift.count
        };
        let product = format!("{name} * {factor}");
        if tail.raw == [0x50] {
            return Some((Argument::Product(product), next + 3));
        }
        let &[op @ (0x05 | 0x2d), lo, hi] = tail.raw.as_slice() else { return None };
        let bias = i16::from_le_bytes([lo, hi]);
        if bias < 3 || rest.get(3)?.raw != [0x50] {
            return None;
        }
        let sign = if op == 0x05 { '+' } else { '-' };
        Some((Argument::Product(format!("{product} {sign} {bias}")), next + 4))
    }

    /// Validate each load against the proven chain of lexical owners.
    pub(crate) fn scalar_link_target(&self, at: usize) -> Option<(i64, i64)> {
        let code = self.insns.get(at..)?;
        let caller = self.own_start()?;
        let (owner, push) = if code.first()?.raw == [0x55] {
            (caller, 0)
        } else {
            let hops = matrix_call::link(code)?;
            if !self.has_link() || code.get(hops)?.raw != [0x57] {
                return None;
            }
            (crate::nested::parameters::owners(&self.ctx, caller).nth(hops - 1)?, hops)
        };
        let call = code.get(push + 1)?;
        let target = call.branch_target?;
        if !matches!(call.raw.as_slice(), [0xe8, _, _]) || self.ctx.nested_owners.get(&target)? != &owner {
            return None;
        }
        Some((target, call.end()))
    }

    // The string length and character use the same frame displacement.
    // CX preserves the scaled index while DX holds the scaled length.
    fn positioned_character(&self, pos: i64) -> Option<Vec<Argument<'_>>> {
        let v = self.insns.get(pos as usize..pos as usize + 20)?;
        let &[0x8a, 0x86, _, _] = v[0].raw.as_slice() else { return None };
        let &[0x8a, 0x86, lo, hi] = v[4].raw.as_slice() else { return None };
        let &[0xb8, a, b] = v[8].raw.as_slice() else { return None };
        let &[0x8a, 0x46, p @ 4..=127] = v[12].raw.as_slice() else { return None };
        if v[1].raw != [0x30, 0xe4] || v[3].raw != [0x8b, 0xc8]
            || v[5].raw != v[1].raw || v[7].raw != [0x8b, 0xd0] || v[9].raw != [0x2b, 0xc2]
            || v[10].raw != [3, 0xc1] || v[11].raw != [0x50] || v[13].raw != v[1].raw
            || v[14].raw != [0x50] || v[15].raw != v[0].raw || v[16].raw != v[1].raw
            || v[17].raw != [0x8b, 0xf8] || v[18].raw != [0x8a, 0x83, lo, hi] || v[19].raw != [0x50]
        { return None; }
        let scale = |i: usize| {
            let (0, ImulSource::Register(0), k) = imul_immediate(&v[i])? else { return None };
            (k > 3 && !(k as u64).is_power_of_two()).then_some(k)
        };
        let counter = self.frame_disp(pos, 0x8a, 0)?;
        let depth = self.frame_disp(pos + 4, 0x8a, 0)?;
        if counter <= 128 || depth <= 128 { return None; }
        let (_, text) = self.frame_string(depth)?;
        let index = crate::s1b_help::widen_name(&self.ctx, "local", counter, &["byte"])?;
        let other = crate::s1b_help::widen_name(&self.ctx, "param", p.into(), &["byte"])?;
        let origin = u16::from_le_bytes([a, b]);
        Some(vec![
            Argument::Product(format!("{origin} - Length({text}) * {} + {index} * {}", scale(6)?, scale(2)?)),
            Argument::Product(other),
            Argument::Scalar(format!("Ord({text}[{index}])"), "byte".into()),
        ])
    }

    // Both scaled arguments use the parent frame already in DI.
    fn captured_coordinates(&self, code: &[MInsn]) -> Option<(String, String, Vec<Argument<'_>>)> {
        let [col, wide, mul, add, push, row, extend, shl, sub, second, ..] = code else {
            return None;
        };
        if push.raw != [0x50] || second.raw != [0x50] {
            return None;
        }
        let x = self.row_index_byte(col, wide)?;
        let y = self.row_index_byte(row, extend)?;
        let (0, ImulSource::Register(0), k) = imul_immediate(mul)? else { return None };
        let k = multiplier(k)?;
        let shift = shift_immediate(shl)?;
        if shift.op != "shl" || shift.rm != 0xc0 || shift.width != 2 || !(2..=14).contains(&shift.count) {
            return None;
        }
        let &[5, a, b] = add.raw.as_slice() else { return None };
        let &[0x2d, c, d] = sub.raw.as_slice() else { return None };
        let dx = i16::from_le_bytes([a, b]);
        let dy = i16::from_le_bytes([c, d]);
        if dx <= 2 || dy <= 2 { return None; }
        let args = vec![
            Argument::Product(format!("{x} * {k} + {dx}")),
            Argument::Product(format!("{y} * {} - {dy}", 1 << shift.count)),
        ];
        Some((x, y, args))
    }

    // TPC saves the column in DX before walking the static links to the array.
    fn captured_character_args(&self, pos: i64) -> Option<Vec<Argument<'_>>> {
        let v = self.insns.get(pos as usize..)?.get(..23)?;
        if matrix_call::link(v)? != 1 || matrix_call::link(&v[17..])? != 2
            || v[22].raw != [0x50]
            || v[11].raw != v[1].raw || v[12].raw != v[2].raw || v[13].raw != [0x8b, 0xd0]
            || v[14].raw != v[6].raw || v[15].raw != v[7].raw
            || v[19].raw != [3, 0xf8] || v[20].raw != [3, 0xfa]
        {
            return None;
        }
        let (x, y, mut args) = self.captured_coordinates(&v[1..])?;
        let stride = super::outer_string::row_stride(&v[16])?;
        let rows = self.outer_string_array(2, -matrix_call::ss(&v[21], 0x8a, 0x45)?, stride)?;
        args.push(Argument::Scalar(format!("Ord({rows}[{y}][{x}])"), "byte".into()));
        Some(args)
    }

    pub(super) fn retained_coordinate_call(&self, pos: i64) -> Option<(i64, String)> {
        let (_, _, args) = self.captured_coordinates(self.insns.get(pos as usize..)?)?;
        self.finish_scalar_call(pos, args, pos + 10)
    }

    // Byte casts of two captured Words use MOV AL / PUSH AX twice.
    // The first push leaves DI pointing at the shared ancestor.
    fn captured_low_bytes(&self, pos: i64) -> Option<(Vec<Argument<'_>>, i64)> {
        let code = self.insns.get(pos as usize..)?;
        let hops = matrix_call::link(code)?;
        let [a, push, b, second, ..] = &code[hops..] else { return None };
        if !self.has_link() || push.raw != [0x50] || second.raw != push.raw {
            return None;
        }
        crate::nested::parameters::owners(&self.ctx, self.own_start()?).nth(hops - 1)?;
        let byte = |load| {
            let d = matrix_call::ss(load, 0x8a, 0x45)?;
            let word = self.cell_scalar(hops, d)?;
            Some(Argument::Scalar(format!("Byte({word})"), "byte".into()))
        };
        Some((vec![byte(a)?, byte(b)?], pos + hops as i64 + 4))
    }

    // LES replaces the guard's parent frame in DI, so the first call
    // inside this arm has a complete, independently verifiable link.
    pub(super) fn guarded_forward_call(&mut self, pos: i64) -> Option<i64> {
        let [link, cmp, skip, load, ..] = self.insns.get(pos as usize..)? else { return None };
        if link.raw != [0x8b, 0x7e, 4] || load.raw.first() != Some(&0xc4) || !self.has_link() {
            return None;
        }
        let [0x36, 0x80, operand @ .., value] = cmp.raw.as_slice() else { return None };
        if operand.first()? & 0x38 != 0x38 { return None }
        let (name, kind) = self.outer_local(crate::far_record::disp(operand)?)?;
        let (op, jump) = match skip.raw.as_slice() {
            [0x75, _] => ("=", "jne"),
            [0x74, _] => ("<>", "je"),
            _ => return None,
        };
        let target = skip.branch_target?;
        let body = self.straight_group(pos, 3)?;
        let (end, _) = self.linked_scalar_call(body)?;
        if kind != "byte" || self.insns[end as usize - 1].end() > target {
            return None;
        }
        let got = ("frame".into(), 0, 0, false, 1, jump.into(), target, skip.end() - link.addr);
        self.commit_cond(Some(got), pos, Some(&format!("{name} {op} {value}")))
    }

    pub(super) fn linked_scalar_call(&self, pos: i64) -> Option<(i64, String)> {
        if !self.ctx.g_plus || self.ctx.nested_owners.is_empty() {
            return None;
        }
        let (args, at) = if let Some(args) = self.positioned_character(pos) {
            (args, pos + 20)
        } else if let Some(args) = self.captured_character_args(pos) {
            (args, pos + 23)
        } else if let Some(pair) = self.captured_low_bytes(pos) {
            pair
        } else {
            (Vec::new(), pos)
        };
        self.finish_scalar_call(pos, args, at)
    }

    fn finish_scalar_call<'a>(&'a self, pos: i64, mut args: Vec<Argument<'a>>, mut at: i64) -> Option<(i64, String)> {
        loop {
            let insn = self.insns.get(at as usize)?;
            if push_immediate(insn).is_some() {
                args.push(Argument::Immediate(insn));
                at += 1;
            } else if let Some((arg, next)) = self.pushed_scalar(at) {
                args.push(arg);
                at = next;
            } else {
                break;
            }
        }
        if args.is_empty() {
            return None;
        }
        let (target, mut end) = self.scalar_link_target(at as usize)?;
        let (link, slots) = self.ctx.params.get(&target)?.split_last()?;
        if !link.is_link || link.offset != 4 || link.size != 2 || link.is_result || link.is_var
            || slots.len() != args.len()
            || self.ctx.constructors.contains(&target)
        {
            return None;
        }
        let mut destination = String::new();
        if let Some(result) = self.ctx.results.get(&target) {
            if result != "Byte" || !matches!(args.as_slice(), [Argument::Immediate(_)])
                || slots[0].typename != "Byte" || self.insns[at as usize].raw != [0x55]
            {
                return None;
            }
            let tail = self.insns.get(at as usize + 2..)?;
            let depth = crate::nested::unit::widened_store(tail)?;
            let name = crate::s1b_help::widen_name(&self.ctx, "local", depth, &["word", "integer"])?;
            destination = format!("{name} := ");
            end = tail[1].end();
        }
        let start = self.insns[pos as usize].addr;
        let stop = self.take(pos, end - start)?;
        let code = &self.insns[pos as usize..stop as usize];
        if code.iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr)) || code.windows(2).any(|p| {
            p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr) || self.jumpers.contains_key(&p[1].addr)
        }) {
            return None;
        }
        let mut items = Vec::new();
        let mut offset = link.offset + link.size;
        for (arg, slot) in args.into_iter().zip(slots).rev() {
            let address = matches!(arg, Argument::Address(..));
            if slot.size != (if address { 4 } else { 2 }) || slot.offset != offset
                || slot.is_var != address || slot.is_link || slot.is_result
            {
                return None;
            }
            offset += slot.size;
            items.push(match arg {
                Argument::Immediate(insn) => literal_call::argument(insn, slot)?,
                Argument::GlobalByte(addr) => {
                    let entry = self.ctx.variables.get(&addr)?;
                    let name = crate::s1b_help::var_text(&self.ctx, addr, entry);
                    // MOV AL followed by PUSH AX passes the byte unchanged.
                    match (entry.1.as_str(), slot.typename.as_str()) {
                        ("boolean", "Boolean") | ("byte", "Byte") | ("shortint", "ShortInt") => name,
                        ("byte" | "shortint", "Boolean") => format!("Boolean({name})"),
                        _ => return None,
                    }
                }
                Argument::Product(text) if matches!(slot.typename.as_str(), "Word" | "Integer") => text,
                Argument::Absolute(text) if matches!(slot.typename.as_str(), "Integer" | "ShortInt") => text,
                Argument::Address(name, kind) | Argument::Scalar(name, kind)
                    if slot.typename.eq_ignore_ascii_case(&kind) => name,
                Argument::Address(name, kind) if slot.typename == "Byte"
                    && (scalar_width(&kind) == Some(2) || kind == "shortint") =>
                    format!("Byte({name})"),
                Argument::Scalar(name, kind) if slot.typename == "Byte" && kind == "shortint" =>
                    format!("Byte({name})"),
                _ => return None,
            });
        }
        items.reverse();
        let line = format!("  {destination}{}({});", own_name(&self.ctx, target), items.join(", "));
        (line.len() <= STATEMENT_CAP).then_some((stop, line))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParamSlotMirror;
    use crate::s1b::{RowVerdict, SpanCtx};
    use crate::s6::disassemble_rs;

    // TPC 7.0 {$G+,S-}: Owner declares P(a,b:Word;c:Byte) followed by
    // Q with locals L1:Byte and L4:Word. Q calls P through its owner.
    fn scan(base: i64, code: &[u8]) -> Engine {
        let slot = |offset, kind: &str| ParamSlotMirror {
            offset, size: 2, typename: kind.into(), capacity: None,
            is_var: false, is_link: offset == 4, is_result: false,
        };
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 0x1d, 0x72], body_start: base, body_end: base + code.len() as i64,
            ..Default::default()
        };
        ctx.nested_owners.extend([(0, 0x72), (0x1d, 0x72)]);
        ctx.params.insert(0, vec![slot(10, "Word"), slot(8, "Word"), slot(6, "Byte"), slot(4, "Word")]);
        ctx.slots.push(slot(4, "Word"));
        ctx.frame_locals.insert(1, ("L1".into(), "byte".into()));
        ctx.frame_locals.insert(4, ("L4".into(), "word".into()));
        Engine::new(disassemble_rs(code, base, &Default::default()), ctx, true)
    }

    fn forwarding(code: &[u8]) -> Engine {
        let mut e = scan(0x21, code);
        let slots = e.ctx.params.get_mut(&0).unwrap();
        slots.remove(0);
        slots[0].is_var = true;
        slots[0].size = 4;
        slots[0].typename = "Byte".into();
        e.ctx.slots = slots.clone();
        e.ctx.slots[0].offset = 12;
        e
    }

    #[test]
    fn parent_byte_can_guard_a_forwarded_call() {
        let mut e = forwarding(&[
            0x8b, 0x7e, 4, 0x36, 0x80, 0xbd, 0x00, 0xfe, 0, 0x75, 16,
            0xc4, 0x7e, 12, 0x06, 0x57, 0x8a, 0x46, 6, 0x50,
            0x8b, 0x7e, 4, 0x57, 0xe8, 0xc4, 0xff, 0x90,
        ]);
        assert_eq!(e.guarded_forward_call(0), None);
        e.ctx.outer_frames.entry(0x1d).or_default().insert(512, ("L512".into(), "byte".into()));
        assert_eq!(e.guarded_forward_call(0), Some(3));
        assert_eq!(e.found.conds[&0x21].1, "  if L512 = 0 then");
    }

    #[test]
    fn forwarded_var_byte_before_value_and_sibling_link() {
        let mut e = forwarding(&[
            0xc4, 0x7e, 12, 0x06, 0x57, 0x8a, 0x46, 6, 0x50,
            0x8b, 0x7e, 4, 0x57, 0xe8, 0xcf, 0xff,
        ]);
        assert_eq!(e.linked_scalar_call(0), Some((8, "  P0000(A0, A1);".into())));
        e.ctx.slots[0].is_var = false;
        assert_eq!(e.linked_scalar_call(0), None);
        e.ctx.slots[0].is_var = true;
        e.ctx.params.get_mut(&0).unwrap()[0].typename = "Word".into();
        assert_eq!(e.linked_scalar_call(0), None);
        e.ctx.params.get_mut(&0).unwrap()[0].typename = "Byte".into();
        e.insns[1].raw[0] = 0x16;
        assert_eq!(e.linked_scalar_call(0), None);
    }

    #[test]
    fn forwarded_var_byte_and_value_before_grandparent_link() {
        let mut e = scan(0x21, &[
            0xc4, 0x7e, 8, 0x06, 0x57, 0x8a, 0x46, 6, 0x50,
            0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x57, 0xe8, 0xcb, 0xff,
        ]);
        let slots = e.ctx.params.get_mut(&0).unwrap();
        slots.remove(0);
        slots[0].typename = "Byte".into();
        slots[0].size = 4;
        slots[0].is_var = true;
        e.ctx.slots = slots.clone();
        assert_eq!(e.linked_scalar_call(0), None);
        e.ctx.nested_owners.extend([(0x1d, 0x40), (0x40, 0x72)]);
        e.ctx.slots[0].is_var = false;
        e.ctx.slots[0].typename = "Pointer".into();
        assert_eq!(e.linked_scalar_call(0), None);
        e.ctx.slots = e.ctx.params[&0].clone();
        e.ctx.params.get_mut(&0).unwrap()[0].typename = "Word".into();
        assert_eq!(e.linked_scalar_call(0), None);
        e.ctx.params.get_mut(&0).unwrap()[0].typename = "Byte".into();
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(9));
        assert_eq!(e.found.flats[&0x21].1, ["  P0000(A0, A1);"]);
    }

    #[test]
    fn captured_low_bytes_require_byte_formals_and_intact_link() {
        let mut e = scan(0x21, &[
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xfc, 0x50,
            0x36, 0x8a, 0x45, 0xfe, 0x50, 0x55, 0xe8, 0xce, 0xff,
        ]);
        e.ctx.nested_owners.insert(0, 0x1d);
        e.ctx.outer_buffers.entry(0x1d).or_default().insert(4, ("Pad1".into(), 4));
        e.ctx.params.get_mut(&0).unwrap().remove(0);
        assert_eq!(e.linked_scalar_call(0), None);
        e.ctx.params.get_mut(&0).unwrap()[0].typename = "Byte".into();
        assert_eq!(e.linked_scalar_call(0), Some((7,
            "  P0000(Byte(Word((@Pad1[0])^)), Byte(Word((@Pad1[2])^)));".into())));
        e.insns[3].raw[3] = 0xff; // Word would cross the buffer boundary.
        assert_eq!(e.linked_scalar_call(0), None);
    }

    #[test]
    fn global_flag_before_owner_link_requires_a_byte_load_and_value_slot() {
        let mut e = scan(0x7a, &[
            0x6a, 5, 0x6a, 9, 0xa0, 0x34, 0x12, 0x50, 0x55, 0xe8, 0x7a, 0xff,
        ]);
        e.ctx.slots.clear();
        for slot in &mut e.ctx.params[&0][..2] {
            slot.typename = "Byte".into();
        }
        e.ctx.params[&0][2].typename = "Boolean".into();
        e.ctx.prefix = "Data.".into();
        assert_eq!(e.linked_scalar_call(0), None);
        e.ctx.variables.insert(0x1234, ("Flag".into(), "byte".into()));
        assert_eq!(e.linked_scalar_call(0), Some((6, "  P0000(5, 9, Boolean(Data.Flag));".into())));
        e.ctx.local_names.insert(0x1234);
        e.ctx.variables.insert(0x1234, ("Flag".into(), "boolean".into()));
        assert_eq!(e.linked_scalar_call(0), Some((6, "  P0000(5, 9, Flag);".into())));
        e.ctx.params[&0][2].is_var = true;
        assert_eq!(e.linked_scalar_call(0), None);
        e.ctx.params[&0][2].is_var = false;
        e.insns[3].raw[0] = 0x52;
        assert_eq!(e.linked_scalar_call(0), None);
    }

    #[test]
    fn signed_increment_before_recursive_link_requires_byte_formal() {
        let mut e = scan(0, &[
            0x8a, 0x46, 0xff, 0x50, 0x8a, 0x46, 0xfe, 0x50,
            0x8a, 0x46, 6, 0x98, 0x40, 0x50, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xeb, 0xff,
        ]);
        e.ctx.frame_locals.insert(2, ("L2".into(), "byte".into()));
        for slot in &mut e.ctx.params.get_mut(&0).unwrap()[..2] {
            slot.typename = "Byte".into();
        }
        e.ctx.slots = e.ctx.params[&0].clone();
        assert_eq!(e.linked_scalar_call(0), Some((11, "  P0000(L1, L2, ShortInt(A2) + 1);".into())));
        e.ctx.params.get_mut(&0).unwrap()[2].typename = "Word".into();
        assert_eq!(e.linked_scalar_call(0), None);
    }

    #[test]
    fn biased_coordinates_and_outer_character() {
        let mut code = vec![
            0x8a, 0x46, 0xff, 0x30, 0xe4, 0x6b, 0xc0, 10, 5, 10, 0, 0x50,
            0x8a, 0x46, 6, 0x30, 0xe4, 0xc1, 0xe0, 4, 0x2d, 4, 0, 0x50,
            0x8a, 0x46, 0xff, 0x30, 0xe4, 0x8b, 0xd0, 0x8a, 0x46, 6,
            0x30, 0xe4, 0x6b, 0xc0, 13, 0x8b, 0x7e, 4, 3, 0xf8, 3, 0xfa,
            0x36, 0x8a, 0x45, 0xbf, 0x50, 0x8b, 0x7e, 4, 0x57, 0xe8,
        ];
        let relative = -0x21i16 - code.len() as i16 - 2;
        code.extend(relative.to_le_bytes());
        let mut e = scan(0x21, &code);
        let byte = e.ctx.params[&0][2].clone();
        e.ctx.slots.insert(0, byte);
        assert_eq!(e.linked_scalar_call(0), None);
        e.ctx.outer_frames.insert(0x1d, [(52, ("Rows".into(), "array:65:13:1".into()))].into());
        assert_eq!(e.linked_scalar_call(0), Some((e.insns.len() as i64,
            "  P0000(L1 * 10 + 10, A0 * 16 - 4, Ord(Rows[A0][L1]));".into())));
        e.insns[18].raw[1] = 0xf9; // ADD DI,CX loses the saved column.
        assert_eq!(e.linked_scalar_call(0), None);

        code.truncate(24);
        code.extend([0x6a, 32, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xbe, 0xff]);
        let mut e = scan(0x21, &code);
        let byte = e.ctx.params[&0][2].clone();
        e.ctx.slots.insert(0, byte);
        assert_eq!(e.linked_scalar_call(0), Some((e.insns.len() as i64,
            "  P0000(L1 * 10 + 10, A0 * 16 - 4, 32);".into())));
    }

    #[test]
    fn row_guard_keeps_parent_link_for_scaled_call() {
        let mut bytes = b"\x8b\x7e\x04\x36\x8a\x45\xfe\x98\x6b\xc0\x09\
            \x8b\x7e\x04\x36\x8b\x7d\x04\x03\xf8\x36\x8a\x45\xd3\x30\xe4\
            \x8b\xd0\x8b\x7e\x04\x36\x8a\x45\xff\x98\x3b\xc2\x7e\x25\
            \x36\x8a\x45\xff\x98\x6b\xc0\x0a\x05\x0a\x00\x50\
            \x36\x8a\x45\xfe\x98\xc1\xe0\x04\x2d\x04\x00\x50\x6a\x20\
            \x8b\x7e\x04\x36\x8b\x7d\x04\x57\xe8".to_vec();
        bytes.extend_from_slice(&(-(0x21 + bytes.len() as i16 + 2)).to_le_bytes());
        bytes.push(0x90);
        let mut e = scan(0x21, &bytes);
        e.ctx.nested_owners.extend([(0x72, 0x90), (0, 0x90)]);
        e.ctx.outer_frames.entry(0x1d).or_default().extend([
            (1, ("Col".into(), "byte".into())), (2, ("Row".into(), "byte".into())),
        ]);
        e.ctx.outer_frames.insert(0x72, [(36, ("Rows".into(), "array:45:9:1".into()))].into());
        for (i, j) in [(3, 2), (9, 1), (12, 0), (19, 0), (27, 3)] {
            e.insns[i].raw[j] ^= 1;
            assert_eq!(e.outer_row_delete(0), None);
            e.insns[i].raw[j] ^= 1;
        }
        let body = e.insns[15].addr;
        e.label_addrs.insert(body);
        assert_eq!(e.outer_row_delete(0), None);
        assert!(e.consumed.is_empty());
        e.label_addrs.remove(&body);
        assert_eq!(e.attempt_expr_chain(0), RowVerdict::Commit(30));
        assert_eq!(e.found.conds[&0x21].1, "  if ShortInt(Col) > Length(Rows[ShortInt(Row)]) then");
        assert_eq!(e.found.flats[&body].1, ["  P0000(ShortInt(Col) * 10 + 10, ShortInt(Row) * 16 - 4, 32);"]);
    }

    #[test]
    fn scaled_captured_indices_require_matching_string_row_and_column() {
        let mut code = b"\x8b\x7e\x04\x36\x8a\x45\xff\x98\x6b\xc0\x0a\x05\x0a\x00\x50\
            \x36\x8a\x45\xfe\x98\xc1\xe0\x04\x2d\x04\x00\x50\
            \x36\x8a\x45\xff\x98\x8b\xd0\x36\x8a\x45\xfe\x98\x6b\xc0\x09\
            \x8b\x7e\x04\x36\x8b\x7d\x04\x03\xf8\x03\xfa\x36\x8a\x45\xd3\x50\
            \x8b\x7e\x04\x36\x8b\x7d\x04\x57\xe8".to_vec();
        code.extend_from_slice(&(-(0x21 + code.len() as i16 + 2)).to_le_bytes());
        let mut e = scan(0x21, &code);
        e.ctx.nested_owners.extend([(0x72, 0x90), (0, 0x90)]);
        e.ctx.outer_frames.entry(0x1d).or_default().extend([
            (1, ("Col".into(), "byte".into())), (2, ("Row".into(), "byte".into())),
        ]);
        e.ctx.outer_frames.insert(0x72, crate::nested::frame_of(&[
            ("L24".into(), "array[1..4] of string[8]".into(), 36),
        ]));
        assert_eq!(e.linked_scalar_call(0), Some((27,
            "  P0000(ShortInt(Col) * 10 + 10, ShortInt(Row) * 16 - 4, Ord(L24[ShortInt(Row)][ShortInt(Col)]));".into())));
        e.insns[11].raw[3] = 0xfe;
        assert_eq!(e.linked_scalar_call(0), None);
        e.insns[11].raw[3] = 0xff;
        e.insns[16].raw[2] = 11;
        assert_eq!(e.linked_scalar_call(0), None);
    }

    #[test]
    fn captured_byte_guard_call_and_copy() {
        // G+ short-circuit comparisons retain DI, the sibling call
        // reloads the link, and the assignments share a fresh LES.
        let mut e = scan(0x21, &[
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6,
            0x26, 0x80, 0x7d, 9, 0, 0x74, 58,
            0x26, 0x80, 0x7d, 8, 0, 0x76, 51,
            0x26, 0x80, 0x7d, 7, 0, 0x75, 44,
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0x8a, 5,
            0x30, 0xe4, 0x50, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xaf, 0xff,
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 6, 0x26, 0x8a, 0x45, 8,
            0x26, 0x88, 5, 0x26, 0xc6, 0x45, 7, 1, 0x26, 0xc6, 0x45, 9, 0,
        ]);
        e.ctx.params.insert(0x72, vec![ParamSlotMirror {
            offset: 6, size: 4, typename: "Byte".into(), capacity: None,
            is_var: true, is_result: false, is_link: false,
        }]);
        e.ctx.params[&0].drain(..2);
        assert_eq!(e.linked_scalar_call(8), None); // Byte formal
        e.ctx.params[&0][0].typename = "Word".into();
        e.label_addrs.insert(e.insns[4].addr);
        assert_eq!(e.unit_row_guard(0), None);
        e.label_addrs.remove(&e.insns[4].addr);
        assert_eq!(e.attempt_or_ands(0), RowVerdict::Commit(8));
        assert_eq!(e.found.ors[&0x21].2, [
            "  if (PChar(@A0)[9] <> #0) and",
            "     (PChar(@A0)[8] > #0) and",
            "     (PChar(@A0)[7] = #0) then",
        ]);
        assert_eq!(e.attempt_param_call(8), RowVerdict::Commit(16));
        assert_eq!(e.found.flats[&0x3d].1, ["  P0000(A0);"]);
        assert_eq!(e.far_record_moves(16), Some(22));
        assert_eq!(e.found.flats[&0x51].1, [
            "  PChar(@A0)[0] := PChar(@A0)[8];",
            "  PChar(@A0)[7] := #1;",
            "  PChar(@A0)[9] := #0;",
        ]);
    }

    #[test]
    fn compiler_scalar_calls() {
        let mut e = scan(0x21, &[
            0x6a, 0, 0x68, 0xb8, 0, 0x6a, 0x97, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xd1, 0xff,
            0x8a, 0x46, 0xff, 0x30, 0xe4, 0x6b, 0xc0, 10, 0x50, 0x6a, 0, 0x6a, 0x93,
            0x8b, 0x7e, 4, 0x57, 0xe8, 0xbd, 0xff,
            0x69, 0x46, 0xfc, 0x40, 1, 0x50, 0x6a, 0, 0x6a, 0x80, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xac, 0xff,
        ]);
        for (pos, stop, addr, line) in [
            (0, 6, 0x21, "  P0000(0, 184, 151);"),
            (6, 15, 0x2f, "  P0000(L1 * 10, 0, 147);"),
            (15, 22, 0x43, "  P0000(L4 * 320, 0, 128);"),
        ] {
            assert_eq!(e.attempt_param_call(pos), RowVerdict::Commit(stop));
            assert_eq!(e.found.flats[&addr].1[0], line);
        }
        let mut owner = scan(0x7a, &[0x6a, 1, 0x6a, 2, 0x6a, 3, 0x55, 0xe8, 0x7c, 0xff]);
        owner.ctx.slots.clear();
        assert_eq!(owner.linked_scalar_call(0), Some((5, "  P0000(1, 2, 3);".into())));
    }

    #[test]
    fn low_byte_reference_and_signed_absolute_value() {
        // TPC 7.0 {$G+}: the caller has A0: Integer. A var Byte
        // argument takes the address of the same low byte that CBW reads.
        let mut e = scan(0x21, &[
            0x8d, 0x7e, 6, 0x16, 0x57, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xd3, 0xff,
            0x8a, 0x46, 6, 0x98, 0x99, 0x31, 0xd0, 0x29, 0xd0, 0x50, 0x8b, 0x7e, 4, 0x57, 0xe8, 0xc2, 0xff,
        ]);
        let value = ParamSlotMirror {
            offset: 6, size: 2, typename: "Integer".into(), is_link: false, ..e.ctx.slots[0].clone()
        };
        let link = e.ctx.slots[0].clone();
        e.ctx.slots.insert(0, value.clone());
        e.ctx.params.insert(0, vec![ParamSlotMirror {
            size: 4, is_var: true, typename: "Byte".into(), ..value.clone()
        }, link.clone()]);
        assert_eq!(e.linked_scalar_call(0), Some((6, "  P0000(Byte(A0));".into())));
        assert_eq!(e.linked_scalar_call(6), None);
        e.ctx.params.insert(0, vec![value, link]);
        assert_eq!(e.linked_scalar_call(0), None);
        assert_eq!(e.linked_scalar_call(6), Some((15, "  P0000(Abs(ShortInt(A0)));".into())));
        e.ctx.slots[0].is_var = true;
        assert_eq!(e.linked_scalar_call(6), None);
        e.ctx.slots[0].is_var = false;
        e.ctx.slots[0].typename = "ShortInt".into();
        e.ctx.params[&0][0].typename = "ShortInt".into();
        assert_eq!(e.linked_scalar_call(6), Some((15, "  P0000(Abs(A0));".into())));
        let sibling = &mut e.ctx.params[&0][0];
        sibling.typename = "Byte".into();
        sibling.is_var = true;
        sibling.size = 4;
        assert_eq!(e.linked_scalar_call(0), Some((6, "  P0000(Byte(A0));".into())));
    }

    #[test]
    fn hidden_link_and_ancestor_argument_have_independent_depths() {
        let mut e = scan(0x21, &[
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xfe, 0x50,
            0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x57, 0xe8, 0xcc, 0xff,
        ]);
        e.ctx.nested_owners.extend([(0x72, 0x80), (0, 0x80)]);
        e.ctx.params[&0].drain(..2);
        e.ctx.outer_frames.entry(0x1d).or_default().insert(2, ("Row".into(), "byte".into()));
        assert_eq!(e.linked_scalar_call(0), Some((7, "  P0000(Row);".into())));
        e.insns[1].raw[3] = 6;
        assert_eq!(e.linked_scalar_call(0), None);
        let owner_slots = e.ctx.params[&0].clone();
        e.ctx.params.insert(0x72, owner_slots);
        assert_eq!(e.linked_scalar_call(0), Some((7, "  P0000(A0);".into())));
        e.ctx.nested_owners.remove(&0x72);
        assert_eq!(e.linked_scalar_call(0), None);
    }

    #[test]
    fn shifted_byte_product_between_immediates() {
        let mut e = scan(0x21, &[
            0x6a, 0, 0x8a, 0x46, 0xff, 0x30, 0xe4, 0xc1, 0xe0, 4, 0x50, 0x6a, 0x95,
            0x8b, 0x7e, 4, 0x57, 0xe8, 0xcb, 0xff,
        ]);
        assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(9));
        assert_eq!(e.found.flats[&0x21].1[0], "  P0000(0, L1 * 16, 149);");
    }

    #[test]
    fn mismatches_stay_unconsumed() {
        for case in 0..8 {
            let mut e = scan(0x2f, &[
                0x8a, 0x46, 0xff, 0x30, 0xe4, 0x6b, 0xc0, 10, 0x50, 0x6a, 0, 0x6a, 0x93,
                0x8b, 0x7e, 4, 0x57, 0xe8, 0xbd, 0xff,
            ]);
            match case {
                0 => e.ctx.g_plus = false,
                1 => e.insns[2].reloc = true,
                2 => e.insns[2].raw[1] = 0xc1,
                3 => e.ctx.params.get_mut(&0).unwrap()[2].is_var = true,
                4 => e.ctx.params.get_mut(&0).unwrap()[3].is_link = false,
                5 => { e.ctx.nested_owners.insert(0, 0x1d); }
                6 => { e.label_addrs.insert(e.insns[2].addr); }
                _ => { e.ctx.results.insert(0, "Byte".into()); }
            }
            assert_eq!(e.linked_scalar_call(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn signed_and_canonical_imul_operands() {
        let decode = |bytes: &[u8]| imul_immediate(&disassemble_rs(bytes, 0, &Default::default())[0]);
        assert_eq!(decode(&[0x6b, 0xd0, 0x80]), Some((2, ImulSource::Register(0), -128)));
        assert_eq!(decode(&[0x69, 0x06, 0, 2, 0x80, 0]), Some((0, ImulSource::Global(512), 128)));
        assert_eq!(decode(&[0x36, 0x6b, 0x85, 0, 0xff, 9]), Some((0, ImulSource::Outer(-256), 9)));
        assert_eq!(decode(&[0x69, 0xc0, 0x80, 0xff]), None);
        assert_eq!(decode(&[0x6b, 0x86, 0xff, 0xff, 10]), None);
        assert_eq!(decode(&[0x6b, 0x40, 2, 10]), None);
    }
}
