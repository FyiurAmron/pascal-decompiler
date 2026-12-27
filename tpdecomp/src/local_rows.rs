//! G+ indexed short strings in the current frame. The same folded
//! displacement selects the length byte, character base and var argument.

use super::{Engine, MInsn, SpanCtx, STATEMENT_CAP};
use crate::frame_layout::{LocalDeclarations, LocalNames};
use crate::s1b_help::{frame_array_element, imul_immediate, push_immediate, ImulSource};

#[derive(PartialEq, Eq, Hash)]
pub(super) struct Row {
    folded: i64,
    stride: i64,
    index: i64,
}

impl Row {
    fn clear(mul: &MInsn, store: &MInsn) -> Option<Self> {
        let &[0xc6, 0x83, lo, hi, 0] = store.raw.as_slice() else { return None };
        if mul.reloc || store.reloc || mul.end() != store.addr { return None }
        Self::new(mul, lo, hi)
    }

    fn new(mul: &MInsn, lo: u8, hi: u8) -> Option<Self> {
        let (7, ImulSource::Frame(d), stride @ 3..=256) = imul_immediate(mul)? else { return None };
        let folded = -i64::from(i16::from_le_bytes([lo, hi]));
        (d < 0 && folded > 128 && !(stride as u64).is_power_of_two())
            .then_some(Self { folded, stride, index: -d })
    }

    pub(super) fn element(&self, ctx: &SpanCtx) -> Option<String> {
        if !matches!(ctx.frame_locals.get(&self.index)?.1.as_str(), "integer" | "word") {
            return None;
        }
        frame_array_element(ctx, self.folded, self.stride, "local", self.index)
    }
}

pub(super) fn io(code: &[MInsn], ctx: &SpanCtx) -> Option<(i64, Row, bool)> {
    if !ctx.g_plus || code.len() < 11 { return None }
    let (file, _) = crate::m1::lea_str_arm(code, 0)?;
    let &[0x8d, 0xbb, lo, hi] = code[4].raw.as_slice() else { return None };
    let row = Row::new(&code[3], lo, hi)?;
    if file < 256 || file % 2 != 0 || code[5].raw != [0x16] || code[6].raw != [0x57]
        || code[..8].iter().any(|i| i.reloc) || !ctx.system_call(&code[10], "ioresult")
        || code[..11].windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    let read = match push_immediate(&code[7])? {
        0 if ctx.system_call(&code[8], "text_write_str") && ctx.system_call(&code[9], "text_writeln") => false,
        cap if cap == row.stride - 1 && ctx.system_call(&code[8], "text_read_str")
            && ctx.system_call(&code[9], "text_readln") => true,
        _ => return None,
    };
    Some((file, row, read))
}

pub(crate) fn declare_rows(code: &[MInsn], ctx: &SpanCtx, decls: &mut LocalDeclarations, locals: &mut LocalNames) {
    // Reapply this on repartition: a filename workspace can disappear
    // after the first pass, leaving the same row storage above it.
    if !ctx.g_plus { return }
    let captured = if ctx.result_rows.is_empty() { None } else {
        ctx.spans.iter().filter(|&&s| s <= ctx.body_start).max().and_then(|s| ctx.result_rows.get(s))
    };
    if captured.is_none() && !locals.values().any(|entry| entry.1 == "text") { return }
    let mut evidence = captured.cloned().unwrap_or_default();
    // A length-byte clear at the identical indexed address can corroborate
    // a single capacity-bearing read. Clears alone cannot type a row.
    let cleared: std::collections::HashSet<_> = code.windows(2)
        .filter_map(|pair| Row::clear(&pair[0], &pair[1])).collect();
    for window in code.windows(11) {
        let Some((file, row, read)) = io(window, ctx) else { continue };
        if locals.get(&file).is_some_and(|v| v.1 == "text")
            && locals.get(&row.index).is_some_and(|v| matches!(v.1.as_str(), "word" | "integer"))
        {
            evidence.local_io(row.folded, row.stride, read);
            if read && cleared.contains(&row) {
                evidence.local_io(row.folded, row.stride, false);
            }
        }
    }
    evidence.declare(decls, ctx.sub_sp, &[], &[]);
    if decls.iter().any(|(_, ty, _)| ty.contains("] of string[")) {
        for (depth, entry) in crate::nested::frame_of(decls) {
            if entry.1.starts_with("array:") {
                locals.entry(depth).or_insert(entry);
            }
        }
    }
}

impl Engine {
    pub(crate) fn local_row_operation(&mut self, pos: i64) -> Option<i64> {
        let v = self.insns.get(pos as usize..)?;
        if !self.ctx.g_plus || !matches!(v.first()?.raw.first(), Some(0x6b | 0x69)) { return None }
        let (count, line) = match v.get(1)?.raw.as_slice() {
            &[0xc6, ..] => {
                let row = Row::clear(&v[0], &v[1])?.element(&self.ctx)?;
                (2, format!("  {row} := '';"))
            }
            &[0x8a, 0x83, lo, hi] => {
                let v = v.get(..18)?;
                let row = Row::new(&v[0], lo, hi)?.element(&self.ctx)?;
                let &[0x80, 0xbb, a, b, ch] = v[5].raw.as_slice() else { return None };
                if [a, b] != [lo, hi] || v[2].raw != [0x30, 0xe4] || v[4].raw != [3, 0xf8]
                    || !matches!(v[6].raw.as_slice(), [0x75, _]) || v[6].branch_target != Some(v[17].end())
                    || [3, 7, 11].iter().any(|&i| v[i].raw != v[0].raw)
                    || v[8].raw != [0x8d, 0xbb, lo, hi] || v[9].raw != [0x16] || v[10].raw != [0x57]
                    || v[12].raw != v[1].raw || v[13].raw != v[2].raw || v[14].raw != [0x50]
                    || v[15].raw != [0x6a, 1] || !self.ctx.system_call(&v[16], "str_delete")
                    || !matches!(v[17].raw.as_slice(), [0xeb, _]) || v[17].branch_target != Some(v[0].addr)
                {
                    return None;
                }
                let chr = crate::s1b_help::pas_string_literal(&[ch]);
                (18, format!("  while {row}[Length({row})] = {chr} do Delete({row}, Length({row}), 1);"))
            }
            _ => return None,
        };
        let stop = self.take_rtl(pos, v[count - 1].end() - v[0].addr)?;
        if stop != pos + count as i64 || line.len() > STATEMENT_CAP
            || v[..count].windows(2).any(|p| p[0].end() != p[1].addr)
            || v[..count].iter().any(|i| i.reloc && i.far_call.is_none())
            || v[1..count].iter().any(|i| self.label_addrs.contains(&i.addr) || self.jumpers.contains_key(&i.addr))
        {
            return None;
        }
        self.commit_flat(pos, stop, line);
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::HelperMirror;

    fn example(cap: u8) -> Engine {
        with_clear(cap, true, 0xdb)
    }

    fn with_clear(cap: u8, write: bool, low: u8) -> Engine {
        let mut bytes = vec![];
        for (limit, op, ln) in [(cap, 1, 2), (0, 3, 4)] {
            if !write && op == 3 { continue }
            bytes.extend([
                0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0x6b, 0xbe, 0xe2, 0xfe, 9,
                0x8d, 0xbb, 0xdb, 0xfe, 0x16, 0x57, 0x6a, limit,
                0x9a, op, 0, 7, 0, 0x9a, ln, 0, 7, 0, 0x9a, 5, 0, 7, 0,
            ]);
        }
        bytes.extend([0x6b, 0xbe, 0xe2, 0xfe, 9, 0xc6, 0x83, low, 0xfe, 0]);
        bytes.extend_from_slice(b"\x6b\xbe\xe2\xfe\x09\x8a\x83\xdb\xfe\x30\xe4\x6b\xbe\xe2\xfe\x09\
            \x03\xf8\x80\xbb\xdb\xfe\x20\x75\x20\x6b\xbe\xe2\xfe\x09\x8d\xbb\
            \xdb\xfe\x16\x57\x6b\xbe\xe2\xfe\x09\x8a\x83\xdb\xfe\x30\xe4\x50\
            \x6a\x01\x9a\x06\x00\x07\x00\xeb\xc7");
        let code = crate::s6::disassemble_rs(&bytes, 0, &Default::default());
        let mut ctx = SpanCtx {
            g_plus: true, io_bare: true, rtl_safe: true, system_seg: Some(7), sub_sp: 286,
            body_end: bytes.len() as i64, ..Default::default()
        };
        for (off, name) in [(1, "text_read_str"), (2, "text_readln"), (3, "text_write_str"),
            (4, "text_writeln"), (5, "ioresult"), (6, "str_delete")]
        {
            ctx.helpers.insert(off, HelperMirror {
                name: name.into(), pops: 0, framed: false, note: String::new(),
            });
        }
        let mut declarations = vec![
            ("L256".into(), "Text".into(), 256),
            ("Pad1".into(), "array[0..27] of Byte".into(), 28),
            ("L286".into(), "Word".into(), 2),
        ];
        let mut locals = LocalNames::from([
            (256, ("L256".into(), "text".into())), (286, ("L286".into(), "word".into())),
        ]);
        declare_rows(&code, &ctx, &mut declarations, &mut locals);
        ctx.frame_locals = locals;
        Engine::new(code, ctx, false)
    }

    #[test]
    fn single_read_needs_a_matching_length_byte_clear() {
        let mut e = with_clear(8, false, 0xdb);
        assert_eq!(e.frame_readln(0), Some(10));
        assert_eq!(e.local_row_operation(11), Some(13));
        assert_eq!(with_clear(8, false, 0xdc).frame_readln(0), None);
        assert_eq!(with_clear(7, false, 0xdb).frame_readln(0), None);
    }

    #[test]
    fn row_capacity_confirms_the_stride_including_the_length_byte() {
        let mut e = example(8);
        assert_eq!(e.frame_readln(0), Some(10));
        assert_eq!(e.frame_readln(11), Some(21));
        assert_eq!(e.local_row_operation(22), Some(24));
        assert_eq!(e.local_row_operation(24), Some(42));
        let line = |i: usize| e.found.flats[&e.insns[i].addr].1[0].as_str();
        assert_eq!(line(0), "  ReadLn(L256, L11C[L286]);");
        assert_eq!(line(11), "  WriteLn(L256, L11C[L286]);");
        assert_eq!(line(22), "  L11C[L286] := '';");
        assert_eq!(line(24), "  while L11C[L286][Length(L11C[L286])] = ' ' do Delete(L11C[L286], Length(L11C[L286]), 1);");
        assert_eq!(example(9).local_row_operation(24), None);
    }

    #[test]
    fn trim_requires_same_row_and_back_edge() {
        let mut e = example(8);
        e.insns[35].raw[2] += 2;
        assert_eq!(e.local_row_operation(24), None);
        let mut e = example(8);
        e.insns[41].branch_target = Some(e.insns[25].addr);
        assert_eq!(e.local_row_operation(24), None);
    }
}
