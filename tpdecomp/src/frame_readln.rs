//! G+ frame-local Text files and ReadLn with a separate IOResult.

use crate::frame_layout::FrameEvidence;
use crate::s1b::{Engine, SpanCtx, STATEMENT_CAP};
use crate::s6::MInsn;
use crate::x86_ids::X86_INS_LCALL;
use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};

#[path = "local_rows.rs"]
mod local_rows;
pub(crate) use local_rows::declare_rows;

pub(crate) struct RowRead {
    file: i64,
    index: i64,
    pub(crate) hops: usize,
    pub(crate) key: (i64, i64),
    count: usize,
}

// The stride includes the length byte. TPC folds the one-based lower
// bound into the displacement after following the static links.
pub(crate) fn row_read(code: &[MInsn], ctx: &SpanCtx) -> Option<RowRead> {
    if !ctx.g_plus || code.first()?.raw.first() != Some(&0x8d) {
        return None;
    }
    let (file, _) = crate::m1::lea_str_arm(code, 0)?;
    let index = parse(code.get(3..6)?, LiveDi::None)?;
    let Expr::Scale(inner, stride) = index.expr else { return None };
    let Expr::Leaf(Source::Frame(d), Widen::Unsigned) = *inner else { return None };
    let hops = crate::nested::row::links(&code[6..])?;
    let count = 6 + hops + 7;
    let [add, base, ss, di, cap, read, ln, result] = code.get(6 + hops..=count)? else { return None };
    let &[0x81, 0xc7, lo, hi] = base.raw.as_slice() else { return None };
    let depth = -i64::from(i16::from_le_bytes([lo, hi])) - stride;
    if file < 256 || file % 2 != 0 || d >= 0 || (file - 255..=file).contains(&-d)
        || index.end != 3 || index.reg != 0 || !(7..=255).contains(&stride)
        || (stride as u64).is_power_of_two() || depth < 2 * stride
        || add.raw != [3, 0xf8] || ss.raw != [0x16] || di.raw != [0x57]
        || crate::s1b_help::push_immediate(cap)? != stride - 1
        || !ctx.system_call(read, "text_read_str") || !ctx.system_call(ln, "text_readln")
        || !ctx.system_call(result, "ioresult") || code[..count-2].iter().any(|i| i.reloc)
        || code[..=count].windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    Some(RowRead { file, index: -d, hops, key: (depth, stride), count })
}

// IOResult proves the unchecked tail but belongs to the next statement.
fn operands(code: &[MInsn], ctx: &SpanCtx) -> Option<(i64, i64, i64)> {
    if !ctx.g_plus || code.len() < 10 {
        return None;
    }
    let (file, _) = crate::m1::lea_str_arm(code, 0)?;
    let (dest, _) = crate::m1::lea_str_arm(code, 3)?;
    let cap = crate::s1b_help::push_immediate(&code[6])?;
    if !(1..=255).contains(&cap) || file < 256 || dest <= cap
        || file % 2 != 0 || dest % 2 != 0
        || (file - 256 < dest && dest - cap - 1 < file)
    {
        return None;
    }
    for (call, name) in code[7..10].iter().zip(["text_read_str", "text_readln", "ioresult"]) {
        let (segment, offset) = call.far_call?;
        if call.id != X86_INS_LCALL || Some(segment) != ctx.system_seg
            || ctx.helpers.get(&offset)?.name != name
        {
            return None;
        }
    }
    Some((file, dest, cap))
}

pub(crate) fn collect(code: &[MInsn], ctx: &SpanCtx, evidence: &mut FrameEvidence) {
    if !ctx.g_plus {
        return;
    }
    // Assign may build the filename from an outer string. Even when its
    // expression stays in assembly, a Text open and subsequent Text close
    // on the same local establish the file type independently.
    let mut opened = std::collections::BTreeSet::new();
    let mut conflicts = std::collections::BTreeSet::new();
    for i in 0..code.len() {
        if let (Some((offset, 3)), Some(call)) =
            (crate::m1::text_file_arm(code, i as i64), code.get(i + 3))
        {
            let depth = -offset;
            if depth >= 256 && depth % 2 == 0 && !evidence.untyped.contains(&depth) {
                if ctx.system_call(call, "file_open_reset") || ctx.system_call(call, "file_open_rewrite") {
                    opened.insert(depth);
                } else if opened.contains(&depth) && ctx.system_call(call, "file_close") {
                    evidence.files.insert(depth);
                }
            }
        }
        if let Some(row) = row_read(&code[i..], ctx) {
            if !evidence.untyped.contains(&row.file) {
                evidence.files.insert(row.file);
            }
        }
    }
    for window in code.windows(10) {
        let Some((file, dest, cap)) = operands(window, ctx) else { continue };
        if evidence.untyped.contains(&file) {
            continue;
        }
        evidence.files.insert(file);
        if evidence.caps.insert(dest, cap).is_some_and(|old| old != cap) {
            conflicts.insert(dest);
        }
    }
    for depth in conflicts {
        evidence.caps.remove(&depth);
    }
}

impl Engine {
    pub(super) fn unit_string_row_key(&self, hops: usize, key: (i64, i64)) -> Option<(i64, String)> {
        let mut owner = self.own_start()?;
        for _ in 0..hops {
            owner = *self.ctx.nested_owners.get(&owner)?;
        }
        let name = self.ctx.unit_arrays.get(&owner)?.3.get(&key)?;
        self.unit_array_key(hops, name)
    }

    pub(super) fn frame_readln(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let mut operation = "ReadLn";
        let (file, string, count, alias) = if let Some((file, row, read)) = local_rows::io(code, &self.ctx) {
            if !read { operation = "WriteLn"; }
            (file, row.element(&self.ctx)?, 10, None)
        } else if let Some(row) = row_read(code, &self.ctx) {
            let (index, kind) = self.ctx.frame_locals.get(&row.index)?;
            if kind != "byte" || !self.has_link() { return None }
            let key = self.unit_string_row_key(row.hops, row.key)?;
            (row.file, format!("{}[{index}]", key.1), row.count, Some(key))
        } else {
            let (file, dest, cap) = operands(code, &self.ctx)?;
            let (string, kind) = self.ctx.frame_locals.get(&dest)?;
            if kind != "string" || self.ctx.frame_caps.get(&dest) != Some(&cap) { return None }
            (file, string.clone(), 9, None)
        };
        let (file, kind) = self.ctx.frame_locals.get(&file)?;
        if kind != "text" || code[1..count].iter().any(|ins| self.label_addrs.contains(&ins.addr)
            || self.jumpers.contains_key(&ins.addr))
        {
            return None;
        }
        let start = code[0].addr;
        let end = code[count - 1].end();
        let stop = self.take_rtl(pos, end - start)?;
        let line = format!("  {operation}({file}, {string});");
        if line.len() > STATEMENT_CAP || stop != pos + count as i64 {
            return None;
        }
        if let Some(key) = alias { self.found.array_refs.insert(key); }
        let lines = if self.ctx.io_bare {
            vec![line]
        } else {
            vec!["  {$I-}".into(), line, "  {$I+}".into()]
        };
        self.ctx.i_minus.push(true);
        self.consumed.extend(pos..stop);
        self.found.flats.insert(start, (end, lines));
        Some(stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::HelperMirror;
    use crate::s1b::RowVerdict;

    #[test]
    fn text_open_and_close_agree_on_frame_and_system() {
        let mut ctx = SpanCtx { g_plus: true, system_seg: Some(7), ..Default::default() };
        for (off, name) in [(1, "file_open_reset"), (2, "file_close"), (3, "file_open_rewrite")] {
            ctx.helpers.insert(off, HelperMirror {
                name: name.into(), pops: 4, framed: true, note: String::new(),
            });
        }
        let files = |open, low, segment, untyped| {
            let bytes = [
                0x8d, 0xbe, 0xec, 0xfe, 0x16, 0x57, 0x9a, open, 0, 7, 0,
                0x8d, 0xbe, low, 0xfe, 0x16, 0x57, 0x9a, 2, 0, segment, 0,
            ];
            let code = crate::s6::disassemble_rs(&bytes, 0, &Default::default());
            let mut evidence = FrameEvidence::default();
            if untyped { evidence.untyped.insert(276); }
            collect(&code, &ctx, &mut evidence);
            evidence.files
        };
        assert!(files(1, 0xec, 7, false).contains(&276));
        assert!(files(3, 0xec, 7, false).contains(&276));
        assert!(files(2, 0xec, 7, false).is_empty());
        assert!(files(1, 0xee, 7, false).is_empty());
        assert!(files(1, 0xec, 8, false).is_empty());
        assert!(files(1, 0xec, 7, true).is_empty());
    }

    fn example() -> Engine {
        let mut bytes = Vec::new();
        for depth in [10u8, 20] {
            bytes.extend([
                0x8d, 0xbe, 0xec, 0xfe, 0x16, 0x57, // Text at BP-276
                0x8d, 0x7e, 0u8.wrapping_sub(depth), 0x16, 0x57, 0x6a, 8,
                0x9a, 1, 0, 7, 0, 0x9a, 2, 0, 7, 0, 0x9a, 3, 0, 7, 0,
            ]);
        }
        let code = crate::s6::disassemble_rs(&bytes, 0, &Default::default());
        let mut ctx = SpanCtx {
            g_plus: true, rtl_safe: true, system_seg: Some(7), body_end: bytes.len() as i64,
            sub_sp: 276, ..Default::default()
        };
        for (off, name) in [(1, "text_read_str"), (2, "text_readln"), (3, "ioresult")] {
            ctx.helpers.insert(off, HelperMirror {
                name: name.into(), pops: 0, framed: false, note: String::new(),
            });
        }
        let mut evidence = FrameEvidence::default();
        collect(&code, &ctx, &mut evidence);
        let (_, locals, _) = crate::frame_layout::prepare_local_declarations(&code, 276, 0, &mut evidence);
        ctx.frame_locals = locals;
        ctx.frame_caps = evidence.caps.into_iter().collect();
        Engine::new(code, ctx, false)
    }

    #[test]
    fn indexed_read_requires_room_for_the_length_byte() {
        let ctx = example().ctx;
        let bytes = [
            0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0x8a, 0x86, 0xff, 0xfe, 0x30, 0xe4,
            0x6b, 0xc0, 27, 0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 3, 0xf8,
            0x81, 0xc7, 0x38, 0xff, 0x16, 0x57, 0x6a, 26,
            0x9a, 1, 0, 7, 0, 0x9a, 2, 0, 7, 0, 0x9a, 3, 0, 7, 0,
        ];
        let mut code = crate::s6::disassemble_rs(&bytes, 0, &Default::default());
        let row = row_read(&code, &ctx).unwrap();
        assert_eq!((row.file, row.index, row.hops, row.key), (256, 257, 2, (173, 27)));
        assert_eq!(row.count, code.len() - 1);
        code[12].raw[1] = 27;
        assert!(row_read(&code, &ctx).is_none());
    }

    #[test]
    fn frame_reads_leave_each_ioresult_for_its_condition() {
        let mut e = example();
        assert!(matches!(e.attempt_readln(0), RowVerdict::Commit(9)));
        assert_eq!(e.found.flats[&0].1, ["  {$I-}", "  ReadLn(L276, L10);", "  {$I+}"]);
        e.ctx.io_bare = true;
        assert!(matches!(e.attempt_readln(10), RowVerdict::Commit(19)));
        assert_eq!(e.found.flats[&28].1, ["  ReadLn(L276, L20);"]);
        for pos in [9, 19] {
            assert!(!e.consumed.contains(&pos));
            assert!(e.helper_named(pos, "ioresult"));
        }
    }

    #[test]
    fn reject_mismatched_frame_or_runtime_evidence() {
        let mut e = example();
        e.ctx.g_plus = false;
        assert_eq!(e.frame_readln(0), None);
        e.ctx.g_plus = true;
        e.ctx.frame_caps.insert(10, 7);
        assert_eq!(e.frame_readln(0), None);
        e.ctx.frame_caps.insert(10, 8);
        e.ctx.helpers.get_mut(&3).unwrap().name = "io_check".into();
        assert_eq!(e.frame_readln(0), None);
        assert!(e.consumed.is_empty());
        assert!(e.ctx.i_minus.is_empty());
    }
}
