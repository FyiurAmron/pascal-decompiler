//! G+ ReadLn with two frame addresses and a separate IOResult.

use crate::frame_layout::FrameEvidence;
use crate::s1b::{Engine, SpanCtx, STATEMENT_CAP};
use crate::s6::MInsn;
use crate::x86_ids::X86_INS_LCALL;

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
    let mut conflicts = std::collections::BTreeSet::new();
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
    pub(super) fn frame_readln(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let (file, dest, cap) = operands(code, &self.ctx)?;
        let (file, kind) = self.ctx.frame_locals.get(&file)?;
        let (string, string_kind) = self.ctx.frame_locals.get(&dest)?;
        if kind != "text" || string_kind != "string" || self.ctx.frame_caps.get(&dest) != Some(&cap)
            || code[1..9].iter().any(|ins| self.label_addrs.contains(&ins.addr))
        {
            return None;
        }
        let start = code[0].addr;
        let end = code[8].end();
        let stop = self.take_rtl(pos, end - start)?;
        let line = format!("  ReadLn({file}, {string});");
        if line.len() > STATEMENT_CAP {
            return None;
        }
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
