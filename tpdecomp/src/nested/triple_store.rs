//! A captured Byte selects one of the owner's three-byte records.
//! TPC keeps DI at the owner until the final ADD DI,AX.
use crate::ancestor_arrays::{absolute_view, byte_buffers, field_access, Arrays};
use crate::frame_layout::LocalDeclarations;
use crate::index_expr::{parse, Expr, LiveDi, Source, Widen};
use crate::s1b::Engine;
use crate::s6::MInsn;
use std::collections::BTreeSet;

const LINK: [u8; 3] = [0x8b, 0x7e, 4];

/// Decode the common address without consuming anything.
/// The caller must establish DI from a link in this same statement.
fn address(code: &[MInsn]) -> Option<(i64, i64)> {
    let [load, _, _, _, _, add, access] = code.get(..7)? else { return None };
    if add.raw != [3, 0xf8] || !load.raw.starts_with(&[0x36, 0x8a]) { return None }
    let index = parse(code, LiveDi::Outer(1))?;
    let Expr::Scale(inner, 3) = index.expr else { return None };
    let Expr::Leaf(Source::Outer(1, offset), Widen::Unsigned) = *inner else { return None };
    if offset >= 0 || !index.uses_si || index.end != 5 || index.reg != 0 { return None }
    let (disp, 1) = field_access(access)? else { return None };
    if (access.raw[2] & 0xc0 == 0x40) != i8::try_from(disp).is_ok() { return None }
    Some((offset, disp))
}

pub(crate) fn tail(code: &[MInsn]) -> Option<(i64, i64, Option<u8>)> {
    let (offset, disp) = address(code)?;
    let literal = match code[6].raw.as_slice() {
        [0x36, 0xc6, 0x45 | 0x85, .., n] => Some(*n),
        [0x36, 0x88, 0x55 | 0x95, ..] => None,
        _ => return None,
    };
    Some((offset, disp, literal))
}

// The counter lies two bytes below the start of the buffer. With a
// one-based subscript TPC folds -3 into the address of field zero.
fn location(offset: i64, disp: i64) -> Option<(i64, i64)> {
    let depth = -offset - 2;
    let field = disp + depth + 3;
    (depth > 0 && (0..3).contains(&field)).then_some((depth, field))
}

pub(super) fn buffer_depth(code: &[MInsn]) -> Option<i64> {
    let (offset, disp, _) = tail(code)?;
    Some(location(offset, disp)?.0)
}

/// Declare in the owner: a child can have a Pad with the same name.
/// Layout::finish retains only aliases used by committed statements.
pub(super) fn declare(arrays: &mut Arrays, locals: &mut LocalDeclarations, depths: &BTreeSet<i64>) {
    let buffers = byte_buffers(locals);
    for &depth in depths {
        let Some((anchor, size)) = buffers.get(&depth) else { continue };
        if !(6..=765).contains(size) || size % 3 != 0 || *size > depth { continue }
        let name = format!("Rows{depth}");
        if locals.iter().any(|(id, _, _)| id.eq_ignore_ascii_case(&name)) { continue }
        let ty = format!("array[1..{},0..2] of Byte", size / 3);
        locals.push((name.clone(), absolute_view(&ty, anchor), 0));
        arrays.1.insert(depth, name);
    }
}

struct Destination {
    key: (i64, String),
    index: String,
    field: i64,
    end: i64,
    literal: Option<u8>,
}

impl Engine {
    fn triple_link(&self) -> bool {
        self.ctx.g_plus && self.ctx.slots.iter().any(|slot| {
            slot.is_link && slot.offset == 4 && slot.size == 2 && !slot.is_var && !slot.is_result
        })
    }

    fn triple_cell(&self, offset: i64, disp: i64) -> Option<((i64, String), String, i64)> {
        let (depth, field) = location(offset, disp)?;
        let (index, kind) = self.ancestor_local(1, offset)?;
        if kind != "byte" { return None }
        let owner = self.ctx.nested_owners.get(&self.own_start()?)?;
        let alias = self.ctx.unit_arrays.get(owner)?.1.get(&depth)?;
        let key = self.unit_array_key(1, alias)?;
        Some((key, index, field))
    }

    // Reuse a view established by stores in this frame. A read alone
    // does not establish a buffer or its bounds.
    pub(crate) fn unit_triple_load(&self, start: usize) -> Option<(String, (i64, String))> {
        let code = self.insns.get(start..start + 8)?;
        if code[0].raw != LINK || !matches!(code[7].raw.as_slice(), [0x36, 0x8a, 0x45 | 0x85, ..])
            || !self.triple_link()
        {
            return None;
        }
        let (offset, disp) = address(&code[1..])?;
        let (key, index, field) = self.triple_cell(offset, disp)?;
        Some((format!("{}[{index}, {field}]", key.1), key))
    }

    fn triple_destination(&self, at: i64) -> Option<Destination> {
        let (offset, disp, literal) = tail(self.insns.get(at as usize..)?)?;
        let (key, index, field) = self.triple_cell(offset, disp)?;
        Some(Destination { key, index, field, end: at + 7, literal })
    }

    fn triple_byte_source(&self, pos: i64, outer: bool, staged: bool) -> Option<String> {
        let ins = self.insns.get(pos as usize)?;
        let reg = if staged { 0 } else { 2 };
        let (name, kind) = if outer {
            let (disp, 1) = field_access(ins)? else { return None };
            if ins.raw[1] != 0x8a || (ins.raw[2] >> 3) & 7 != reg
                || (ins.raw[2] & 0xc0 == 0x40) != i8::try_from(disp).is_ok()
            {
                return None;
            }
            self.ancestor_local(1, disp)?
        } else {
            let depth = self.frame_disp(pos, 0x8a, i64::from(reg))?;
            if (depth <= 128) != (ins.raw.len() == 3) { return None }
            if let Some(entry) = self.ctx.frame_locals.get(&depth) {
                entry.clone()
            } else {
                // A read of the first character, not the length byte.
                let (space, name) = self.frame_string(depth + 1)?;
                return (space == "local").then(|| format!("Ord({name}[1])"));
            }
        };
        match kind.as_str() {
            "byte" => Some(name),
            "word" | "integer" | "shortint" => Some(format!("Byte({name})")),
            _ => None,
        }
    }

    pub(super) fn unit_triple_store(&mut self, pos: i64) -> Option<i64> {
        if !self.triple_link() { return None }
        let code = self.insns.get(pos as usize..)?;
        let outer = code.first()?.raw == LINK;
        let start = usize::from(outer);
        let (dest, rhs) = if let Some(dest) = outer.then(|| self.triple_destination(pos + 1)).flatten() {
            let rhs = dest.literal?.to_string();
            (dest, rhs)
        } else {
            // An ancestor RHS keeps the link live. A local RHS requires
            // a fresh link immediately after the byte has reached DL.
            let staged = code.get(start + 1)?.raw == [0x30, 0xe4];
            let mut rhs = self.triple_byte_source(pos + start as i64, outer, staged)?;
            let after = if staged {
                let adjust = code.get(start + 2)?;
                let delta = match adjust.raw.as_slice() {
                    [0x48] => -1,
                    [0x05, lo, hi] => {
                        let amount = i16::from_le_bytes([*lo, *hi]);
                        if amount < 3 { return None }
                        amount
                    }
                    _ => return None,
                };
                if code.get(start + 3)?.raw != [0x8a, 0xd0] {
                    return None;
                }
                rhs = if delta == -1 { format!("Byte({rhs} - 1)") }
                    else { format!("Byte({rhs} + {delta})") };
                start + 4
            } else {
                start + 1
            };
            if !outer && code.get(after)?.raw != LINK { return None }
            let dest = self.triple_destination(pos + (after + usize::from(!outer)) as i64)?;
            if dest.literal.is_some() { return None }
            (dest, rhs)
        };
        let count = (dest.end - pos) as usize;
        if self.straight_group(pos, count)? != dest.end || code[..count].iter().any(|i| i.reloc)
            || code[..count].windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let line = format!("  {}[{}, {}] := {rhs};", dest.key.1, dest.index, dest.field);
        self.commit_line(pos, dest.end, line)?;
        self.found.array_refs.insert(dest.key);
        Some(dest.end)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::exe::LinkedProcedureBody;
    use crate::model::ParamSlotMirror;
    use crate::nested::unit_arrays::Layout;
    use crate::s1b::SpanCtx;
    use crate::unit_text::ProcedureText;

    // TPC 7.0 {$G+}: declaring the view in P26DD and replacing the 42
    // transfers in P1C1A reproduced DIGIWARR.EXE byte for byte. The child
    // has its own Pad1. The 12 bytes before the owner's Pad1 are omitted
    // from the local declarations, as in the recovered frame.
    fn example() -> (Engine, Layout, ProcedureText) {
        let exe = include_bytes!("../../../corpus/DIGIWARR.EXE");
        let segment = &exe[0x14f0 + 0xc6b0..];
        let code = crate::s6::disassemble_rs(&segment[0x1d55..0x26cd], 0x1d55, &Default::default());
        let mut locals = vec![("Pad1".into(), "array[0..749] of Byte".into(), 750)];
        locals.extend((763..=768).map(|d| (format!("L{d}"), "Byte".into(), 1)));
        let mut owner = ProcedureText {
            start: 0x26dd, name: "Owner".into(), header: String::new(), result: None,
            locals, statements: vec![], labels: Default::default(), stack_check: false, recorded_line: None,
        };
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0x1c1a], body_start: 0x1d55, body_end: 0x26cd,
            nested_owners: [(0x1c1a, owner.start)].into(),
            outer_frames: [(0x1c1a, crate::nested::frame_of(&owner.locals))].into(),
            frame_locals: [(2, ("L2".into(), "byte".into())), (262, ("L262".into(), "string".into())),
                (264, ("L264".into(), "word".into()))].into(),
            slots: vec![ParamSlotMirror {
                offset: 4, size: 2, is_var: false, is_link: true, is_result: false,
                typename: "Word".into(), capacity: None,
            }],
            ..Default::default()
        };
        let child = LinkedProcedureBody {
            start: 0x1c1a, end: ctx.body_end, body_start: ctx.body_start, body_end: ctx.body_end,
            instructions: code, sub_sp: 266, return_bytes: 2, far: false, stack_check: false,
            needs_recovery: false, special: None,
        };
        let mut layout = Layout::observe(std::slice::from_ref(&child), &ctx);
        layout.declare(&mut owner, 768 + 256);
        layout.attach(child.start, &mut ctx);
        (Engine::new(child.instructions, ctx, false), layout, owner)
    }

    #[test]
    fn literal_and_dl_stores_share_one_bounded_owner_view() {
        let (mut e, mut layout, owner) = example();
        let mut count = [0; 2];
        for pos in 0..e.insns.len() as i64 {
            if let Some(end) = e.unit_triple_store(pos) {
                let store = &e.insns[end as usize - 1];
                count[usize::from(store.raw[1] == 0x88)] += 1;
            }
        }
        assert_eq!(count, [24, 18]);
        for (addr, field, value) in [
            (0x1d55, 0, "16"), (0x1d6d, 1, "117"), (0x1d91, 2, "Byte(Ord(L262[1]) + 47)"),
            (0x1e03, 0, "L2"), (0x1e71, 1, "Byte(L764 - 1)"), (0x1f1d, 2, "Byte(L264)"),
            (0x216b, 1, "Ord(L262[1])"),
        ] {
            assert_eq!(e.found.flats[&addr].1, [format!("  Rows762[L764, {field}] := {value};")]);
        }
        assert_eq!(e.found.array_refs.len(), 1);
        layout.used.extend(e.found.array_refs);
        let mut bodies = [owner];
        layout.finish(&mut bodies);
        assert_eq!(bodies[0].locals.last().unwrap(),
            &("Rows762".into(), "array[1..250,0..2] of Byte absolute Pad1".into(), 0));
    }

    #[test]
    fn captured_row_range_preserves_the_shared_success_jump() {
        use crate::s1b::RowVerdict;
        let (mut e, _, _) = example();
        let pos = e.by_addr[&0x218c];
        assert_eq!(e.attempt_range_test(pos), RowVerdict::Commit(pos + 12));
        assert_eq!(e.found.conds[&0x218c],
            (0x21d7, "  if Rows762[L764, 0] in [13..14] then".into(), 0x21ab));
        assert!(e.found.array_refs.contains(&(0x26dd, "Rows762".into())));
        assert!(!e.consumed.contains(&e.by_addr[&0x21d5]));

        for case in 0..5 {
            let (mut e, _, _) = example();
            let i = pos as usize;
            match case {
                0 => e.ctx.unit_arrays.clear(),
                1 => e.insns[i + 7].raw[0] = 0x26,
                2 => e.insns[i + 9].branch_target = Some(0x21db),
                3 => e.insns[i - 1].branch_target = Some(0x21d7),
                _ => { e.label_addrs.insert(e.insns[i + 4].addr); }
            }
            assert_eq!(e.attempt_range_test(pos), RowVerdict::Next, "case {case}");
            assert!(e.found.array_refs.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn only_a_complete_buffer_at_the_folded_origin_qualifies() {
        for (size, depth) in [(749, 762), (750, 761), (750, 765)] {
            let mut locals = vec![
                ("Pad1".into(), format!("array[0..{}] of Byte", size - 1), size),
                ("L763".into(), "Byte".into(), 1), ("L764".into(), "Byte".into(), 1),
            ];
            let mut arrays = Arrays::default();
            declare(&mut arrays, &mut locals, &[depth].into());
            assert!(arrays.1.is_empty());
            assert_eq!(locals.len(), 3);
        }
    }

    #[test]
    fn reject_changed_sources_joins_and_out_of_bounds_fields() {
        for case in 0..9 {
            let (mut e, layout, owner) = example();
            let pos = e.by_addr[&0x1e71];
            let i = pos as usize;
            match case {
                0 => e.insns[i + 4].raw[1] = 0xc0, // no DL save
                1 => e.insns[i + 5].raw[0] = 0x26,
                2 => e.insns[i + 11].raw[3] = 6, // fourth field
                3 => e.insns[i + 2].reloc = true,
                4 => { e.label_addrs.insert(e.insns[i + 5].addr); }
                5 => e.insns[i + 5].raw[1] = 0x88, // index write
                6 => e.ctx.slots.clear(),
                7 => e.ctx.unit_arrays.clear(),
                _ => { e.ctx.unlifted_sites.insert(e.insns[i + 4].addr); }
            }
            assert_eq!(e.unit_triple_store(pos), None, "case {case}");
            assert!(e.found.array_refs.is_empty() && e.consumed.is_empty());
            let mut bodies = [owner];
            layout.finish(&mut bodies);
            assert_eq!(bodies[0].locals.len(), 7);
        }
    }
}
