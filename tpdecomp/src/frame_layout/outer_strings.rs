//! Short-string rows addressed through a proven static link. An indexed
//! SS address alone does not distinguish strings from packed records.

use super::{displacement, split_string_pad, LocalDeclarations};
use crate::s1b::SpanCtx;
use crate::s1b_help::{imul_immediate, push_immediate, ImulSource};
use crate::s6::MInsn;
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Uses {
    count: usize,
    assigned: bool,
    conflict: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evidence(BTreeMap<(i64, i64), Uses>);

const LINK: [u8; 3] = [0x8b, 0x7e, 4];

fn outer_byte(load: &MInsn, extend: &MInsn) -> bool {
    matches!(load.raw.as_slice(), [0x36, 0x8a, 0x45, _] | [0x36, 0x8a, 0x85, _, _])
        && matches!(extend.raw.as_slice(), [0x98] | [0x30, 0xe4])
}

// DI can still hold the link used to evaluate a byte index or I + J - 1.
fn live_link(prefix: &[MInsn], source: ImulSource) -> Option<usize> {
    let len = match (source, prefix) {
        (ImulSource::Outer(_), [.., link]) if link.raw == LINK => 1,
        (ImulSource::Register(0), [.., link, load, extend])
            if link.raw == LINK && outer_byte(load, extend) => 3,
        (ImulSource::Register(0), [.., link, a, za, save, b, zb, sum, dec])
            if link.raw == LINK && outer_byte(a, za) && outer_byte(b, zb)
                && save.raw == [0x8b, 0xd0] && sum.raw == [3, 0xc2] && dec.raw == [0x48] => 8,
        _ => return None,
    };
    Some(prefix.len() - len)
}

fn address(code: &[MInsn], at: usize, hops: usize) -> Option<(usize, usize, i64, i64)> {
    let (0, source, stride @ 2..=256) = imul_immediate(&code[at])? else { return None };
    let mut next = at + 1;
    let start = if code.get(next)?.raw == LINK {
        if !matches!(source, ImulSource::Frame(_) | ImulSource::Register(0)) {
            return None;
        }
        next += 1;
        at
    } else {
        live_link(&code[..at], source)?
    };
    for _ in 1..hops {
        if code.get(next)?.raw != [0x36, 0x8b, 0x7d, 4] {
            return None;
        }
        next += 1;
    }
    let [add, bias, ss, di] = code.get(next..next + 4)? else { return None };
    if add.raw != [3, 0xf8] || ss.raw != [0x16] || di.raw != [0x57]
        || !matches!(bias.raw.as_slice(), [0x81, 0xc7, _, _] | [0x83, 0xc7, _])
    {
        return None;
    }
    let folded = -displacement(&bias.raw[2..])?;
    (folded > 0).then_some((start, next + 4, folded, stride))
}

impl Evidence {
    pub(crate) fn confirms(&self, folded: i64, stride: i64) -> bool {
        self.0.get(&(folded, stride)).is_some_and(|u| u.count >= 2 && u.assigned && !u.conflict)
    }

    // A Text read supplies the capacity, and an independent output or
    // second read confirms the row pitch. Use the same complete-pad
    // checks as for strings referenced by a nested procedure.
    pub(crate) fn local_io(&mut self, folded: i64, stride: i64, read: bool) {
        let uses = self.0.entry((folded, stride)).or_default();
        uses.count += 1;
        uses.assigned |= read;
    }

    pub(crate) fn observe(&mut self, code: &[MInsn], hops: usize, ctx: &SpanCtx) {
        if hops == 0 || !ctx.g_plus {
            return;
        }
        let targets: HashSet<_> = code.iter().filter_map(|i| i.branch_target).collect();
        for at in 0..code.len() {
            let Some((start, end, folded, stride)) = address(code, at, hops) else { continue };
            let capacity = code.get(end).and_then(push_immediate);
            let call = end + usize::from(capacity.is_some());
            let Some((segment, offset)) = code.get(call).and_then(|i| i.far_call) else { continue };
            if Some(segment) != ctx.system_seg || code[start..call].iter().any(|i| i.reloc)
                || code[start..=call].windows(2).any(|p| p[0].end() != p[1].addr || targets.contains(&p[1].addr))
            {
                continue;
            }
            let Some(helper) = ctx.helpers.get(&offset) else { continue };
            match (helper.name.as_str(), capacity) {
                ("str_copy" | "str_append" | "str_eq", None) => self.0.entry((folded, stride)).or_default().count += 1,
                ("str_insert", Some(cap)) => {
                    let uses = self.0.entry((folded, stride)).or_default();
                    uses.count += 1;
                    uses.assigned |= cap == stride - 1;
                    uses.conflict |= cap != stride - 1;
                }
                _ => {}
            }
        }
    }

    pub(crate) fn declare(&self, locals: &mut LocalDeclarations, sub_sp: i64, statements: &[String],
        aliases: &[(String, String, i64)])
    {
        if self.0.is_empty() || !(1..=32768).contains(&sub_sp) {
            return;
        }
        // Anchor the surviving declarations independently of both leading
        // parameter copies and trailing compiler workspaces.
        let mut used = 0;
        let mut base = None;
        for (name, _, size) in locals.iter() {
            if *size <= 0 || *size > sub_sp - used {
                return; // Includes absolute aliases, whose anchors must survive.
            }
            used += size;
            let Some(depth) = super::declared_depth(name) else { continue };
            if depth < used || depth > sub_sp {
                return;
            }
            let offset = depth - used;
            if base.replace(offset).is_some_and(|old| old != offset) {
                return;
            }
        }
        let Some(mut end) = base.filter(|b| b + used <= sub_sp) else { return };
        let mut cuts = Vec::new();
        for (index, (name, ty, size)) in locals.iter().enumerate() {
            end += size;
            let array = format!("L{end}");
            if !name.starts_with("Pad") || end % 2 != 0 || ty != &format!("array[0..{}] of Byte", size - 1)
                || locals.iter().chain(aliases).any(|(n, _, _)| n.eq_ignore_ascii_case(&array))
                || statements.iter().any(|line| line.contains(name.as_str()))
                // Only a view anchored on this pad needs the old name and depth.
                || aliases.iter().any(|(_, ty, _)| ty.contains(name.as_str()))
            {
                continue;
            }
            // Only a complete pad, possibly with one alignment byte,
            // establishes an extent without a separate loop bound.
            let mut candidates = self.0.keys().filter_map(|&(folded, stride)| {
                let delta = folded - end;
                if delta != 0 && delta != stride || size % stride > 1 || size / stride < 2 {
                    return None;
                }
                Some((delta / stride, stride))
            });
            let Some((lo, stride)) = candidates.next() else { continue };
            // A second plausible row base inside the pad could split it
            // into distinct arrays even if only one reaches its end.
            let competing = self.0.keys().any(|&(d, pitch)| {
                (d, pitch) != (end + lo * stride, stride)
                    && [d, d - pitch].iter().any(|&depth| end - size < depth && depth <= end)
            });
            if candidates.next().is_none() && self.confirms(end + lo * stride, stride) && !competing {
                cuts.push((index, end, lo, lo + size / stride, stride));
            }
        }
        for (index, end, lo, bound, stride) in cuts.into_iter().rev() {
            split_string_pad(locals, index, end, lo, bound, stride);
        }
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;
    use crate::model::HelperMirror;
    use crate::nested::frame_of;
    use crate::s6::disassemble_rs;

    // TPC 7.0 G+, TPD0C6B:3AA4 and A28C. Synthetic helper offsets.
    fn observe(index: &[u8], folded: i16, cap: u8, hops: usize) -> Evidence {
        let mut ctx = SpanCtx { g_plus: true, system_seg: Some(7), ..Default::default() };
        for (off, name) in [(1, "str_copy"), (2, "str_insert")] {
            ctx.helpers.insert(off, HelperMirror {
                name: name.into(), framed: false, pops: 0, note: String::new(),
            });
        }
        let mut arm = index.to_vec();
        arm.extend([3, 0xf8, 0x81, 0xc7]);
        arm.extend((-folded).to_le_bytes());
        arm.extend([0x16, 0x57]);
        let mut code = arm.clone();
        code.extend([0x9a, 1, 0, 7, 0]);
        code.extend(arm);
        code.extend([0x6a, cap, 0x9a, 2, 0, 7, 0]);
        let mut evidence = Evidence::default();
        evidence.observe(&disassemble_rs(&code, 0, &Default::default()), hops, &ctx);
        evidence
    }

    const WORD: &[u8] = &[0x6b, 0x46, 0xfc, 9, 0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4];

    #[test]
    fn grandparent_word_index_keeps_leading_copy_and_trailing_workspace() {
        let mut locals = vec![
            ("L11".into(), "Byte".into(), 1),
            ("Pad1".into(), "array[0..2250] of Byte".into(), 2251),
            ("L2264".into(), "Word".into(), 2),
        ];
        observe(WORD, 2271, 8, 2).declare(&mut locals, 2520, &[], &[]);
        assert_eq!(locals[1], ("Pad1".into(), "Byte".into(), 1));
        assert_eq!(locals[2], ("L2262".into(), "array[1..250] of string[8]".into(), 2250));
        assert_eq!(frame_of(&locals)[&2262].1, "array:2271:9:1");
        assert_eq!(locals.iter().map(|l| l.2).sum::<i64>(), 2254);
    }

    #[test]
    fn summed_byte_index_preserves_live_link_and_zero_lower_bound() {
        let index = [
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xfd, 0x30, 0xe4, 0x8b, 0xd0,
            0x36, 0x8a, 0x45, 0xfe, 0x30, 0xe4, 3, 0xc2, 0x48, 0x6b, 0xc0, 27,
        ];
        let mut locals = vec![("L4".into(), "Word".into(), 2), ("Pad1".into(), "array[0..53] of Byte".into(), 54)];
        observe(&index, 58, 26, 1).declare(&mut locals, 58, &[], &[]);
        assert_eq!(locals[1], ("L58".into(), "array[0..1] of string[26]".into(), 54));
        assert_eq!(frame_of(&locals)[&58].1, "array:58:27:0");
    }

    #[test]
    fn signed_reload_and_odd_width_leave_one_byte() {
        let index = [
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xfe, 0x98, 0x6b, 0xc0, 29,
            0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4,
        ];
        let mut locals = vec![
            ("L1924".into(), "Text".into(), 256), ("Pad2".into(), "array[0..319] of Byte".into(), 320),
        ];
        let evidence = observe(&index, 2273, 28, 2);
        let mut views = [("Grid".into(), "packed record end absolute Pad2".into(), 0)];
        evidence.declare(&mut locals, 2244, &[], &views);
        assert_eq!(locals.len(), 2);
        views[0].1 = "packed record end absolute L1924".into();
        evidence.declare(&mut locals, 2244, &[], &views);
        assert_eq!(locals[2].1, "array[1..11] of string[28]");
        assert_eq!(frame_of(&locals)[&2244].1, "array:2273:29:1");
    }

    #[test]
    fn reject_conflicting_stride_capacity_hops_and_ambiguous_storage() {
        let mut conflicting = observe(WORD, 49, 8, 2);
        let mut other = WORD.to_vec();
        other[3] = 11;
        conflicting.0.extend(observe(&other, 49, 10, 2).0);
        let mut single = observe(WORD, 49, 8, 2);
        single.0.get_mut(&(49, 9)).unwrap().count = 1;
        for evidence in [conflicting, single, observe(WORD, 49, 7, 2), observe(WORD, 49, 8, 1),
            observe(WORD, 50, 8, 2)] {
            let mut locals = vec![("L4".into(), "Word".into(), 2), ("Pad1".into(), "array[0..35] of Byte".into(), 36)];
            let original = locals.clone();
            evidence.declare(&mut locals, 40, &[], &[]);
            assert_eq!(locals, original);
        }
    }
}
