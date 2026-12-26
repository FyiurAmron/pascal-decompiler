//! A child may be the only writer of a bounded string in the owner.
//! Keep the pad unless two assignments agree and named locals on both
//! sides independently establish its exact extent.
use crate::frame_layout::{declared_depth, LocalDeclarations};
use crate::s1b::SpanCtx;
use crate::s1b_help::push_immediate;
use crate::s6::MInsn;
use std::collections::{BTreeMap, HashSet};

#[derive(Default)]
pub(super) struct Evidence(BTreeMap<i64, Vec<i64>>, HashSet<(i64, i64)>, HashSet<(i64, i64)>);

// TPC uses a full word displacement even for shallow owner slots.
pub(crate) fn address_disp(arm: &[MInsn]) -> Option<i64> {
    let [link, add, ss, di] = arm else { return None };
    let &[0x81, 0xc7, lo, hi] = add.raw.as_slice() else { return None };
    if link.raw != [0x8b, 0x7e, 4] || ss.raw != [0x16] || di.raw != [0x57]
        || arm.iter().any(|i| i.reloc)
    {
        return None;
    }
    Some(i64::from(i16::from_le_bytes([lo, hi])))
}

impl Evidence {
    pub(super) fn observe(&mut self, code: &[MInsn], ctx: &SpanCtx) {
        let labels: HashSet<_> = code.iter().filter_map(|i| i.branch_target).collect();
        if ctx.g_plus {
            self.1.extend(code.windows(5).filter_map(crate::s1b_rows::outer_byte_arithmetic::captured_step));
            for test in code.windows(3) {
                let [link, cmp, jae] = test else { continue };
                let &[0x36, 0x80, 0xbd, lo, hi, cap] = cmp.raw.as_slice() else { continue };
                if link.raw == [0x8b, 0x7e, 4] && matches!(jae.raw.as_slice(), [0x73, 1..=127])
                    && labels.contains(&link.addr) && !test.iter().any(|i| i.reloc)
                    && test.windows(2).all(|p| p[0].end() == p[1].addr && !labels.contains(&p[1].addr))
                {
                    self.2.insert((-i64::from(i16::from_le_bytes([lo, hi])), i64::from(cap)));
                }
            }
        }
        for arm in code.windows(6) {
            let [address @ .., bound, call] = arm else { continue };
            let Some((seg, off)) = call.far_call else { continue };
            let Some(disp) = address_disp(address) else { continue };
            let Some(cap) = push_immediate(bound) else { continue };
            if Some(seg) != ctx.system_seg || !ctx.helpers.get(&off).is_some_and(|h| h.name == "str_insert")
                || bound.reloc
                || arm.windows(2).any(|p| p[0].end() != p[1].addr || labels.contains(&p[1].addr))
            {
                continue;
            }
            self.0.entry(-disp).or_default().push(cap);
        }
    }

    pub(super) fn declare(&self, locals: &mut LocalDeclarations, sub_sp: i64, statements: &[String]) {
        if self.0.is_empty() && self.1.is_empty() { return; }
        for i in (1..locals.len().saturating_sub(1)).rev() {
            let (pad, ty, size) = &locals[i];
            if !pad.starts_with("Pad") || *size < 2 || ty != &format!("array[0..{}] of Byte", size - 1)
                || statements.iter().any(|s| s.contains(pad.as_str()))
                || locals.iter().any(|(_, t, _)| t.contains(pad.as_str()))
            {
                continue;
            }
            let (prev, ty, _) = &locals[i - 1];
            let Some(base) = declared_depth(prev, ty) else { continue };
            let (next, ty, width) = &locals[i + 1];
            let depth = base + size;
            // A Length test at the assignment capacity identifies the
            // string even when more scratch bytes follow its length byte.
            if next.starts_with("Pad") && ty == "Byte" && *width == 1 {
                let Some((anchor, kind, n)) = locals.get(i + 2) else { continue };
                if declared_depth(anchor, kind) != Some(depth + 1 + n) || depth + 1 + n > sub_sp {
                    continue;
                }
                let mut candidates = self.0.range(base + 1..=depth);
                let Some((&end, caps)) = candidates.next() else { continue };
                let cap = caps[0];
                let tail = depth - end;
                let name = format!("L{end}");
                let rest = format!("{pad}Tail");
                if candidates.next().is_some() || caps.len() < 2 || caps.iter().any(|&c| c != cap)
                    || !(1..=254).contains(&cap) || !self.2.contains(&(end, cap))
                    || end != base + cap + 2 || tail < 2 || end % 2 != 0
                    || self.0.range(depth + 1..).any(|(&d, cs)| cs.iter().any(|c| d - c <= end))
                    || locals.iter().any(|(s, _, _)| s.eq_ignore_ascii_case(&name) || s.eq_ignore_ascii_case(&rest))
                {
                    continue;
                }
                let prefix = (pad.clone(), "Byte".into(), 1);
                locals.splice(i..=i, [
                    prefix,
                    (name, format!("string[{cap}]"), cap + 1),
                    (rest, format!("array[0..{}] of Byte", tail - 1), tail),
                ]);
                continue;
            }
            // Reciprocal successor stores identify a second byte counter
            // immediately before the aligned string, leaving one pad byte.
            if *size == 2 && ty == "string" && *width == 256 && depth + width <= sub_sp
                && declared_depth(next, ty) == Some(depth + width)
                && locals[i - 1].1 == "Byte" && self.1.contains(&(-base, -base - 1))
                && self.1.contains(&(-base - 1, -base))
                && !locals.iter().any(|(n, _, _)| n == &format!("L{}", base + 1))
                && !self.0.contains_key(&depth)
            {
                let rest = (pad.clone(), "Byte".into(), 1);
                locals.splice(i..=i, [(format!("L{}", base + 1), "Byte".into(), 1), rest]);
                continue;
            }
            let Some(caps) = self.0.get(&depth) else { continue };
            let cap = caps[0];
            let name = format!("L{depth}");
            if !(1..=255).contains(&cap) || caps.len() < 2 || caps.iter().any(|&c| c != cap)
                || !(0..=1).contains(&(size - cap - 1)) || depth + width > sub_sp
                || declared_depth(next, ty) != Some(depth + width)
                || self.0.iter().any(|(&other, sizes)| other != depth && other > base
                    && sizes.iter().any(|&size| other - size <= depth))
                || locals.iter().any(|(n, _, _)| n.eq_ignore_ascii_case(&name))
            {
                continue;
            }
            let kind = if cap == 255 { "string".into() } else { format!("string[{cap}]") };
            let mut replacement = Vec::new();
            if *size == cap + 2 {
                replacement.push((pad.clone(), "Byte".into(), 1));
            }
            replacement.push((name, kind, cap + 1));
            locals.splice(i..=i, replacement);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::HelperMirror;

    #[test]
    fn interior_string_requires_matching_length_test() {
        let ctx = SpanCtx { g_plus: true, ..Default::default() };
        let code = crate::s6::disassemble_rs(
            &[0x8b, 0x7e, 4, 0x36, 0x80, 0xbd, 0x30, 0xff, 6, 0x73, 2, 0xeb, 0xf3],
            0, &Default::default(),
        );
        for cap in [6, 7] {
            let mut evidence = Evidence::default();
            evidence.observe(&code, &ctx);
            evidence.0.insert(208, vec![6, cap]);
            let mut locals = vec![
                ("L200".into(), "Word".into(), 2),
                ("Pad1".into(), "array[0..11] of Byte".into(), 12),
                ("Pad2".into(), "Byte".into(), 1),
                ("L214".into(), "Byte".into(), 1),
            ];
            evidence.declare(&mut locals, 214, &[]);
            assert_eq!(locals.iter().map(|l| l.2).sum::<i64>(), 16);
            assert_eq!(locals.iter().any(|l| l.0 == "L208" && l.1 == "string[6]"), cap == 6);
        }
    }

    #[test]
    fn two_matching_assignments_may_split_an_anchored_pad() {
        let mut ctx = SpanCtx { g_plus: true, system_seg: Some(3), ..Default::default() };
        ctx.helpers.insert(8, HelperMirror {
            name: "str_insert".into(), pops: 10, framed: false, note: String::new(),
        });
        let arm = |cap| crate::s6::disassemble_rs(
            &[0x8b, 0x7e, 4, 0x81, 0xc7, 0xf8, 0xff, 0x16, 0x57, 0x6a, cap, 0x9a, 8, 0, 3, 0],
            0, &Default::default(),
        );
        let mut locals = vec![
            ("L2".into(), "Word".into(), 2), ("Pad1".into(), "array[0..5] of Byte".into(), 6),
            ("L10".into(), "Word".into(), 2),
        ];
        let mut evidence = Evidence::default();
        evidence.observe(&arm(4), &ctx);
        evidence.declare(&mut locals, 10, &[]);
        assert_eq!(locals.len(), 3);
        evidence.observe(&arm(4), &ctx);
        let mut conflict = locals.clone();
        evidence.declare(&mut locals, 10, &[]);
        assert_eq!(locals[1], ("Pad1".into(), "Byte".into(), 1));
        assert_eq!(locals[2], ("L8".into(), "string[4]".into(), 5));
        evidence.observe(&arm(5), &ctx);
        evidence.declare(&mut conflict, 10, &[]);
        assert_eq!(conflict.len(), 3);
    }
}
