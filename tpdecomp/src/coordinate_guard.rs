//! Byte comparisons against word pairs across nested frames.
//! Static TPC 7.0 keeps ES:DI between the two comparisons of a var parameter;
//! a Pointer value reloads it. Each alternative starts with a fresh LES.
use super::{near_escape, Engine, MInsn};
use crate::far_record::disp;
use crate::s1b::SpanCtx;

struct Pairs {
    slot: i64,
    fields: [i64; 2],
    tail: Tail,
    hit: i64,
    miss: i64,
    count: usize,
}

enum Tail {
    Alternative(i64, i64),
    Equal,
    LongEqual,
    Different,
    Flag(i64, bool),
}

fn field(ins: &MInsn) -> Option<i64> {
    let [0x26, 0x3b, op @ ..] = ins.raw.as_slice() else { return None };
    let d = disp(op)?;
    (op[0] & 0x38 == 0 && (1..32767).contains(&d)).then_some(d)
}

// For a long then arm TPC inverts both branches. Each JE must skip
// exactly one near jump, and both jumps must leave by the same edge.
fn long_miss(code: &[MInsn]) -> Option<i64> {
    let code = code.get(..12)?;
    let miss = code[6].branch_target?;
    for i in [5, 10] {
        let jump = &code[i + 1];
        if code[i].raw != [0x74, 3] || code[i].branch_target? != jump.end()
            || !near_escape(jump) || jump.branch_target? != miss
        {
            return None;
        }
    }
    Some(miss)
}

// A single pair can stand alone or finish an OR after a membership test.
fn single(v: &[MInsn]) -> Option<Pairs> {
    let code = v.get(..10)?;
    let [0x36, 0xc4, operand @ ..] = code[3].raw.as_slice() else { return None };
    let slot = disp(operand)?;
    let long = code[5].raw == [0x74, 3];
    let y = if long { 7 } else { 6 };
    let fields = [field(&code[4])?, field(&code[y + 2])?];
    if slot <= 0 || operand[0] & 0x38 != 0x38 || code[2].raw != [0x8b, 0x7e, 4]
        || fields[1] != fields[0] + 2 || !long && code[5].raw.first() != Some(&0x75)
        || [0, y].iter().any(|&i| !matches!(code[i].raw.as_slice(), [0x8a, 0x46, 128..=255])
            || code[i + 1].raw != [0x98])
    {
        return None;
    }
    let (tail, count, miss) = if long {
        (Tail::LongEqual, 12, long_miss(v)?)
    } else {
        short_tail(v, fields[1])?
    };
    let hit = v[count - 1].end();
    if miss <= hit || v[..count].iter().any(|i| i.reloc)
        || v[..count].windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    Some(Pairs { slot, fields, tail, hit, miss, count })
}

fn short_tail(v: &[MInsn], last_word: i64) -> Option<(Tail, usize, i64)> {
    let code = v.get(..10)?;
    let first = code[5].branch_target?;
    let miss = code[9].branch_target?;
    let (tail, count) = match code[9].raw.as_slice() {
        [0x74, _] if first == code[9].end() => (Tail::Different, 10),
        [0x75, _] if first == miss => {
            if let Some([0x26, 0x80, op @ .., 0]) = v.get(10).map(|i| i.raw.as_slice()) {
                let d = disp(op)?;
                let branch = v.get(11)?;
                if op[0] & 0x38 != 0x38 || d <= last_word + 1
                    || !matches!(branch.raw.as_slice(), [0x74 | 0x75, _]) || branch.branch_target != Some(miss)
                {
                    return None;
                }
                (Tail::Flag(d, branch.raw[0] == 0x75), 12)
            } else {
                (Tail::Equal, 10)
            }
        }
        _ => return None,
    };
    Some((tail, count, miss))
}

fn pairs(v: &[MInsn]) -> Option<Pairs> {
    if v.len() < 20 || v[2].raw != [0x8b, 0x7e, 4] || v[12].raw != v[2].raw
        || v[13].raw != v[3].raw || v[10].raw != v[0].raw
        || v[5].raw.first() != Some(&0x75) || v[5].branch_target? != v[10].addr
        || v[9].raw.first() != Some(&0x74)
    {
        return None;
    }
    let [0x36, 0xc4, operand @ ..] = v[3].raw.as_slice() else { return None };
    let slot = disp(operand)?;
    if slot <= 0 || operand[0] & 0x38 != 0x38 { return None }
    let hit = v[9].branch_target?;
    let (count, miss) = match v[15].raw.as_slice() {
        [0x75, _] if v[19].raw.first() == Some(&0x75) && v[19].branch_target == v[15].branch_target =>
            (20, v[15].branch_target?),
        [0x74, 3] => (22, long_miss(&v[10..])?),
        _ => return None,
    };
    let y = if count == 22 { 17 } else { 16 };
    if hit != v[count - 1].end() || miss <= hit || v[y].raw != v[6].raw
        || [0, 6, 10, y].iter().any(|&i| !matches!(v[i].raw.as_slice(), [0x8a, 0x46, 128..=255])
            || v[i + 1].raw != [0x98])
        || v[..count].iter().any(|i| i.reloc)
        || v[..count].windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    let fields = [field(&v[4])?, field(&v[8])?, field(&v[14])?, field(&v[y + 2])?];
    if fields.windows(2).any(|p| p[1] != p[0] + 2) { return None }
    let [a, b, c, d] = fields;
    Some(Pairs { slot, fields: [a, b], tail: Tail::Alternative(c, d), hit, miss, count })
}

impl Engine {
    // In the reverse direction each captured Byte is zero-extended
    // before LES reloads a local pointer. Both JNEs skip the same retry.
    pub(super) fn captured_pair_retry(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..pos as usize + 13)?;
        let jump = &code[12];
        let target = jump.branch_target?;
        let start = code[0].addr;
        if !self.has_link() || !near_escape(jump) || target >= start
            || !self.by_addr.contains_key(&target) || code[3].raw != code[9].raw
        {
            return None;
        }
        self.far_span(pos, pos + 13)?;
        let base = self.far_base(pos + 3)?;
        let view = base.view?;
        let comparison = |i: usize| {
            let [0x36, 0x8a, operand @ ..] = code[i + 1].raw.as_slice() else { return None };
            let (name, kind) = self.outer_local(disp(operand)?)?;
            if code[i].raw != [0x8b, 0x7e, 4] || operand[0] & 0x38 != 0 || kind != "byte"
                || code[i + 2].raw != [0x30, 0xe4] || code[i + 5].raw.first() != Some(&0x75)
                || code[i + 5].branch_target? != jump.end()
            {
                return None;
            }
            let offset = field(&code[i + 4])?;
            Some(format!("({name} = Word((@{}[{offset}])^))", base.name))
        };
        let line = format!("  if {} and {} then goto L{target:04X};", comparison(0)?, comparison(6)?);
        if line.len() > crate::s1b::STATEMENT_CAP || self.take(pos, jump.end() - start)? != pos + 13 {
            return None;
        }
        self.ctx.index_views.insert(view.0, view.1);
        self.consumed.extend(pos..pos + 13);
        self.found.gotos.insert(start, (target, line, jump.end()));
        Some(pos + 13)
    }

    pub(crate) fn refine_coordinate_parameters(bodies: &[crate::exe::LinkedProcedureBody], ctx: &mut SpanCtx) {
        for body in bodies {
            let Some(owner) = ctx.nested_owners.get(&body.start) else { continue };
            if !ctx.nested_owners.contains_key(owner) { continue }
            let Some(slots) = ctx.params.get_mut(owner) else { continue };
            // Only refine the two-buffer calling convention supported by
            // linked_buffer_call. The first buffer is already passed by var.
            let [first, second, scalar, link] = slots.as_mut_slice() else { continue };
            if !first.is_var || first.typename != "Byte" || first.size != 4 || first.offset != 12
                || second.offset != 8 || second.size != 4 || second.is_var || second.is_result
                || second.is_link || second.typename != "Pointer" || scalar.offset != 6
                || scalar.typename != "Byte" || scalar.size != 2 || !link.is_link || link.offset != 4
            {
                continue;
            }
            for (at, ins) in body.instructions.iter().enumerate() {
                if ins.raw.first() != Some(&0x8a) { continue }
                let code = &body.instructions[at..];
                let Some(p) = pairs(code).or_else(|| single(code)) else { continue };
                if p.slot == second.offset {
                    second.is_var = true;
                    second.typename = "Byte".into();
                    break;
                }
            }
        }
    }

    pub(super) fn coordinate_guard(&mut self, start: usize, at: usize, set: Option<(&str, i64)>) -> Option<i64> {
        let code = self.insns.get(at..)?;
        let p = pairs(code).or_else(|| single(code))?;
        if (p.count >= 20 && (p.count == 22) != set.is_some())
            || (set.is_some() && matches!(p.tail, Tail::Different | Tail::LongEqual))
            || set.is_some_and(|(_, hit)| hit != p.hit) {
            return None;
        }
        let first = self.insns[start].addr;
        if self.insns[start..at + p.count].iter().any(|i| i.reloc || self.ctx.unlifted_sites.contains(&i.addr)
            || i.addr != first && self.jumpers.get(&i.addr).is_some_and(|from|
                from.iter().any(|a| !(first..p.hit).contains(a))))
        {
            return None;
        }
        let base = self.far_base(at as i64 + 2)?;
        if !base.is_var || base.typename != "Byte" { return None }
        let local = |i: i64| {
            let depth = self.frame_disp(at as i64 + i, 0x8a, 0)?;
            crate::s1b_help::widen_name(&self.ctx, "local", depth, &["byte"])
        };
        let long = matches!(p.tail, Tail::LongEqual);
        let (x, y) = (local(0)?, local(if long { 7 } else { 6 })?);
        let word = |d: i64| format!("Integer((@PChar(@{})[{d}])^)", base.name);
        let pair = |a, b| format!("((ShortInt({x}) = {}) and\n      (ShortInt({y}) = {}))", word(a), word(b));
        let [a, b] = p.fields;
        let test = match p.tail {
            Tail::Alternative(c, d) => format!("{} or\n    {}", pair(a, b), pair(c, d)),
            Tail::Equal | Tail::LongEqual => pair(a, b),
            Tail::Different => format!("(ShortInt({x}) <> {}) or\n    (ShortInt({y}) <> {})", word(a), word(b)),
            Tail::Flag(d, zero) => format!("({} and\n    (PChar(@{})[{d}] {} #0))",
                pair(a, b), base.name, if zero { "=" } else { "<>" }),
        };
        let header = ("set".into(), 0, 0, false, 1, "jne".into(), p.miss, p.hit - first);
        if let Some((text, _)) = set {
            let condition = format!("({text}) or\n    {test}");
            if p.count == 22 {
                self.commit_cond_else(start as i64, &header, &condition)
            } else {
                self.commit_cond(Some(header), start as i64, Some(&condition))
            }
        } else {
            self.commit_cond_scoped(Some(header), start as i64, Some(&test), long, false)
        }
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;

    #[test]
    fn captured_bytes_retry_only_on_two_equal_words() {
        let mut bytes = vec![0x90; 140];
        bytes.extend([
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xff, 0x30, 0xe4, 0xc4, 0x7e, 0xfa,
            0x26, 0x3b, 0x45, 8, 0x75, 21,
            0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 0xfe, 0x30, 0xe4, 0xc4, 0x7e, 0xfa,
            0x26, 0x3b, 0x45, 10, 0x75, 3, 0xe9, 0x4d, 0xff, 0x90,
        ]);
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0], body_end: bytes.len() as i64, ..Default::default()
        };
        ctx.slots.push(crate::model::ParamSlotMirror {
            offset: 4, size: 2, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false, is_var: false,
        });
        ctx.frame_locals.insert(6, ("L6".into(), "word".into()));
        ctx.frame_locals.insert(4, ("L4".into(), "word".into()));
        ctx.outer_frames.insert(0, [
            (1, ("X".into(), "byte".into())), (2, ("Y".into(), "byte".into())),
        ].into());
        let code = crate::s6::disassemble_rs(&bytes, 0, &Default::default());
        let mut e = Engine::new(code, ctx, false);
        e.insns[145].branch_target = Some(176);
        assert_eq!(e.commit_membership(140), None);
        e.insns[145].branch_target = Some(179);
        e.ctx.unlifted_sites.insert(158);
        assert_eq!(e.commit_membership(140), None);
        assert!(e.ctx.index_views.is_empty());
        e.ctx.unlifted_sites.clear();
        assert_eq!(e.commit_membership(140), Some(153));
        assert_eq!(e.found.gotos[&140], (0,
            "  if (X = Word((@Fields6[8])^)) and (Y = Word((@Fields6[10])^)) then goto L0000;".into(), 179));
        assert_eq!(e.ctx.index_views["Fields6"], "PChar absolute L6");
    }

    #[test]
    fn long_pair_requires_two_private_skips_and_a_common_miss() {
        let code = [
            0x8a, 0x46, 0xfe, 0x98, 0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 8,
            0x26, 0x3b, 0x85, 0, 1, 0x74, 3, 0xe9, 142, 0,
            0x8a, 0x46, 0xfd, 0x98, 0x26, 0x3b, 0x85, 2, 1, 0x74, 3, 0xe9, 128, 0,
        ];
        let v = crate::s6::disassemble_rs(&code, 0, &Default::default());
        let p = single(&v).unwrap();
        assert!(matches!(p.tail, Tail::LongEqual));
        assert_eq!((p.slot, p.fields, p.hit, p.miss), (8, [256, 258], 35, 163));
        for i in [5, 6, 10, 11] {
            let mut bad = v.clone();
            *bad[i].branch_target.as_mut().unwrap() += 1;
            assert!(single(&bad).is_none());
        }
        assert!(single(&v[..11]).is_none());
    }

    #[test]
    fn single_pair_preserves_flag_polarity_and_checks_exits() {
        let mut code = [
            0x8a, 0x46, 0xfe, 0x98, 0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 8,
            0x26, 0x3b, 0x85, 0, 1, 0x75, 20, 0x8a, 0x46, 0xfd, 0x98,
            0x26, 0x3b, 0x85, 2, 1, 0x75, 9, 0x26, 0x80, 0xbd, 5, 1, 0, 0x75, 1,
        ];
        let decode = |bytes: &[u8]| single(&crate::s6::disassemble_rs(bytes, 0, &Default::default()));
        assert!(matches!(decode(&code).unwrap().tail, Tail::Flag(261, true)));
        code[35] = 0x74;
        assert!(matches!(decode(&code).unwrap().tail, Tail::Flag(261, false)));
        code[36] = 2;
        assert!(decode(&code).is_none());
        assert!(matches!(decode(&code[..29]).unwrap().tail, Tail::Equal));
        code[17] = 11;
        code[27] = 0x74;
        assert!(matches!(decode(&code[..29]).unwrap().tail, Tail::Different));
    }

    #[test]
    fn alternatives_require_one_hit_and_one_miss() {
        for long in [false, true] {
            let mut code = vec![
                0x8a, 0x46, 0xfe, 0x98, 0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 8,
                0x26, 0x3b, 0x85, 0, 1, 0x75, 11, 0x8a, 0x46, 0xfd, 0x98,
                0x26, 0x3b, 0x85, 2, 1, 0x74, if long { 35 } else { 29 },
            ];
            code.extend_from_within(..16);
            code[43] = 4; // Low displacement byte after the second ES:DI ModR/M.
            if long { code.extend([0x74, 3, 0xe9, 142, 0]); } else { code.extend([0x75, 12]); }
            code.extend([0x8a, 0x46, 0xfd, 0x98, 0x26, 0x3b, 0x85, 6, 1]);
            if long { code.extend([0x74, 3, 0xe9, 128, 0]); } else { code.extend([0x75, 1]); }
            let mut v = crate::s6::disassemble_rs(&code, 0, &Default::default());
            let p = pairs(&v).unwrap();
            assert_eq!(p.hit, code.len() as i64);
            assert_eq!(p.fields, [256, 258]);
            assert!(matches!(p.tail, Tail::Alternative(260, 262)));
            v[15 + usize::from(long)].branch_target = Some(p.miss + 1);
            assert!(pairs(&v).is_none());
        }
    }
}
