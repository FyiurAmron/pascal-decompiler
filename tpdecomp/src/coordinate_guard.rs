//! Signed byte comparisons against captured word pairs.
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
    Different,
    Flag(i64, bool),
}

fn field(ins: &MInsn) -> Option<i64> {
    let [0x26, 0x3b, op @ ..] = ins.raw.as_slice() else { return None };
    let d = disp(op)?;
    (op[0] & 0x38 == 0 && (1..32767).contains(&d)).then_some(d)
}

// A single pair can finish an OR after a membership test, optionally
// checking a byte flag through the same ES:DI.
fn single(v: &[MInsn]) -> Option<Pairs> {
    let code = v.get(..10)?;
    let [0x36, 0xc4, operand @ ..] = code[3].raw.as_slice() else { return None };
    let slot = disp(operand)?;
    let fields = [field(&code[4])?, field(&code[8])?];
    if slot <= 0 || operand[0] & 0x38 != 0x38 || code[2].raw != [0x8b, 0x7e, 4]
        || fields[1] != fields[0] + 2 || code[5].raw.first() != Some(&0x75)
        || [0, 6].iter().any(|&i| !matches!(code[i].raw.as_slice(), [0x8a, 0x46, 128..=255])
            || code[i + 1].raw != [0x98])
    {
        return None;
    }
    let first = code[5].branch_target?;
    let miss = code[9].branch_target?;
    let (tail, count) = match code[9].raw.as_slice() {
        [0x74, _] if first == code[9].end() => (Tail::Different, 10),
        [0x75, _] if first == miss => {
            if let Some([0x26, 0x80, op @ .., 0]) = v.get(10).map(|i| i.raw.as_slice()) {
                let d = disp(op)?;
                let branch = v.get(11)?;
                if op[0] & 0x38 != 0x38 || d <= fields[1] + 1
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
    let hit = v[count - 1].end();
    if miss <= hit || v[..count].iter().any(|i| i.reloc)
        || v[..count].windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    Some(Pairs { slot, fields, tail, hit, miss, count })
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
        [0x74, 3] if v.len() >= 22 && v[15].branch_target? == v[17].addr
            && v[20].raw == [0x74, 3] && v[20].branch_target? == hit
            && near_escape(&v[16]) && near_escape(&v[21]) && v[16].branch_target == v[21].branch_target =>
            (22, v[16].branch_target?),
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
            || (set.is_some() && matches!(p.tail, Tail::Different))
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
        let (x, y) = (local(0)?, local(6)?);
        let word = |d: i64| format!("Integer((@PChar(@{})[{d}])^)", base.name);
        let pair = |a, b| format!("((ShortInt({x}) = {}) and\n      (ShortInt({y}) = {}))", word(a), word(b));
        let [a, b] = p.fields;
        let test = match p.tail {
            Tail::Alternative(c, d) => format!("{} or\n    {}", pair(a, b), pair(c, d)),
            Tail::Equal => pair(a, b),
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
            self.commit_cond(Some(header), start as i64, Some(&test))
        }
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;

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
