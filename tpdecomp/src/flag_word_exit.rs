//! Short-circuit OR of flags and a final conjunction of word comparisons.
use crate::s1a;
use crate::s1b::{Engine, STATEMENT_CAP};
use crate::s1b_help::var_text;

impl Engine {
    // TPC sends each successful flag test to the Exit jump itself.
    // A failed comparison bypasses that jump, including the last test.
    pub(super) fn flag_word_exit(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if self.ctx.main_body || !matches!(code.first()?.raw.as_slice(), [0x80, 0x3e, _, _, 0]) {
            return None;
        }
        let exit = code.get(1)?.branch_target?;
        let at = *self.by_addr.get(&exit)?;
        let count = usize::try_from(at - pos).ok()?;
        let jump = code.get(count)?;
        if count < 8 || !matches!(jump.raw.as_slice(), [0xeb, _]) || jump.branch_target? != self.ctx.body_end
            || jump.end() >= self.ctx.body_end || !self.by_addr.contains_key(&jump.end())
            || self.straight_group(pos, count)? != at || self.straight_group(at, 1)? != at + 1
            || self.jumpers.get(&exit)?.iter().any(|&src| !(code[0].addr..exit).contains(&src))
        {
            return None;
        }
        let mut flags = Vec::new();
        let mut i = 0;
        while let [0x80, 0x3e, lo, hi, 0] = code.get(i)?.raw.as_slice() {
            let branch = code.get(i + 1)?;
            if branch.branch_target? != exit { return None; }
            let offset = i64::from(u16::from_le_bytes([*lo, *hi]));
            let entry = self.ctx.variables.get(&offset)?;
            let name = var_text(&self.ctx, offset, entry);
            flags.push(match (entry.1.as_str(), branch.raw.as_slice()) {
                ("boolean", [0x74, _]) => format!("not {name}"),
                ("boolean", [0x75, _]) => name,
                ("byte" | "shortint", [0x74, _]) => format!("({name} = 0)"),
                ("byte" | "shortint", [0x75, _]) => format!("({name} <> 0)"),
                _ => return None,
            });
            i += 2;
        }
        let mut terms = Vec::new();
        while i < count {
            let test = s1a::num_cond(code, i as i64, false)?;
            if test.0 != "reg" || test.6 != jump.end()
                || !matches!(self.ctx.variables.get(&test.1)?.1.as_str(), "integer" | "word")
            {
                return None;
            }
            let text = s1a::if_cond_text(test, &self.variables_hm, &self.ctx.prefix)?;
            terms.push(format!("({text})"));
            i += 3;
        }
        if i != count || terms.len() < 2 { return None; }
        let line = format!("  if {} or ({}) then Exit;", flags.join(" or "), terms.join(" and "));
        if line.len() > STATEMENT_CAP { return None; }
        self.commit_flat(pos, at + 1, line);
        Some(at + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{s1b::SpanCtx, s6::disassemble_rs};

    fn engine() -> Engine {
        let code = [
            0x80, 0x3e, 10, 0, 0, 0x74, 25,
            0x80, 0x3e, 11, 0, 0, 0x75, 18,
            0xa1, 12, 0, 0x3b, 6, 14, 0, 0x75, 11,
            0xa1, 16, 0, 0x3b, 6, 18, 0, 0x75, 2,
            0xeb, 1, 0x90,
        ];
        let mut ctx = SpanCtx::default();
        ctx.body_end = code.len() as i64;
        for (off, name, kind) in [
            (10, "Ready", "boolean"), (11, "Busy", "byte"),
            (12, "X", "integer"), (14, "OldX", "integer"),
            (16, "Y", "word"), (18, "OldY", "word"),
        ] {
            ctx.variables.insert(off, (name.into(), kind.into()));
        }
        Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn flags_share_an_exit_and_comparisons_skip_it() {
        let mut e = engine();
        e.attempt_or_ands(0);
        assert_eq!(e.found.flats[&0].0, 34);
        assert_eq!(e.found.flats[&0].1,
            ["  if not Ready or (Busy <> 0) or ((X = OldX) and (Y = OldY)) then Exit;"]);
        assert!(!e.consumed.contains(&11));
    }

    #[test]
    fn require_private_exit_matching_width_and_common_fallthrough() {
        let mut e = engine();
        e.jumpers.get_mut(&32).unwrap().push(34);
        assert_eq!(e.flag_word_exit(0), None);
        let mut e = engine();
        e.insns[6].branch_target = Some(32);
        assert_eq!(e.flag_word_exit(0), None);
        let mut e = engine();
        e.ctx.body_end += 1;
        assert_eq!(e.flag_word_exit(0), None);
        let mut e = engine();
        e.ctx.variables.get_mut(&12).unwrap().1 = "byte".into();
        assert_eq!(e.flag_word_exit(0), None);
        assert!(e.consumed.is_empty());
    }
}
