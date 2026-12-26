//! G+ command-line checks and Val applied to a hidden ParamStr result.
use crate::s1a::{self, ValSource};
use crate::s1b::Engine;
use crate::s1b_help::{jcc_skip, push_immediate};

impl Engine {
    pub(super) fn param_count_guard(&mut self, pos: i64) -> Option<i64> {
        let [call, cmp, skip] = self.insns.get(pos as usize..pos as usize + 3)? else { return None };
        if !self.ctx.g_plus || self.ctx.system_seg.is_none() || !self.is_helper(call, "param_count")
            || cmp.reloc || skip.reloc || !matches!(skip.raw.as_slice(), [0x7e, 1..=127])
            || self.label_addrs.contains(&cmp.addr) || self.label_addrs.contains(&skip.addr)
            || call.end() != cmp.addr || cmp.end() != skip.addr
        {
            return None;
        }
        let limit = match cmp.raw.as_slice() {
            [0x09, 0xc0] => 0,
            [0x3d, lo, hi] => i16::from_le_bytes([*lo, *hi]),
            _ => return None,
        };
        if limit < 0 || (limit == 0 && cmp.raw[0] == 0x3d) { return None }
        let guard = ("reg".into(), 0, 0, false, 2, "jle".into(), skip.branch_target?, skip.end() - call.addr);
        self.commit_cond(Some(guard), pos, Some(&format!("ParamCount > {limit}")))
    }

    /// ParamStr pops the index, but leaves the address of the returned
    /// string on the stack. Repeated calls can write the same workspace.
    pub(crate) fn param_str_result(&self, pos: i64) -> Option<(i64, i64)> {
        let code = self.insns.get(pos as usize..)?.get(..5)?;
        if !self.ctx.g_plus || self.ctx.system_seg.is_none() || !self.is_helper(&code[4], "param_str")
            || code.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
        {
            return None;
        }
        let (temp, 6) = crate::m1::lea_str_arm(code, 0)? else { return None };
        let index = push_immediate(&code[3])?;
        (temp >= 256 && temp == self.ctx.sub_sp && index >= 0).then_some((temp, index))
    }

    pub(super) fn param_str_val(&self, pos: i64)
        -> Option<((String, i64), (&'static str, i64), ValSource, i64)>
    {
        let (temp, index) = self.param_str_result(pos)?;
        if !self.ctx.allow_temps || self.ctx.frame_locals.keys().chain(self.ctx.param_temps.keys())
            .any(|&d| d > temp - 256 && d <= temp)
        {
            return None;
        }
        let at = pos + 5;
        let code = crate::m1::text_file_arm(&self.insns, at)?;
        let call = self.insns.get((at + code.1) as usize)?;
        if !self.is_helper(call, "val_core") || (code.0 < 0
            && (code.0 < -128) != (self.insns[at as usize].raw.len() == 4))
        {
            return None;
        }
        let hit = s1a::val_tail(&self.insns, pos, at, code, ValSource::Arm("paramstr", index), &self.helper_names)?;
        let stop = self.take_rtl(pos, hit.3)?;
        let span = &self.insns[pos as usize..stop as usize];
        if span.windows(2).any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr))
            || span.iter().any(|i| self.ctx.unlifted_sites.contains(&i.addr))
        {
            return None;
        }
        // A later reference to any byte of the scratch string would lose
        // its storage on trimming. Only another ParamStr definition is safe.
        for (i, ins) in self.insns.iter().enumerate() {
            if s1a::bp_operands(ins.id, &ins.op_str).iter().any(|&(off, width)| {
                off < 256 - temp && off + width.max(1) > -temp
            }) && self.param_str_result(i as i64).is_none() {
                return None;
            }
        }
        Some(hit)
    }

    /// Signed bounds outside the sign-extended imm8 range use CMP 81 /7
    /// even when the local itself is only a short displacement from BP.
    pub(super) fn wide_integer_bound(&mut self, pos: i64) -> Option<i64> {
        let [cmp, skip] = self.insns.get(pos as usize..pos as usize + 2)? else { return None };
        let &[0x81, 0x7e, d @ 128..=254, lo, hi] = cmp.raw.as_slice() else { return None };
        let value = i16::from_le_bytes([lo, hi]);
        let (name, kind) = self.ctx.frame_locals.get(&-i64::from(d as i8))?;
        let (op, Some("s")) = jcc_skip(skip.id, &skip.raw)? else { return None };
        if !self.ctx.g_plus || kind != "integer" || i8::try_from(value).is_ok()
            || cmp.reloc || skip.reloc || skip.raw.len() != 2 || self.label_addrs.contains(&skip.addr)
        {
            return None;
        }
        let test = format!("{name} {op} {value}");
        let guard = ("mem".into(), 0, 0, true, 2, skip.mnemonic.clone(), skip.branch_target?, skip.end() - cmp.addr);
        self.commit_cond(Some(guard), pos, Some(&test))
    }
}
