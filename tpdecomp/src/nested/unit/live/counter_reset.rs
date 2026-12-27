//! A captured flag assignment and a long counter test share the same DI.
//! TPC keeps it through the first decrement and reloads it at the else arm.

use super::{field, own_name, path, store, Engine, MInsn};
use crate::s1b::STATEMENT_CAP;

impl Engine {
    pub(super) fn linked_counter_reset(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let [link, mark, cmp, enter, around, reset, floor, skip, step, done,
            reload, other, low, dec, _, call, ..] = code else { return None };
        let flag = store(mark)?;
        let counter = field(cmp, 0x80, 7, true)?;
        let join = around.branch_target?;
        if mark.raw.last() != Some(&1) || enter.raw != [0x74, 3]
            || enter.branch_target != Some(reset.addr) || store(reset)? != counter
            || !matches!(around.raw.as_slice(), [0xe9, _, _]) || join - around.end() < 125
            || !matches!(done.raw.as_slice(), [0xeb, 1..=127])
            || done.branch_target != Some(call.end())
            || self.jumpers.get(&reset.addr)?.as_slice() != [enter.addr]
            || self.jumpers.get(&reload.addr)?.as_slice() != [skip.addr]
            || self.ctx.declined_calls.contains_key(&call.addr)
        {
            return None;
        }
        let (flag, ty) = self.outer_local(flag)?;
        let (name, kind) = self.outer_local(counter)?;
        let value = match ty.as_str() {
            "boolean" => "True",
            "byte" => "1",
            _ => return None,
        };
        if kind != "byte" { return None }
        let decrement = |test: &MInsn, branch: &MInsn, change: &MInsn, target| {
            let disp = field(test, 0x80, 7, true)?;
            let (n, kind) = self.outer_local(disp)?;
            if kind != "byte" || field(change, 0xfe, 1, false)? != disp
                || !matches!(branch.raw.as_slice(), [0x76, 1..=127])
                || branch.branch_target != Some(target)
            {
                return None;
            }
            Some((n, *test.raw.last()?))
        };
        let (first, min) = decrement(floor, skip, step, reload.addr)?;
        let (second, limit) = decrement(other, low, dec, call.end())?;
        let arm = &code[10..16];
        let (1, 5) = path(arm)? else { return None };
        let target = self.link_only_target(arm, 1, 5)?;
        if target >= self.own_start()? { return None }
        let set = format!("  {flag} := {value};");
        let test = format!("{name} = {}", cmp.raw.last()?);
        let lines = vec![
            format!("  {name} := {};", reset.raw.last()?),
            format!("  if {first} > {min} then Dec({first})"),
            format!("  else if {second} > {limit} then begin"),
            format!("    Dec({second});"),
            format!("    {};", own_name(&self.ctx, target)),
            "  end;".into(),
        ];
        if set.len() > STATEMENT_CAP || lines.iter().any(|s| s.len() > STATEMENT_CAP)
            || self.take(pos, call.end() - link.addr)? != pos + 16
            || self.cond_crossed(link.addr, call.end())
        {
            return None;
        }
        self.far_span(pos, pos + 5)?;
        self.far_span(pos + 5, pos + 10)?;
        self.far_span(pos + 10, pos + 16)?;
        let got = ("outer".into(), counter, 0, true, 1, "jne".into(), join, reset.addr - cmp.addr);
        let body = reset.addr;
        let end = call.end();
        self.commit_cond_scoped(Some(got), pos + 2, Some(&test), true, false)?;
        self.commit_flat(pos, pos + 2, set);
        self.found.flats.insert(body, (end, lines));
        self.consumed.extend(pos + 5..pos + 16);
        Some(pos + 16)
    }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::super::tests::scan;

    #[test]
    fn long_reset_requires_private_arms_and_a_sibling() {
        let sample = || {
            // scan adds the initial link and a trailing sibling call. The
            // near jump skips the reset and the rest of the guarded block.
            let mut code = b"\x36\xc6\x45\xfc\x01\x36\x80\x7d\xfe\x01\x74\x03\xe9\x7e\x00\
                \x36\xc6\x45\xfe\x09\x36\x80\x7d\xfd\x01\x76\x06\x36\xfe\x4d\xfd\xeb\x12\
                \x8b\x7e\x04\x36\x80\x7d\xfb\x02\x76\x08\x36\xfe\x4d\xfb\x57\xe8\x86\xff".to_vec();
            code.resize(15 + 126, 0x90);
            let mut e = scan(&code);
            e.ctx.outer_frames.get_mut(&64).unwrap().extend([
                (4, ("Changed".into(), "boolean".into())), (5, ("Page".into(), "byte".into())),
            ]);
            e
        };
        let mut e = sample();
        assert_eq!(e.unit_link_updates(0), Some(16));
        assert_eq!(e.found.flats[&68].1, ["  Changed := True;"]);
        assert_eq!(e.found.conds[&76], (212, "  if Count = 1 then".into(), 86));
        assert_eq!(e.found.flats[&86].1, [
            "  Count := 9;", "  if Row > 1 then Dec(Row)", "  else if Page > 2 then begin",
            "    Dec(Page);", "    P0000;", "  end;",
        ]);
        for case in 0..7 {
            let mut e = sample();
            match case {
                0 => e.insns[5].raw[3] = 0xfd,
                1 => e.insns[8].raw[3] = 0xfe,
                2 => e.jumpers.get_mut(&86).unwrap().push(0),
                3 => { e.ctx.nested_owners.insert(0, 300); }
                4 => { e.ctx.results.insert(0, "Byte".into()); }
                5 => e.jumpers.get_mut(&e.insns[10].addr).unwrap().push(e.insns[16].addr),
                _ => e.insns[12].branch_target = Some(120),
            }
            assert_eq!(e.unit_link_updates(0), None);
            assert!(e.consumed.is_empty());
        }
    }

    #[test]
    fn guarded_reset_requires_the_tested_byte_and_exact_skip() {
        let code = b"\x36\x80\x7d\xfe\x09\x75\x05\x36\xc6\x45\xfe\x08";
        let mut e = scan(code);
        assert_eq!(e.unit_link_updates(0), Some(4));
        assert_eq!(e.found.flats[&68].1, ["  if Count = 9 then Count := 8;"]);
        for at in [6, 10] {
            let mut bad = *code;
            bad[at] ^= 1;
            assert_eq!(scan(&bad).unit_link_updates(0), None);
        }
    }

    #[test]
    fn terminal_decrement_ends_at_the_epilogue() {
        let mut e = scan(b"\x36\xfe\x4d\xfe");
        e.insns.truncate(2);
        assert_eq!(e.unit_link_updates(0), None);
        e.ctx.body_end = e.insns[1].end();
        assert_eq!(e.unit_link_updates(0), Some(2));
        assert_eq!(e.found.flats[&68].1, ["  Dec(Count);"]);
    }
}
