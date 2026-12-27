//! G+ byte guards in nested routines with early returns.
use super::{s1a, s1b_help, Engine};
use crate::far_record::disp;

impl Engine {
    // TPC reloads the static link in each arm. The byte at BP-1 must
    // belong to the result, even if a parent local is hidden by name.
    fn parent_boolean_store(&self, pos: i64) -> Option<(String, &'static str)> {
        let [link, write, ..] = self.insns.get(pos as usize..)? else { return None };
        if link.raw != [0x8b, 0x7e, 4] || !self.has_link() { return None; }
        let value = match write.raw.as_slice() {
            [0x36, 0xc6, 0x45, 0xff, 0] => "False",
            [0x36, 0xc6, 0x45, 0xff, 1] => "True",
            _ => return None,
        };
        let child = self.own_start()?;
        let owner = *self.ctx.nested_owners.get(&child)?;
        if self.ctx.results.get(&owner)? != "Boolean"
            || self.ctx.outer_frames.get(&child).is_some_and(|frame| frame.contains_key(&1))
        {
            return None;
        }
        self.far_span(pos, pos + 2)?;
        Some((s1b_help::own_name(&self.ctx, owner), value))
    }

    // Both arms reload the static link and set the parent's Boolean
    // result. Preserve the byte comparison even for a Boolean callee:
    // the immediate need not be a canonical Boolean value.
    fn captured_boolean_choice(&mut self, pos: i64) -> Option<i64> {
        let [call, cmp, skip, _, _, jump, again, no] =
            self.insns.get(pos as usize..pos as usize + 8)? else { return None };
        let &[0x3c, value] = cmp.raw.as_slice() else { return None };
        if !call.reloc || value == 0
            || skip.raw != [0x75, 10] || skip.branch_target != Some(again.addr)
            || jump.raw != [0xeb, 8] || jump.branch_target != Some(no.end())
            || self.jumpers.get(&again.addr)?.as_slice() != [skip.addr]
        {
            return None;
        }
        let (result, left) = self.parent_boolean_store(pos + 3)?;
        let (_, right) = self.parent_boolean_store(pos + 6)?;
        let (_, args, 5, slots, function, Some(key)) = self.resolve_bool_call(pos)? else { return None };
        if !args.is_empty() || !slots.is_empty() { return None; }
        let line = format!("  if Byte({function}) = {value} then {result} := {left} else {result} := {right};");
        if line.len() > super::STATEMENT_CAP { return None; }
        self.straight_group(pos, 6)?;
        let stop = self.straight_group(pos + 6, 2)?;
        self.commit_flat(pos, stop, line);
        self.found.crossed.insert(key);
        Some(stop)
    }

    pub(super) fn captured_flag(&mut self, pos: i64) -> Option<i64> {
        if self.insns.get(pos as usize)?.far_call.is_some() {
            return self.captured_boolean_choice(pos);
        }
        let first = self.insn(pos)?;
        let (at, test) = match first.raw.as_slice() {
            [0x80, 0x7e, d, n] if self.has_link() => {
                let offset = i64::from(*d as i8);
                let branch = self.insn(pos + 1)?;
                let text = match branch.raw.as_slice() {
                    [0x7e, _] if offset < 0 && *n < 128 => {
                        let name = self.scalar_local_text(offset, &["byte", "shortint"])?;
                        format!("ShortInt({name}) > {n}")
                    }
                    [0x74, _] if offset > 0 && *n == 0 => {
                        let (name, slot) = s1b_help::value_param(&self.ctx, offset)?;
                        if slot.size != 2 || slot.typename != "Boolean" { return None }
                        name
                    }
                    _ => return None,
                };
                (pos, text)
            }
            [0x8b, 0x7e, 4] => {
                // Other guards (e.g. a masked Word) already own the
                // branches. Lift only a store spanning one whole arm.
                if let Some((result, value)) = self.parent_boolean_store(pos) {
                    let start = first.addr;
                    let end = self.insn(pos + 1)?.end();
                    if self.found.elses.iter().any(|(header, &(alt, join, skip))| {
                        start == alt && end == join
                            || end == skip && self.found.conds.get(header).is_some_and(|row| row.2 == start)
                    }) {
                        return self.commit_line(pos, pos + 2, format!("  {result} := {value};"));
                    }
                }
                let base = self.far_base(pos)?;
                if !base.is_var || base.typename != "Byte" { return None }
                let field = |operand: &[u8]| {
                    let offset = disp(operand)?;
                    (offset > 0).then(|| format!("PChar(@{})[{offset}]", base.name))
                };
                let at = base.end;
                let op = self.insn(at)?;
                if let [0x26, 0xfe, dst @ ..] = op.raw.as_slice() {
                    let cell = field(dst)?;
                    if dst[0] & 0x38 != 8 { return None }
                    self.far_span(pos, at + 1)?;
                    return self.commit_line(pos, at + 1, format!("  Dec(Byte({cell}));"));
                }
                let [0x26, 0x80, src @ .., 0] = op.raw.as_slice() else { return None };
                let test = format!("Ord({}) = 0", field(src)?);
                let branch = self.insn(at + 1)?;
                if src[0] & 0x38 != 0x38 || !matches!(branch.raw.as_slice(), [0x75, _]) {
                    return None;
                }
                // TPC retains ES:DI in the assignment after the test.
                let store = self.insn(at + 2)?;
                if let [0x26, 0xc6, dst @ .., value] = store.raw.as_slice() {
                    let cell = field(dst)?;
                    if dst[0] & 0x38 != 0 || branch.branch_target != Some(store.end()) {
                        return None;
                    }
                    self.far_span(pos, at + 3)?;
                    let line = format!("  if {test} then Byte({cell}) := {value};");
                    return self.commit_line(pos, at + 3, line);
                }
                (at, test)
            }
            _ => return None,
        };
        // Even after Exit, TPC emits a short skip over the else arm.
        // An enclosing Boolean arm can contain that entire if/else.
        let branch = self.insn(at + 1)?;
        let target = branch.branch_target?;
        let tail = *self.by_addr.get(&target)? - 1;
        if tail <= at + 2 || !matches!(self.insn(tail)?.raw.as_slice(), [0xeb, 1..=127])
            || self.jumpers.get(&target)?.as_slice() != [branch.addr]
        {
            return None;
        }
        let exit = |i: i64| {
            self.insns.get(i as usize).is_some_and(|j| {
                !j.reloc && matches!(j.raw.as_slice(), [0xe9, _, _])
                    && j.branch_target == Some(self.ctx.body_end) && !s1a::shortenable_jump(j)
            })
        };
        if branch.raw[0] == 0x74 {
            let [inner] = self.jumpers.get(&self.insn(tail)?.addr)?.as_slice() else { return None };
            let skip = *self.by_addr.get(inner)?;
            if skip <= at + 3 || skip >= tail || !matches!(self.insn(skip)?.raw.as_slice(), [0xeb, _])
                || !exit(skip - 1) { return None }
        } else if !exit(tail - 1) {
            return None;
        }
        self.far_span(pos, at + 2)?;
        let got = ("byte".into(), 0, 0, false, 0, branch.mnemonic.clone(), target, branch.end() - first.addr);
        self.commit_cond_else(pos, &got, &test)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::ParamSlotMirror, s1b::SpanCtx, s6::disassemble_rs};

    #[test]
    fn masked_word_arms_assign_the_parent_boolean_result() {
        let bytes = b"\xa1\0\x02\x25\x04\0\x3d\x04\0\x75\x0a\
                      \x8b\x7e\x04\x36\xc6\x45\xff\0\xeb\x08\x8b\x7e\x04\x36\xc6\x45\xff\x01\x90";
        let sample = || {
            let mut ctx = engine(bytes).ctx;
            ctx.results.insert(256, "Boolean".into());
            ctx.variables.insert(512, ("Flags".into(), "integer".into()));
            Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
        };
        let mut e = sample();
        assert_eq!(e.captured_flag(4), None);
        assert_eq!(e.attempt_range_test(0), crate::s1b::RowVerdict::Commit(4));
        assert_eq!(e.captured_flag(4), Some(6));
        assert_eq!(e.captured_flag(7), Some(9));
        assert_eq!(e.found.flats[&11].1, ["  P0100 := False;"]);
        assert_eq!(e.found.flats[&21].1, ["  P0100 := True;"]);

        for case in 0..5 {
            let mut e = sample();
            assert_eq!(e.attempt_range_test(0), crate::s1b::RowVerdict::Commit(4));
            match case {
                0 => e.ctx.results.clear(),
                1 => e.insns[5].raw[4] = 2,
                2 => e.insns[5].raw[3] = 0xfe,
                3 => { e.label_addrs.insert(14); }
                _ => { e.ctx.outer_frames.entry(0).or_default().insert(1, ("N".into(), "byte".into())); }
            }
            assert_eq!(e.captured_flag(4), None);
            assert!(!e.consumed.contains(&4));
        }
    }

    #[test]
    fn compares_a_call_as_a_byte_before_setting_the_parent_result() {
        let bytes = b"\x9a\0\0\x01\0\x3c\x2a\x75\x0a\x8b\x7e\x04\x36\xc6\x45\xff\0\
                      \xeb\x08\x8b\x7e\x04\x36\xc6\x45\xff\x01\x90";
        let make = || {
            let mut ctx = engine(bytes).ctx;
            ctx.results.insert(256, "Boolean".into());
            ctx.entries.entry(1).or_default().insert(0, "Read".into());
            ctx.cross_names.insert((1, 0), "U.Read".into());
            ctx.cross_results.insert((1, 0), "Boolean".into());
            ctx.cross_bytes.insert(1 << 16, 0);
            ctx.cross_slots.insert((1, 0), vec![]);
            Engine::new(disassemble_rs(bytes, 0, &[3].into()), ctx, false)
        };
        let mut e = make();
        assert_eq!(e.captured_flag(0), Some(8));
        assert_eq!(e.found.flats[&0].1, ["  if Byte(U.Read) = 42 then P0100 := False else P0100 := True;"]);
        assert!(e.found.crossed.contains(&(1, 0)));
        let mut e = make();
        e.jumpers.entry(19).or_default().push(27);
        assert_eq!(e.captured_flag(0), None);
        assert!(e.consumed.is_empty() && e.found.crossed.is_empty());
        let mut e = make();
        e.ctx.results.insert(256, "Byte".into());
        assert_eq!(e.captured_flag(0), None);
    }

    fn engine(bytes: &[u8]) -> Engine {
        let link = ParamSlotMirror {
            offset: 4, size: 2, is_link: true, typename: "Word".into(),
            is_result: false, is_var: false, capacity: None,
        };
        let mut ctx = SpanCtx {
            g_plus: true, spans: vec![0, 256], body_end: bytes.len() as i64,
            nested_owners: [(0, 256)].into(), ..Default::default()
        };
        ctx.slots.push(ParamSlotMirror {
            offset: 6, is_link: false, typename: "Boolean".into(), ..link.clone()
        });
        ctx.slots.push(link.clone());
        ctx.params.insert(256, vec![ParamSlotMirror {
            offset: 8, size: 4, is_link: false, is_var: true, typename: "Byte".into(), ..link
        }]);
        ctx.ancestor_param_names.insert((256, 0), "Data".into());
        ctx.frame_locals.insert(1, ("N".into(), "byte".into()));
        Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn nested_exits_keep_their_private_else_skips() {
        let mut bytes = vec![
            0x80, 0x7e, 255, 7, 0x7e, 8, 0xe8, 0, 1, 0xe9, 212, 0, 0xeb, 37,
            0x80, 0x7e, 6, 0, 0x74, 28,
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 8, 0x26, 0x80, 0xbd, 0, 1, 0, 0x75, 8,
            0xe8, 0, 1, 0xe9, 183, 0, 0xeb, 3, 0xe8, 0, 1, 0xeb, 3, 0xe8, 0, 1,
        ];
        bytes.resize(224, 0x90);
        let mut e = engine(&bytes);
        for (addr, end, join, condition) in [
            (0, 6, 51, "ShortInt(N) > 7"), (14, 20, 51, "A0"),
            (20, 35, 46, "Ord(PChar(@Data)[256]) = 0"),
        ] {
            let start = e.by_addr[&addr];
            assert_eq!(e.captured_flag(start), Some(e.by_addr[&end]));
            assert_eq!(e.found.conds[&addr], (join, format!("  if {condition} then"), end));
        }
        bytes[39] -= 1;
        let mut e = engine(&bytes);
        for addr in [14, 20] {
            let start = e.by_addr[&addr];
            assert_eq!(e.captured_flag(start), None);
        }
        assert!(e.consumed.is_empty());
    }

    #[test]
    fn retained_store_and_decrement_require_a_captured_var() {
        let bytes = [
            0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 8, 0x26, 0x80, 0x7d, 9, 0, 0x75, 5,
            0x26, 0xc6, 0x45, 16, 1, 0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 8, 0x26, 0xfe, 0x4d, 9,
        ];
        let mut e = engine(&bytes);
        assert_eq!(e.captured_flag(0), Some(5));
        assert_eq!(e.captured_flag(5), Some(8));
        assert_eq!(e.found.flats[&0].1, ["  if Ord(PChar(@Data)[9]) = 0 then Byte(PChar(@Data)[16]) := 1;"]);
        assert_eq!(e.found.flats[&19].1, ["  Dec(Byte(PChar(@Data)[9]));"]);
        let mut e = engine(&bytes);
        e.label_addrs.insert(14);
        assert_eq!(e.captured_flag(0), None);
        e.ctx.params[&256][0].is_var = false;
        assert_eq!(e.captured_flag(5), None);
    }
}
