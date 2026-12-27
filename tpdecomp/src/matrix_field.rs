//! Transfers between signed-index byte rows and a local far pointer.
use super::{Engine, Matrix, STATEMENT_CAP};
use crate::far_record::disp;

impl Engine {
    pub(crate) fn matrix_field_transfer(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        if code.first()?.raw.first() == Some(&0xc4) {
            return self.matrix_field_guard(pos);
        }
        let [_, _, _, _, next, ..] = code else { return None };
        // A second signed subscript can feed a comparison instead of
        // the store. TPC reloads the compared byte before loading ES:DI.
        let guarded = next.raw == [0x98];
        let count = if guarded { 12 } else { 6 };
        let [les, store] = code.get(count - 2..count)? else { return None };
        let [0x26, 0x88, operand @ ..] = store.raw.as_slice() else { return None };
        let field = disp(operand)?;
        if field < 0 || operand[0] & 0x38 != 0 || les.raw.first() != Some(&0xc4) {
            return None;
        }
        let stop = pos + count as i64;
        let (name, view) = self.far_base(stop - 2)?.view?;
        let mut reader = Matrix { ctx: &self.ctx, code, views: Default::default() };
        let src = reader.indexed_byte(0x8a, 0x85)?;
        let line = if guarded {
            reader.next()?; // CBW
            let stride = reader.scale(7)?;
            let [0x8a, 0x85, d @ ..] = reader.next()?.raw.as_slice() else { return None };
            let cell = reader.field(d, stride, None, format!("ShortInt({src})"))?;
            let &[0x3a, 0x06, lo, hi] = reader.next()?.raw.as_slice() else { return None };
            let branch = reader.next()?;
            let op = match branch.raw.as_slice() {
                [0x76, _] => ">",
                [0x73, _] => "<",
                _ => return None,
            };
            let addr = i64::from(u16::from_le_bytes([lo, hi]));
            let entry = self.ctx.variables.get(&addr)?;
            if entry.1 != "byte" || reader.next()?.raw != [0xa0, lo, hi]
                || branch.branch_target? != store.end()
            {
                return None;
            }
            let limit = crate::s1b_help::var_text(&self.ctx, addr, entry);
            format!("  if {cell} {op} {limit} then {name}[{field}] := Chr({limit});")
        } else {
            format!("  {name}[{field}] := Chr({src});")
        };
        self.far_span(pos, stop)?;
        if line.len() > STATEMENT_CAP || self.straight_group(pos, count)? != stop {
            return None;
        }
        let views = reader.views;
        self.ctx.index_views.extend(views);
        self.ctx.index_views.insert(name, view);
        self.commit_flat(pos, stop, line);
        Some(stop)
    }

    // TPC reuses ES:DI in the taken arm of a WITH field test. Keep that
    // arm intact: a separate PChar read there would emit a second LES,
    // while introducing WITH can enlarge the compiler's scratch frame.
    fn matrix_field_guard(&mut self, pos: i64) -> Option<i64> {
        let [les, cmp, branch, next, ..] = self.insns.get(pos as usize..)? else { return None };
        let [0x26, 0x80, operand @ .., limit] = cmp.raw.as_slice() else { return None };
        let field = disp(operand)?;
        if field < 0 || operand[0] & 0x38 != 0x38 {
            return None;
        }
        let (name, view) = self.far_base(pos)?.view?;
        // For a large then-arm TPC branches into the body over a near
        // jump to the else-arm. The short branch now has the true sense.
        let (op, jump) = if matches!(next.raw.as_slice(), [0xe9, _, _]) {
            let op = match branch.raw.as_slice() {
                [0x72, 3] => "<",
                [0x73, 3] => ">=",
                [0x76, 3] => "<=",
                [0x77, 3] => ">",
                _ => return None,
            };
            if branch.branch_target != Some(next.end()) || next.branch_target? - next.end() <= 127 {
                return None;
            }
            self.far_span(pos, pos + 4)?;
            (op, next)
        } else {
            let op = match branch.raw.as_slice() {
                [0x76, _] => ">",
                [0x73, _] => "<",
                _ => return None,
            };
            let (end, ..) = self.matrix_field_copy_arm(pos, pos + 3, field, &name)?;
            if self.take(pos, self.insns[end as usize].addr - les.addr)? != end { return None }
            (op, branch)
        };
        let cond = format!("Ord({name}[{field}]) {op} {limit}");
        let got = ("field".into(), 0, 0, false, 1, op.into(), jump.branch_target?, jump.end() - les.addr);
        let stop = self.commit_cond_else(pos, &got, &cond)?;
        self.ctx.index_views.insert(name, view);
        Some(stop)
    }

    pub(super) fn matrix_field_copy_arm(&self, pos: i64, start: i64, field: i64, fields: &str)
        -> Option<(i64, String, super::IndexMap<String, String>)>
    {
        let [load, rest @ ..] = self.insns.get(start as usize..)? else { return None };
        // A near else jump leaves one legitimate edge into the live ES:DI load.
        let (check_from, branch) = match self.insns.get(pos as usize..start as usize)? {
            [_, _, short] => (pos, short),
            [_, _, short, near] if matches!(near.raw.as_slice(), [0xe9, _, _])
                && self.jumpers.get(&load.addr)?.as_slice() == [short.addr] => (start, near),
            _ => return None,
        };
        let [0x26, 0x8a, source @ ..] = load.raw.as_slice() else { return None };
        if disp(source)? != field {
            return None;
        }
        let mut reader = Matrix { ctx: &self.ctx, code: rest, views: Default::default() };
        let rhs = format!("Ord({fields}[{field}])");
        let line = match source[0] & 0x38 {
            0 if self.ctx.g_plus => {
                // TPC widens to AX for SHR, then saves AL in DL before indexing.
                if reader.next()?.raw != [0x30, 0xe4] { return None }
                let &[0xc1, 0xe8, bits @ 2..=7] = reader.next()?.raw.as_slice() else { return None };
                if reader.next()?.raw != [0x8a, 0xd0] { return None }
                reader.row_store(Some(format!("{rhs} shr {bits}")))?
            }
            0x10 => format!("  {} := {rhs};", reader.indexed_byte(0x88, 0x95)?),
            0x08 => {
                let (row, width, col, index) = reader.address()?;
                let [0x88, 0x8d, d @ ..] = reader.next()?.raw.as_slice() else { return None };
                let dst = reader.field(d, row, Some((width, col)), index)?;
                format!("  {dst} := {rhs};")
            }
            _ => return None,
        };
        let end = start + 1 + (rest.len() - reader.code.len()) as i64;
        self.far_span(check_from, end)?;
        let target = branch.branch_target?;
        if reader.code.first()?.addr >= target {
            return None;
        }
        Some((end, line, reader.views))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s1b::{RowVerdict, SpanCtx};

    fn transfer(grid: bool) -> Engine {
        let mut bytes = vec![0xc4, 0x7e, 0xfa, 0x26, 0x80, 0x7d, 3];
        if grid {
            bytes.extend(b"\xff\x73\x1c\x26\x8a\x4d\x03");
            bytes.extend(b"\x8a\x46\xff\x98\x6b\xc0\x0d\x8b\xd0\x8a\x46\xfe\x98\x6b\xf8\x75\x03\xfa\x88\x8d\x07\x01");
        } else {
            bytes.extend(b"\x00\x76\x11\x26\x8a\x55\x03");
            bytes.extend(b"\x8a\x46\xff\x98\x6b\xf8\x0d\x88\x95\x07\x01");
        }
        bytes.extend(b"\xeb\x12\x8a\x46\xff\x98\x6b\xf8\x0d\x8a\x85\x07\x01\xc4\x7e\xfa\x26\x88\x45\x03");
        let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
        ctx.program_gaps.insert(256, 234);
        for (depth, name, ty) in [(1, "I", "byte"), (2, "J", "byte"), (4, "Hi", "word"), (6, "Lo", "word")] {
            ctx.frame_locals.insert(depth, (name.into(), ty.into()));
        }
        Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn shared_pointer_guard_leaves_forward_copy_and_lifts_reverse_copy() {
        for grid in [false, true] {
            let mut e = transfer(grid);
            assert_eq!(e.attempt_byte_table_store(0), RowVerdict::Commit(3));
            let op = if grid { "< 255" } else { "> 0" };
            assert_eq!(e.found.conds[&0].1, format!("  if Ord(Fields6[3]) {op} then"));
            assert!(!e.consumed.contains(&3));
            let other = e.found.elses[&0].0;
            let pos = e.by_addr[&other];
            assert_eq!(e.attempt_byte_table_store(pos), RowVerdict::Commit(pos + 6));
            assert_eq!(e.found.flats[&other].1, ["  Fields6[3] := Chr(M0100_13[ShortInt(I),7]);"]);
        }
    }

    #[test]
    fn signed_lookup_guard_reloads_the_compared_byte() {
        let bytes = b"\x8a\x46\xff\x98\x6b\xf8\x0d\x8a\x85\x07\x01\x98\x6b\xf8\x50\x8a\x85\x30\x02\
                      \x3a\x06\x40\x00\x76\x0a\xa0\x40\x00\xc4\x7e\xfa\x26\x88\x45\x02\x90";
        let mut ctx = SpanCtx { g_plus: true, body_end: bytes.len() as i64, ..Default::default() };
        ctx.program_gaps.insert(256, 234);
        ctx.program_gaps.insert(512, 800);
        ctx.variables.insert(64, ("Limit".into(), "byte".into()));
        for (depth, name, ty) in [(1, "I", "byte"), (4, "Hi", "word"), (6, "Lo", "word")] {
            ctx.frame_locals.insert(depth, (name.into(), ty.into()));
        }
        let mut e = Engine::new(crate::s6::disassemble_rs(bytes, 0, &Default::default()), ctx, false);
        e.insns[9].raw[1] += 1;
        assert!(e.matrix_field_transfer(0).is_none());
        e.insns[9].raw[1] -= 1;
        let target = e.insns[8].branch_target.unwrap();
        e.insns[8].branch_target = Some(target - 1);
        assert!(e.matrix_field_transfer(0).is_none());
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        e.insns[8].branch_target = Some(target);
        assert_eq!(e.attempt_byte_table_store(0), RowVerdict::Commit(12));
        assert_eq!(e.found.flats[&0].1, [
            "  if M0200_80[ShortInt(M0100_13[ShortInt(I),7]),48] > Limit then Fields6[2] := Chr(Limit);"
        ]);
    }

    #[test]
    fn near_field_test_owns_the_else_jump_but_keeps_the_live_load() {
        let mut bytes = b"\xc4\x7e\xfa\x26\x80\x3d\xfe\x72\x03\xe9\x80\x00\x26\x8a\x05".to_vec();
        bytes.resize(138, 0x90);
        bytes.extend([0xeb, 1, 0x90, 0x90]);
        let mut ctx = transfer(false).ctx;
        ctx.body_end = bytes.len() as i64;
        for case in 0..5 {
            let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx.clone(), false);
            match case {
                0 => {
                    assert_eq!(e.attempt_byte_table_store(0), RowVerdict::Commit(4));
                    assert_eq!(e.found.conds[&0], (141, "  if Ord(Fields6[0]) < 254 then".into(), 12));
                    assert_eq!(e.found.elses[&0], (140, 141, 138));
                    assert!(!e.consumed.contains(&4));
                    continue;
                }
                1 => e.insns[2].branch_target = Some(15),
                2 => e.insns[3].reloc = true,
                3 => { e.label_addrs.insert(9); }
                _ => e.insns[3].branch_target = Some(139),
            }
            assert!(e.matrix_field_transfer(0).is_none());
            assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
        }
    }

    #[test]
    fn mismatched_pointer_fields_and_split_copies_decline_without_views() {
        let mut e = transfer(false);
        e.insns[3].raw[3] += 1;
        assert!(e.matrix_field_transfer(0).is_none());
        let pos = e.insns.len() - 6;
        e.label_addrs.insert(e.insns[pos + 4].addr);
        assert!(e.matrix_field_transfer(pos as i64).is_none());
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }
}
