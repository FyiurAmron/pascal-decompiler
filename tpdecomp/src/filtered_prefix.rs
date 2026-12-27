//! A byte loop checks a string prefix before Copy stores it in a captured
//! array. The saved limit and Copy's 256-byte result reuse the same slot.
//! Recover them together so neither can move the other's frame addresses.

use super::{Bounds, Engine, MInsn};
use crate::s1b::STATEMENT_CAP;
use crate::s1b_help::{imul_immediate, push_immediate, ImulSource};

pub(in crate::s1b_rows) struct Prefix {
    name: String,
    view: String,
    test: String,
    assignment: String,
}

impl Prefix {
    pub(in crate::s1b_rows) fn commit(self, e: &mut Engine, body: i64, tail: i64, end: i64) {
        e.ctx.index_views.insert(self.name, self.view);
        e.ctx.frame_ws[0] = 1;
        e.ctx.chain_temps.push((e.ctx.sub_sp, 1));
        // Leave the intervening flag test and Inc to the ordinary rows.
        for (start, stop, text) in [(body, tail, self.test), (end + 4, end + 24, self.assignment)] {
            e.consumed.extend(start..stop);
            e.found.flats.insert(e.insns[start as usize].addr,
                (e.insns[stop as usize - 1].end(), vec![text]));
        }
    }
}

fn ranges(code: &[MInsn], fail: i64, pass: i64) -> Option<String> {
    let mut previous = None;
    let mut items = Vec::new();
    for pair in code.chunks_exact(4) {
        let &[0x3c, lo] = pair[0].raw.as_slice() else { return None };
        let &[0x3c, hi] = pair[2].raw.as_slice() else { return None };
        if lo == 0 || hi == 255 || hi <= lo.saturating_add(1)
            || previous.is_some_and(|last: u8| lo <= last.saturating_add(1))
            || pair[1].raw.first() != Some(&0x72) || pair[1].branch_target != Some(fail)
            || pair[3].raw.first() != Some(&0x76) || pair[3].branch_target != Some(pass)
        {
            return None;
        }
        items.push(format!("#{lo}..#{hi}"));
        previous = Some(hi);
    }
    Some(items.join(", "))
}

pub(super) fn bounds(e: &Engine, pos: i64, code: &[MInsn]) -> Option<Bounds> {
    let v = code.get(..50)?;
    let &[0x2d, trim @ 3..=127, 0] = v[2].raw.as_slice() else { return None };
    let &[0x8a, 0x46, disp] = v[0].raw.as_slice() else { return None };
    let depth = e.frame_disp(pos, 0x8a, 0)?;
    let limit = e.frame_disp(pos + 3, 0x88, 0)?;
    let counter = e.frame_disp(pos + 7, 0x88, 0)?;
    let &[0xc6, 0x46, flag, value] = v[22].raw.as_slice() else { return None };
    let mark = -i64::from(flag as i8);
    if !e.ctx.allow_temps || !e.has_link() || *e.ctx.frame_ws.first()? > 1
        || limit + 255 != e.ctx.sub_sp || limit % 2 != 1
        || depth <= i64::from(trim) || counter <= depth || mark <= depth || mark >= limit || mark == counter
        || v[1].raw != [0x30, 0xe4] || v[4].raw != [0xb0, 1]
        || v[6].raw.first() != Some(&0x77) || v[6].branch_target != Some(v[26].addr)
        || v[10].raw != v[23].raw || v[11].raw != v[1].raw
        || v[12].raw != [0x8b, 0xf8] || v[13].raw != [0x8a, 0x43, disp]
        || v[25].raw.first() != Some(&0x75) || value == 0
        || v[26].raw != [0x80, 0x7e, flag, 0] || v[27].raw.first() != Some(&0x75)
        || v[27].branch_target != Some(v[49].end()) || v[28].raw != [0x8b, 0x7e, 4]
    {
        return None;
    }
    let set = ranges(&v[14..22], v[22].addr, v[23].addr)?;
    let copy = &v[30..];
    let (0, ImulSource::Outer(index), stride @ 3..=127) = imul_immediate(&copy[13])? else { return None };
    let &[0x81, 0xc7, lo, hi] = copy[15].raw.as_slice() else { return None };
    let folded = -i64::from(i16::from_le_bytes([lo, hi]));
    if crate::m1::lea_str_arm(copy, 0)?.0 != e.ctx.sub_sp
        || crate::m1::lea_str_arm(copy, 3)?.0 != depth || copy[6].raw != [0x6a, 1]
        || !copy[7..10].iter().zip(v).all(|(a, b)| a.raw == b.raw)
        || copy[10].raw != [0x50] || !e.helper_named(pos + 41, "str_copy_fn")
        || copy[12].raw != v[28].raw || copy[14].raw != [3, 0xf8]
        || copy[16].raw != [0x16] || copy[17].raw != [0x57]
        || push_immediate(&copy[18])? != stride - 1 || !e.helper_named(pos + 49, "str_insert")
        || crate::s1b_rows::matrix_call::ss(&v[29], 0xff, 0x45)? != index
        || e.straight_group(pos + 30, 20)? != pos + 50
        || v.windows(2).any(|p| p[0].end() != p[1].addr)
        || v.iter().enumerate().any(|(i, ins)| e.consumed.contains(&(pos + i as i64))
            || e.ctx.unlifted_sites.contains(&ins.addr) || (ins.reloc && ins.far_call.is_none())
            || (!matches!(i, 0 | 9 | 10 | 22 | 23 | 26) && e.jumpers.contains_key(&ins.addr)))
    {
        return None;
    }
    // An earlier string expression may already have used this workspace.
    // Only allow redefinitions of the complete slot before the loop.
    for (i, ins) in e.insns[..pos as usize].iter().enumerate() {
        for (off, _) in crate::param_recovery::parameter_operands(ins) {
            if off <= -limit && (off != -e.ctx.sub_sp || !e.temp_slot_write(i as i64, -off)) {
                return None;
            }
        }
    }
    // The local byte supplies the length. Expose a read-only string view
    // only over contiguous padding up to BP, with no intervening locals.
    if e.ctx.frame_locals.keys().any(|&d| d < depth || d > limit)
        || !e.ctx.param_temps.is_empty()
        || e.insns[pos as usize + 50..].iter().any(|ins| {
            crate::param_recovery::parameter_operands(ins).iter().any(|&(off, _)| off <= -limit)
        })
    {
        return None;
    }
    let byte = |d: i64| e.scalar_local_text(-d, &["byte"]);
    let anchor = byte(depth)?;
    let name = format!("Text{depth}");
    let view = format!("string[{}] absolute {anchor}", depth - 1);
    let (idx, ty) = e.outer_local(index)?;
    let array = e.outer_string_array(1, folded, stride)?;
    let test = format!("  if not ({name}[{}] in [{set}]) then {} := {value};", byte(counter)?, byte(mark)?);
    let upper = format!("Length({name}) - {trim}");
    let assignment = format!("  {array}[{idx}] := Copy({name}, 1, {upper});");
    if !matches!(ty.as_str(), "integer" | "word")
        || e.ctx.index_views.get(&name).is_some_and(|old| old != &view)
        || test.len().max(assignment.len()) > STATEMENT_CAP
    {
        return None;
    }
    Some(Bounds {
        save: pos + 3, compare: pos + 5, lower: "1".into(), upper,
        prefix: Some(Prefix { name, view, test, assignment }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s1b::{RowVerdict, SpanCtx};

    fn example() -> Engine {
        let code = b"\x8a\x46\xf6\x30\xe4\x2d\x03\x00\x88\x46\xef\xb0\x01\x3a\x46\xef\
            \x77\x2e\x88\x46\xf1\xeb\x03\xfe\x46\xf1\x8a\x46\xf1\x30\xe4\x8b\xf8\x8a\x43\xf6\
            \x3c\x31\x72\x0c\x3c\x38\x76\x0c\x3c\x61\x72\x04\x3c\x7a\x76\x04\xc6\x46\xf0\x01\
            \x8a\x46\xf1\x3a\x46\xef\x75\xd7\x80\x7e\xf0\x00\x75\x3b\x8b\x7e\x04\x36\xff\x85\x3e\xff\
            \x8d\xbe\xf0\xfe\x16\x57\x8d\x7e\xf6\x16\x57\x6a\x01\x8a\x46\xf6\x30\xe4\x2d\x03\x00\
            \x50\x9a\x08\x00\x03\x00\x8b\x7e\x04\x36\x6b\x85\x3e\xff\x06\x03\xf8\x81\xc7\x3a\xff\
            \x16\x57\x6a\x05\x9a\x09\x00\x03\x00\x90";
        let mut ctx = SpanCtx {
            sub_sp: 272, body_end: code.len() as i64, system_seg: Some(3), spans: vec![0],
            g_plus: true, allow_for: true, allow_temps: true, rtl_safe: true,
            ..Default::default()
        };
        ctx.slots.push(ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(), capacity: None,
            is_link: true, is_result: false,
        });
        for (off, name, pops) in [(8, "str_copy_fn", 8), (9, "str_insert", 10)] {
            ctx.helpers.insert(off, HelperMirror { name: name.into(), pops, framed: false, note: String::new() });
        }
        for d in [10, 15, 16, 17] {
            ctx.frame_locals.insert(d, (format!("L{d}"), "byte".into()));
        }
        ctx.outer_frames.insert(0, [
            (192, ("Rows".into(), "array:198:6:1".into())),
            (194, ("Count".into(), "word".into())),
        ].into());
        Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn saved_limit_shares_the_copy_result() {
        let mut e = example();
        assert_eq!(e.attempt_for_local(0), RowVerdict::Commit(10));
        assert_eq!(e.found.fors[&0].3, "  for L15 := 1 to Length(Text10) - 3 do");
        assert_eq!(e.found.flats[&e.insns[10].addr].1[0],
            "  if not (Text10[L15] in [#49..#56, #97..#122]) then L16 := 1;");
        assert_eq!(e.found.flats[&e.insns[30].addr].1[0],
            "  Rows[Count] := Copy(Text10, 1, Length(Text10) - 3);");
        assert_eq!(e.ctx.index_views["Text10"], "string[9] absolute L10");
        assert_eq!(e.ctx.frame_ws[0], 1);
        assert!((26..30).all(|n| !e.consumed.contains(&n)));
    }

    #[test]
    fn changed_prefix_or_bad_loop_does_not_claim_workspace() {
        for i in [3, 10, 13, 17, 22, 24, 29, 30, 33, 39, 43, 45, 48] {
            let mut e = example();
            *e.insns[i].raw.last_mut().unwrap() ^= 1;
            if i == 17 { e.insns[i].branch_target = None; }
            assert_eq!(e.attempt_for_local(0), RowVerdict::Next, "instruction {i}");
            assert!(e.found.flats.is_empty() && e.ctx.index_views.is_empty() && e.consumed.is_empty());
            assert_eq!(e.ctx.frame_ws[0], 0);
        }
    }
}
