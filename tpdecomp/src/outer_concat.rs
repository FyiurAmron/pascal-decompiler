//! G+ string chains with a fixed slot in the immediate owner's frame.
use crate::m1::{self, AppendPart, DefSrc, TailDst};
use crate::s1a::ChainPart;
use crate::s1b::Engine;

impl Engine {
    // TPC leaves the temporary's far address on the stack after the
    // final append. A sibling call reloads DI for the hidden link.
    pub(crate) fn outer_concat_call(&mut self, pos: i64) -> Option<i64> {
        let code = self.insns.get(pos as usize..)?;
        let mut start = pos;
        let mut lines = Vec::new();
        if code.first()?.raw == [0x8b, 0x7e, 4] {
            let [0x36, 0xc6, 0x45 | 0x85, disp @ .., value @ 0..=1] = code.get(1)?.raw.as_slice()
                else { return None };
            let (flag, kind) = self.outer_local(crate::frame_layout::displacement(disp)?)?;
            if kind != "boolean" { return None }
            let value = if *value == 0 { "False" } else { "True" };
            lines.push(format!("  {flag} := {value};"));
            start += 2;
        }
        let (temp, _) = m1::lea_str_arm(&self.insns, start)?;
        let arm = self.insns.get(start as usize..)?.get(..19)?;
        if temp < 256 || temp != self.ctx.sub_sp
            || self.ctx.frame_locals.keys().chain(self.ctx.param_temps.keys()).any(|&d| d > temp - 256)
            || !self.helper_named(start + 6, "str_copy")
            || !self.helper_named(start + 11, "str_append")
            || !self.helper_named(start + 15, "str_append")
            || arm[16].raw != [0x8b, 0x7e, 4] || arm[17].raw != [0x57]
        {
            return None;
        }
        let (left, prefix, _) = self.cs_literal_arg(start + 3, None)?;
        let (_, text, _) = self.outer_string_arm(start + 7)?;
        let (right, suffix, _) = self.cs_literal_arg(start + 12, None)?;
        let (target, end) = self.scalar_link_target(start as usize + 16)?;
        let (args, string) = crate::nested::literal_links::signature(
            self.ctx.params.get(&target)?, *self.ret_of.get(&target)?, true,
        )?;
        let stop = start + 19;
        if !args.is_empty() || string.capacity.unwrap_or(255) != 255
            || !self.span_set.contains(&target) || self.ctx.constructors.contains(&target)
            || self.ctx.declined_calls.contains_key(&target)
            || self.ctx.results.get(&target).is_some_and(|ty| !matches!(ty.as_str(), "Boolean" | "Byte" | "Char"))
            || !self.ctx.run_order.is_empty() && [left, right].iter().any(|id| !self.ctx.run_order.contains(id))
            || self.take(pos, end - code[0].addr)? != stop || !self.temp_scratch_free(temp, Some(stop))
            || code[..(stop - pos) as usize].iter().enumerate().any(|(i, ins)| {
                ins.reloc && ins.far_call.is_none() || self.ctx.unlifted_sites.contains(&ins.addr)
                    || i != 0 && (code[i - 1].end() != ins.addr || self.label_addrs.contains(&ins.addr)
                        || self.jumpers.contains_key(&ins.addr))
            })
        {
            return None;
        }
        let name = crate::s1b_help::own_name(&self.ctx, target);
        let call = format!("{name}({prefix} + {text} + {suffix})");
        let (stop, end) = if let Some((next, line)) = self.call_set_exit(target, stop as usize - 1, call.clone()) {
            lines.push(line);
            (next, self.insns[next as usize - 1].end())
        } else {
            lines.push(format!("  {call};"));
            (stop, end)
        };
        if lines.iter().any(|line| line.len() > crate::s1b::STATEMENT_CAP) { return None }
        let addr = code[0].addr;
        self.note_literal(left);
        self.note_literal(right);
        self.ctx.frame_ws[0] = self.ctx.frame_ws[0].max(1);
        self.ctx.chain_temps.push((temp, 1));
        self.found.flats.insert(addr, (end, lines));
        self.consumed.extend(pos..stop);
        Some(stop)
    }

    // The first length byte of a row of short strings can remain a scalar
    // because code also reads and clears it directly. Only form a view
    // for a string helper operand when two following declared strings agree
    // on the stride and no named cell interrupts the payload.
    pub(super) fn concat_string_view(&self, off: i64) -> Option<(String, String)> {
        self.bounded_string_view(off).map(|(name, view, _)| (name, view))
    }

    pub(super) fn bounded_string_view(&self, off: i64) -> Option<(String, String, i64)> {
        let (anchor, kind) = self.ctx.variables.get(&off)?;
        if !matches!(kind.as_str(), "byte" | "shortint") || anchor.contains('[') {
            return None;
        }
        let next = (off + 1..=off + 256).find(|at| self.ctx.variables.contains_key(at))?;
        let cap = next - off - 1;
        if cap == 0 || ![next, next + cap + 1].into_iter().all(|at| {
            self.ctx.variables.get(&at).is_some_and(|(_, kind)| kind == "string")
                && self.ctx.string_caps.get(&at) == Some(&cap)
        }) {
            return None;
        }
        let name = format!("Str{off:04X}");
        let view = format!("string[{cap}] absolute {}{anchor}", self.ctx.prefix);
        if self.ctx.index_views.get(&name).is_some_and(|prior| prior != &view) {
            return None;
        }
        Some((name, view, cap))
    }

    pub(super) fn fixed_string_arm(&self, at: i64) -> Option<(&'static str, i64, i64)> {
        if let Some((kind, value, _)) = m1::str_chain_arm(&self.insns, at) {
            if kind == "ptr" {
                self.var_string_slot(value)?;
            }
            return Some((kind, value, at + 3));
        }
        let (disp, _, _) = self.outer_string_arm(at)?;
        Some(("outer", disp, at + 4))
    }

    // Return the ordinary chain representation so all workspace, label,
    // literal and declaration checks remain in attempt_expr_chain.
    pub(super) fn outer_concat(&self, pos: i64) -> Option<(i64, Vec<ChainPart>, TailDst, i64, i64)> {
        let chain = self.outer_concat_shape(pos)?;
        self.take_rtl(pos, chain.4)?;
        Some(chain)
    }

    // A previous arm may already have been consumed. Recheck the complete
    // shape independently of ownership when proving workspace reuse.
    pub(crate) fn outer_concat_redefines(&self, pos: i64, depth: i64) -> bool {
        self.outer_concat_shape(pos).is_some_and(|chain| chain.0 == depth)
            || self.row_copy_redefines(pos, depth).is_some()
    }

    fn outer_concat_shape(&self, pos: i64) -> Option<(i64, Vec<ChainPart>, TailDst, i64, i64)> {
        if !self.ctx.g_plus || !self.has_link() {
            return None;
        }
        let (temp, _) = m1::lea_str_arm(&self.insns, pos)?;
        let mut at = pos + 3;
        let mut parts = Vec::new();
        let mut outer = false;
        loop {
            let Some((kind, value, next)) = self.fixed_string_arm(at) else {
                if parts.is_empty() { return None; }
                let (append, _) = self.appended_outer_row(at)?;
                parts.push(ChainPart::Append(AppendPart::Src("outer_row", at)));
                outer = true;
                at = append + 1;
                continue;
            };
            if kind == "lea" && value == temp {
                return None;
            }
            outer |= kind == "outer";
            let ins = self.insns.get(next as usize)?;
            if parts.is_empty() {
                if !self.is_helper(ins, "str_copy") {
                    return None;
                }
                let bytes = ins.addr - self.insns[at as usize].addr;
                parts.push(ChainPart::Src(DefSrc::Chain(kind, value, bytes)));
            } else if self.is_helper(ins, "str_append") {
                let kind = if kind == "mov" && self.ctx.variables.get(&value)
                    .is_some_and(|(_, ty)| matches!(ty.as_str(), "byte" | "shortint"))
                {
                    "string_view"
                } else {
                    kind
                };
                parts.push(ChainPart::Append(AppendPart::Src(kind, value)));
            } else {
                if !outer || parts.len() < 2 || kind == "lit" {
                    return None;
                }
                let cap = crate::s1b_help::push_immediate(ins)?;
                if kind == "ptr" && self.var_string_slot(value)?.1 != cap {
                    return None;
                }
                let call = self.insns.get(next as usize + 1)?;
                if !(0..=255).contains(&cap) || !self.is_helper(call, "str_insert") {
                    return None;
                }
                let bytes = call.end() - self.insns[pos as usize].addr;
                if self.insns[pos as usize..=next as usize + 1].windows(2)
                    .any(|p| p[0].end() != p[1].addr || self.label_addrs.contains(&p[1].addr)
                        || self.jumpers.contains_key(&p[1].addr)) {
                    return None;
                }
                return Some((temp, parts, TailDst::Chain(kind, value), cap, bytes));
            }
            at = next + 1;
        }
    }
}

#[cfg(test)]
#[test]
fn sibling_concat_requires_an_uninterrupted_value_argument() {
    use crate::model::{HelperMirror, ParamSlotMirror};
    use crate::s1b::SpanCtx;

    let code = b"\x8b\x7e\x04\x36\xc6\x85\x00\xff\x00\
        \x8d\xbe\x00\xff\x16\x57\xbf\x11\x00\x0e\x57\x9a\x01\x00\x08\x00\
        \x8b\x7e\x04\x81\xc7\x00\xfe\x16\x57\x9a\x02\x00\x08\x00\
        \xbf\x22\x00\x0e\x57\x9a\x02\x00\x08\x00\
        \x8b\x7e\x04\x57\xe8\x48\x00\x3c\x20";
    let link = ParamSlotMirror {
        offset: 4, size: 2, typename: "Word".into(), capacity: None,
        is_var: false, is_link: true, is_result: false,
    };
    let mut ctx = SpanCtx {
        g_plus: true, allow_temps: true, rtl_safe: true, system_seg: Some(8),
        spans: vec![0, 128, 256], slots: vec![link.clone()], sub_sp: 256,
        body_end: code.len() as i64, ..Default::default()
    };
    ctx.params.insert(128, vec![ParamSlotMirror {
        offset: 6, size: 4, typename: "string".into(), is_link: false, ..link.clone()
    }, link]);
    ctx.nested_owners.extend([(0, 256), (128, 256)]);
    ctx.outer_frames.insert(0, [
        (256, ("Dirty".into(), "boolean".into())),
        (512, ("Name".into(), "string[8]".into())),
    ].into());
    ctx.record_text.insert(17, b"Save ".to_vec());
    ctx.record_text.insert(34, b" now?".to_vec());
    for (offset, name) in [(1, "str_copy"), (2, "str_append")] {
        ctx.helpers.insert(offset, HelperMirror {
            name: name.into(), pops: 4, framed: false, note: String::new(),
        });
    }
    let make = || Engine::new(crate::s6::disassemble_rs(code, 0, &[23, 37, 47].into()), ctx.clone(), true);
    let mut e = make();
    e.ctx.params[&128][0].is_var = true;
    assert_eq!(e.linked_concat_call(0), None);
    e.ctx.params[&128][0].is_var = false;
    e.ctx.nested_owners.insert(128, 300);
    assert_eq!(e.linked_concat_call(0), None);
    e.ctx.nested_owners.insert(128, 256);
    e.label_addrs.insert(39);
    assert_eq!(e.linked_concat_call(0), None);
    e.label_addrs.remove(&39);
    e.ctx.run_order.push(17);
    assert_eq!(e.linked_concat_call(0), None);
    e.ctx.run_order.push(34);
    e.ctx.frame_locals.insert(1, ("Busy".into(), "byte".into()));
    assert_eq!(e.linked_concat_call(0), None);
    assert!(e.found.order.is_empty() && e.ctx.chain_temps.is_empty() && e.consumed.is_empty());
    let mut e = make();
    e.ctx.results.insert(128, "Boolean".into());
    assert_eq!(e.linked_concat_call(0), Some(21));
    assert_eq!(e.found.flats[&0].1, ["  Dirty := False;", "  P0080('Save ' + Name + ' now?');"]);
    assert_eq!(e.ctx.chain_temps, [(256, 1)]);
    assert_eq!(e.found.order, [17, 34]);
    assert!(!e.consumed.contains(&21));
    assert_eq!(make().linked_concat_call(2), Some(21));
}
