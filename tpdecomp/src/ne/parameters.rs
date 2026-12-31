//! Additional frame evidence for protected-mode procedures.
use crate::bundle_render::PreparedUnitRoutines;
use crate::exe::LinkedProcedureBody;
use crate::model::ParamSlotMirror;
use crate::param_recovery::{self as params, HelperNames};
use crate::s3::{self, PopsMaps};
use crate::s6::MInsn;
use std::collections::{BTreeMap, HashMap, HashSet};

struct Call<'a> {
    code: &'a [MInsn],
    at: usize,
    kind: &'a str,
}

impl Call<'_> {
    // A backwards count can stop part way through argument evaluation at
    // a call with unknown cleanup, e.g. a string-valued function. Require
    // another complete call and independent accesses for every formal.
    fn interrupted(&self, maps: &PopsMaps) -> bool {
        self.code[..self.at].iter().rev().take(400)
            .filter(|i| s3::is_flow_op(i.id, &i.raw))
            .take_while(|i| i.far_call.is_some() || i.raw.first() == Some(&0xe8))
            .any(|i| s3::pops_resolve(self.kind, i, maps).is_none())
    }

    fn address(&self, later: i64, maps: &PopsMaps) -> bool {
        let Some(low) = s3::argument_push(self.code, self.at, later, self.kind, maps) else {
            return false;
        };
        low > 0 && matches!(self.code[low - 1].raw.as_slice(), [0x06 | 0x0e | 0x16 | 0x1e])
            && matches!(self.code[low].raw.as_slice(), [0x53 | 0x56 | 0x57])
    }
}

// The child receives the owner's BP as its last argument. Only follow a
// direct use of that link, with no alternate entry at the memory operand.
fn captures(child: &LinkedProcedureBody, widths: &mut BTreeMap<i64, i64>) {
    let labels: HashSet<_> = child.instructions.iter().filter_map(|i| i.branch_target).collect();
    for pair in child.instructions.windows(2) {
        let (load, use_) = (&pair[0], &pair[1]);
        if load.raw != [0x8b, 0x7e, 4] || load.reloc || use_.reloc || labels.contains(&use_.addr)
            || use_.raw.first() != Some(&0x36) || !use_.op_str.contains("ss:[di + ")
        {
            continue;
        }
        let operand = use_.op_str.replace("ss:[di + ", "[bp + ");
        for (off, size) in crate::s1a::bp_operands(use_.id, &operand) {
            let width = widths.entry(off).or_default();
            *width = (*width).max(size);
        }
    }
}

fn scalar(offset: i64, size: i64, kind: &str) -> ParamSlotMirror {
    ParamSlotMirror {
        offset, size, typename: kind.into(), capacity: None, is_var: false, is_link: false, is_result: false,
    }
}

// Seek(var F: file; Pos: LongInt) forwards the two position words
// high first. The ordinary pair test alone cannot distinguish this
// from passing two independent word arguments.
fn seek_parameters(
    code: &[MInsn], slots: &mut Vec<ParamSlotMirror>, system: i64, helpers: &HelperNames,
) {
    for arm in code.windows(6) {
        let [file, seg, offset, high, low, call] = arm else { continue };
        if !call.far_call.is_some_and(|(seg, off)| seg == system && helpers.get(&off).is_some_and(|n| n == "file_seek"))
            || !matches!(file.raw.as_slice(), [0xc4, 0x7e | 0xbe, ..])
            || seg.raw != [0x06] || offset.raw != [0x57]
            || high.mnemonic != "push" || low.mnemonic != "push"
        {
            continue;
        }
        let at = |i: &MInsn| crate::s1a::bp_operands(i.id, &i.op_str).first().map(|p| p.0);
        let (Some(f), Some(pos)) = (at(file), at(low)) else { continue };
        if at(high) != Some(pos + 2) { continue; }
        if let Some(slot) = slots.iter_mut().find(|s| s.offset == f && s.is_var && s.size == 4) {
            slot.typename = "file".into();
        }
        if let Some(index) = slots.windows(2).position(|p| {
            p[0].offset == pos + 2 && p[1].offset == pos && p.iter().all(|s| s.size == 2 && !s.is_link)
        }) {
            slots.splice(index..index + 2, [scalar(pos, 4, "LongInt")]);
        }
    }
}

fn frame(
    body: &LinkedProcedureBody, captured: &BTreeMap<i64, i64>, calls: &[Call<'_>],
    maps: &PopsMaps, helpers: &HelperNames,
) -> Option<Vec<ParamSlotMirror>> {
    let code = &body.instructions;
    let base = if body.far { 6 } else { 4 };
    let top = base + body.return_bytes;
    let touched = params::access_inventory(code);
    let mut full = Vec::new();
    let mut pushes = Vec::new();
    for call in calls {
        let count = s3::chain_push_total(call.code, call.at as i64, body.return_bytes, body.far,
            Some(call.kind), maps);
        if count == body.return_bytes {
            full.push(call);
            pushes.push(count);
        } else if !call.interrupted(maps) {
            return None;
        }
    }
    if full.is_empty() && !calls.is_empty() {
        return None;
    }

    // Reuse the normal classifiers (including value strings and hidden
    // results) when only the caller walk was incomplete.
    if full.len() < calls.len() {
        if let Ok((mut slots, _)) = params::recover_parameters(code, body.return_bytes, body.far,
            &pushes, &Default::default(), helpers, &[])
        {
            if slots.iter().all(|s| touched.contains_key(&s.offset)) {
                seek_parameters(code, &mut slots, maps.system_seg, helpers);
                return Some(slots);
            }
        }
    }

    let mut slots = Vec::new();
    let mut at = base;
    while at < top {
        let slot = if let Some((width, positions)) = touched.get(&at) {
            // A 386 MOV r32, [BP+disp] consumes a single doubleword.
            // A segment:offset actual distinguishes a pointer from a
            // numeric doubleword even when the callee never uses LES.
            if *width == 4 && positions.iter().all(|&p| {
                matches!(code[p].raw.as_slice(), [0x66, 0x8b, ..])
            }) {
                let pointer = !full.is_empty() && full.iter().all(|c| c.address(at - base, maps));
                scalar(at, 4, if pointer { "Pointer" } else { "LongInt" })
            } else if *width == 4 {
                params::far_slot(code, at, helpers)?.0
            } else {
                scalar(at, 2, params::scalar_kind(code, at, *width, positions))
            }
        } else if let Some(width) = captured.get(&at) {
            scalar(at, 2, match width { 1 => "Byte", 2 => "Word", _ => return None })
        } else if at == 4 && !full.is_empty() && full.iter().all(|c| c.at > 0 && c.code[c.at - 1].raw == [0x55]) {
            // An unused frame link still occupies a word. The nesting
            // pass decides whether the owner can absorb the routine.
            scalar(at, 2, "Word")
        } else {
            return None;
        };
        let end = at + slot.size;
        if end > top || touched.range(at + 1..end).next().is_some()
            || captured.range(at + 1..end).next().is_some()
            || captured.get(&at).is_some_and(|&size| size > slot.size)
        {
            return None;
        }
        slots.push(slot);
        at = end;
    }
    slots.reverse();
    Some(slots)
}

pub(super) fn recover(
    unit: &mut PreparedUnitRoutines, maps: &PopsMaps, callers: &[(String, Vec<MInsn>)],
) {
    let bodies = &unit.bodies.procedures;
    if bodies.iter().all(|b| unit.slots.contains_key(&b.start)) { return; }
    let owners = crate::nested::owners(bodies, &[]);
    let helpers = unit.layout.helpers.iter().map(|(&at, h)| (at, h.name.clone())).collect();
    let mut incoming = HashMap::<i64, Vec<Call<'_>>>::new();
    for (kind, code) in bodies.iter().map(|b| ("unit", b.instructions.as_slice()))
        .chain(callers.iter().map(|(k, v)| (k.as_str(), v.as_slice())))
    {
        for (at, i) in code.iter().enumerate() {
            let target = if kind == "unit" && i.raw.first() == Some(&0xe8) {
                i.branch_target
            } else {
                i.far_call.filter(|t| t.0 == maps.paragraph).map(|t| t.1)
            };
            if let Some(start) = target.filter(|t| !unit.slots.contains_key(t)) {
                incoming.entry(start).or_default().push(Call { code, at, kind });
            }
        }
    }
    for body in bodies {
        if !body.needs_recovery || body.return_bytes == 0 || body.body_start == body.start
            || unit.slots.contains_key(&body.start)
        {
            continue;
        }
        let mut captured = BTreeMap::new();
        for child in bodies.iter().filter(|c| owners.get(&c.start) == Some(&body.start)) {
            captures(child, &mut captured);
        }
        let calls = incoming.get(&body.start).map(Vec::as_slice).unwrap_or_default();
        if let Some(slots) = frame(body, &captured, calls, maps, &helpers) {
            unit.slots.insert(body.start, slots);
        }
    }
}
