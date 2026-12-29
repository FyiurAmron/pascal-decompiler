//! S3: per-unit caller-shapes twins plus the bundle bridge.
//!
//! `_unit_caller_shapes` with its closure
//! (`_chain_push_total`, `_skip_pushed_args`, `_walk_stop`)
//! over the `call_with_args` twin. The driver's `pops`
//! closure inlines as maps (no callback crosses FFI).

use std::collections::{HashMap, HashSet};

use crate::span::{MInsn, has_pfx};
use crate::x86_ids::{X86_INS_CALL, X86_INS_IRET, X86_INS_JA, X86_INS_JAE, X86_INS_JB, X86_INS_JBE, X86_INS_JE, X86_INS_JG, X86_INS_JGE, X86_INS_JL, X86_INS_JLE, X86_INS_JMP, X86_INS_JNE, X86_INS_JNO, X86_INS_JNP, X86_INS_JNS, X86_INS_JO, X86_INS_JP, X86_INS_JS, X86_INS_LCALL, X86_INS_LDS, X86_INS_LEA, X86_INS_LES, X86_INS_LOOP, X86_INS_LOOPE, X86_INS_LOOPNE, X86_INS_MOV, X86_INS_PUSH, X86_INS_RET, X86_INS_RETF};

/// The inlined `pops` closure inputs.
pub struct PopsMaps {
    pub paragraph: i64,
    pub system_seg: i64,
    pub unit_rets: HashMap<(i64, i64), i64>,
    pub pre_rets: HashMap<i64, i64>,
    pub helper_pops: HashMap<i64, i64>,
}

/// Twin of the driver's `pops(kind, ins)` closure.
pub fn pops_resolve(
    kind: &str,
    ins: &MInsn,
    maps: &PopsMaps,
) -> Option<i64> {
    if (ins.id == X86_INS_CALL && !has_pfx(&ins.raw, &[0xF2])) && ins.branch_target.is_some() {
        let target = ins.branch_target.unwrap();
        if kind == "unit" {
            return maps.unit_rets.get(&(maps.paragraph, target)).copied();
        }
        return maps.pre_rets.get(&target).copied();
    }
    if ins.id == X86_INS_LCALL && ins.far_call.is_some() {
        let (seg, off) = ins.far_call.unwrap();
        if seg == maps.system_seg {
            return maps.helper_pops.get(&off).copied();
        }
        return maps.unit_rets.get(&(seg, off)).copied();
    }
    None
}

/// The `reconstruct._FLOW_OPS` membership.
pub(crate) fn is_flow_op(id: i64, raw: &[u8]) -> bool {
    // First group ignores F2 (renders plain). "lret" and the
    // jcc aliases never render; "ljmp" was never listed either,
    // and the migration preserves the set as-is.
    matches!(
        id,
        X86_INS_LCALL
            | X86_INS_LOOP
            | X86_INS_LOOPE
            | X86_INS_LOOPNE
            | X86_INS_IRET
    ) || (!has_pfx(raw, &[0xF2])
        && matches!(
            id,
            X86_INS_CALL
                | X86_INS_JMP
                | X86_INS_JA
                | X86_INS_JAE
                | X86_INS_JB
                | X86_INS_JBE
                | X86_INS_JE
                | X86_INS_JG
                | X86_INS_JGE
                | X86_INS_JL
                | X86_INS_JLE
                | X86_INS_JNE
                | X86_INS_JNO
                | X86_INS_JNP
                | X86_INS_JNS
                | X86_INS_JO
                | X86_INS_JP
                | X86_INS_JS
                | X86_INS_RETF
        ))
        || (id == X86_INS_RET && !has_pfx(raw, &[0xF2, 0xF3]))
}

/// Count argument bytes before a call, excluding the synthetic far return word.
pub fn call_push_total(before: &[MInsn], far: bool) -> i64 {
    let pushes = before.iter().rev().take(40).take_while(|insn| {
        insn.raw != [0x89, 0xE5] && !is_flow_op(insn.id, &insn.raw)
    }).filter(|insn| insn.id == X86_INS_PUSH).count() as i64;
    let synthetic_cs = far && before.last().is_some_and(|insn| insn.text() == "push cs");
    2 * (pushes - i64::from(synthetic_cs))
}

/// The last instruction that can push an argument of the call. `push cs`
/// before a near call is the return segment.
fn arguments_end(code: &[MInsn], call: i64) -> i64 {
    let far = code[call as usize].raw.first() == Some(&0xE8) && call > 0 && code[call as usize - 1].raw == [0x0E];
    call - 1 - i64::from(far)
}

/// Twin of `reconstruct._skip_pushed_args`.
pub fn skip_pushed_args(
    code: &[MInsn],
    mut j: i64,
    count: i64,
    kind: &str,
    maps: &PopsMaps,
    budget: &mut i64,
) -> Option<i64> {
    // `resolve` reads code[j] with j >= 0 (guarded below)
    // and j < len (callers only decrease from valid
    // positions), so the cast is safe.
    let mut need = count;
    while need > 0 {
        if *budget <= 0 || j < 0 {
            return None;
        }
        *budget -= 1;
        let ins = &code[j as usize];
        if ins.id == X86_INS_PUSH {
            need -= 2;
            j -= 1;
        } else if (ins.id == X86_INS_CALL && !has_pfx(&ins.raw, &[0xF2])) || ins.id == X86_INS_LCALL {
            let sub = pops_resolve(kind, ins, maps)?;
            let inner = skip_pushed_args(code, arguments_end(code, j), sub, kind, maps, budget)?;
            j = inner;
        } else if is_flow_op(ins.id, &ins.raw) {
            return None;
        } else {
            j -= 1;
        }
    }
    if need == 0 {
        Some(j)
    } else {
        None
    }
}

/// The push of the argument that has `bytes` of later arguments, for the
/// call at `call`. Nested calls take their own arguments.
pub(crate) fn argument_push(code: &[MInsn], call: usize, bytes: i64, kind: &str, maps: &PopsMaps) -> Option<usize> {
    let mut budget = 400;
    let mut at = skip_pushed_args(code, arguments_end(code, call as i64), bytes, kind, maps, &mut budget)?;
    loop {
        let insn = code.get(usize::try_from(at).ok()?)?;
        if insn.id == X86_INS_PUSH {
            return Some(at as usize);
        }
        at = if insn.id == X86_INS_CALL || insn.id == X86_INS_LCALL {
            skip_pushed_args(code, arguments_end(code, at), pops_resolve(kind, insn, maps)?, kind, maps, &mut budget)?
        } else if is_flow_op(insn.id, &insn.raw) {
            return None;
        } else {
            at - 1
        };
    }
}

/// Twin of `reconstruct._chain_push_total`.
pub fn chain_push_total(
    code: &[MInsn],
    n: i64,
    ret: i64,
    far: bool,
    kind: Option<&str>,
    maps: &PopsMaps,
) -> i64 {
    let mut k = n - 1;
    if far && n >= 1 && code[(n - 1) as usize].text() == "push cs" {
        k = n - 2;
    }
    let mut total = 0;
    let mut budget = 400;
    while total < ret && k >= 0 && budget > 0 {
        budget -= 1;
        let ins = &code[k as usize];
        if ins.id == X86_INS_PUSH {
            total += 2;
            k -= 1;
        } else if (ins.id == X86_INS_CALL && !has_pfx(&ins.raw, &[0xF2])) || ins.id == X86_INS_LCALL {
            let Some(resolver) = kind else {
                break;
            };
            let Some(sub) = pops_resolve(resolver, ins, maps) else {
                break;
            };
            let Some(nxt) =
                skip_pushed_args(code, arguments_end(code, k), sub, resolver, maps, &mut budget)
            else {
                break;
            };
            k = nxt;
        } else if is_flow_op(ins.id, &ins.raw) {
            break;
        } else {
            k -= 1;
        }
    }
    total
}

/// Twin of `unit_reconstruct._walk_stop`.
pub fn walk_stop(v: &[MInsn], mut pos: i64, byte_length: i64) -> Option<i64> {
    let mut total = 0;
    while pos < v.len() as i64 && total < byte_length {
        total += v[pos as usize].raw.len() as i64;
        pos += 1;
    }
    if total == byte_length {
        Some(pos)
    } else {
        None
    }
}

/// High then low direct pushes.
pub fn global_long_push(stream: &[MInsn], pos: i64) -> Option<i64> {
    let hi = stream.get(usize::try_from(pos).ok()?)?;
    let lo = stream.get(pos as usize + 1)?;
    if hi.reloc || lo.reloc || lo.raw.len() != 4 || lo.raw[..2] != [0xff, 0x36] {
        return None;
    }
    let addr = u16::from_le_bytes([lo.raw[2], lo.raw[3]]);
    if addr > 0xfffc {
        return None;
    }
    let [a, b] = (addr + 2).to_le_bytes();
    (hi.raw == [0xff, 0x36, a, b]).then_some(i64::from(addr))
}

pub fn global_long_args(
    stream: &[MInsn], args: Vec<(&'static str, i64, i64)>,
    is_long: impl Fn(i64) -> bool,
) -> Vec<(&'static str, i64, i64)> {
    let mut out = Vec::with_capacity(args.len());
    for (kind, count, pos) in args {
        if (kind, count) == ("word", 1)
            && out.last() == Some(&("word", 1, pos - 1))
            && global_long_push(stream, pos - 1).is_some_and(&is_long)
        {
            out.pop();
            out.push(("global_long", 2, pos - 1));
        } else {
            out.push((kind, count, pos));
        }
    }
    out
}

/// Twin of `unit_reconstruct._unit_caller_shapes`.
pub fn unit_caller_shapes(
    paragraph: i64,
    bodies: &HashMap<i64, Vec<MInsn>>,
    ret_of: &HashMap<i64, i64>,
    far_of: &HashMap<i64, bool>,
    streams: &[(String, Vec<MInsn>)],
    maps: &PopsMaps,
) -> HashMap<i64, (Vec<i64>, Vec<Vec<(String, i64)>>)> {
    typed_unit_caller_shapes(paragraph, bodies, ret_of, far_of, streams, maps, &HashSet::new())
}

pub fn typed_unit_caller_shapes(
    paragraph: i64,
    bodies: &HashMap<i64, Vec<MInsn>>,
    ret_of: &HashMap<i64, i64>,
    far_of: &HashMap<i64, bool>,
    streams: &[(String, Vec<MInsn>)],
    maps: &PopsMaps,
    long_globals: &HashSet<i64>,
) -> HashMap<i64, (Vec<i64>, Vec<Vec<(String, i64)>>)> {
    #[cfg(test)]
    crate::live_capture::record(|calls| {
        let PopsMaps { paragraph: resolver, system_seg, unit_rets, pre_rets, helper_pops } = maps;
        calls.caller_maps.push((paragraph, [
            ("unit_rets", unit_rets.len() as i64), ("pre_rets", pre_rets.len() as i64),
            ("helper_map", helper_pops.len() as i64), ("paragraph", *resolver),
            ("system_seg", *system_seg),
        ].into()));
    });
    let span_set: HashSet<i64> = bodies.keys().copied().collect();
    let ctx = crate::span::ProbeCtx {
        helper_names: HashMap::new(),
        span_starts: span_set,
        ret_bytes: ret_of.clone(),
        cross_bytes: None,
        helpers_id: 0,
        starts_id: 0,
        ret_id: 0,
        cross_id: None,
    };
    let mut totals: HashMap<i64, Vec<i64>> = HashMap::new();
    let mut matched: HashMap<i64, Vec<Vec<(String, i64)>>> = HashMap::new();
    for (kind, stream) in streams.iter() {
        for (n, ins) in stream.iter().enumerate() {
            let n = n as i64;
            let mut target = None;
            if kind == "unit"
                && (ins.id == X86_INS_CALL && !has_pfx(&ins.raw, &[0xF2]))
                && ins.branch_target.is_some_and(|t| bodies.contains_key(&t))
            {
                target = ins.branch_target;
            } else if ins.id == X86_INS_LCALL
                && ins.far_call.is_some_and(|(seg, off)| {
                    seg == paragraph && bodies.contains_key(&off)
                })
            {
                target = ins.far_call.map(|(_, off)| off);
            }
            let Some(target) = target else {
                continue;
            };
            // Direct index like the original (a target
            // outside ret_of is a KeyError there, a panic
            // here; the corpus never does it).
            let total = chain_push_total(
                stream,
                n,
                ret_of[&target],
                far_of.get(&target).copied().unwrap_or(false),
                Some(kind.as_str()),
                maps,
            );
            totals.entry(target).or_default().push(total);
        }
        for (k, ins) in stream.iter().enumerate() {
            let k = k as i64;
            if !matches!(
                ins.id,
                X86_INS_MOV | X86_INS_PUSH | X86_INS_LEA | X86_INS_LES | X86_INS_LDS
            ) {
                continue;
            }
            let hit = std::panic::catch_unwind(|| {
                crate::m1::call_with_args(
                    stream,
                    &ctx,
                    k,
                    Some(paragraph),
                    true,
                    0,
                )
            })
            .ok()
            .flatten();
            let Some(hit) = hit else {
                continue;
            };
            let (target, args, length) = hit;
            let Some(stop) = walk_stop(stream, k, length) else {
                continue;
            };
            if stop - 1 < 0 {
                continue;
            }
            let call_ins = &stream[(stop - 1) as usize];
            if kind == "main" && call_ins.id != X86_INS_LCALL {
                continue;
            }
            let args = if long_globals.is_empty() {
                args
            } else {
                global_long_args(stream, args, |addr| long_globals.contains(&addr))
            };
            matched.entry(target).or_default().push(
                args.iter().map(|(kk, c, _)| (kk.to_string(), *c)).collect(),
            );
        }
    }
    let mut out = HashMap::new();
    let targets: HashSet<i64> =
        totals.keys().chain(matched.keys()).copied().collect();
    for target in targets.into_iter() {
        out.insert(
            target,
            (
                totals.get(&target).cloned().unwrap_or_default(),
                matched.get(&target).cloned().unwrap_or_default(),
            ),
        );
    }
    out
}

/// The S3 subsystem bridge: caller shapes in one FFI
/// crossing per unit. Also the differential surface (the
/// slice is a single function).
#[cfg(feature = "python")]
pub mod bridge {
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PyList};

    use super as twin;
    use crate::span::insns_from_list;
    use std::collections::HashMap;

    fn insn_lists(
        obj: &Bound<PyDict>,
    ) -> PyResult<HashMap<i64, Vec<crate::span::MInsn>>> {
        let mut out = HashMap::with_capacity(obj.len());
        for (key, value) in obj.iter() {
            let start: i64 = key.extract()?;
            out.insert(start, insns_from_list(&value)?);
        }
        Ok(out)
    }

    #[pyfunction]
    #[pyo3(signature = (paragraph, bodies, ret_of, far_of, streams, unit_rets, pre_rets, helper_pops, system_seg, long_globals=None))]
    fn unit_caller_shapes(
        py: Python<'_>,
        paragraph: i64,
        bodies: &Bound<PyDict>,
        ret_of: &Bound<PyDict>,
        far_of: &Bound<PyDict>,
        streams: &Bound<PyList>,
        unit_rets: &Bound<PyDict>,
        pre_rets: &Bound<PyDict>,
        helper_pops: &Bound<PyDict>,
        system_seg: i64,
        long_globals: Option<std::collections::HashSet<i64>>,
    ) -> PyResult<Py<PyDict>> {
        let bodies = insn_lists(bodies)?;
        let mut rets = HashMap::with_capacity(ret_of.len());
        for (key, value) in ret_of.iter() {
            rets.insert(
                key.extract::<i64>()?,
                value.extract::<i64>()?,
            );
        }
        let mut fars = HashMap::with_capacity(far_of.len());
        for (key, value) in far_of.iter() {
            fars.insert(
                key.extract::<i64>()?,
                value.extract::<bool>()?,
            );
        }
        let mut decoded = Vec::with_capacity(streams.len());
        for item in streams.iter() {
            let pair = item.cast::<pyo3::types::PyTuple>()?;
            let kind: String = pair.get_item(0)?.extract()?;
            decoded.push((kind, insns_from_list(&pair.get_item(1)?)?));
        }
        let mut urets = HashMap::with_capacity(unit_rets.len());
        for (key, value) in unit_rets.iter() {
            let pair = key.cast::<pyo3::types::PyTuple>()?;
            urets.insert(
                (
                    pair.get_item(0)?.extract::<i64>()?,
                    pair.get_item(1)?.extract::<i64>()?,
                ),
                value.extract::<i64>()?,
            );
        }
        let mut prets = HashMap::with_capacity(pre_rets.len());
        for (key, value) in pre_rets.iter() {
            prets.insert(
                key.extract::<i64>()?,
                value.extract::<i64>()?,
            );
        }
        let mut pops = HashMap::with_capacity(helper_pops.len());
        for (key, value) in helper_pops.iter() {
            pops.insert(
                key.extract::<i64>()?,
                value.extract::<i64>()?,
            );
        }
        let maps = twin::PopsMaps {
            paragraph,
            system_seg,
            unit_rets: urets,
            pre_rets: prets,
            helper_pops: pops,
        };
        let found = twin::typed_unit_caller_shapes(
            paragraph,
            &bodies,
            &rets,
            &fars,
            &decoded,
            &maps,
            &long_globals.unwrap_or_default(),
        );
        let out = PyDict::new(py);
        for (target, (totals, matched)) in found.iter() {
            // A list of shape tuples of (kind, count)
            // tuples, exactly like the original.
            let mut shapes = Vec::with_capacity(matched.len());
            for entry in matched.iter() {
                let pairs: Vec<(String, i64)> = entry
                    .iter()
                    .map(|(kind, count)| (kind.clone(), *count))
                    .collect();
                shapes.push(
                    pyo3::types::PyTuple::new(py, pairs)?.unbind(),
                );
            }
            let shapes = PyList::new(py, shapes)?;
            out.set_item(target, (totals, shapes))?;
        }
        Ok(out.unbind())
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(unit_caller_shapes, m)?)?;
        m.add("typed_unit_caller_shapes", m.getattr("unit_caller_shapes")?)?;
        Ok(())
    }
}
