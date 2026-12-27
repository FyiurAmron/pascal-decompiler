//! A nested procedure fills a local short string selected by a byte.

use crate::frame_layout::{FrameEvidence, LocalDeclarations, LocalNames};
use crate::s1b::SpanCtx;
use crate::s6::MInsn;

pub(crate) fn arguments(code: &[MInsn], ctx: &SpanCtx, owner: i64) -> Option<(i64, i64)> {
    let [load, push, lea, _, _, bp, call, ..] = code else { return None };
    let ("local", index, 1) = crate::s1a::index_counter_load(load)? else { return None };
    let (depth, _) = crate::m1::lea_str_arm(code, 2)?;
    let target = call.branch_target?;
    let [byte, text, link] = ctx.params.get(&target)?.as_slice() else { return None };
    if push.raw != [0x50] || bp.raw != [0x55] || !matches!(call.raw.as_slice(), [0xe8, _, _])
        || (index <= 128) != (load.raw.len() == 3) || (depth <= 128) != (lea.raw.len() == 3)
        || code[..7].iter().any(|i| i.reloc || ctx.unlifted_sites.contains(&i.addr))
        || code[..7].windows(2).any(|p| p[0].end() != p[1].addr)
        || ctx.nested_owners.get(&target) != Some(&owner) || ctx.results.contains_key(&target)
        || ctx.constructors.contains(&target)
        || byte.is_var || byte.is_link || byte.is_result || byte.typename != "Byte"
        || byte.offset != 10 || byte.size != 2
        || !text.is_var || text.is_link || text.is_result || text.typename != "string"
        || text.offset != 6 || text.size != 4 || text.capacity.unwrap_or(255) != 255
        || !link.is_link || link.is_result || link.is_var || link.offset != 4 || link.size != 2
    {
        return None;
    }
    Some((index, depth))
}

// A length comparison can make the partitioner declare a standalone byte.
// Only absorb unused padding up to the preceding declared local. The exact
// original capacity is unknown; the largest fitting string preserves BP.
pub(crate) fn recover(
    body: &[MInsn], ctx: &SpanCtx, start: i64, declarations: &mut LocalDeclarations,
    locals: &mut LocalNames, evidence: &mut FrameEvidence,
) {
    if !ctx.g_plus || ctx.nested_owners.is_empty() { return; }
    let Some(owner) = ctx.spans.iter().copied().filter(|&s| s <= start).max() else { return };
    for (pos, code) in body.windows(7).enumerate() {
        let Some((index, depth)) = arguments(code, ctx, owner) else { continue };
        if depth % 2 != 0 || evidence.caps.contains_key(&depth)
            || !locals.get(&index).is_some_and(|v| v.1 == "byte")
            || !(pos + 7..(pos + 13).min(body.len())).any(|p| {
                matches!(crate::s1a::local_cmp_cond(body, p as i64),
                    Some((_, d, 0, true, 0, op, _, _)) if d == depth && matches!(op.as_str(), "je" | "jne"))
            })
        {
            continue;
        }
        let Some((name, kind)) = locals.get_mut(&depth) else { continue };
        if kind != "byte" { continue; }
        let Some(end) = declarations.iter().position(|(id, _, _)| id == name) else { continue };
        let mut first = end;
        let mut cap = 0;
        while first > 0 && declarations[first - 1].0.starts_with("Pad") {
            first -= 1;
            cap += declarations[first].2;
        }
        if first == 0 || !(1..255).contains(&cap) || cap % 2 == 0
            || evidence.buffers.range(depth - cap..=depth).next().is_some()
            || body.iter().flat_map(crate::param_recovery::parameter_operands)
                .any(|(d, _)| (-depth + 1..=-depth + cap).contains(&d))
        {
            continue;
        }
        declarations.splice(first..=end, [(name.clone(), format!("string[{cap}]"), cap + 1)]);
        *kind = "string".into();
        evidence.caps.insert(depth, cap);
    }
}
