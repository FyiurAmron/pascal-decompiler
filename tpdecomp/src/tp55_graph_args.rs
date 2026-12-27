//! Graph dimension queries returning an Integer in AX.
use crate::s6::MInsn;
use crate::tp55_context::Facts;

fn query(call: &MInsn, ctx: &Facts) -> Option<&'static str> {
    if !call.reloc || call.raw.first() != Some(&0x9a) || call.branch_target.is_some() {
        return None;
    }
    match ctx.names.get(&call.far_call?)? {
        &"GetMaxX" => Some("Graph.GetMaxX"),
        &"GetMaxY" => Some("Graph.GetMaxY"),
        _ => None,
    }
}

pub fn condition(code: &[MInsn], ctx: &Facts) -> Option<(usize, String, i64)> {
    let [call, cmp, skip, ..] = code else { return None };
    let &[0x3d, lo, hi] = cmp.raw.as_slice() else { return None };
    let &[op, d] = skip.raw.as_slice() else { return None };
    if cmp.reloc || skip.reloc || cmp.addr != call.end() || skip.addr != cmp.end()
        || !(1..128).contains(&d) || skip.branch_target != Some(skip.end() + i64::from(d)) {
        return None;
    }
    let relation = match op {
        0x7e => ">", 0x7d => "<", 0x74 => "<>", 0x75 => "=", _ => return None,
    };
    Some((3, format!("{} {relation} {}", query(call, ctx)?, i16::from_le_bytes([lo, hi])), skip.branch_target?))
}

pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let mut args = Vec::new();
    let mut axis = None;
    let mut first = 0;
    for (n, i) in code.iter().take(32).enumerate() {
        if i.branch_target.is_some() || (n > 0 && code[n - 1].end() != i.addr) { return None; }
        if !i.reloc { continue; }
        let (seg, off) = i.far_call?;
        if let Some(name) = query(i, ctx) {
            if axis.is_some_and(|s| s != seg) || code.get(n + 1)?.raw != [0x50] { return None; }
            axis = Some(seg);
            args.extend(crate::tp55_arg_math::arguments(code.get(first..n)?)?);
            args.push(name.into());
            first = n + 2;
            continue;
        }
        let tail = code.get(first..n)?;
        let graph = axis?;
        let name = match ctx.names.get(&(seg, off)) {
            Some(&"SetViewPort") if graph == seg && args.len() == 4 => {
                let [load, push] = tail else { return None };
                if push.raw != [0x50] { return None; }
                args.push(match load.raw.as_slice() {
                    [0xb0, 1] => "True".into(),
                    [0x30, 0xc0] => "False".into(),
                    _ => return None,
                });
                "Graph.SetViewPort".into()
            }
            None if !ctx.strings.contains(&(seg, off)) => {
                args.extend(crate::tp55_arg_math::arguments(tail)?);
                if ctx.far.get(&(seg, off)) != Some(&args.len()) { return None; }
                format!("U{seg:04X}.P{off:04X}")
            }
            _ => return None,
        };
        return Some((n + 1, format!("{name}({});", args.join(", "))));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn query_as_word_requires_push_and_correct_arity() {
        let code = crate::s6::disassemble_rs(b"\x9a\x11\0\x02\0\x50\x9a\x22\0\x03\0", 0, &[3, 9].into());
        let mut ctx = Facts::default();
        ctx.names.insert((2, 17), "GetMaxX");
        assert!(statement(&code, &ctx).is_none());
        ctx.far.insert((3, 34), 1);
        assert_eq!(statement(&code, &ctx), Some((3, "U0003.P0022(Graph.GetMaxX);".into())));
    }
}
