//! TP 5.5 Graph initialization and direct AX result stores.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

fn global(lo: u8, hi: u8, string: bool) -> Option<String> {
    let offset = u16::from_le_bytes([lo, hi]);
    (string || offset != u16::MAX).then(|| format!("G{offset:04X}"))
}

fn frame(offset: i16, string: bool) -> Option<String> {
    match offset {
        ..=-2 => Some(format!("L{:04X}", offset.unsigned_abs())),
        -1 if string => Some("L0001".into()),
        4.. => Some(format!("A{offset:04X}")),
        _ => None,
    }
}

// The two var Integers must be writable. Only the path may come from CS.
fn pointer(code: &[MInsn], path: bool, ctx: &Facts) -> Option<String> {
    let [load, segment, push] = code else { return None };
    if push.raw != [0x57] {
        return None;
    }
    match (load.raw.as_slice(), segment.raw.as_slice()) {
        (&[0xbf, l, h], [0x1e]) => global(l, h, path),
        (&[0xbf, l, h], [0x0e]) if path => {
            ctx.pool.get(&i64::from(u16::from_le_bytes([l, h]))).cloned()
        }
        (&[0x8d, 0x7e, d], [0x16]) => frame(i16::from(d as i8), path),
        (&[0x8d, 0xbe, l, h], [0x16]) => frame(i16::from_le_bytes([l, h]), path),
        _ => None,
    }
}

fn plain(ins: &MInsn) -> bool {
    !ins.reloc && ins.branch_target.is_none() && ins.far_call.is_none()
}

/// Require a known Graph public and its exact argument and result shape.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let n = code.iter().take(10).position(|ins| !plain(ins))?;
    let call = &code[n];
    let &[0x9a, lo, hi, sl, sh] = call.raw.as_slice() else { return None };
    let target = (
        i64::from(u16::from_le_bytes([sl, sh])),
        i64::from(u16::from_le_bytes([lo, hi])),
    );
    if !call.reloc || call.branch_target.is_some() || call.far_call != Some(target)
        || code[..=n].iter().any(|i| !(0..=0xffff).contains(&i.addr) || i.end() > 0x10000)
        || code[..=n].windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    let name = *ctx.names.get(&target)?;
    let name = name.strip_prefix("Graph.").unwrap_or(name);
    let arity = match name {
        "InitGraph" => 6,
        "GraphResult" | "GetMaxMode" | "GetGraphMode" | "GetX" | "GetY" | "GetMaxX"
        | "GetMaxY" | "GetBkColor" | "GetColor" | "GetPaletteSize" | "GetMaxColor" => 0,
        "GetPixel" => 2,
        "ImageSize" => 4,
        _ => return None,
    };
    if ctx.far.get(&target).is_some_and(|&words| words != arity) {
        return None;
    }
    if name == "InitGraph" {
        if n != 9 {
            return None;
        }
        let driver = pointer(&code[..3], false, ctx)?;
        let mode = pointer(&code[3..6], false, ctx)?;
        let path = pointer(&code[6..9], true, ctx)?;
        return Some((10, format!("Graph.InitGraph({driver}, {mode}, {path});")));
    }
    let args = crate::tp55_calls::arguments(&code[..n])?;
    let store = code.get(n + 1)?;
    if args.len() != arity || !plain(store) || store.addr != call.end() || store.end() > 0x10000 {
        return None;
    }
    let dest = match *store.raw.as_slice() {
        [0xa3, l, h] => global(l, h, false)?,
        [0x89, 0x46, d] => frame(i16::from(d as i8), false)?,
        [0x89, 0x86, l, h] => frame(i16::from_le_bytes([l, h]), false)?,
        _ => return None,
    };
    let suffix = if args.is_empty() { String::new() } else { format!("({})", args.join(", ")) };
    Some((n + 2, format!("{dest} := Graph.{name}{suffix};")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(bytes: &[u8], reloc: i64, name: &'static str) -> (Vec<MInsn>, Facts) {
        let mut ctx = Facts::default();
        ctx.names.insert((3, 5), name);
        (crate::s6::disassemble_rs(bytes, 0, &[reloc].into()), ctx)
    }

    #[test]
    fn initialization_checks_segment_and_literal() {
        let (mut code, mut ctx) = decode(&[
            0xbf, 8, 0, 0x1e, 0x57, 0x8d, 0x7e, 0xfc, 0x16, 0x57,
            0xbf, 1, 0, 0x0e, 0x57, 0x9a, 5, 0, 3, 0,
        ], 18, "InitGraph");
        assert_eq!(statement(&code, &ctx), None);
        ctx.pool.insert(1, "'BGI'".into());
        assert_eq!(statement(&code, &ctx), Some((10, "Graph.InitGraph(G0008, L0004, 'BGI');".into())));
        code[4].raw = vec![0x1e];
        assert_eq!(statement(&code, &ctx), None);
        code[4].raw = vec![0x16];
        code[1].raw = vec![0x0e];
        ctx.pool.insert(8, "'x'".into());
        assert_eq!(statement(&code, &ctx), None);
    }

    #[test]
    fn requires_a_relocated_function_and_word_store() {
        let (mut code, mut ctx) = decode(&[0x9a, 5, 0, 3, 0, 0x89, 0x46, 0xfe], 3, "GetMaxY");
        assert_eq!(statement(&code, &ctx), Some((2, "L0002 := Graph.GetMaxY;".into())));
        code[0].reloc = false;
        assert_eq!(statement(&code, &ctx), None);
        code[0].reloc = true;
        code[1].raw[2] = 0xff;
        assert_eq!(statement(&code, &ctx), None);
        code[1].raw[2] = 4;
        ctx.names.insert((3, 5), "CloseGraph");
        assert_eq!(statement(&code, &ctx), None);
    }

    #[test]
    fn verifies_scalar_arguments() {
        let (mut code, mut ctx) = decode(&[
            0x31, 0xc0, 0x50, 0xff, 0x76, 4, 0x9a, 5, 0, 3, 0, 0xa3, 0x10, 0,
        ], 9, "GetPixel");
        assert_eq!(statement(&code, &ctx), Some((5, "G0010 := Graph.GetPixel(0, A0004);".into())));
        ctx.far.insert((3, 5), 1);
        assert_eq!(statement(&code, &ctx), None);
        ctx.far.clear();
        code[2].branch_target = Some(2);
        assert_eq!(statement(&code, &ctx), None);
    }
}
