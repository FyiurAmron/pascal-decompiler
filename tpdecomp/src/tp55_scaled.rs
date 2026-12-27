//! TP 5.5 Graph calls with a signed, vertically scaled coordinate.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

// PUSH [BP+x]; MOV AX,[BP+y]; CWD; IDIV [scale]; PUSH AX.
fn pair(code: &[MInsn]) -> Option<(String, u16)> {
    let [x, y, extend, divide, push, ..] = code else { return None };
    let &[0xff, 0x76, x] = x.raw.as_slice() else { return None };
    let &[0x8b, 0x46, y] = y.raw.as_slice() else { return None };
    let &[0xf7, 0x3e, lo, hi] = divide.raw.as_slice() else { return None };
    // Far procedure parameters start beyond the saved BP and return CS:IP.
    if ![x, y].iter().all(|d| (6..=126).contains(d) && d % 2 == 0)
        || extend.raw != [0x99] || push.raw != [0x50]
    {
        return None;
    }
    let scale = u16::from_le_bytes([lo, hi]);
    Some((format!("A{x:04X}, A{y:04X} div G{scale:04X}"), scale))
}

/// Match two coordinate pairs or a pair followed by a local short string.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let (first, scale) = pair(code)?;
    let tail = &code[5..];
    let (index, last) = match tail {
        [lea, ss, di, ..] if ss.raw == [0x16] && di.raw == [0x57] => {
            let &[0x8d, 0xbe, lo, hi] = lea.raw.as_slice() else { return None };
            let disp = i16::from_le_bytes([lo, hi]);
            if disp > -256 {
                return None;
            }
            (8, format!("L{:04X}", disp.unsigned_abs()))
        }
        _ => {
            let (second, divisor) = pair(tail)?;
            if divisor != scale {
                return None;
            }
            (10, second)
        }
    };
    let call = code.get(index)?;
    let &[0x9a, lo, hi, sl, sh] = call.raw.as_slice() else { return None };
    let target = (i64::from(u16::from_le_bytes([sl, sh])), i64::from(u16::from_le_bytes([lo, hi])));
    if !call.reloc || call.far_call != Some(target) || call.branch_target.is_some()
        || code[..index].iter().any(|i| i.reloc || i.branch_target.is_some() || i.far_call.is_some())
        || code[..=index].windows(2).any(|p| p[0].end() != p[1].addr)
        || ctx.far.get(&target).is_some_and(|&words| words != 4)
    {
        return None;
    }
    let name = *ctx.names.get(&target)?;
    match (index, name) {
        (10, "Line" | "Bar" | "Rectangle") | (8, "OutTextXY") => {
            Some((index + 1, format!("Graph.{name}({first}, {last});")))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn sample(text: bool) -> (Vec<MInsn>, Facts) {
        let mut bytes = b"\xff\x76\x0c\x8b\x46\x0a\x99\xf7\x3e\x12\x34\x50".to_vec();
        if text {
            bytes.extend(b"\x8d\xbe\x00\xff\x16\x57");
        } else {
            bytes.extend(b"\xff\x76\x08\x8b\x46\x06\x99\xf7\x3e\x12\x34\x50");
        }
        let reloc = bytes.len() as i64 + 3;
        bytes.extend(b"\x9a\x42\x00\x34\x12\x90");
        let mut facts = Facts::default();
        facts.names.insert((0x1234, 0x42), if text { "OutTextXY" } else { "Line" });
        (disassemble_rs(&bytes, 0, &[reloc].into()), facts)
    }

    #[test]
    fn matches_known_graph_signatures_only() {
        let (code, mut facts) = sample(false);
        for name in ["Line", "Rectangle", "Bar"] {
            facts.names.insert((0x1234, 0x42), name);
            assert_eq!(statement(&code, &facts), Some((11, format!(
                "Graph.{name}(A000C, A000A div G3412, A0008, A0006 div G3412);"
            ))));
        }
        facts.names.clear();
        assert!(statement(&code, &facts).is_none());
        let (text, ctx) = sample(true);
        assert_eq!(statement(&text, &ctx),
            Some((9, "Graph.OutTextXY(A000C, A000A div G3412, L0100);".into())));
        assert!(statement(&code, &ctx).is_none());
        assert!(statement(&text, &sample(false).1).is_none());
    }

    #[test]
    fn rejects_bad_division_frame_and_call_boundaries() {
        let (code, mut facts) = sample(false);
        for n in 0..11 {
            assert!(statement(&code[..n], &facts).is_none());
            let mut changed = code.clone();
            changed[n].reloc = !changed[n].reloc;
            assert!(statement(&changed, &facts).is_none());
        }
        for (i, j, byte) in [(0, 2, 4), (1, 2, 0xfe), (3, 1, 0x36), (8, 2, 1), (10, 0, 0xea)] {
            let mut changed = code.clone();
            changed[i].raw[j] = byte;
            assert!(statement(&changed, &facts).is_none());
        }
        let mut gap = code.clone();
        gap[5].addr += 1;
        assert!(statement(&gap, &facts).is_none());
        facts.far.insert((0x1234, 0x42), 3);
        assert!(statement(&code, &facts).is_none());
    }
}
