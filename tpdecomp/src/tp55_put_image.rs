//! Graph.PutImage with a dereferenced array of far image pointers.
use crate::s6::MInsn;
use crate::tp55_context::Facts;

pub fn statement(code: &[MInsn], facts: &Facts) -> Option<(usize, String)> {
    let last = code.iter().take(40).position(|i| i.reloc || i.branch_target.is_some())?;
    let call = &code[last];
    let target = call.far_call?;
    if !call.reloc || call.branch_target.is_some() || call.raw.first() != Some(&0x9a)
        || facts.names.get(&target) != Some(&"PutImage")
        || code[..=last].windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    let (coords, tail) = code[..last].split_at(last.checked_sub(8)?);
    let [index, double, quadruple, pointer, es, di, mode, push] = tail else { return None };
    if double.raw != [0xd1, 0xe7] || quadruple.raw != double.raw
        || es.raw != [6] || di.raw != [0x57] || push.raw != [0x50]
    {
        return None;
    }
    let &[0xc4, 0xbd, lo, hi] = pointer.raw.as_slice() else { return None };
    let base = u16::from_le_bytes([lo, hi]);
    let subscript = match crate::s1a::index_di_load(index)? {
        ("param", n @ 4..) => format!("A{n:04X}"),
        ("local", n @ 2..) => format!("L{n:04X}"),
        ("global", n @ 0..=65534) => format!("G{n:04X}"),
        _ => return None,
    };
    let op = match *mode.raw.as_slice() {
        [0x31, 0xc0] => 0,
        [0xb8, value @ 1..=4, 0] => value,
        _ => return None,
    };
    let args = crate::tp55_arg_math::arguments(coords)?;
    let [x, y] = args.as_slice() else { return None };
    Some((last + 1, format!("Graph.PutImage({x}, {y}, Ptr{base:04X}[{subscript}]^, {op});")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_a_far_pointer_array_and_known_graph_call() {
        let raw = b"\xff\x76\x10\xff\x76\x0e\x8b\x7e\x12\xd1\xe7\xd1\xe7\
                    \xc4\xbd\x80\x01\x06\x57\x31\xc0\x50\x9a\x40\x00\x02\x00";
        let mut code = crate::s6::disassemble_rs(raw, 0, &[24].into());
        let mut facts = Facts::default();
        assert!(statement(&code, &facts).is_none());
        facts.names.insert((2, 64), "PutImage");
        assert_eq!(statement(&code, &facts),
            Some((11, "Graph.PutImage(A0010, A000E, Ptr0180[A0012]^, 0);".into())));
        code[4].raw[1] = 0xe6;
        assert!(statement(&code, &facts).is_none());
    }
}
