//! Heap helpers that take a pointer variable by reference and a Word size.

use std::collections::BTreeMap;

use crate::s6::MInsn;
use crate::tp55_context::Facts;

const GET: &str = "heap_getmem_var";
const FREE: &str = "heap_freemem_var";

/// Identify the paired wrappers by their pointer stores/loads, RETF 6 and
/// shared error handler. Stock TP 5.5 GetMem returns DX:AX instead.
pub fn heap_names(system: &[u8]) -> BTreeMap<i64, &'static str> {
    let mut found = None;
    for (pos, pair) in system.windows(91).enumerate() {
        let (get, free) = pair.split_at(59);
        if !get.starts_with(b"\x55\x8b\xec\x8b\x46\x06\xe8")
            || get[9..12] != [0x73, 0x1b, 0xa1]
            || get[14..16] != [0x0b, 0x06]
            || get[18..25] != [0x74, 0x20, 0xff, 0x76, 6, 0xff, 0x1e]
            || get[12..14] != get[25..27]
            || u16::from_le_bytes([get[12], get[13]]).checked_add(2)
                != Some(u16::from_le_bytes([get[16], get[17]]))
        {
            continue;
        }
        // HeapError retry, nil result, then store the offset and segment.
        if &get[27..57] != b"\x0b\xc0\x74\x15\x48\x75\xe1\x33\xc9\x33\xdb\
            \xc4\x7e\x08\x26\x89\x0d\x26\x89\x5d\x02\x5d\xca\x06\x00\x5d\xb8\xcb\x00\xe9"
            || !free.starts_with(b"\x55\x8b\xec\x8b\x46\x06\xc4\x7e\x08\x26\x8b\x0d\x26\x8b\x5d\x02\xe8")
            || &free[19..30] != b"\x72\x04\x5d\xca\x06\x00\x5d\xb8\xcc\x00\xe9"
        {
            continue;
        }
        let target = |end: usize| {
            let disp = i16::from_le_bytes([pair[end - 2], pair[end - 1]]);
            (pos + end).wrapping_add_signed(disp as isize) & 0xffff
        };
        if target(59) != target(91) || target(59) >= system.len()
            || target(9) >= system.len() || target(78) >= system.len()
        {
            continue;
        }
        if found.replace(pos as i64).is_some() {
            return BTreeMap::new();
        }
    }
    match found {
        Some(at) => BTreeMap::from([(at, GET), (at + 59, FREE)]),
        None => BTreeMap::new(),
    }
}

/// Match a leading var pointer address, one scalar size and a System call.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    heap_call(code, ctx.system?, &ctx.helpers)
}

fn heap_call(
    code: &[MInsn], system: i64, helpers: &BTreeMap<i64, &'static str>,
) -> Option<(usize, String)> {
    let [address, segment, offset, rest @ ..] = code else { return None };
    if offset.raw != [0x57] {
        return None;
    }
    let slot = match (address.raw.as_slice(), segment.raw.as_slice()) {
        ([0xbf, lo, hi], [0x1e]) => {
            let ds = u16::from_le_bytes([*lo, *hi]);
            ds.checked_add(3)?;
            format!("G{ds:04X}")
        }
        // LES DI,[BP+arg]; PUSH ES; PUSH DI forwards a var parameter.
        ([0xc4, 0x7e, d], [6]) if (6..=127).contains(d) => format!("A{d:04X}"),
        ([0x8d, 0x7e, d], [0x16]) if (*d as i8) <= -4 => format!("L{:04X}", -i16::from(*d as i8)),
        _ => return None,
    };
    let n = rest.iter().take(3).position(|i| i.far_call.is_some())?;
    let call = &rest[n];
    let &[0x9a, lo, hi, sl, sh] = call.raw.as_slice() else { return None };
    let off = i64::from(u16::from_le_bytes([lo, hi]));
    let count = 4 + n;
    if !call.reloc || i64::from(u16::from_le_bytes([sl, sh])) != system
        || call.far_call != Some((system, off))
        || code[..count].iter().any(|i| i.branch_target.is_some())
        || code[..3].iter().any(|i| i.reloc || i.far_call.is_some())
        || code[..count].windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    let name = match *helpers.get(&off)? {
        GET => "GetMem",
        FREE => "FreeMem",
        _ => return None,
    };
    let args = crate::tp55_calls::arguments(&rest[..n])?;
    let [arg] = args.as_slice() else { return None };
    let size = match rest[0].raw.as_slice() {
        [0xb8, lo, hi] => u16::from_le_bytes([*lo, *hi]).to_string(),
        _ => arg.clone(),
    };
    Some((count, format!("{name}({slot}, {size});")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    #[test]
    fn recognizes_only_an_unambiguous_pair_with_shared_error_target() {
        let pair = b"\x55\x8b\xec\x8b\x46\x06\xe8\x52\x00\x73\x1b\xa1\x20\x00\x0b\x06\
            \x22\x00\x74\x20\xff\x76\x06\xff\x1e\x20\x00\x0b\xc0\x74\x15\x48\
            \x75\xe1\x33\xc9\x33\xdb\xc4\x7e\x08\x26\x89\x0d\x26\x89\x5d\x02\
            \x5d\xca\x06\x00\x5d\xb8\xcb\x00\xe9\xc4\xff\
            \x55\x8b\xec\x8b\x46\x06\xc4\x7e\x08\x26\x8b\x0d\x26\x8b\x5d\x02\
            \xe8\x0e\x00\x72\x04\x5d\xca\x06\x00\x5d\xb8\xcc\x00\xe9\xa4\xff";
        let mut bytes = vec![0xcb];
        bytes.extend(pair);
        bytes.extend([0xc3, 0xc3]);
        assert_eq!(heap_names(&bytes), BTreeMap::from([(1, GET), (60, FREE)]));
        assert!(heap_names(&bytes[..91]).is_empty());
        for i in [12, 16, 25, 50, 59 + 8, 59 + 23, 89] {
            let mut changed = bytes.clone();
            changed[i + 1] ^= 1;
            assert!(heap_names(&changed).is_empty());
        }
        assert!(heap_names(&bytes.repeat(2)).is_empty());
    }

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        disassemble_rs(bytes, 0, &[(bytes.len() - 2) as i64].into())
    }

    #[test]
    fn matches_far_slots_and_word_sizes() {
        let helpers = BTreeMap::from([(1, GET), (60, FREE)]);
        for (bytes, count, text) in [
            (&b"\xbf\x34\x12\x1e\x57\xb8\x00\x80\x50\x9a\x01\x00\x02\x00"[..],
                6, "GetMem(G1234, 32768);"),
            (b"\xc4\x7e\x08\x06\x57\xff\x76\x06\x9a\x3c\x00\x02\x00",
                5, "FreeMem(A0008, A0006);"),
            (b"\x8d\x7e\xfc\x16\x57\xff\x36\x02\x00\x9a\x01\x00\x02\x00",
                5, "GetMem(L0004, G0002);"),
        ] {
            let mut code = decode(bytes);
            assert_eq!(heap_call(&code, 2, &helpers), Some((count, text.into())));
            assert!(heap_call(&code, 3, &helpers).is_none());
            assert!(heap_call(&code, 2, &BTreeMap::new()).is_none());
            for i in 0..count {
                code[i].reloc ^= true;
                assert!(heap_call(&code, 2, &helpers).is_none());
                code[i].reloc ^= true;
                assert!(heap_call(&code[..i], 2, &helpers).is_none());
            }
            code[1].addr += 1;
            assert!(heap_call(&code, 2, &helpers).is_none());
        }
    }

    #[test]
    fn rejects_value_protocol_wrong_segment_extra_size_and_jump() {
        for bytes in [
            &b"\xff\x76\x06\x9a\x01\x00\x02\x00"[..],
            b"\xbf\x00\x10\x16\x57\x31\xc0\x50\x9a\x01\x00\x02\x00",
            b"\xbf\x00\x10\x1e\x57\xff\x76\x06\xff\x76\x08\x9a\x01\x00\x02\x00",
            b"\xbf\x00\x10\x1e\x57\x31\xc0\x50\xea\x01\x00\x02\x00",
        ] {
            assert!(heap_call(&decode(bytes), 2, &BTreeMap::from([(1, GET)])).is_none());
        }
    }
}
