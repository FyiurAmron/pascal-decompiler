//! TP 5.5 short-string assignment and related System entries.

use crate::s6::MInsn;
use crate::tp55_context::Facts;
use std::collections::BTreeMap;

/// The shared catalog calls the bounded assignment worker `str_insert`.
/// Verify its length clamp and callee cleanup as well as the pointer loads.
pub fn string_names(system: &[u8]) -> BTreeMap<i64, &'static str> {
    let mut names = BTreeMap::new();
    for (at, shape) in crate::helpers::shape_offsets(system) {
        let tail = &system[at as usize + 16..];
        let name = match shape.name.as_str() {
            "str_insert" if tail.starts_with(
                b"\x04\xac\x3a\xc1\x76\x02\x8a\xc1\xaa\x8a\xc8\x32\xed\xf3\xa4\x8e\xda\xca\x0a\x00",
            ) => "str_insert",
            "str_append" if tail.starts_with(
                b"\x32\xed\xac\x26\x00\x05\x73\x08\x26\xc6\x05\xff\x8a\xc1\xf6\xd0\
                  \x03\xf9\x47\x8a\xc8\xf3\xa4\x8e\xda\xca\x04\x00",
            ) => "str_append",
            "str_copy" if tail.starts_with(b"\xc8\x32\xed\xf3\xa4\x8e\xda\xca\x04\x00") => "str_copy",
            _ => continue,
        };
        names.insert(at, name);
    }

    // Delete uses two string temporaries. Nonpositive counts skip to the
    // epilogue. Its last two near calls append and copy back to the caller.
    for (at, body) in system.windows(0x56).enumerate() {
        if !body.starts_with(b"\x55\x8b\xec\x81\xec\x00\x02\x83\x7e\x06\x00\x7e\x43")
            || !body.ends_with(b"\x8b\xe5\x5d\xca\x08\x00")
        {
            continue;
        }
        let callee = |pos: usize| {
            let &[0x0e, 0xe8, lo, hi] = body.get(pos..pos + 4)? else { return None };
            let target = (at + pos + 4) as i64 + i64::from(i16::from_le_bytes([lo, hi]));
            names.get(&target).copied()
        };
        if callee(0x3f) == Some("str_append") && callee(0x4c) == Some("str_insert") {
            names.insert(at as i64, "str_delete");
        }
    }
    names
}

/// Address of a packed short string. Its stride includes the length byte.
pub fn indexed(code: &[MInsn]) -> Option<(usize, String, u16)> {
    let (n, index) = crate::tp55_math::expression(code).or_else(|| crate::tp55_context::word(code))?;
    let [size, mul, mov, add, ds, di] = code.get(n..n + 6)? else { return None };
    let [0xba, a, b] = *size.raw.as_slice() else { return None };
    let stride = u16::from_le_bytes([a,b]);
    let [0x81, 0xc7, lo, hi] = *add.raw.as_slice() else { return None };
    if !(2..=256).contains(&stride) || mul.raw != [0xf7, 0xe2] || mov.raw != [0x8b, 0xf8]
        || ds.raw != [0x1e] || di.raw != [0x57]
        || code[..n+6].iter().any(|i| i.reloc || i.far_call.is_some() || i.branch_target.is_some())
        || code[..n+6].windows(2).any(|p| p[0].end() != p[1].addr)
    { return None; }
    let base = u16::from_le_bytes([lo,hi]);
    Some((n + 6, format!("SA{base:04X}[{index}]"), stride - 1))
}

fn indexed_copy(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let (n, src) = if let Some((n, value, _)) = indexed(code) {
        (n, value)
    } else {
        let [load, seg, di, ..] = code else { return None };
        if di.raw != [0x57] || code[..3].iter().any(|i| i.reloc || i.branch_target.is_some()) { return None; }
        let value = match (load.raw.as_slice(), seg.raw.as_slice()) {
            (&[0xbf, l, h], [0x0e]) => ctx.pool.get(&i64::from(u16::from_le_bytes([l,h])))?.clone(),
            (&[0x8d, 0xbe, l, h], [0x16]) if i16::from_le_bytes([l,h]) <= -256 =>
                format!("L{:04X}", i16::from_le_bytes([l,h]).unsigned_abs()),
            _ => return None,
        };
        (3, value)
    };
    let (m, dst, capacity) = indexed(&code[n..])?;
    let end = n + m + 3;
    let [limit, push, call] = code.get(n+m..end)? else { return None };
    if limit.raw != [0xb8, capacity as u8, 0] || push.raw != [0x50] || limit.reloc || push.reloc
        || code[..end].windows(2).any(|p| p[0].end() != p[1].addr)
        || crate::tp55_real_ops::helper(call, ctx.system?, &ctx.helpers)? != "str_insert"
    { return None; }
    Some((end, format!("{dst} := {src};")))
}

/// A literal pointer, destination pointer and maximum length must all
/// belong to the same bounded copy. Chained copy/append leaves a pointer
/// on the stack and cannot be consumed as an assignment here.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    if let Some(store) = indexed_copy(code, ctx) { return Some(store); }
    let [src, cs, src_di, dest, seg, dst_di, limit, ax, call, ..] = code else { return None };
    let &[0xbf, lo, hi] = src.raw.as_slice() else { return None };
    let literal = ctx.pool.get(&i64::from(u16::from_le_bytes([lo, hi])))?;
    let &[0xb8, capacity @ 1..=255, 0] = limit.raw.as_slice() else { return None };
    let &[0x9a, a, b, c, d] = call.raw.as_slice() else { return None };
    let system = i64::from(u16::from_le_bytes([c, d]));
    let entry = i64::from(u16::from_le_bytes([a, b]));
    if system != ctx.system? || call.far_call != Some((system, entry))
        || !call.reloc || call.branch_target.is_some()
        || ctx.helpers.get(&entry) != Some(&"str_insert")
        || cs.raw != [0x0e] || src_di.raw != [0x57] || dst_di.raw != [0x57] || ax.raw != [0x50]
        || code[..8].iter().any(|i| i.reloc || i.far_call.is_some() || i.branch_target.is_some())
        || code[..9].windows(2).any(|p| p[0].end() != p[1].addr)
    {
        return None;
    }
    let target = match (dest.raw.as_slice(), seg.raw.as_slice()) {
        (&[0xbf, lo, hi], [0x1e]) => {
            let addr = u16::from_le_bytes([lo, hi]);
            addr.checked_add(u16::from(capacity))?;
            format!("S{addr:04X}")
        }
        (lea, [0x16]) => {
            let disp = match lea {
                &[0x8d, 0x7e, byte] => i64::from(byte as i8),
                &[0x8d, 0xbe, lo, hi] => i64::from(i16::from_le_bytes([lo, hi])),
                _ => return None,
            };
            if disp + i64::from(capacity) >= 0 {
                return None;
            }
            format!("L{:04X}", -disp)
        }
        _ => return None,
    };
    Some((9, format!("{target} := {literal};")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    #[test]
    fn copy_requires_the_correct_stack_cleanup() {
        let mut code = vec![
            0x90, 0xfc, 0x8b, 0xdc, 0x8c, 0xda, 0x36, 0xc4, 0x7f, 8, 0x36, 0xc5, 0x77, 4,
            0xac, 0xaa, 0x8a, 0xc8, 0x32, 0xed, 0xf3, 0xa4, 0x8e, 0xda, 0xca, 4, 0,
        ];
        assert_eq!(string_names(&code), BTreeMap::from([(1, "str_copy")]));
        code[25] = 10;
        assert!(string_names(&code).is_empty());
    }

    fn example(dest: &[u8]) -> (Vec<MInsn>, Facts) {
        let mut bytes = vec![0xbf, 5, 0, 0x0e, 0x57];
        bytes.extend(dest);
        bytes.extend([0x57, 0xb8, 8, 0, 0x50, 0x9a, 7, 0, 2, 0]);
        let mut ctx = Facts::default();
        ctx.system = Some(2);
        ctx.pool.insert(5, "'text'".into());
        ctx.helpers.insert(7, "str_insert");
        (disassemble_rs(&bytes, 0, &[(bytes.len() - 2) as i64].into()), ctx)
    }

    #[test]
    fn matches_global_and_local_destinations() {
        for (dest, name) in [
            (&[0xbf, 0xab, 1, 0x1e][..], "S01AB"),
            (&[0x8d, 0x7e, 0xf6, 0x16], "L000A"),
            (&[0x8d, 0xbe, 0, 0xff, 0x16], "L0100"),
        ] {
            let (code, ctx) = example(dest);
            assert_eq!(statement(&code, &ctx), Some((9, format!("{name} := 'text';"))));
        }
    }

    #[test]
    fn requires_bounded_store_and_valid_pointer_pair() {
        for dest in [[0xbf, 1, 0, 0x16], [0x8d, 0x7e, 0xf8, 0x16], [0xbf, 0xff, 0xff, 0x1e]] {
            let (code, ctx) = example(&dest);
            assert!(statement(&code, &ctx).is_none());
        }
        let (mut code, mut ctx) = example(&[0xbf, 1, 0, 0x1e]);
        for i in 0..9 {
            code[i].reloc ^= true;
            assert!(statement(&code, &ctx).is_none());
            code[i].reloc ^= true;
        }
        ctx.helpers.insert(7, "str_copy");
        assert!(statement(&code, &ctx).is_none());
        ctx.helpers.insert(7, "str_insert");
        ctx.pool.clear();
        assert!(statement(&code, &ctx).is_none());
    }
}
