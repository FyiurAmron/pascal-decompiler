//! TP 5.5 Str(Integer, local_string) with implicit field width.

use crate::s6::MInsn;
use crate::tp55_context::{word, Facts};
use std::collections::BTreeMap;

/// This System variant formats DX:AX in a 32-byte buffer at BP-32.
/// Check the destination, capacity and width loads after the conversion
/// call, and the final string copy with twelve bytes of argument cleanup.
pub fn format_names(system: &[u8]) -> BTreeMap<i64, &'static str> {
    const ENTRY: &[u8] = b"\x55\x8b\xec\x83\xec\x20\x8b\x46\x0e\x8b\x56\x10\x8d\x7e\xe0\x16\x07\xe8";
    const COPY: &[u8] = b"\x1e\x8b\xf7\x16\x1f\xc4\x7e\x08\x8b\x56\x06\x8b\x46\x0c\
        \x3b\xc2\x7e\x02\x8b\xc2\x3b\xca\x7e\x02\x8b\xca\x3b\xc1\x7d\x02\x8b\xc1\
        \xfc\xaa\x2b\xc1\x74\x08\x51\x8b\xc8\xb0\x20\xf3\xaa\x59\xf3\xa4\x1f\x8b\xe5\x5d\xca\x0c\x00";
    // Only the relative call displacement depends on link order.
    let len = ENTRY.len() + 2 + COPY.len();
    let mut hits = system.windows(len).enumerate().filter(|(_, bytes)| {
        bytes.starts_with(ENTRY) && bytes.ends_with(COPY)
    });
    match (hits.next(), hits.next()) {
        (Some((at, _)), None) => BTreeMap::from([(at as i64, "str_of_long")]),
        _ => BTreeMap::new(),
    }
}

pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let (n, value) = match code.first()?.raw.first()? {
        0xa1 | 0x8b => word(code).or_else(|| crate::tp55_indexed::expression(code))?,
        _ => return None,
    };
    let [cwd, dx, ax, zero, width, _, _, _, size, push, call] = code.get(n..n + 11)? else {
        return None;
    };
    if cwd.raw != [0x99] || dx.raw != [0x52] || ax.raw != [0x50]
        || zero.raw != [0x31, 0xc0] || width.raw != [0x50] || push.raw != [0x50]
    {
        return None;
    }
    let [0xb8, capacity, 0] = *size.raw.as_slice() else { return None };
    let (depth, _) = crate::m1::lea_str_arm(code, (n + 5) as i64)?;
    // The length byte and all characters must fit below saved BP.
    if capacity == 0 || depth <= i64::from(capacity) {
        return None;
    }
    let (seg, off) = call.far_call?;
    let count = n + 11;
    if seg != ctx.system? || ctx.helpers.get(&off) != Some(&"str_of_long")
        || !call.reloc || call.branch_target.is_some()
        || !matches!(call.raw.as_slice(), [0x9a, _, _, _, _])
        || code[..count].windows(2).any(|pair| {
            let i = &pair[0];
            i.end() != pair[1].addr || i.reloc || i.branch_target.is_some() || i.far_call.is_some()
        })
    {
        return None;
    }
    Some((count, format!("Str({value}, L{depth:04X});")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (Vec<MInsn>, Facts) {
        let bytes = b"\x8b\x46\x04\x99\x52\x50\x31\xc0\x50\x8d\x7e\xf2\x16\x57\xb8\x0c\x00\x50\x9a\x42\x00\x09\x00";
        let code = crate::s6::disassemble_rs(bytes, 0, &[21].into());
        let mut ctx = Facts::default();
        ctx.system = Some(9);
        ctx.helpers.insert(0x42, "str_of_long");
        (code, ctx)
    }

    #[test]
    fn signed_argument_to_bounded_local() {
        let (code, ctx) = sample();
        assert_eq!(statement(&code, &ctx), Some((12, "Str(A0004, L000E);".into())));
        for i in 0..code.len() {
            let mut changed = code.clone();
            changed[i].reloc = !changed[i].reloc;
            assert!(statement(&changed, &ctx).is_none());
            assert!(statement(&code[..i], &ctx).is_none());
        }
    }

    #[test]
    fn rejects_other_helpers_widths_and_frames() {
        let (code, mut ctx) = sample();
        for (i, raw) in [(1, vec![0x31, 0xd2]), (4, vec![0xb8, 5, 0]),
            (6, vec![0x8d, 0x7e, 4]), (9, vec![0xb8, 14, 0])]
        {
            let mut changed = code.clone();
            changed[i].raw = raw;
            assert!(statement(&changed, &ctx).is_none());
        }
        ctx.system = Some(10);
        assert!(statement(&code, &ctx).is_none());
        ctx.system = Some(9);
        ctx.helpers.clear();
        assert!(statement(&code, &ctx).is_none());
    }
}
