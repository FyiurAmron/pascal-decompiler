//! Resolve NE selector immediates before the shared linked-unit pass.
use std::collections::BTreeMap;

use super::Image;
use crate::bundle_render::PreparedUnitRoutines;
use crate::s1b::SpanCtx;
use crate::s6::MInsn;

// Distinguish a stored procedure value from an unrelated immediate
// which happens to equal a routine offset in the selected segment.
fn stores_pointer(load: &MInsn, rest: &[MInsn]) -> bool {
    let [low, high, ..] = rest else { return false };
    let ([0xa3, a, b], [0x89, 0x16, c, d]) = (low.raw.as_slice(), high.raw.as_slice())
        else { return false };
    !low.reloc && !high.reloc && load.end() == low.addr && low.end() == high.addr
        && u16::from_le_bytes([*a, *b]).checked_add(2) == Some(u16::from_le_bytes([*c, *d]))
}

pub(super) fn resolve(image: &Image, units: &mut BTreeMap<i64, PreparedUnitRoutines>, ctx: &SpanCtx) {
    // Any named variable in automatic data denotes the same selector.
    let data = ctx.variables.iter().filter(|(_, (name, _))| {
        name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    }).min_by_key(|&(&at, _)| at).map(|(_, (name, _))| name);

    for (&id, unit) in units {
        let segment = &image.segments[&id];
        for body in &mut unit.bodies.procedures {
            let code = &mut body.instructions;
            for n in 0..code.len() {
                let (before, tail) = code.split_at_mut(n);
                let Some((load, rest)) = tail.split_first_mut() else { continue };
                // BPC retains the callback entry offset even in a selector
                // fixup. Check it against the low half passed in AX:DI.
                if let ([0xb8, _, _], Some(offset), [high, low, ..]) =
                    (load.raw.as_slice(), before.last_mut(), &*rest)
                {
                    if let ([0xbf, a, b], Some(f)) = (
                        offset.raw.as_slice(), segment.fixups.get(&(load.addr as usize + 1)),
                    ) {
                        if f.kind == 2 && f.offset == i64::from(u16::from_le_bytes([*a, *b]))
                            && !offset.reloc && offset.end() == load.addr && load.end() == high.addr
                            && high.raw == [0x50] && low.raw == [0x57] && high.end() == low.addr
                        {
                            if let Some(name) = ctx.entries.get(&f.target).and_then(|e| e.get(&f.offset)) {
                                offset.op_str = format!("di, offset {name}");
                                load.op_str = format!("ax, seg {name}");
                                load.reloc = false;
                            }
                        }
                    }
                }
                let [0xba, lo, hi] = load.raw.as_slice() else { continue };
                if !load.reloc || !segment.relocs.contains(&(load.addr + 1)) { continue; }
                let target = i64::from(u16::from_le_bytes([*lo, *hi]));
                let symbol = if target == image.ds {
                    let Some(set_ds) = rest.first() else { continue };
                    if set_ds.raw != [0x8e, 0xda] || set_ds.reloc || set_ds.addr != load.end() { continue; }
                    let Some(name) = data else { continue };
                    name
                } else {
                    // A procedure value in DX:AX needs both halves bound to
                    // the very same entry, possibly in a different unit.
                    if !image.segments.get(&target).is_some_and(|s| !s.data) || !stores_pointer(load, rest) {
                        continue;
                    }
                    let Some(offset) = before.last_mut() else { continue };
                    let [0xb8, lo, hi] = offset.raw.as_slice() else { continue };
                    if offset.reloc || offset.end() != load.addr { continue; }
                    let at = i64::from(u16::from_le_bytes([*lo, *hi]));
                    let Some(name) = ctx.entries.get(&target).and_then(|entries| entries.get(&at))
                        else { continue };
                    offset.op_str = format!("ax, offset {name}");
                    name
                };
                // As in rewrite_link_constants, only the unresolved flag
                // is consumed. Keep the image fixup and instruction bytes.
                load.op_str = format!("dx, seg {symbol}");
                load.reloc = false;
            }
        }
    }
}
