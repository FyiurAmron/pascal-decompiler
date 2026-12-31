//! BPC looks for TPP.TPL in the working directory before its own directory.
//! Keep the stock System interface and imports, but bind the retained code
//! blocks to startup so an object caller need not reproduce smart linking.
use crate::tpu_layout::{read_code_blocks, read_layout, unit_name, Block, TpuVersion};
use std::collections::{BTreeMap, BTreeSet};

fn word(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn put(data: &mut [u8], at: usize, n: usize) -> Option<()> {
    data.get_mut(at..at + 2)?.copy_from_slice(&u16::try_from(n).ok()?.to_le_bytes());
    Some(())
}

/// BPC writes a segment number before the first block. The relocation
/// operands differ both on disk and in the loader-resolved image.
fn placements(blocks: &[Block], code: &[u8]) -> Option<BTreeMap<usize, usize>> {
    let mut placed = BTreeMap::new();
    let mut at = 0;
    for (i, b) in blocks.iter().enumerate() {
        let Some(linked) = code.get(at..at + b.code.len()) else { continue };
        if linked.is_empty() { continue; }
        let mut mask = vec![false; linked.len()];
        for r in &b.relocs {
            let pos = r.offset as usize;
            let width = if r.rtype & 0x30 == 0x30 { 4 } else { 2 };
            mask.get_mut(pos..pos + width)?.fill(true);
        }
        if linked.iter().zip(&b.code).zip(mask).all(|((x, y), masked)| masked || x == y) {
            placed.insert(i * 8, at);
            at += linked.len();
        }
    }
    (at == code.len() && placed.contains_key(&0)).then_some(placed)
}

/// Append far procedure declarations to the interface and their entry
/// points to the existing table. Keep all old symbol and entry IDs stable.
fn exports(out: &mut Vec<u8>, targets: &BTreeSet<i64>, size: usize) -> Option<()> {
    let hash = word(out, 10)?;
    let mask = word(out, hash)?;
    let entries = word(out, 12)?;
    let blocks = word(out, 14)?;
    let mut symbols = Vec::new();
    let mut extra = Vec::new();
    for &offset in targets {
        let pos = usize::try_from(offset).ok()?.checked_sub(2)?;
        if pos >= size { return None; }
        let name = format!("SysEntry{offset:04X}");
        let sum: usize = name.bytes().map(|b| usize::from(b.to_ascii_uppercase()) - 1).sum();
        let bucket = hash + 2 + ((2 * sum) & mask);
        let next = word(out, bucket)?;
        put(out, bucket, entries + symbols.len())?;
        symbols.extend((next as u16).to_le_bytes());
        symbols.extend([0x52, name.len() as u8]);
        symbols.extend(name.bytes());
        // $D- interface record for a parameterless far procedure.
        symbols.extend([1, 8]);
        symbols.extend(u16::try_from(blocks.checked_sub(entries)? + extra.len()).ok()?.to_le_bytes());
        symbols.extend([0, 0, 0, 0, 0, 0, 6, 13, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        extra.extend([0; 6]);
        extra.extend(u16::try_from(pos).ok()?.to_le_bytes());
    }
    // Each declaration and entry add 48 bytes, preserving paragraph alignment.
    let delta = symbols.len() + extra.len();
    if blocks > out.len() { return None; }
    out.splice(blocks..blocks, extra);
    put(out, 12, entries + symbols.len())?;
    out.splice(entries..entries, symbols);
    for at in (14..=30).step_by(2) {
        let old = word(out, at)?;
        put(out, at, old + delta)?;
    }
    Some(())
}

/// Return a project-local TPP.TPL containing System only. `code` includes
/// the NE segment number. Use SysEntryXXXX as a Pascal or OMF external
/// for each supplied segment-relative offset. Verify the complete link:
/// System still depends on application data placement and import order.
pub(super) fn recover(library: &[u8], code: &[u8], targets: &BTreeSet<i64>) -> Option<Vec<u8>> {
    let code = code.get(2..)?;
    if !library.starts_with(b"TPUQ") { return None; }
    let layout = read_layout(library, TpuVersion::Tp70).ok()?;
    let h = &layout.header;
    if !unit_name(library, &layout).eq_ignore_ascii_case("System")
        || h["full_hash"] != h["hashtable"] || h["browser_size"] != 0
    {
        return None;
    }
    let blocks = read_code_blocks(library, &layout).ok()?;
    let placed = placements(&blocks, code)?;
    let mut c = layout.code_start as usize;
    let mut r = layout.reloc_start as usize;
    let end = (r + h["reloc_size"] as usize + 15) & !15;
    let mut out = library.get(..end)?.to_vec();
    let table = h["code_blocks"] as usize;
    for p in (h["entry_pts"] as usize..table).step_by(8) {
        // Imported ordinals have a module reference, not a local block.
        if word(&out, p + 2)? != 0 { continue; }
        if let Some(base) = placed.get(&word(&out, p + 4)?) {
            let offset = word(&out, p + 6)?;
            put(&mut out, p + 4, 0)?;
            put(&mut out, p + 6, base + offset)?;
        }
    }
    // Move selected blocks first, preserving their relocation order.
    // Unused blocks retain their own indices and sizes.
    let mut order: Vec<_> = (0..blocks.len()).collect();
    order.sort_by_key(|i| !placed.contains_key(&(i * 8)));
    for i in order {
        let block = &blocks[i];
        let base = placed.get(&(i * 8));
        out.get_mut(c..c + block.code.len())?.copy_from_slice(&block.code);
        c += block.code.len();
        for rel in &block.relocs {
            let mut target = rel.rblock as usize;
            let mut offset = rel.roffset as usize;
            if rel.rtype == 0x50 && rel.unit_num == 0 {
                if let Some(start) = placed.get(&target) {
                    offset += start;
                    target = 0;
                }
            }
            out.get_mut(r..r + 2)?.copy_from_slice(&[rel.unit_num as u8, rel.rtype as u8]);
            put(&mut out, r + 2, target)?;
            put(&mut out, r + 4, offset)?;
            put(&mut out, r + 6, base.copied().unwrap_or(0) + rel.offset as usize)?;
            r += 8;
        }
        if base.is_some() {
            put(&mut out, table + 8 * i + 2, 0)?;
            put(&mut out, table + 8 * i + 4, 0)?;
            put(&mut out, table + 2, code.len())?;
            put(&mut out, table + 4, r - layout.reloc_start as usize)?;
        }
    }
    exports(&mut out, targets, code.len())?;
    Some(out)
}
