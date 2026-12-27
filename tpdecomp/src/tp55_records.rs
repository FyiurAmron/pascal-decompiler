//! A typed file transferring a record of parallel short-string and Integer arrays.
use crate::{exe::MainCode, s1a, s6::MInsn, tp55_context::Facts, tp55_procs::Procedure};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Default)]
struct Evidence {
    sizes: BTreeMap<i64, BTreeSet<i64>>,
    transfers: BTreeMap<i64, BTreeSet<i64>>,
    capacities: BTreeMap<i64, BTreeSet<i64>>,
    // (first string, stride, count) seen together with a signed word load
    // in the same one-based loop, and independently indexed word stores.
    arrays: BTreeSet<(i64, i64, i64)>,
    stores: BTreeSet<(i64, i64)>,
}

fn word(lo: u8, hi: u8) -> i64 {
    i64::from(u16::from_le_bytes([lo, hi]))
}

fn unique(values: &BTreeSet<i64>) -> Option<i64> {
    if values.len() == 1 { values.first().copied() } else { None }
}

fn straight(span: &[MInsn], targets: &BTreeSet<i64>) -> bool {
    span.windows(2).all(|p| p[0].end() == p[1].addr && !targets.contains(&p[1].addr))
        && span.iter().all(|i| i.branch_target.is_none() && (!i.reloc || i.far_call.is_some()))
}

impl Evidence {
    fn indexed(&mut self, body: &[MInsn], slot: i64, count: i64, targets: &BTreeSet<i64>) {
        let mut signed = BTreeSet::new();
        let mut strings = BTreeSet::new();
        for (i, load) in body.iter().enumerate() {
            let &[0x8b, mode, d] = load.raw.as_slice() else { continue };
            if i64::from(d as i8) != slot { continue }
            let tail = &body[i..];
            if mode == 0x7e && tail.len() >= 3 && tail[1].raw == [0xd1, 0xe7] {
                let &[op, 0x85, l, h] = tail[2].raw.as_slice() else { continue };
                let base = word(l, h) + 2;
                if op == 0x89 && straight(&tail[..3], targets) {
                    self.stores.insert((base, count));
                } else if op == 0x8b && tail.get(3).is_some_and(|x| x.raw == [0x99])
                    && straight(&tail[..4], targets)
                {
                    signed.insert(base);
                }
            } else if mode == 0x46 && tail.len() >= 5 && straight(&tail[..5], targets) {
                let ([0xba, a, b], [0xf7, 0xe2], [0x8b, 0xf8], [0x81, 0xc7, l, h]) =
                    (tail[1].raw.as_slice(), tail[2].raw.as_slice(),
                     tail[3].raw.as_slice(), tail[4].raw.as_slice()) else { continue };
                let stride = word(*a, *b);
                strings.insert((word(*l, *h) + stride, stride));
            }
        }
        for (base, stride) in strings {
            if signed.contains(&(base + stride * count)) {
                self.arrays.insert((base, stride, count));
            }
        }
    }

    fn layout(&self, file: i64) -> Option<(i64, i64, i64, i64)> {
        let base = unique(self.transfers.get(&file)?)?;
        let size = unique(self.sizes.get(&file)?)?;
        let capacity = unique(self.capacities.get(&base)?)?;
        let stride = capacity + 1;
        if !(1..=255).contains(&capacity) || !(1..=32767).contains(&size)
            || size % (stride + 2) != 0 || base + size > 65536 || file + 128 > 65536
            || (base < file + 128 && file < base + size)
        {
            return None;
        }
        let count = size / (stride + 2);
        let split = stride * count;
        if count < 2 || split % 2 != 0 || !self.arrays.contains(&(base, stride, count))
            || !self.stores.contains(&(base + split, count))
            || self.capacities.range(base..base + size).count() != count as usize
            || !(0..count).all(|i| self.capacities.get(&(base + i * stride)).and_then(unique) == Some(capacity))
        {
            return None;
        }
        Some((base, count, capacity, split))
    }
}

/// Require a single unambiguous global transfer pair. File size alone also
/// occurs in untyped Reset calls, and cannot establish a component type.
pub fn declarations(main: &MainCode, procs: &[Procedure], ctx: &Facts) -> Vec<String> {
    let Some(system) = main.system_segment.filter(|s| Some(*s) == ctx.system) else { return vec![] };
    let names: HashMap<_, _> = ctx.helpers.iter().map(|(&k, &v)| (k, v.to_owned())).collect();
    let mut ev = Evidence::default();
    let mut cursor = 0;
    for p in procs {
        let code = &p.code;
        let targets = code.iter().filter_map(|i| i.branch_target).collect();
        let pool = (cursor < p.start && !(cursor..p.start).any(|a| main.pre_entry_relocs.contains(&a)))
            .then(|| crate::tp55_strings::string_literals(&main.pre_entry, cursor, p.start, code))
            .flatten().unwrap_or_default();
        cursor = p.end;
        for (i, ins) in code.iter().enumerate() {
            if ins.raw.first() == Some(&0xc7) {
                if let Some((slot, 1, n, first, last, end)) = crate::tp55_for_loop::for_loop(&code[i..]) {
                    let inside = ins.addr + 1..code[i + end - 1].end();
                    if -slot <= p.locals && !code[..i].iter().any(|m| m.branch_target.is_some_and(|t| inside.contains(&t))) {
                        ev.indexed(&code[i + first..i + last], slot, n, &targets);
                    }
                }
            }
            let Some((seg, off)) = ins.far_call else { continue };
            if seg != system { continue }
            if !ins.reloc || ins.raw.first() != Some(&0x9a) { return vec![] }
            match ctx.helpers.get(&off).copied() {
                Some("file_open_reset_untyped" | "file_open_rewrite_untyped") => {
                    if i < 5 { return vec![] }
                    let span = &code[i - 5..=i];
                    let Some((file, _, size, len)) = s1a::reset_rewrite_sized_call(span, 0, &names)
                        else { return vec![] };
                    if len != ins.end() - span[0].addr || !straight(span, &targets) { return vec![] }
                    if file >= 0 { ev.sizes.entry(file).or_default().insert(size); }
                }
                Some("file_read_typed" | "file_write_typed") => {
                    if i < 6 { return vec![] }
                    let tail = &code[i - 6..];
                    let Some((n, _)) = crate::tp55_typed_io::statement(tail, ctx) else { return vec![] };
                    if !straight(&tail[..n], &targets) { return vec![] }
                    let (Some(("global", file, 3)), Some(("global", record, 3))) =
                        (s1a::block_far_ptr(tail, 0), s1a::block_far_ptr(tail, 3)) else { return vec![] };
                    ev.transfers.entry(file).or_default().insert(record);
                }
                Some("str_insert") if i >= 8 => {
                    let span = &code[i - 8..=i];
                    if let Some((ds, cs, cap, len)) = s1a::str_const_assign(span, 0, &names) {
                        if pool.contains_key(&cs) && len == ins.end() - span[0].addr && straight(span, &targets) {
                            ev.capacities.entry(ds).or_default().insert(cap);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if ev.transfers.len() != 1 { return vec![] }
    let file = *ev.transfers.keys().next().unwrap();
    let Some((base, count, cap, split)) = ev.layout(file) else { return vec![] };
    let mut vars = [
        (base, format!("  R{base:04X}: T{base:04X};")),
        (file, format!("  F{file:04X}: file of T{base:04X};")),
    ];
    vars.sort_by_key(|v| v.0);
    let mut lines = vec![
        "type".into(), format!("  T{base:04X} = record"),
        format!("    F0000: array[1..{count}] of string[{cap}];"),
        format!("    F{split:04X}: array[1..{count}] of Integer;"),
        "  end;".into(), "var".into(),
    ];
    lines.extend(vars.into_iter().map(|v| v.1));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> Evidence {
        Evidence {
            sizes: [(400, [12].into())].into(),
            transfers: [(400, [100].into())].into(),
            capacities: [(100, [3].into()), (104, [3].into())].into(),
            arrays: [(100, 4, 2)].into(),
            stores: [(108, 2)].into(),
        }
    }

    #[test]
    fn requires_exact_tiling_and_matching_counts() {
        let mut e = example();
        assert_eq!(e.layout(400), Some((100, 2, 3, 8)));
        e.stores.clear();
        assert_eq!(e.layout(400), None);
        let mut e = example();
        e.capacities.insert(104, [2].into());
        assert_eq!(e.layout(400), None);
    }

    #[test]
    fn rejects_conflicts_and_overlap() {
        let mut e = example();
        e.sizes.get_mut(&400).unwrap().insert(13);
        assert_eq!(e.layout(400), None);
        let mut e = example();
        e.sizes.insert(110, [12].into());
        e.transfers.insert(110, [100].into());
        assert_eq!(e.layout(110), None);
    }

    #[test]
    fn signed_load_and_scaled_address_must_share_a_counter() {
        let mut code = crate::s6::disassemble_rs(&[
            0x8b, 0x46, 0xfe, 0xba, 4, 0, 0xf7, 0xe2, 0x8b, 0xf8, 0x81, 0xc7, 96, 0,
            0x8b, 0x7e, 0xfe, 0xd1, 0xe7, 0x8b, 0x85, 106, 0, 0x99,
        ], 0, &Default::default());
        let mut e = Evidence::default();
        e.indexed(&code, -2, 2, &[3].into());
        assert!(e.arrays.is_empty());
        e.indexed(&code, -2, 2, &BTreeSet::new());
        assert_eq!(e.arrays, [(100, 4, 2)].into());
        e.arrays.clear();
        code[5].raw[2] = 0xfc;
        e.indexed(&code, -2, 2, &BTreeSet::new());
        assert!(e.arrays.is_empty());
    }
}
