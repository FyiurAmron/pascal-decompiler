//! One initialized DS prefix with overlapping short-string table views.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use crate::{bundle_data, m1, mz::Mz, s1b::SpanCtx};

pub(crate) const UNIT: &str = "TPDLOW";

// Retain the linker's uses list, declarations and stack settings. Only
// transplant complete changed lines if the initial rendering survives.
pub(crate) fn main_prefix_changes(old: &str, new: &str) -> Vec<(String, String)> {
    let blocks = |source: &str| {
        let mut blocks = Vec::<String>::new();
        for line in source.split_inclusive('\n') {
            if line.starts_with("procedure ") || line.starts_with("function ") {
                blocks.push(String::new());
            }
            if let Some(block) = blocks.last_mut() {
                block.push_str(line);
            }
        }
        blocks
    };
    let (a, b) = (blocks(old), blocks(new));
    if a.len() != b.len() { return Vec::new(); }
    a.iter().zip(&b).filter_map(|(old, new)| {
        if old.lines().next() != new.lines().next() { return None; }
        main_prefix_change(old, new)
    }).collect()
}

fn main_prefix_change(old: &str, new: &str) -> Option<(String, String)> {
    let a: Vec<_> = old.split_inclusive('\n').collect();
    let b: Vec<_> = new.split_inclusive('\n').collect();
    let start = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let tail = a[start..].iter().rev().zip(b[start..].iter().rev()).take_while(|(x, y)| x == y).count();
    let before = a[start..a.len() - tail].concat();
    let after = b[start..b.len() - tail].concat();
    (!before.is_empty() && after.contains("LinkedDataPrefix[")).then_some((before, after))
}

/// Filter before a second render. The row scanners still need to prove
/// the full indexed Real expression, byte lookup or Word destination.
pub(crate) fn reads_prefix_data(bodies: &crate::exe::LinkedUnitBodies, end: i64) -> bool {
    bodies.gplus && bodies.procedures.iter().any(|body| body.instructions.windows(3).any(|words| {
        if let [0xa0, lo, hi] = *words[0].raw.as_slice() {
            let at = i64::from(u16::from_le_bytes([lo, hi]));
            return (2..end).contains(&at) && words[1].raw == [0x8b, 0x7e, 4]
                && words[2].raw.starts_with(&[0x36, 0x88]) && !words.iter().any(|i| i.reloc);
        }
        if let [0xff, 0x36, lo, hi] = *words[2].raw.as_slice() {
            let at = i64::from(u16::from_le_bytes([lo, hi]));
            return at >= 2 && at + 2 <= end && !words[2].reloc
                && words[..2].iter().all(|i| crate::s1a::gplus_push_constant(i).is_some());
        }
        if words[0].raw == [0xd1, 0xe7] && words[2].raw == [0x98] {
            if let [0x8a, 0x85, lo, hi] = *words[1].raw.as_slice() {
                let at = i64::from(u16::from_le_bytes([lo, hi]));
                return at > 2 && at + 2 <= end && !words.iter().any(|ins| ins.reloc);
            }
        }
        if let [0x8b, 0x0e, lo, hi] = *words[0].raw.as_slice() {
            let at = i64::from(u16::from_le_bytes([lo, hi]));
            return at >= 2 && at + 2 <= end && !words[0].reloc && words[1].raw.first() == Some(&0x8a)
                && words[2].raw == [0x98];
        }
        let [0x8b, 0x85, lo, hi] = *words[0].raw.as_slice() else { return false };
        let at = i64::from(u16::from_le_bytes([lo, hi]));
        at >= 2 && at + 6 <= end && words.iter().zip([0x85, 0x9d, 0x95]).enumerate()
            .all(|(i, (ins, reg))| {
                let [lo, hi] = ((at + 2 * i as i64) as u16).to_le_bytes();
                !ins.reloc && ins.raw == [0x8b, reg, lo, hi]
            })
    }))
}

pub(crate) fn uses_prefix_view(source: &str) -> bool {
    source.lines().any(|line| line.ends_with(" absolute LinkedDataPrefix;"))
}

/// Late public-name and import changes outside the new statements must
/// survive. Only replace a unique, unchanged region of the implementation.
pub(crate) fn prefix_implementation(current: &str, original: &str, alternate: &str) -> Option<String> {
    let (_, current) = current.split_once("\nimplementation\n")?;
    let (interface, original) = original.split_once("\nimplementation\n")?;
    let (other, alternate) = alternate.split_once("\nimplementation\n")?;
    if interface != other {
        return None;
    }
    let start: usize = original.split_inclusive('\n').zip(alternate.split_inclusive('\n'))
        .take_while(|(a, b)| a == b).map(|(line, _)| line.len()).sum();
    let original = &original[start..];
    let alternate = &alternate[start..];
    let tail: usize = original.split_inclusive('\n').rev().zip(alternate.split_inclusive('\n').rev())
        .take_while(|(a, b)| a == b).map(|(line, _)| line.len()).sum();
    let before = original.get(..original.len().checked_sub(tail)?)?;
    let after = alternate.get(..alternate.len().checked_sub(tail)?)?;
    if before.is_empty() || !uses_prefix_view(after) {
        return None;
    }
    if current.matches(before).count() == 1 {
        return Some(current.replacen(before, after, 1));
    }
    // Late parameter recovery may have rewritten a procedure between
    // two table readers. Split only on unchanged, unique routine headers
    // in the same order. Never replace a changed reader body.
    let mut result = String::new();
    let (mut old, mut new, mut live) = (before, after, current);
    for header in before.split_inclusive('\n').filter(|s| s.starts_with("procedure ") || s.starts_with("function ")) {
        if [before, after, current].iter().any(|text| text.matches(header).count() != 1) { continue }
        let (a, rest_a) = old.split_once(header)?;
        let (b, rest_b) = new.split_once(header)?;
        let (c, rest_c) = live.split_once(header)?;
        if a == b {
            result.push_str(c);
        } else {
            if a.is_empty() || (!result.is_empty() && c != a) { return None }
            result.push_str(c.strip_suffix(a)?);
            result.push_str(b);
        }
        result.push_str(header);
        (old, new, live) = (rest_a, rest_b, rest_c);
    }
    if result.is_empty() || old.is_empty() { return None }
    result.push_str(new);
    result.push_str(live.strip_prefix(old)?);
    Some(result)
}

#[cfg(test)]
#[test]
fn prefix_readers_preserve_intervening_parameter_recovery() {
    let old = "unit U;\nimplementation\nprocedure First;\n  A: Word absolute F0052;\nprocedure Middle;\n  Old;\nprocedure Last;\n  B: Word absolute F0052;\nend.\n";
    let new = old.replace("F0052", "LinkedDataPrefix");
    let live = old.replace("Middle;", "Middle(R: TRecord);").replace("Old;", "Use(R.X);");
    // A changed header cannot delimit the unchanged span.
    assert!(prefix_implementation(&live, old, &new).is_none());
    let live = old.replace("Old;", "Use(R.X);");
    let merged = prefix_implementation(&live, old, &new).unwrap();
    assert_eq!(merged.matches("absolute LinkedDataPrefix;").count(), 2);
    assert!(merged.contains("Use(R.X);"));
    assert!(prefix_implementation(&live.replace("B: Word", "B: Byte"), old, &new).is_none());
}

pub(crate) struct LowDataPlan {
    pub source: String,
    pub prefix: Vec<u8>,
    pub tables: BTreeMap<i64, (i64, i64)>,
    users: BTreeMap<i64, BTreeSet<i64>>,
}

impl LowDataPlan {
    pub(crate) fn collect(
        image: &Mz, paragraphs: &[i64], data_paragraph: i64, limit: i64,
    ) -> Option<Self> {
        let mut strides = BTreeMap::new();
        let mut users = BTreeMap::<_, BTreeSet<_>>::new();
        for &paragraph in paragraphs {
            let mut observed = BTreeMap::new();
            for body in bundle_data::unit_span_bodies(image, paragraph, 0, 0).into_iter().flatten() {
                for pos in 0..body.len() as i64 {
                    let Some(((_, _, _, stride, base), _)) = m1::str_table_arm(&body, pos) else { continue };
                    if stride >= 2 && base < limit {
                        let known = observed.entry(base).or_insert(Some(stride));
                        if *known != Some(stride) {
                            *known = None;
                        }
                    }
                }
            }
            for (base, stride) in observed {
                let Some(stride) = stride else { continue };
                if (limit - base) / stride < 2 {
                    continue;
                }
                if *strides.entry(base).or_insert(stride) != stride {
                    return None;
                }
                users.entry(paragraph).or_default().insert(base);
            }
        }
        let tables: BTreeMap<_, _> = strides.into_iter()
            .map(|(base, stride)| (base, ((limit - base) / stride, stride))).collect();
        // The last incomplete element belongs to no view. Do not require
        // image bytes through the next global just to fill that remainder.
        let covered = tables.iter().map(|(start, (count, stride))| start + count * stride).max()?;
        let base = usize::try_from(data_paragraph.checked_mul(16)?).ok()?;
        let end = base.checked_add(usize::try_from(covered).ok()?)?;
        let prefix = image.image.get(base.checked_add(2)?..end)?;
        let source = low_data_unit_source(prefix, &tables, UNIT)?;
        Some(Self { source, prefix: prefix.to_vec(), tables, users })
    }

    pub(crate) fn has_user(&self, paragraph: i64) -> bool {
        self.users.contains_key(&paragraph)
    }

    pub(crate) fn bind_unit(&self, ctx: &mut SpanCtx, paragraph: i64) {
        if let Some(bases) = self.users.get(&paragraph) {
            bind_low_tables(ctx, bases.iter().map(|base| (base, &self.tables[base])));
        }
    }
}

pub(crate) fn bind_low_tables<'a>(
    ctx: &mut SpanCtx, tables: impl IntoIterator<Item = (&'a i64, &'a (i64, i64))>,
) {
    for (&base, &(count, stride)) in tables {
        ctx.variables.insert(base, (format!("{UNIT}.Low.K{:04X}", base + stride), "table".into()));
        ctx.table_layouts.insert(base, (count, stride, "string".into(), Some(stride - 1)));
        ctx.local_tables.insert(base);
    }
}

/// At DS:0002h, a one-based field folds its lower bound into the encoded
/// displacement. Initialize only the byte variant; the table views alias it.
pub fn low_data_unit_source(
    prefix: &[u8], tables: &BTreeMap<i64, (i64, i64)>, unit: &str,
) -> Option<String> {
    if prefix.is_empty() || tables.is_empty() {
        return None;
    }
    let mut offsets = BTreeSet::new();
    let mut source = format!(
        "unit {unit};\ninterface\ntype\n  TLow = packed record\n    case Integer of\n      0: (Bytes: array[0..{}] of Byte);\n",
        prefix.len() - 1,
    );
    for (index, (&base, &(count, stride))) in tables.iter().enumerate() {
        if !(2..=256).contains(&stride) || count < 2 {
            return None;
        }
        let offset = base.checked_add(stride)?.checked_sub(2)?;
        let end = offset.checked_add((count - 1).checked_mul(stride)?)?;
        if offset < 0 || usize::try_from(end).ok()? > prefix.len() || !offsets.insert(offset) {
            return None;
        }
        write!(source, "      {}: (", index + 1).unwrap();
        if offset > 0 {
            write!(source, "Pad{offset:04X}: array[0..{}] of Byte; ", offset - 1).unwrap();
        }
        writeln!(source, "K{:04X}: array[1..{}] of string[{}]);", base + stride, count - 1, stride - 1).unwrap();
    }
    source.push_str("  end;\n");
    source.push_str(&typed_initializer(prefix));
    Some(source)
}

fn typed_initializer(prefix: &[u8]) -> String {
    let rows = prefix.chunks(16).map(|row| {
        format!("      {}", row.iter().map(u8::to_string).collect::<Vec<_>>().join(","))
    }).collect::<Vec<_>>().join(",\n");
    format!("const Low: TLow = (Bytes: (\n{rows}\n));\nimplementation\nend.\n")
}

pub(crate) fn initializes_prefix(source: &str, prefix: &[u8]) -> bool {
    !prefix.is_empty() && source.starts_with(concat!("unit TPDLOW;\ninterface\ntype\n",
        "  TLow = packed record\n    case Integer of\n"))
        && source.contains(&format!("0: (Bytes: array[0..{}] of Byte);", prefix.len() - 1))
        && source.ends_with(&typed_initializer(prefix))
}

pub(crate) fn uses_table_views(source: &str) -> bool {
    source.contains("TPDLOW.Low.K")
}
