//! One initialized DS prefix with overlapping short-string table views.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use indexmap::IndexMap;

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
        indexed_real(words, 2, end)
    }))
}

fn indexed_real(words: &[crate::s6::MInsn], start: i64, end: i64) -> bool {
    let [0x8b, 0x85, lo, hi] = *words[0].raw.as_slice() else { return false };
    let at = i64::from(u16::from_le_bytes([lo, hi]));
    at >= start && at + 6 <= end && words.iter().zip([0x85, 0x9d, 0x95]).enumerate()
        .all(|(i, (ins, reg))| {
            let [lo, hi] = ((at + 2 * i as i64) as u16).to_le_bytes();
            !ins.reloc && ins.raw == [0x8b, reg, lo, hi]
        })
}

/// A provisional gap is usable only if the whole Real load belongs to it.
/// Restrict the extra render to the last array before the System data.
pub(crate) fn real_filler(
    bodies: &crate::exe::LinkedUnitBodies, declarations: &crate::bundle_data::BundleDeclarations,
    reader: i64, end: i64,
) -> Option<(i64, i64, i64)> {
    let mut gaps = declarations.units.iter().flat_map(|(&owner, record)| {
        record.array_gaps.iter().map(move |&(start, size)| (owner, start, size))
    }).filter(|&(_, start, size)| start >= 2 && size >= 6 && start + size == end);
    let gap @ (owner, start, _) = gaps.next()?;
    (owner < reader && gaps.next().is_none() && bodies.procedures.iter().any(|body| {
        body.instructions.windows(3).any(|words| indexed_real(words, start, end))
    })).then_some(gap)
}

pub(crate) fn uses_prefix_view(source: &str) -> bool {
    source.lines().any(|line| line.ends_with(" absolute LinkedDataPrefix;"))
}

/// Close one implementation cycle. TPC visits the dependencies of the
/// first member before returning to it. Require the existing link-order
/// solver to restore paragraph order with just the adjacent main swap.
pub(crate) fn import_real_filler(
    sources: &mut IndexMap<String, String>, main: &str, units: &IndexMap<i64, (String, String)>,
    demoted: &HashMap<i64, String>, reader: i64, owner: i64, start: i64, size: i64,
    original: &str, alternate: &str,
) -> Option<()> {
    use crate::bundle_plan::{fix_link_order, unit_uses};
    let reader = &units.get(&reader)?.0;
    let owner = &units.get(&owner)?.0;
    let file = format!("{reader}.PAS");
    let (public, private, head) = unit_uses(sources.get(&format!("{owner}.PAS"))?);
    let anchor = format!("F{start:04X}");
    let field = format!("  {anchor}: array[0..{}] of Byte;", size - 1);
    if !private.contains(reader) || public.contains(reader) || !head.lines().any(|s| s.starts_with(&field)) {
        return None;
    }
    let current = sources.get(&file)?;
    let (interface, _) = current.split_once("\nimplementation\n")?;
    let body = changed_implementation(current, original, alternate, |after| {
        after.contains(&format!(" of Real\n  end absolute {anchor};"))
            || after.contains(&format!(" of Real absolute {anchor};"))
    })?;
    let (public, private, _) = unit_uses(current);
    if public.iter().chain(&private).any(|name| name.eq_ignore_ascii_case(owner)) {
        return None;
    }
    // The link-order solver sees the graph after adding the import.
    // Reject a competing name in the reader or its existing dependencies.
    let mentions_anchor = |text: &str| text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|word| word.eq_ignore_ascii_case(&anchor));
    if mentions_anchor(current) || public.iter().chain(&private).any(|unit| {
        sources.get(&format!("{unit}.PAS")).is_some_and(|source| mentions_anchor(unit_uses(source).2))
    }) {
        return None;
    }
    // Keep existing imports last so they retain precedence over the new one.
    let body = match body.strip_prefix("uses ") {
        Some(rest) => format!("uses {owner}, {rest}"),
        None => format!("uses {owner};\n{body}"),
    };
    if body.lines().next()?.len() > 120 { return None; }
    let mut program = sources.get(main)?.clone();
    let (order, _, _) = unit_uses(&program);
    let index = order.iter().position(|name| name == reader)?;
    if order.get(index + 1)? != owner { return None; }
    let expected = program.replacen(&format!("{reader}, {owner}"), &format!("{owner}, {reader}"), 1);
    let replacement = format!("{interface}\nimplementation\n{body}");
    let mut trial = sources.clone();
    trial.shift_remove(main);
    trial.insert(file.clone(), replacement.clone());
    if !fix_link_order(&mut trial, &mut program, units, demoted) || program != expected
        || trial[&file] != replacement
        || trial.iter().any(|(name, text)| name != &file && text != &sources[name])
    {
        return None;
    }
    sources[&file] = replacement;
    sources[main] = program;
    Some(())
}

#[test]
fn real_filler_needs_a_complete_unrelocated_load() {
    let mut words = crate::s6::disassemble_rs(
        &[0x8b, 0x85, 32, 0, 0x8b, 0x9d, 34, 0, 0x8b, 0x95, 36, 0], 0, &Default::default(),
    );
    assert!(indexed_real(&words, 32, 38));
    assert!(!indexed_real(&words, 33, 39));
    assert!(!indexed_real(&words, 32, 37));
    words[1].reloc = true;
    assert!(!indexed_real(&words, 32, 38));
}

#[test]
fn real_import_only_swaps_adjacent_cycle_members() {
    let units = IndexMap::from([(1, ("Data".into(), String::new())), (2, ("Reader".into(), String::new()))]);
    let old = "unit Reader;\ninterface\nimplementation\nprocedure P;\nbegin\n  Old;\nend;\nend.\n";
    let new = old.replace("begin\n  Old;", "var\n  R: array[0..1] of Real absolute F0020;\nbegin\n  Use(R[I]);");
    let owner = "unit Data;\ninterface\nvar\n  F0020: array[0..11] of Byte;\nimplementation\nuses Reader;\nend.\n";
    for (order, data, reader, ok) in [
        ("Reader, Data", owner.to_owned(), old.to_owned(), true),
        ("Reader, Other, Data", owner.to_owned(), old.to_owned(), false),
        ("Reader, Data", owner.replace("0..11", "0..10"), old.to_owned(), false),
        ("Reader, Data", owner.replace("uses Reader;", ""), old.to_owned(), false),
        ("Reader, Data", owner.to_owned(), old.replace("procedure P;", "var f0020: Word;\nprocedure P;"), false),
        ("Reader, Data", owner.to_owned(), old.replace("interface\n", "interface\nuses Other;\n"), false),
        ("Reader, Data", owner.to_owned(), old.replace("procedure P;",
            &format!("uses {};\nprocedure P;", "UnitName, ".repeat(12))), false),
    ] {
        let mut sources = IndexMap::from([
            ("App.PAS".into(), format!("program App;\nuses {order};\nbegin end.\n")),
            ("Data.PAS".into(), data), ("Reader.PAS".into(), reader),
            ("Other.PAS".into(), "unit Other;\ninterface\nvar F0020: Word;\nimplementation\nend.\n".into()),
        ]);
        let before = sources.clone();
        let result = import_real_filler(&mut sources, "App.PAS", &units, &HashMap::new(), 2, 1, 32, 12, old, &new);
        assert_eq!(result.is_some(), ok);
        if ok {
            assert!(sources["App.PAS"].contains("uses Data, Reader;"));
            assert!(sources["Reader.PAS"].contains("implementation\nuses Data;"));
        } else {
            assert_eq!(sources, before);
        }
    }
}

/// Late public-name and import changes outside the new statements must
/// survive. Only replace a unique, unchanged region of the implementation.
pub(crate) fn prefix_implementation(current: &str, original: &str, alternate: &str) -> Option<String> {
    changed_implementation(current, original, alternate, uses_prefix_view)
}

fn changed_implementation(
    current: &str, original: &str, alternate: &str, uses_view: impl Fn(&str) -> bool,
) -> Option<String> {
    let (_, current) = current.split_once("\nimplementation\n")?;
    let (interface, original) = original.split_once("\nimplementation\n")?;
    let (other, alternate) = alternate.split_once("\nimplementation\n")?;
    if interface != other {
        return None;
    }
    let start: usize = original.split_inclusive('\n').zip(alternate.split_inclusive('\n'))
        .take_while(|(a, b)| a == b).map(|(line, _)| line.len()).sum();
    let whole = original;
    let original = &original[start..];
    let alternate = &alternate[start..];
    let tail: usize = original.split_inclusive('\n').rev().zip(alternate.split_inclusive('\n').rev())
        .take_while(|(a, b)| a == b).map(|(line, _)| line.len()).sum();
    let before = original.get(..original.len().checked_sub(tail)?)?;
    let after = alternate.get(..alternate.len().checked_sub(tail)?)?;
    if before.is_empty() || !uses_view(after) {
        return None;
    }
    if whole.matches(before).count() == 1 && current.matches(before).count() == 1 {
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
    let duplicate = "unit U;\nimplementation\nprocedure A;\n  ReadTable;\nprocedure B;\n  ReadTable;\nend.\n";
    let live = duplicate.replacen("ReadTable;", "ReadOther;", 1);
    let trial = duplicate.replacen("ReadTable;", "X: Real absolute LinkedDataPrefix;", 1);
    assert!(prefix_implementation(&live, duplicate, &trial).is_none());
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
