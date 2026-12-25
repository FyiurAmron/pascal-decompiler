//! One initialized DS prefix with overlapping short-string table views.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use crate::{bundle_data, m1, mz::Mz, s1b::SpanCtx};

pub(crate) const UNIT: &str = "TPDLOW";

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
