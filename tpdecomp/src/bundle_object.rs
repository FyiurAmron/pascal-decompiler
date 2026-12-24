//! Emit a Pascal unit around prepared binary code segments.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

use crate::bundle_plan::BundleRelocations;
use crate::exe::{BundleLayout, SegmentKind};
use crate::mz::Mz;
use crate::omf::make_binary_object;

/// Python `str.splitlines` boundaries, including CRLF as one separator.
pub(crate) fn splitlines(source: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = source.char_indices().peekable();
    while let Some((offset, ch)) = chars.next() {
        if !matches!(ch, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e'
            | '\u{85}' | '\u{2028}' | '\u{2029}')
        {
            continue;
        }
        lines.push(&source[start..offset]);
        start = offset + ch.len_utf8();
        if ch == '\r' && chars.next_if(|&(_, next)| next == '\n').is_some() {
            start += 1;
        }
    }
    if start < source.len() {
        lines.push(&source[start..]);
    }
    lines
}

/// Keep recovered source visible in an OBJ-backed unit without compiling it.
pub fn audit_comment(
    source: &str, converted: i64, total: i64, gate: Option<&str>, parked_full: bool, reason: &str,
) -> String {
    let lines = splitlines(source);
    let changed = source.chars().filter(|&ch| matches!(ch, '{' | '}')).count();
    let mut banner = if parked_full {
        format!("{{ Full reconstruction parked: {converted}/{total} spans convert; \
            {reason}, OBJ-backed audit copy, not compiled")
    } else {
        let gate = gate.unwrap_or("None");
        format!("{{ Partial reconstruction: {converted}/{total} spans convert \
            (first gate: {gate}); OBJ-backed audit copy, not compiled")
    };
    if changed != 0 {
        banner.push_str(&format!("; braces substituted: {changed}"));
    }
    banner.push_str(". }\n");
    if !lines.is_empty() {
        banner.push_str("{ ");
        for line in lines {
            banner.push_str(&line.replace('{', "[").replace('}', "]"));
            banner.push('\n');
        }
        banner.push_str("}\n");
    }
    banner
}

/// Keep directives and link metadata while removing explanatory comments.
pub(crate) fn without_notes(source: &str) -> String {
    const METADATA: &[&str] = &[
        "{ original paragraph ", "{ TPU symbols from ", "{ patch ",
        "{ tpdecomp init-entry: ", "{ tpdecomp method ", "{ Stock System coverage: ",
        "{ documentation only: ", "{ stock code match: ", "{ stock init match: ",
        crate::system_recovery::SYSTEM_LINK_NOTE, crate::system_recovery::ALIAS_NOTE,
        crate::system_recovery::LINKED_NOTE,
        crate::main_prefix::NOTE,
    ];
    let mut output = String::with_capacity(source.len());
    let (mut skip_until, mut string, mut audit_next) = (0, false, false);
    for (offset, ch) in source.char_indices() {
        if offset < skip_until {
            continue;
        }
        let rest = &source[offset..];
        if ch == '\'' {
            string = !string;
        } else if !string && (ch == '{' || rest.starts_with("(*")) {
            let (opening, closing) = if ch == '{' { (1, "}") } else { (2, "*)") };
            let end = rest[opening..].find(closing).map_or(rest.len(), |at| opening + at + closing.len());
            let comment = &rest[..end];
            skip_until = offset + end;
            let audit_banner = comment.starts_with("{ Partial reconstruction:")
                || comment.starts_with("{ Full reconstruction parked:");
            if comment[opening..].starts_with('$') || METADATA.iter().any(|prefix| comment.starts_with(prefix))
                || audit_banner || audit_next
            {
                output.push_str(comment);
            } else {
                let breaks = comment.bytes().filter(|byte| *byte == b'\n').count();
                if breaks != 0 {
                    output.extend(std::iter::repeat_n('\n', breaks));
                } else if output.chars().next_back().is_some_and(|last| !last.is_whitespace())
                    && rest[end..].chars().next().is_some_and(|next| !next.is_whitespace())
                {
                    output.push(' ');
                }
            }
            audit_next = audit_banner;
            continue;
        } else if !string && rest.starts_with("//") {
            skip_until = offset + rest.find('\n').unwrap_or(rest.len());
            continue;
        }
        output.push(ch);
    }
    output.split_inclusive('\n').flat_map(|line| {
        let body = line.trim_end();
        [body, if line.ends_with('\n') { "\n" } else { "" }]
    }).collect()
}

#[cfg(all(test, not(feature = "python")))]
mod audit_tests {
    use super::audit_comment;

    #[test]
    fn audit_comment_wraps_partial_text() {
        let render = |source, converted, total, gate, full| {
            audit_comment(source, converted, total, gate, full, "absolute data view")
        };
        let text = render("unit X;\nprocedure P;\nbegin\nend.", 1, 2, Some("shapes"), false);
        assert!(text.starts_with(
            "{ Partial reconstruction: 1/2 spans convert (first gate: shapes); OBJ-backed audit copy, not compiled. }\n",
        ));
        assert_eq!(text.matches('{').count(), text.matches('}').count());
        let tricky = render("S := '}';", 1, 2, None, false);
        assert!(!tricky.lines().nth(1).unwrap().contains('}'));
        assert!(tricky.contains("braces substituted: 1"));
        assert_eq!(render("", 0, 1, Some("shapes"), false).matches('{').count(), 1);
        let full = render("unit X;\nend.", 11, 11, None, true);
        assert!(full.starts_with(concat!(
            "{ Full reconstruction parked: 11/11 spans convert; ",
            "absolute data view, OBJ-backed audit copy, not compiled",
        )));
        assert_eq!(full.matches('{').count(), full.matches('}').count());
    }
}

pub enum ObjectInit<'a> {
    Empty,
    Call(&'a str),
    Repoint(&'a str),
}

/// Verbatim units are initialized by repointing their compiled TPU entry,
/// keeping the original code at its original offset inside the segment.
pub fn object_init<'a>(
    members: &[i64], layout: &'a BundleLayout, inits: &IndexMap<i64, i64>,
    kinds: &HashMap<i64, SegmentKind>, demoted: &HashSet<i64>, patched: &HashSet<i64>,
) -> ObjectInit<'a> {
    let candidates = members.iter().filter_map(|paragraph| {
        if kinds.get(paragraph) != Some(&SegmentKind::Unit) || demoted.contains(paragraph) {
            return None;
        }
        let offset = inits.get(paragraph)?;
        let name = layout.entries.get(paragraph)?.get(offset)?;
        layout.extra_publics.get(paragraph)?.contains_key(name).then_some((paragraph, name))
    });
    let mut repoint = None;
    for (paragraph, name) in candidates {
        if patched.contains(paragraph) {
            return ObjectInit::Call(name);
        }
        repoint.get_or_insert(name);
    }
    repoint.map_or(ObjectInit::Empty, |name| ObjectInit::Repoint(name))
}

/// Resolved declaration for an extra OBJ public, without the trailing semicolon.
pub struct ObjectPublic {
    pub declaration: String,
    pub far: bool,
}

pub struct ObjectUnit<'a> {
    pub members: &'a [i64],
    pub notes: &'a [String],
    pub interface_uses: &'a [String],
    pub implementation_uses: &'a [String],
    pub data_declarations: &'a [String],
    pub public_declarations: &'a HashMap<(i64, String), ObjectPublic>,
    pub init: ObjectInit<'a>,
}

pub struct EmittedObjectUnit {
    pub name: String,
    pub source: String,
    pub objects: IndexMap<String, Vec<u8>>,
}

/// Keep one OMF segment per member and expose its selected public entries.
pub fn emit_object_unit(
    image: &Mz, layout: &BundleLayout, relocations: &BundleRelocations, unit: ObjectUnit<'_>,
) -> Result<EmittedObjectUnit, String> {
    emit_object_unit_with_data(image, layout, relocations, unit, None)
}

pub(crate) fn emit_object_unit_with_data(
    image: &Mz, layout: &BundleLayout, relocations: &BundleRelocations, unit: ObjectUnit<'_>,
    data: Option<crate::stock_catalog::ObjectData>,
) -> Result<EmittedObjectUnit, String> {
    let (&first, _) = unit.members.split_first().ok_or("missing OBJ unit members")?;
    let (name, _) = layout.units.get(&first).ok_or("missing OBJ unit name")?;
    let mut interface = Vec::new();
    let mut external = Vec::new();
    let mut objects = IndexMap::new();
    for &paragraph in unit.members {
        let (_, symbol) = layout.units.get(&paragraph).ok_or("missing OBJ member name")?;
        interface.push(format!("procedure {symbol};"));
        external.push(format!("procedure {symbol}; external;"));
        let (start, end) = layout.bounds.get(&paragraph).copied().ok_or("missing OBJ member bounds")?;
        let bytes = image.image.get(start as usize..end as usize).ok_or("OBJ member outside image")?;
        let fixups = relocations.targets.get(&paragraph).into_iter().flatten()
            .map(|(&offset, name)| (offset, Some(name.clone()))).collect();
        let offsets: IndexMap<_, _> = relocations.offset_targets.get(&paragraph).into_iter().flatten()
            .map(|(&offset, name)| (offset, Some(name.clone()))).collect();
        let mut bytes = std::borrow::Cow::Borrowed(bytes);
        for &offset in offsets.keys() {
            // TPC adds the entry offset to the existing word.
            let word = usize::try_from(offset).ok().and_then(|offset| {
                bytes.to_mut().get_mut(offset..offset + 2)
            }).ok_or_else(|| format!("OBJ {symbol}: offset relocation outside member"))?;
            word.fill(0);
        }
        let mut data_offsets = Vec::new();
        let mut data_size = 0;
        if let Some(data) = data.as_ref().filter(|_| paragraph == first) {
            data_size = data.length;
            for &(at, relative) in &data.offsets {
                let word = bytes.to_mut().get_mut(at as usize..at as usize + 2)
                    .ok_or_else(|| format!("OBJ {symbol}: data relocation outside member"))?;
                word.copy_from_slice(&relative.to_le_bytes());
                data_offsets.push(at);
            }
        }
        let public_offsets = layout.extra_publics.get(&paragraph).cloned().unwrap_or_default();
        let object = make_binary_object(
            &bytes, symbol, 0x400, 0, fixups, public_offsets, "CODE", 0x28,
            offsets, IndexMap::new(), data_size, data_offsets, Vec::new(), None,
        ).map_err(|error| format!("OBJ {symbol}: {error}"))?;
        let filename = if paragraph == first { format!("{name}.OBJ") } else { format!("TPD{paragraph:04X}.OBJ") };
        objects.insert(filename, object);
    }
    for &paragraph in unit.members {
        let mut extras: Vec<_> = layout.extra_publics.get(&paragraph).into_iter()
            .flat_map(|publics| publics.keys()).collect();
        extras.sort_unstable();
        for public in extras {
            let resolved = unit.public_declarations.get(&(paragraph, public.clone()));
            let declaration = resolved.map(|signature| signature.declaration.clone())
                .unwrap_or_else(|| format!("procedure {public}"));
            let far = resolved.map_or_else(|| layout.entries.get(&paragraph)
                .is_some_and(|entries| entries.values().any(|name| name == public)), |signature| signature.far);
            interface.push(if far { format!("{declaration}; far;") } else { format!("{declaration};") });
            external.push(format!("{declaration}; external;"));
        }
    }
    let mut source = vec![format!("unit {name};")];
    source.extend_from_slice(unit.notes);
    source.push("interface".into());
    if !unit.interface_uses.is_empty() {
        source.push(format!("uses {};", unit.interface_uses.join(", ")));
    }
    source.extend_from_slice(unit.data_declarations);
    source.extend(interface);
    source.extend(objects.keys().map(|filename| format!("{{$L {filename}}}")));
    source.push("implementation".into());
    if !unit.implementation_uses.is_empty() {
        source.push(format!("uses {};", unit.implementation_uses.join(", ")));
    }
    source.extend(external);
    match unit.init {
        ObjectInit::Empty => {}
        ObjectInit::Call(name) => {
            source.push(format!("{{ startup calls {name} as this unit's init (see unit_init_entries): the init section makes TPC regenerate that call }}"));
            source.push("begin".into());
            source.push(format!("  {name};"));
        }
        ObjectInit::Repoint(name) => source.push(format!("{{ tpdecomp init-entry: {name} }}")),
    }
    source.push("end.".into());
    Ok(EmittedObjectUnit { name: name.clone(), source: source.join("\n") + "\n", objects })
}
