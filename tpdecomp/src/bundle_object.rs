//! Emit a Pascal unit around prepared binary code segments.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

use crate::bundle_plan::BundleRelocations;
use crate::exe::{BundleLayout, SegmentKind};
use crate::mz::Mz;
use crate::omf::make_binary_object;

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
        let public_offsets = layout.extra_publics.get(&paragraph).cloned().unwrap_or_default();
        let object = make_binary_object(
            bytes, symbol, 0x400, 0, fixups, public_offsets, "CODE", 0x28,
            IndexMap::new(), IndexMap::new(), 0, Vec::new(), Vec::new(), None,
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
