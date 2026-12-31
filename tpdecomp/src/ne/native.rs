//! Split a segment listing at BPC unit boundaries. Each physical unit owns
//! its procedure declarations, implementations and compiler directives.
use super::{data, program, source, Image, Main};
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::fmt::Write;

pub(super) struct Part {
    pub id: i64,
    pub start: usize,
    pub end: usize,
    pub init: Option<usize>,
    pub first: bool,
}

impl Part {
    fn segment(&self) -> String { format!("TPD{:04X}", self.id) }

    pub(super) fn name(&self) -> String {
        if self.first {
            self.segment()
        } else {
            format!("T{:03X}{:04X}", self.id, self.start)
        }
    }

    fn contains(&self, off: usize) -> bool { (self.start..self.end).contains(&off) }
}

pub(super) fn declaration(line: &str) -> Option<usize> {
    let tail = line.strip_prefix("procedure P").or_else(|| line.strip_prefix("function P"))?;
    let name = tail.split(['(', ';', ':']).next()?.rsplit('_').next()?;
    if name.len() != 4 { return None; }
    usize::from_str_radix(name, 16).ok()
}

fn split(text: &str, part: &Part, header: &str, dependencies: &str) -> Option<String> {
    let (interface, body) = text.split_once("implementation\n")?;
    let (options, public) = interface.split_once("interface\n")?;
    let mut out = format!("unit {};\n", part.name());
    for line in options.lines().filter(|l| !l.starts_with("unit ")) {
        let note = line.strip_prefix("{ Unassigned ").or_else(|| {
            line.contains(": assembly fallback (").then(|| line.strip_prefix("{ ")).flatten()
        });
        if let Some(note) = note {
            if !part.contains(usize::from_str_radix(note.get(..4)?, 16).ok()?) { continue; }
        }
        writeln!(out, "{line}").unwrap();
    }
    out.push_str(header);
    for line in public.lines() {
        if declaration(line).is_none_or(|off| part.contains(off)) {
            writeln!(out, "{line}").unwrap();
        }
    }
    out.push_str("implementation\n");
    out.push_str(dependencies);
    let mut active = true;
    for line in body.strip_suffix("end.\n")?.lines() {
        if line.starts_with("uses ") || line.starts_with("procedure Imp_") { continue; }
        if let Some(off) = declaration(line) { active = part.contains(off); }
        if active || line.starts_with("{$") {
            writeln!(out, "{line}").unwrap();
        }
    }
    out.push_str("end.\n");
    Some(out)
}

pub(super) fn project(
    image: &Image, main: &Main, stem: &str, parts: &[Part], listings: &IndexMap<String, String>,
) -> Option<IndexMap<String, String>> {
    let mut sources = IndexMap::new();
    let ds = format!("TPD{:04X}", image.ds);
    if let Some(text) = listings.get(&ds) {
        sources.insert(ds.clone(), text.clone());
    }
    let data = data::recover(image, main.system)?;
    let mut names = Vec::new();
    if !data.declarations.is_empty() {
        sources.insert("PMDATA".into(), format!("unit PMData;\ninterface\n{}implementation\nend.\n", data.declarations));
        names.push("PMData".to_owned());
    }
    let entries = parts.iter().flat_map(|p| image.segments[&p.id].fixups.range(p.start..p.end))
        .map(|(_, f)| (f.target, f.offset)).filter(|key| image.imports.contains_key(key)).collect::<BTreeSet<_>>();
    if !entries.is_empty() {
        let public: String = entries.iter().map(|key| format!("procedure {};\n", image.imports[key])).collect();
        let imports = source::imports(image, &entries)?.replace("; far;", ";");
        sources.insert("PMIMPORT".into(), format!("unit PMImport;\ninterface\n{public}implementation\n{imports}end.\n"));
        names.push("PMImport".to_owned());
    }
    for p in parts.iter().rev() {
        let segment = image.segments.get(&p.id)?;
        let mut uses = BTreeSet::new();
        if sources.contains_key(&ds) { uses.insert(ds.clone()); }
        if !data.anchors.is_empty() { uses.insert("PMData".to_owned()); }
        for (_, f) in segment.fixups.range(p.start..p.end) {
            if image.imports.contains_key(&(f.target, f.offset)) {
                uses.insert("PMImport".to_owned());
            } else if f.target != main.system && f.target != image.ds {
                let target = parts.iter().find(|q| q.id == f.target && q.contains(f.offset as usize))?;
                uses.insert(target.name());
            }
        }
        let name = p.name();
        let mut header = format!("{}\ninterface\n", program::attributes(segment.flags));
        if let Some(prev) = names.last() {
            writeln!(header, "uses {prev};").unwrap();
            uses.remove(prev);
        }
        uses.remove(&name);
        let dependencies = if uses.is_empty() { String::new() }
            else { format!("uses {};\n", uses.into_iter().collect::<Vec<_>>().join(",\n  ")) };
        let mut text = split(listings.get(&p.segment())?, p, &header, &dependencies)?;
        // A far symbol includes the logical segment, so it remains unique
        // after splitting even if several units share the same segment.
        for q in parts {
            text = text.replace(&format!("{}.P{:04X}_", q.segment(), q.id), &format!("P{:04X}_", q.id));
        }
        names.push(name.clone());
        if sources.insert(name, text).is_some() { return None; }
    }
    let mut text = format!("program Recovered;\n{}uses\n  {};\nbegin\n",
        program::directives(image, main)?, names.into_iter().rev().collect::<Vec<_>>().join(",\n  "));
    for i in &main.body {
        let (id, off) = i.far_call?;
        let symbol = if id == main.system { format!("SysEntry{off:04X}") } else { super::procedure(id, off) };
        writeln!(text, "  {symbol};").unwrap();
    }
    text.push_str("end.\n");
    sources.insert(stem.into(), text);
    Some(sources)
}
