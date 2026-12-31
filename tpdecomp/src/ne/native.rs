//! BPC /CP program and unit emission. Keep the compiler responsible for
//! startup, segment placement, imports, relocation records and DGROUP.
use super::{Image, Main, data, object::{self, Fixup, Kind, Target}, program, source};
use std::collections::BTreeSet;
use std::fmt::Write;
use indexmap::IndexMap;

pub(super) struct Part {
    pub id: i64,
    pub start: usize,
    pub end: usize,
    pub init: Option<usize>,
}

impl Part {
    pub(super) fn name(&self) -> String { format!("U{:03X}{:04X}", self.id, self.start) }
    fn symbol(&self) -> String { super::procedure(self.id, self.start as i64) }
}

pub(super) struct Project {
    pub sources: IndexMap<String, String>,
    pub objects: IndexMap<String, Vec<u8>>,
    pub bindings: String,
    pub borrowed: usize,
}

fn reference(parts: &[Part], main: &Main, id: i64, off: i64) -> Option<(String, u16, Option<String>)> {
    if id == main.system { return Some((format!("SysEntry{off:04X}"), 0, None)); }
    let dest = parts.iter().find(|p| p.id == id && (p.start..p.end).contains(&(off as usize)))?;
    Some((dest.symbol(), (off as usize - dest.start) as u16, Some(dest.name())))
}

pub(super) fn project(
    image: &Image, main: &Main, stem: &str, parts: &[Part], blocks: &super::source::Blocks,
) -> Option<Project> {
    let mut sources = IndexMap::new();
    let mut objects = IndexMap::new();
    let data = data::recover(image, main.system)?;
    let mut anchors = data.anchors.into_iter();
    let mut names = Vec::new();
    let mut bindings = String::new();
    let mut borrowed = 0;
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
        let s = image.segments.get(&p.id)?;
        let end = p.end;
        let code = s.code.get(p.start..end)?;
        let mut uses = BTreeSet::new();
        let mut fixups = Vec::new();
        for (&site, f) in s.fixups.range(p.start..end) {
            let kind = match f.kind { 2 => Kind::Selector, 3 => Kind::Pointer, 5 => Kind::Offset, _ => return None };
            let (target, addend) = if let Some(name) = image.imports.get(&(f.target, f.offset)) {
                uses.insert("PMImport".to_owned());
                (Target::External(name.clone()), 0)
            } else if f.target == image.ds && f.kind == 2 {
                (Target::Data, f.offset as u16)
            } else if f.target == p.id && (p.start..end).contains(&(f.offset as usize)) {
                (Target::Code, (f.offset as usize - p.start) as u16)
            } else {
                let (name, add, unit) = reference(parts, main, f.target, f.offset)?;
                if let Some(unit) = unit { uses.insert(unit); }
                (Target::External(name), add)
            };
            fixups.push(Fixup { at: site-p.start, kind, target, addend });
        }
        // Bind a DS operand to each live data section. Prefer a reference
        // to its first byte, otherwise express a displacement from it.
        if code.len() > 8 {
            for (name, base) in anchors.by_ref() {
                let at = (1..code.len()-1).find(|&at| {
                    matches!(code[at-1], 0xa0..=0xa3 | 0xbf)
                        && fixups.iter().all(|f| f.at+4 <= at || f.at >= at+2)
                }).or_else(|| (0..code.len()-1).find(|&at|
                    fixups.iter().all(|f| f.at+4 <= at || f.at >= at+2)))?;
                let value = u16::from_le_bytes([code[at],code[at+1]]);
                fixups.push(Fixup { at, kind: Kind::Offset, target: Target::External(name),
                    addend: value.wrapping_sub(base) });
                uses.insert("PMData".into());
            }
        }
        let name = p.name();
        let mut publics = vec![(p.symbol(), 0)];
        for insn in &main.body {
            let (id, off) = insn.far_call?;
            if id == p.id && (p.start+1..end).contains(&(off as usize)) {
                let entry = (super::procedure(id, off), off as usize-p.start);
                if !publics.contains(&entry) { publics.push(entry); }
            }
        }
        let mut text = format!("unit {name};\n{{$G+,S-}}\n{}\ninterface\n", program::attributes(s.flags));
        if let Some(prev) = names.last() {
            writeln!(text, "uses {prev};").unwrap();
            uses.remove(prev);
        }
        uses.remove(&name);
        if !code.is_empty() {
            for (sym, _) in &publics { writeln!(text, "procedure {sym};").unwrap(); }
        }
        text.push_str("implementation\n");
        if !uses.is_empty() {
            writeln!(text, "uses {};", uses.iter().cloned().collect::<Vec<_>>().join(",\n  ")).unwrap();
        }
        if !code.is_empty() {
            fixups.sort_by_key(|f| f.at);
            let mut retained = code.to_vec();
            let mut eligible = vec![true; code.len()];
            for f in &fixups {
                let width = if matches!(f.kind, Kind::Pointer) { 4 } else { 2 };
                eligible.get_mut(f.at..f.at+width)?.fill(false);
            }
            writeln!(bindings, "{name}\n{}\n{}", p.init.map_or(-1, |v| (v-p.start) as i64), code.len()).unwrap();
            let mut at = 0;
            while at < code.len() {
                let Some(&src) = blocks.get(&(p.id,p.start+at)).filter(|_| eligible[at]) else {
                    at += 1;
                    continue;
                };
                let start = at;
                while at < code.len() && eligible[at] && blocks.get(&(p.id,p.start+at)) == Some(&(src+at-start)) {
                    at += 1;
                }
                retained[start..at].fill(0);
                borrowed += at-start;
                writeln!(bindings, "{src} {start} {}", at-start).unwrap();
            }
            bindings.push_str("0 0 0\n");
            let obj = object::code_object(&retained, &publics, &fixups).ok()?;
            objects.insert(format!("{name}.OBJ"), obj);
            writeln!(text, "{{$L {name}.OBJ}}").unwrap();
            for (sym, _) in &publics { writeln!(text, "procedure {sym}; external;").unwrap(); }
        }
        text.push_str("end.\n");
        names.push(name.clone());
        sources.insert(name, text);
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
    Some(Project { sources, objects, bindings, borrowed })
}
