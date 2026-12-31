//! Recover BPC units packed after the main block. A unit initialization
//! routine terminates its group, even when the next unit shares its CS.
use super::{procedure, program, routines, Image, Main};
use indexmap::IndexMap;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

struct Unit {
    name: String,
    interface: String,
    implementation: String,
}

impl Unit {
    fn new(index: usize, flags: usize) -> Self {
        let name = format!("U{index:04X}");
        let interface = format!("unit {name};\n{}\n{{$G+}}\ninterface\n", program::attributes(flags));
        Self { name, interface, implementation: "implementation\n".into() }
    }

    fn finish(self, files: &mut IndexMap<String, String>) -> String {
        files.insert(self.name.clone(), self.interface + &self.implementation + "end.\n");
        self.name
    }
}

/// Only propose a new unit layout if every application byte is accounted
/// for. The caller adopts it only on an exact compiler comparison.
pub(super) fn candidate(image: &Image, main: &Main, stem: &str) -> Option<IndexMap<String, String>> {
    if main.range.start != 2 || image.cs != 1 { return None; }
    let calls = main.body.iter().map(|i| i.far_call.filter(|_| i.reloc)).collect::<Option<Vec<_>>>()?;
    let startup = &main.startup[1..];
    let inits: BTreeSet<_> = startup.iter().copied().collect();
    if calls.is_empty() || inits.len() != startup.len() { return None; }
    let mut files = IndexMap::new();
    let mut owners = BTreeMap::new();
    let mut units = Vec::new();
    for (&id, s) in &image.segments {
        if s.data || id == main.system { continue; }
        let skip = if id == image.cs { main.range.clone() } else { 0..0 };
        let mut at = skip.end.max(2);
        let mut unit = None;
        if !s.code.starts_with(&(id as u16).to_le_bytes()) { return None; }
        for r in routines::discover(&s.code, &s.targets, &s.relocs, skip, image.ds) {
            if r.start != at || !r.far || r.return_bytes != 0 || r.special.is_some() { return None; }
            let insns = crate::s6::disassemble_rs(&s.code[at as usize..r.end as usize], at, &s.relocs);
            let shell = crate::exe::split_span_shell(&insns, at, r.end, Some(main.system))?;
            if shell.local_bytes != 0 { return None; }
            let middle = crate::exe::span_middle(&insns, at, &shell, true)?;
            let body: Vec<_> = middle.indices.iter().map(|&i| insns[i].clone()).collect();
            if body.iter().any(|i| i.reloc || i.far_call.is_some()) { return None; }
            let u = unit.get_or_insert_with(|| Unit::new(units.len(), s.flags));
            let init = inits.contains(&(id, at));
            let checked = if shell.check_offset.is_some() { '+' } else { '-' };
            writeln!(u.implementation, "{{$S{checked}}}").unwrap();
            if !init {
                let heading = format!("procedure {};\n", procedure(id, at));
                u.interface.push_str(&heading);
                u.implementation.push_str(&heading);
            }
            let g = crate::exe::span_uses_gplus(&insns);
            u.implementation.push_str("begin\n");
            if !body.is_empty() {
                let ctx = crate::s1b::SpanCtx {
                    body_start: middle.start, body_end: middle.end, g_plus: g,
                    paragraph: id, system_seg: Some(main.system), ..Default::default()
                };
                let span = crate::span_text::convert_linked_span(body, ctx, &Default::default(), vec![], true).ok()?;
                if !span.labels.is_empty() || !span.declarations.is_empty() || span.function_type.is_some() { return None; }
                for line in span.lines { writeln!(u.implementation, "{line}").unwrap(); }
            }
            owners.insert((id, at), u.name.clone());
            if init {
                units.push(unit.take()?.finish(&mut files));
            } else {
                u.implementation.push_str("end;\n");
            }
            at = r.end;
        }
        if at != s.code.len() as i64 { return None; }
        if let Some(u) = unit { units.push(u.finish(&mut files)); }
    }
    if units.is_empty() || files.contains_key(stem) { return None; }
    let mut uses = Vec::new();
    for key in startup { uses.push(owners.get(key)?.clone()); }
    for unit in units.into_iter().rev() {
        if !uses.contains(&unit) { uses.push(unit); }
    }
    let mut source = format!("program Recovered;\n{}uses {};\nbegin\n",
        program::directives(image, main)?, uses.join(", "));
    for (id, off) in calls {
        if inits.contains(&(id, off)) || !owners.contains_key(&(id, off)) { return None; }
        writeln!(source, "  {};", procedure(id, off)).unwrap();
    }
    source.push_str("end.\n");
    files.insert(stem.to_owned(), source);
    Some(files)
}
