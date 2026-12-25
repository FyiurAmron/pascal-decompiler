//! Direct construction and virtual dispatch (probes/py/objshape_probe.py,
//! probes/py/objstatic_probe.py). Match decoded instructions before replacing
//! any assembly: storage, calls and implicit method tables must agree.
use std::collections::{BTreeMap, HashSet};
use indexmap::IndexMap;
use crate::objects::{MethodKind, ObjectPlan, explicit_slots};
use crate::model::ParamSlotMirror;
use crate::s4::MirrorLine;
use crate::s6::MInsn;

#[derive(Default)]
pub(crate) struct Calls {
    pub prefix_bytes: i64,
    // DS offset -> (type, pointer, size)
    cells: BTreeMap<i64, (String, bool, i64)>,
    statements: Vec<(i64, i64, String)>,
}

fn raw(code: &[MInsn], at: usize) -> Option<&[u8]> {
    code.get(at).filter(|i| !i.reloc).map(|i| i.raw.as_slice())
}

fn immediate(code: &[MInsn], at: usize, op: u8) -> Option<i64> {
    let &[opcode, lo, hi] = raw(code, at)? else { return None };
    (opcode == op).then_some(i64::from(u16::from_le_bytes([lo, hi])))
}

fn literal(code: &[MInsn], end: usize) -> Option<(usize, i64)> {
    let last = end.checked_sub(1)?;
    match raw(code, last)? {
        &[0x6a, n] => Some((last, i64::from(n as i8))),
        [0x68, ..] => Some((last, immediate(code, last, 0x68)?)),
        [0x50] => {
            let at = last.checked_sub(1)?;
            Some((at, if raw(code, at)? == [0x31, 0xc0] { 0 } else { immediate(code, at, 0xb8)? }))
        }
        _ => None,
    }
}

/// A checked WriteLn of a signed word, optionally preceded by a string
/// literal. Require the actual System Output address and helper chain.
fn write_field(
    code: &[MInsn], layout: &crate::exe::LinkedUnitPlan, output: i64, global: Option<i64>,
) -> Option<(usize, String)> {
    let helper = |at: usize, name: &str| {
        let (seg, off) = code.get(at)?.far_call?;
        (seg == layout.system && layout.helpers.get(&off)?.name == name).then_some(())
    };
    let width = |at| match raw(code, at)? {
        [0x6a, 0] => Some(at+1),
        [0x31, 0xc0] if raw(code, at+1)? == [0x50] => Some(at+2),
        _ => None,
    };
    if immediate(code, 0, 0xbf)? != output || raw(code, 1)? != [0x1e] || raw(code, 2)? != [0x57] {
        return None;
    }
    let mut at = 3;
    let mut prefix = String::new();
    if let Some(offset) = immediate(code, at, 0xbf) {
        if raw(code, at+1)? != [0x0e] || raw(code, at+2)? != [0x57] { return None; }
        let record = layout.records.iter().find(|r| r.offset == offset && r.bytes.len() > 1)?;
        prefix = format!("{}, ", crate::s1a::pas_string_parts(&record.bytes).join(""));
        at = width(at+3)?;
        helper(at, "text_write_str")?;
        at += 1;
    }
    match global {
        Some(cell) if immediate(code, at, 0xa1)? == cell => at += 1,
        None if raw(code, at)? == [0xc4,0x7e,6] && raw(code, at+1)? == [0x26,0x8b,5] => at += 2,
        _ => return None,
    }
    if raw(code, at)? != [0x99] || raw(code, at+1)? != [0x52] || raw(code, at+2)? != [0x50] { return None; }
    at = width(at+3)?;
    helper(at, "text_write_long")?;
    helper(at+1, "text_writeln")?;
    helper(at+2, "io_check")?;
    let receiver = global.map(|cell| format!("G{cell:04X}.")).unwrap_or_default();
    Some((at+3, format!("WriteLn({prefix}{receiver}M0000);")))
}

fn output(image: &crate::mz::Mz, layout: &crate::exe::LinkedUnitPlan, data: i64) -> Option<i64> {
    let system = image.image.get(layout.system as usize * 16..data as usize * 16)?;
    Some(crate::runtime_operands::system_files(system)?.1)
}

pub(crate) fn method_statements(
    plan: &ObjectPlan, image: &crate::mz::Mz, layout: &crate::exe::LinkedUnitPlan,
    data: i64, bodies: &crate::exe::LinkedUnitBodies,
) -> BTreeMap<i64, Vec<String>> {
    let mut statements = BTreeMap::new();
    let Some(output) = output(image, layout, data) else { return statements };
    let inherited = plan.inherited_calls();
    for body in &bodies.procedures {
        let Some(method) = plan.methods.get(&body.start) else { continue };
        if method.kind != MethodKind::Procedure || body.return_bytes != 4 { continue; }
        let mut lines = Vec::new();
        let mut code = body.instructions.as_slice();
        if let [load, es, di, cs, call, rest @ ..] = code {
            if load.raw == [0xc4,0x7e,6] && es.raw == [6] && di.raw == [0x57] && cs.raw == [0x0e]
                && call.raw.first() == Some(&0xe8)
            {
                let Some(text) = call.branch_target.and_then(|target| inherited.get(&(body.start, target))) else { continue };
                lines.push(format!("  {text};"));
                code = rest;
            }
        }
        if let Some((count, text)) = write_field(code, layout, output, None) {
            if count == code.len() && plan.fields.get(&0).is_some_and(|field| field.1 == "integer") {
                lines.push(format!("  {text}"));
                statements.insert(body.start, lines);
            }
        }
    }
    statements
}

impl ObjectPlan {
    /// There is no table for a nonvirtual object. METHOD and GLOBAL in
    /// probes/py/objstatic_probe.py even produce identical EXEs. Use the
    /// object spelling only for a far setter with the exact Self convention
    /// followed by a signed read of that same instance at every call.
    pub(crate) fn setter(
        image: &crate::mz::Mz, layout: &crate::exe::LinkedUnitPlan, data: i64,
        bodies: &crate::exe::LinkedUnitBodies, slots: &IndexMap<i64, Vec<ParamSlotMirror>>, code: &[MInsn],
    ) -> Option<(Self, Calls)> {
        use crate::objects::{Method, ObjectType};
        let [body] = bodies.procedures.as_slice() else { return None };
        if !body.far || body.return_bytes != 6 || body.special.is_some() { return None; }
        let [load, this, store] = body.instructions.as_slice() else { return None };
        if load.raw != [0x8b, 0x46, 10] || this.raw != [0xc4,0x7e,6] || store.raw != [0x26,0x89,5] {
            return None;
        }
        let [arg, receiver] = slots.get(&body.start)?.as_slice() else { return None };
        if arg.size != 2 || arg.offset != 10 || receiver.offset != 6 || receiver.size != 4 || !receiver.is_var {
            return None;
        }
        let method = Method { owner: 0, name: layout.entries.get(&body.start)?.clone(),
            kind: MethodKind::Procedure, is_virtual: false };
        let plan = Self {
            types: vec![ObjectType { name: format!("O{:04X}", body.start), table: -1, size: 2,
                link: 2, parent: None, slots: vec![] }],
            methods: [(body.start, method)].into(),
            fields: [(0, ("M0000".into(), "integer".into()))].into(),
            statements: [(body.start, vec!["  M0000 := A0;".into()])].into(),
            ..Default::default()
        };
        let mut calls = plan.calls(code, image.cs, image, layout.system, slots)?;
        let out = output(image, layout, data)?;
        let mut reads = Vec::new();
        for &(_, end, _) in &calls.statements {
            let i = code.iter().position(|insn| insn.addr == end)?;
            let cell = immediate(code, i.checked_sub(5)?, 0xbf)?;
            let (len, text) = write_field(&code[i..], layout, out, Some(cell))?;
            reads.push((end, code[i+len-1].end(), text));
        }
        calls.statements.extend(reads);
        Some((plan, calls))
    }

    pub(crate) fn calls(
        &self, code: &[MInsn], paragraph: i64, image: &crate::mz::Mz, system: i64,
        slots: &IndexMap<i64, Vec<ParamSlotMirror>>,
    ) -> Option<Calls> {
        let mut calls = Calls::default();
        let mut used = HashSet::new();
        let near = paragraph == image.cs;
        for (index, call) in code.iter().enumerate() {
            let (target, end) = if near && call.raw.first() == Some(&0xe8) && index > 0
                && raw(code, index - 1) == Some(&[0x0e])
            {
                (call.branch_target?, index - 1)
            } else if let Some((_, target)) = call.far_call.filter(|&(seg, _)| seg == paragraph) {
                (target, index)
            } else { continue };
            let Some(method) = self.methods.get(&target) else { continue };
            if method.is_virtual { return None; }
            let receiver = end.checked_sub(3)?;
            let (mut start, ty) = match method.kind {
                MethodKind::Constructor => {
                    let (at, table) = literal(code, receiver)?;
                    let mut owner = self.types.iter().position(|ty| ty.table == table)?;
                    let ty = &self.types[owner];
                    while owner != method.owner {
                        owner = self.types[owner].parent?;
                    }
                    used.insert(table);
                    (at, ty)
                }
                MethodKind::Procedure => (receiver, &self.types[method.owner]),
                _ => return None,
            };
            let mut args = Vec::new();
            for param in explicit_slots(slots.get(&target)?, method).iter().rev() {
                if param.is_var || param.is_result || param.size != 2 { return None; }
                let (at, value) = literal(code, start)?;
                let value = match param.typename.as_str() {
                    "Word" => i64::from(value as u16),
                    "Integer" => i64::from(value as i16),
                    "Byte" if (0..256).contains(&value) => value,
                    _ => return None,
                };
                args.push(value.to_string());
                start = at;
            }
            args.reverse();
            let mut invocation = method.name.clone();
            if !args.is_empty() { invocation.push_str(&format!("({})", args.join(", "))); }
            let (cell, pointer, last, text) = match (raw(code, receiver)?, raw(code, receiver+1)?, raw(code, receiver+2)?) {
                ([0xbf, ..], [0x1e], [0x57]) => {
                    let cell = immediate(code, receiver, 0xbf)?;
                    (cell, false, index, format!("G{cell:04X}.{invocation};"))
                }
                ([0x31, 0xc0], [0x50], [0x50]) if method.kind == MethodKind::Constructor => {
                    let cell = immediate(code, index+1, 0xa3)?;
                    let &[0x89, 0x16, lo, hi] = raw(code, index+2)? else { return None };
                    if i64::from(u16::from_le_bytes([lo, hi])) != cell+2 { return None; }
                    (cell, true, index+2, format!("New(G{cell:04X}, {invocation});"))
                }
                _ => return None,
            };
            let kind = (ty.name.clone(), pointer, if pointer { 4 } else { ty.size });
            if calls.cells.insert(cell, kind.clone()).is_some_and(|old| old != kind) { return None; }
            calls.statements.push((code[start].addr, code[last].end(), text));
        }
        if calls.cells.is_empty() || self.types.iter().any(|ty| !ty.slots.is_empty() && !used.contains(&ty.table)) {
            return None;
        }
        for ty in self.types.iter().filter(|ty| !ty.slots.is_empty()) {
            if ty.table != 2 + calls.prefix_bytes { return None; }
            calls.prefix_bytes += 8 + 4 * ty.slots.len() as i64;
        }
        for (i, insn) in code.iter().enumerate() {
            let (cell, pointer) = match insn.raw.as_slice() {
                [0xbf, ..] if !insn.reloc => (immediate(code, i, 0xbf)?, false),
                &[0xc4, 0x3e, lo, hi] if !insn.reloc => (i64::from(u16::from_le_bytes([lo, hi])), true),
                _ => continue,
            };
            let Some((name, ptr, _)) = calls.cells.get(&cell) else { continue };
            if calls.statements.iter().any(|&(a, b, _)| (a..b).contains(&insn.addr)) { continue; }
            let ty = self.types.iter().find(|ty| ty.name == *name)?;
            if *ptr != pointer || raw(code, i+1)? != [if pointer { 6 } else { 0x1e }] || raw(code, i+2)? != [0x57] {
                return None;
            }
            let load = raw(code, i+3)?;
            let load = if pointer { load.strip_prefix(&[0x26])? } else { load };
            if !matches!(load, [0x8b, 0x7d, disp] if i64::from(*disp) == ty.link)
                && !(load == [0x8b, 0x3d] && ty.link == 0) { return None; }
            let mut at = i+4;
            let checked = if let Some((seg, offset)) = code.get(at)?.far_call {
                // mov cx,[di]; jcxz; add cx,[di+2]; jne; retf
                let pos = (seg*16+offset) as usize;
                if seg != system || image.image.get(pos..pos+10)? != b"\x8b\x0d\xe3\x06\x03\x4d\x02\x75\x01\xcb" {
                    return None;
                }
                at += 1;
                true
            } else { false };
            let &[0xff, 0x5d, disp] = raw(code, at)? else { return None };
            if !(8..128).contains(&disp) || disp % 4 != 0 { return None; }
            let target = ty.slots.get(usize::from((disp-8)/4))?;
            let method = self.methods.get(target)?;
            if !explicit_slots(slots.get(target)?, method).is_empty() { return None; }
            let (start, mut text) = match method.kind {
                MethodKind::Procedure => (i, format!("G{cell:04X}{}.{};", if pointer { "^" } else { "" }, method.name)),
                MethodKind::Destructor if pointer && i >= 2 && raw(code, i-2)? == [0xb0,1] && raw(code, i-1)? == [0x50] =>
                    (i-2, format!("Dispose(G{cell:04X}, {});", method.name)),
                _ => return None,
            };
            if checked { text = format!("{{$R+}} {text} {{$R-}}"); }
            calls.statements.push((code[start].addr, code[at].end(), text));
        }
        Some(calls)
    }
}

impl Calls {
    /// Keep the entire receiver and argument sequence available until
    /// `lift` replaces it, including any associated field read.
    pub(crate) fn reserve(&self, body: &[MInsn], sites: &mut HashSet<i64>) {
        for &(start, end, _) in &self.statements {
            sites.extend(body.iter().filter(|ins| (start..end).contains(&ins.addr)).map(|ins| ins.addr));
        }
    }

    /// Only replace complete, contiguous assembly runs without incoming labels.
    pub(crate) fn lift(&self, tape: &mut Vec<MirrorLine>) -> Option<()> {
        let mut edits = Vec::new();
        for &(start, end, ref text) in &self.statements {
            // 80186 immediates can be emitted as db, with a span but no insn.
            let first = tape.iter().position(|line| line.span.is_some_and(|(a, _)| a == start))?;
            let mut last = first;
            let mut cursor = start;
            while cursor < end {
                let line = tape.get(last)?;
                let (a, b) = line.span?;
                if a != cursor || b <= a || !line.defs.is_empty() || line.stmt { return None; }
                cursor = b;
                last += 1;
            }
            if cursor != end { return None; }
            edits.push((first, last, MirrorLine {
                text: format!("  {text}"), span: Some((start, end)), nbytes: end-start, stmt: true, ..Default::default()
            }));
        }
        edits.sort_by_key(|edit| edit.0);
        if edits.windows(2).any(|pair| pair[0].1 > pair[1].0) { return None; }
        for (first, last, line) in edits.into_iter().rev() { tape.splice(first..last, [line]); }
        Some(())
    }

    /// Split a reserved gap or combine adjacent scalar words, retaining
    /// the original offsets for the implicit method table prefix.
    pub(crate) fn declare(&self, fields: &mut Vec<String>) -> Option<()> {
        for (&cell, (name, pointer, size)) in &self.cells {
            let mut cursor = cell;
            let mut lines = Vec::new();
            for line in fields.iter() {
                let field = line.trim_start();
                let parsed = field.split_once(": ").and_then(|(id, rest)| {
                    if id.len() != 5 || !id.starts_with(['F','G']) { return None; }
                    let base = i64::from_str_radix(&id[1..], 16).ok()?;
                    let width = match rest.split_once(';')?.0 {
                        "Integer" | "Word" => 2,
                        "LongInt" => 4,
                        array if id.starts_with('F') => array.strip_prefix("array[0..")?.strip_suffix("] of Byte")?.parse::<u16>().ok()? as i64 + 1,
                        _ => return None,
                    };
                    Some((base, base+width))
                });
                let Some((base, end)) = parsed.filter(|&(base,end)| base < cell+size && end > cell) else {
                    lines.push(line.clone());
                    continue;
                };
                if base.max(cell) != cursor || (!field.starts_with('F') && (base < cell || end > cell+size)) {
                    return None;
                }
                if base < cell { lines.push(format!("  F{base:04X}: array[0..{}] of Byte;", cell-base-1)); }
                if cursor == cell { lines.push(format!("  G{cell:04X}: {}{name};", if *pointer { "^" } else { "" })); }
                cursor = end.min(cell+size);
                if end > cursor { lines.push(format!("  F{cursor:04X}: array[0..{}] of Byte;", end-cursor-1)); }
            }
            if cursor != cell+size { return None; }
            *fields = lines;
        }
        Some(())
    }
}
