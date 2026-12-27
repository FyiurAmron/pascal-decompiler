//! Partial Pascal listings for checked TP 5.5 frames. Offsets in inline
//! fragments refer to the original image, before any source changes.
use std::collections::{BTreeMap, BTreeSet};

use crate::exe::MainCode;
use crate::mz::Mz;
use crate::s6::MInsn;
use crate::tp55_procs::Procedure;
use crate::tp55_result::{result_load_width, result_type};

#[derive(Default)]
struct Context {
    procedures: BTreeMap<i64, usize>,
    functions: BTreeMap<i64, &'static str>,
    far: BTreeMap<(i64, i64), usize>,
    names: BTreeMap<(i64, i64), &'static str>,
    strings: BTreeSet<(i64, i64)>,
}

// A four-byte slot alone could be any pointer. Require the callee to
// copy the final argument into a local string with the System helper.
fn copies_string(exe: &Mz, system: Option<i64>, bytes: &[u8], offset: usize) -> bool {
    let Some(frame) = bytes.get(offset..offset + 35) else { return false };
    if !frame.starts_with(&[0x55, 0x89, 0xe5, 0xb8])
        || frame[15..31] != [0xc4, 0x7e, 6, 6, 0x57, 0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0xb8, 0xff, 0, 0x50, 0x9a]
    {
        return false;
    }
    let seg = u16::from_le_bytes([frame[33], frame[34]]);
    let off = u16::from_le_bytes([frame[31], frame[32]]);
    let at = usize::from(seg) * 16 + usize::from(off);
    Some(i64::from(seg)) == system && exe.image.get(at..).is_some_and(|s|
        s.starts_with(&[0xfc, 0x8b, 0xdc, 0x8c, 0xda, 0x36, 0xc5, 0x77, 10, 0x36, 0xc4, 0x7f, 6,
            0x36, 0x8b, 0x4f, 4, 0xac, 0x3a, 0xc1]))
}

impl Context {
    fn new(exe: &Mz, main: &MainCode, procs: &[Procedure]) -> Self {
        let mut ctx = Self::default();
        for p in procs {
            if let Some(result) = result_type(&p.code) {
                if p.pop == 0 {
                    ctx.functions.insert(p.start, result);
                }
            } else {
                ctx.procedures.insert(p.start, (p.pop / 2) as usize);
            }
        }
        let targets: BTreeSet<_> = procs.iter().flat_map(|p| &p.code)
            .filter(|i| i.reloc).filter_map(|i| i.far_call).collect();
        for (start, end) in exe.relocation_segment_ranges() {
            if start == exe.cs || Some(start) == main.system_segment {
                continue;
            }
            let bytes = &exe.image[start as usize * 16..(end as usize * 16).min(exe.image.len())];
            let names = crate::tp55_crt::crt_names(bytes);
            for &(seg, off) in targets.range((start, 0)..=(start, 0xffff)) {
                if let Some(&name) = names.get(&off) {
                    ctx.names.insert((seg, off), name);
                    if !matches!(name, "Delay" | "Sound" | "NoSound" | "ClrScr" | "ClrEol"
                        | "InsLine" | "DelLine" | "GotoXY" | "Window" | "NormVideo" | "HighVideo" | "LowVideo")
                    {
                        continue;
                    }
                }
                if let Some(n) = crate::tp55_far_pop::far_pop(bytes, off).filter(|n| n % 2 == 0) {
                    ctx.far.insert((seg, off), (n / 2) as usize);
                    if n >= 4 && copies_string(exe, main.system_segment, bytes, off as usize) {
                        ctx.strings.insert((seg, off));
                    }
                }
            }
        }
        ctx
    }

    fn literal_call(&self, code: &[MInsn], pool: &BTreeMap<i64, String>) -> Option<(usize, String)> {
        if pool.is_empty() {
            return None;
        }
        let last = code.iter().take(64).position(|i| i.reloc || i.branch_target.is_some())?;
        let (prefix, tail) = code.split_at(last.checked_sub(3)?);
        let [load, cs, di, call, ..] = tail else { return None };
        let &[0xbf, lo, hi] = load.raw.as_slice() else { return None };
        if cs.raw != [0x0e] || di.raw != [0x57] || !call.reloc || call.raw.first() != Some(&0x9a) {
            return None;
        }
        let target = call.far_call?;
        let mut args = crate::tp55_calls::arguments(prefix)?;
        if !self.strings.contains(&target) || args.len() + 2 != *self.far.get(&target)? {
            return None;
        }
        args.push(pool.get(&i64::from(u16::from_le_bytes([lo, hi])))?.clone());
        Some((last + 1, format!("U{:04X}.P{:04X}({});", target.0, target.1, args.join(", "))))
    }

    fn statement(&self, code: &[MInsn]) -> Option<(usize, String)> {
        if let Some(found) = crate::tp55_scalar::assignment(code)
            .or_else(|| crate::tp55_compare_result::call_result(code, &self.functions))
            .or_else(|| crate::tp55_increment::increment(code))
        {
            return Some(found);
        }
        let (count, mut text) = crate::tp55_calls::direct_call(code, &self.procedures)
            .or_else(|| crate::tp55_far_calls::direct_far_call(code, &self.far))?;
        // A caller consuming the return register needs an expression.
        if let Some(next) = code.get(count) {
            if !matches!(next.raw.first()?, 0xb0..=0xbf | 0xc6 | 0xc7 | 0xe8 | 0x9a | 0x31 | 0xeb | 0xe9)
                && !matches!(next.raw.as_slice(), [0xff, 0x36 | 0x76 | 0xb6, ..])
            {
                return None;
            }
        }
        if let Some((seg, off)) = code[count - 1].far_call {
            if self.strings.contains(&(seg, off)) {
                return None;
            }
            if let Some(name) = self.names.get(&(seg, off)) {
                text = text.replace(&format!("U{seg:04X}.P{off:04X}"), &format!("Crt.{name}"));
            }
        }
        Some((count, text))
    }
}

fn emit_body(ctx: &Context, p: &Procedure, pool: &BTreeMap<i64, String>, lines: &mut Vec<String>) -> usize {
    let result = result_type(&p.code);
    let name = format!("P{:04X}", p.start);
    let params = if p.pop == 0 {
        String::new()
    } else {
        let args = (0..p.pop / 2).rev().map(|i| format!("A{:04X}", 4 + 2 * i)).collect::<Vec<_>>();
        format!("({}: Integer)", args.join(", "))
    };
    lines.push(match result {
        Some(ty) => format!("function {name}{params}: {ty};"),
        None => format!("procedure {name}{params};"),
    });
    lines.push("begin".into());
    let body = &p.code[..p.code.len() - result_load_width(&p.code)];
    let targets: BTreeSet<_> = p.code.iter().filter(|i| i.mnemonic != "call")
        .filter_map(|i| i.branch_target).collect();
    let mut pos = 0;
    let mut pending = Vec::new();
    let mut lifted = 0;
    let mut loops = Vec::<(usize, usize, i64)>::new();
    while pos < body.len() {
        if let Some(&(last, end, _)) = loops.last() {
            if pos == last {
                lines.extend(crate::main_text::render_data_inline(&pending, "  "));
                pending.clear();
                lines.push(format!("{}end;", "  ".repeat(loops.len())));
                loops.pop();
                pos = end;
                continue;
            }
        }
        let indent = "  ".repeat(loops.len() + 1);
        let code = &body[pos..loops.last().map_or(body.len(), |l| l.0)];
        if let Some((slot, low, high, first, last, end)) = crate::tp55_for_loop::for_loop(code) {
            let inside = code[0].addr + 1..code[end - 1].end();
            let external = body[..pos].iter().chain(&body[pos + end..])
                .any(|i| i.branch_target.is_some_and(|t| inside.contains(&t)));
            if !external && -slot <= p.locals && loops.len() < 32 && !loops.iter().any(|l| l.2 == slot) {
                lines.extend(crate::main_text::render_data_inline(&pending, &indent));
                pending.clear();
                let direction = if low > high { "downto" } else { "to" };
                lines.push(format!("{indent}for L{:04X} := {low} {direction} {high} do begin", -slot));
                loops.push((pos + last, pos + end, slot));
                pos += first;
                lifted += first + end - last;
                continue;
            }
        }
        if let Some((n, expr, skip)) = crate::tp55_if_test::condition(code) {
            if let Some((m, statement)) = ctx.statement(&code[n..]) {
                if code[n + m - 1].end() == skip && !code[1..n + m].iter().any(|i| targets.contains(&i.addr)) {
                    lines.extend(crate::main_text::render_data_inline(&pending, &indent));
                    pending.clear();
                    lines.push(format!("{indent}if {expr} then"));
                    lines.push(format!("{indent}  {statement}"));
                    pos += n + m;
                    lifted += n + m;
                    continue;
                }
            }
        }
        let found = ctx.literal_call(code, pool).or_else(|| ctx.statement(code)).filter(|(count, _)| {
            !code[1..*count].iter().any(|i| targets.contains(&i.addr))
        });
        if let Some((count, mut statement)) = found {
            lines.extend(crate::main_text::render_data_inline(&pending, &indent));
            pending.clear();
            if let Some(ty) = result {
                let slot = if ty == "Integer" { "L0002" } else { "L0001" };
                if let Some(value) = statement.strip_prefix(&format!("{slot} := ")) {
                    let value = match (ty, value) {
                        ("Boolean", "0;") => "False;",
                        ("Boolean", "1;") => "True;",
                        _ => value,
                    };
                    statement = format!("{name} := {value}");
                }
            }
            lines.push(format!("{indent}{statement}"));
            lifted += count;
            pos += count;
        } else {
            pending.extend_from_slice(&code[0].raw);
            pos += 1;
        }
    }
    lines.extend(crate::main_text::render_data_inline(&pending, "  "));
    lines.push("end;".into());
    lifted
}

pub(crate) fn emit(exe: &Mz, main: &MainCode, procs: &[Procedure], lines: &mut Vec<String>, map: &mut String) {
    let ctx = Context::new(exe, main, procs);
    let checked = crate::tp55_frame::stack_check(main).is_some();
    if let Some(system) = main.system_segment {
        if let Some(segment) = exe.image.get(system as usize * 16..) {
            for (off, name) in crate::tp55_helpers::helper_names(&segment[..segment.len().min(65536)]) {
                map.push_str(&format!("{system:04X}:{off:04X} System.{name}\n"));
            }
        }
    }
    let mut cursor = 0;
    for p in procs {
        let (start, end) = (p.start as usize, p.end as usize);
        let mut pool = BTreeMap::new();
        if cursor < start {
            if !(cursor as i64..p.start).any(|at| main.pre_entry_relocs.contains(&at)) {
                if let Some(strings) = crate::tp55_strings::string_literals(&main.pre_entry, cursor as i64, p.start, &p.code) {
                    pool = strings;
                    for (off, value) in &pool {
                        map.push_str(&format!("CS:{off:04X} {value}\n"));
                    }
                }
            }
            lines.push(format!("{{ CS:{cursor:04X} pre-procedure bytes }}"));
            lines.extend(crate::main_text::render_data_inline(&main.pre_entry[cursor..start], "  "));
        }
        if checked && p.pop <= 128 {
            let lifted = emit_body(&ctx, p, &pool, lines);
            map.push_str(&format!("P{start:04X} lifted instructions={lifted}\n"));
        } else {
            lines.extend(crate::main_text::render_data_inline(&main.pre_entry[start..end], "  "));
        }
        cursor = end;
    }
    lines.extend(crate::main_text::render_data_inline(&main.pre_entry[cursor..], "  "));
    let code: Vec<_> = procs.iter().flat_map(|p| p.code.iter().cloned()).collect();
    for (offset, ty) in crate::tp55_global_refs::globals(&code) {
        map.push_str(&format!("DS:{offset:04X} {ty}\n"));
    }
}
