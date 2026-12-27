//! Partial Pascal listings for checked TP 5.5 frames. Offsets in inline
//! fragments refer to the original image, before any source changes.
use std::collections::{BTreeMap, BTreeSet};

use crate::exe::MainCode;
use crate::mz::Mz;
use crate::s6::MInsn;
use crate::tp55_procs::Procedure;
use crate::tp55_result::{result_load_width, result_type};
use crate::tp55_context::Facts;

#[derive(Default)]
struct Context {
    procedures: BTreeMap<i64, usize>,
    functions: BTreeMap<i64, &'static str>,
    facts: Facts,
    graph: BTreeSet<i64>,
    unit: Option<i64>,
    table: Option<crate::tp55_pointer_table::Table>,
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
        ctx.facts.system = main.system_segment;
        ctx.facts.data.clone_from(&main.pre_entry);
        for p in procs {
            ctx.facts.near.insert(p.start, (p.pop / 2) as usize);
            if let Some(result) = result_type(&p.code) {
                ctx.facts.results.insert(p.start, result);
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
            if start == exe.cs {
                continue;
            }
            let bytes = &exe.image[start as usize * 16..(end as usize * 16).min(exe.image.len())];
            if Some(start) == main.system_segment {
                ctx.facts.helpers = crate::tp55_helpers::helper_names(bytes);
                for (off, shape) in crate::helpers::runtime_shape_offsets(bytes) {
                    if shape.name == "real_mul" && matches!(bytes.get(off as usize + 16..),
                        Some([0xe8, _, _, 0xcb, 0xe8, _, _, 0xcb, ..])) {
                        ctx.facts.helpers.insert(off + 16, "real_compare");
                    }
                    if let Some(name) = ["real_add", "real_sub", "real_mul", "real_div", "real_trunc", "text_write_close",
                        "random_limit", "randomize", "halt", "str_of_long", "str_of_char", "str_copy", "str_append", "str_delete"]
                        .into_iter().find(|&n| n == shape.name)
                    {
                        ctx.facts.helpers.entry(off).or_insert(name);
                    }
                }
                ctx.facts.helpers.extend(crate::tp55_heap::heap_names(bytes));
                ctx.facts.helpers.extend(crate::tp55_char_set::set_names(bytes));
                ctx.facts.helpers.extend(crate::tp55_random::random_names(bytes));
                ctx.facts.helpers.extend(crate::tp55_str_store::string_names(bytes));
                ctx.facts.helpers.extend(crate::tp55_str_format::format_names(bytes));
                continue;
            }
            let mut names = crate::tp55_crt::crt_names(bytes);
            if names.is_empty() {
                names = crate::tp55_graph::graph_names(bytes);
                if !names.is_empty() {
                    ctx.graph.insert(start);
                }
            }
            ctx.facts.names.extend(names.iter().map(|(&off, &name)| ((start, off), name)));
            for &(seg, off) in targets.range((start, 0)..=(start, 0xffff)) {
                if let Some(&name) = names.get(&off) {
                    ctx.facts.names.insert((seg, off), name);
                    if !matches!(name, "Delay" | "Sound" | "NoSound" | "ClrScr" | "ClrEol"
                        | "InsLine" | "DelLine" | "GotoXY" | "Window" | "NormVideo" | "HighVideo" | "LowVideo"
                        | "CloseGraph" | "ClearDevice" | "Rectangle" | "SetFillStyle" | "Line" | "Bar" | "SetColor")
                    {
                        continue;
                    }
                }
                if let Some(n) = crate::tp55_far_pop::far_pop(bytes, off).filter(|n| n % 2 == 0) {
                    ctx.facts.far.insert((seg, off), (n / 2) as usize);
                    if n >= 4 && copies_string(exe, main.system_segment, bytes, off as usize) {
                        ctx.facts.strings.insert((seg, off));
                    }
                }
            }
        }
        ctx
    }

    fn literal_call(&self, code: &[MInsn]) -> Option<(usize, String)> {
        let pool = &self.facts.pool;
        let last = code.iter().take(64).position(|i| i.reloc || i.branch_target.is_some())?;
        let call = &code[last];
        let target = call.far_call?;
        if !self.facts.strings.contains(&target) || !call.reloc || call.raw.first() != Some(&0x9a) {
            return None;
        }
        let (prefix, tail) = code.split_at(last.checked_sub(3)?);
        let [load, cs, di, ..] = tail else { return None };
        let (mut args, value) = if cs.raw == [0x0e] && di.raw == [0x57] {
            let &[0xbf, lo, hi] = load.raw.as_slice() else { return None };
            (crate::tp55_arg_math::arguments(prefix)?,
                pool.get(&i64::from(u16::from_le_bytes([lo, hi])))?.clone())
        } else {
            let start = prefix.iter().rposition(|i| i.mnemonic == "push").map_or(0, |i| i + 1);
            let (n, value, _) = crate::tp55_str_store::indexed(&code[start..last])?;
            if start + n != last { return None; }
            (crate::tp55_arg_math::arguments(&code[..start])?, value)
        };
        if args.len() + 2 != *self.facts.far.get(&target)? { return None; }
        args.push(value);
        let name = match self.facts.names.get(&target) {
            Some(&"OutTextXY") => "Graph.OutTextXY".to_string(),
            _ => format!("U{:04X}.P{:04X}", target.0, target.1),
        };
        Some((last + 1, format!("{name}({});", args.join(", "))))
    }

    fn computed_call(&self, code: &[MInsn]) -> Option<(usize, String)> {
        if let Some((n, random)) = crate::tp55_random::expression(code, &self.facts) {
            let [add, push, tail @ ..] = code.get(n..)? else { return None };
            if add.reloc || push.reloc || push.raw != [0x50] { return None; }
            let offset = match *add.raw.as_slice() {
                [0x40] => 1,
                [5, lo, hi] => i16::from_le_bytes([lo,hi]),
                _ => return None,
            };
            let last = tail.iter().position(|i| i.reloc || i.branch_target.is_some())?;
            let call = &tail[last];
            let target = call.far_call?;
            if !call.reloc || self.facts.strings.contains(&target) || offset < 1
                || code[..n+3+last].windows(2).any(|p| p[0].end() != p[1].addr)
            { return None; }
            let mut args = vec![format!("{random} + {offset}")];
            args.extend(crate::tp55_arg_math::arguments(&tail[..last])?);
            if self.facts.far.get(&target) != Some(&args.len()) { return None; }
            return Some((n + last + 3, format!("U{:04X}.P{:04X}({});", target.0, target.1, args.join(", "))));
        }
        let last = code.iter().take(64).position(|i| i.reloc || i.branch_target.is_some())?;
        if last == 0 { return None; }
        let call = &code[last];
        let (name, count) = match (call.raw.as_slice(), call.reloc, call.branch_target, call.far_call) {
            ([0xe8, _, _], false, Some(target), None) =>
                (format!("P{target:04X}"), *self.procedures.get(&target)?),
            ([0x9a, ..], true, None, Some((seg, off))) =>
                (format!("U{seg:04X}.P{off:04X}"), *self.facts.far.get(&(seg, off))?),
            _ => return None,
        };
        let args = crate::tp55_arg_math::arguments(&code[..last])?;
        if args.len() != count { return None; }
        let mut line = format!("{name}(");
        let mut width = line.len();
        for (i, arg) in args.iter().enumerate() {
            if i != 0 {
                if width + arg.len() > 96 {
                    line.push_str(",\n  ");
                    width = 2;
                } else {
                    line.push_str(", ");
                    width += 2;
                }
            }
            line.push_str(arg);
            width += arg.len();
        }
        Some((last + 1, format!("{line});")))
    }

    fn condition(&self, code: &[MInsn]) -> Option<(usize, String, i64)> {
        crate::tp55_if_test::condition(code)
            .or_else(|| crate::tp55_graph_args::condition(code, &self.facts))
            .or_else(|| crate::tp55_grid_test::condition(code, &self.facts))
            .or_else(|| crate::tp55_divmod::condition(code, &self.facts))
            .or_else(|| crate::tp55_byte_array::condition(code, &self.facts))
            .or_else(|| crate::tp55_indexed_test::condition(code, &self.facts))
            .or_else(|| crate::tp55_functions::condition(code, &self.facts))
            .or_else(|| crate::tp55_real_ops::condition(code, &self.facts))
            .or_else(|| crate::tp55_byte_test::condition(code, &self.facts))
            .or_else(|| crate::tp55_file_result::condition(code, &self.facts))
            .or_else(|| crate::tp55_char_set::condition(code, &self.facts))
            .or_else(|| crate::tp55_keyboard::condition(code, &self.facts))
    }

    // Consecutive comparisons with a shared failure edge form a
    // short-circuit conjunction.
    fn guard(&self, code: &[MInsn]) -> Option<(usize, String, usize)> {
        let (mut first, condition, skip) = self.condition(code)?;
        // (a and b) or (c and d): the first failure reaches c,
        // the second success enters the body and both final tests
        // share a single failure edge.
        if let Some((b, inverse, yes)) = self.condition(&code[first..]) {
            if code[first + b - 1].end() == skip && yes > skip {
                let third = first + b;
                let Some((c, left, no)) = self.condition(&code[third..]) else {
                    let end = code.binary_search_by_key(&yes, MInsn::end).ok()? + 1;
                    return Some((third, format!("not ({condition}) or ({inverse})"), end));
                };
                let (d, right, exit) = self.condition(&code[third + c..])?;
                let body = third + c + d;
                if no == exit && code[body - 1].end() == yes {
                    let end = code.binary_search_by_key(&exit, MInsn::end).ok()? + 1;
                    let expr = format!("(({condition}) and not ({inverse})) or (({left}) and ({right}))");
                    return Some((body, expr, end));
                }
            }
        }
        let mut terms = vec![condition];
        let end = code.binary_search_by_key(&skip, MInsn::end).ok()? + 1;
        while terms.len() < 8 {
            let Some((n, next, target)) = self.condition(&code[first..end]) else { break };
            if target != skip { break; }
            terms.push(next);
            first += n;
        }
        let expr = if terms.len() == 1 { terms.pop()? } else {
            format!("({})", terms.join(") and ("))
        };
        Some((first, expr, end))
    }

    fn guarded_block(&self, code: &[MInsn]) -> Option<(usize, String, usize, usize)> {
        let (first, expr, end) = self.guard(code)?;
        let last = &code[end - 1];
        let looping = matches!(last.raw.first(), Some(0xeb | 0xe9))
            && last.branch_target == Some(code[0].addr) && !last.reloc;
        let stop = end - usize::from(looping);
        if first >= stop { return None; }
        let inside = code[first].addr..code[stop - 1].end();
        for i in &code[first..stop] {
            if i.raw.first() == Some(&0xe8) { continue; }
            if i.branch_target.is_some_and(|t| t != inside.end && !inside.contains(&t)) {
                return None;
            }
        }
        let header = if looping { format!("while {expr} do begin") } else { format!("if {expr} then begin") };
        Some((first, header, stop, end))
    }

    fn else_if(&self, code: &[MInsn]) -> Option<(usize, String, String, String, String)> {
        let (start, left, other) = self.guard(code)?;
        let jump = &code[other - 1];
        if start >= other - 1 || jump.reloc || !matches!(jump.raw.first(), Some(0xeb | 0xe9)) {
            return None;
        }
        let (second, right, length) = self.guard(&code[other..])?;
        let end = other + length;
        if jump.branch_target != Some(code[end - 1].end()) { return None; }
        let single = |slice: &[MInsn]| {
            let (n, text) = self.statement(slice)?;
            (n == slice.len()).then_some(text)
        };
        Some((end, left, single(&code[start..other - 1])?, right,
            single(&code[other + second..end])?))
    }

    fn statement(&self, code: &[MInsn]) -> Option<(usize, String)> {
        let (count, text) = self.match_statement(code)?;
        let last = &code[count - 1];
        if (last.raw.first() == Some(&0xe8) || last.far_call.is_some_and(|target|
            Some(target.0) != self.facts.system && !self.facts.names.contains_key(&target)))
            && !discarded_ax(&code[count..])
        {
            return None;
        }
        Some((count, text))
    }

    fn match_statement(&self, code: &[MInsn]) -> Option<(usize, String)> {
        if code.is_empty() { return None; }
        let code = &code[..code.len().min(128)];
        let facts = &self.facts;
        let matchers: &[fn(&[MInsn], &Facts) -> Option<(usize, String)>] = &[
            crate::tp55_graph_args::statement,
            crate::tp55_ptr_store::statement,
            crate::tp55_real_array::statement,
            crate::tp55_char_edit::statement,
            crate::tp55_char_edit::char_argument,
            crate::tp55_byte_array::statement,
            crate::tp55_text_io::statement,
            crate::tp55_str_concat::statement,
            crate::tp55_keyboard::statement,
            crate::tp55_graph_init::statement,
            crate::tp55_put_image::statement,
            crate::tp55_heap::statement,
            crate::tp55_halt::statement,
            crate::tp55_file_io::statement,
            crate::tp55_typed_io::statement,
            crate::tp55_str_store::statement,
            crate::tp55_str_format::statement,
            crate::tp55_str_calls::statement,
            crate::tp55_random::statement,
            crate::tp55_bool_result::statement,
            crate::tp55_grid_copy::statement,
            crate::tp55_grid::statement,
            crate::tp55_indexed::statement,
            crate::tp55_real_store::statement,
            crate::tp55_real_ops::statement,
            crate::tp55_scaled::statement,
            crate::tp55_sums::statement,
            crate::tp55_functions::statement,
            crate::tp55_divmod::statement,
            crate::tp55_math::statement,
        ];
        if let Some(found) = matchers.iter().find_map(|matcher| matcher(code, facts)) {
            return Some(found);
        }
        if let Some(found) = self.literal_call(code)
            .or_else(|| crate::tp55_scalar::assignment(code))
            .or_else(|| crate::tp55_compare_result::call_result(code, &self.functions))
            .or_else(|| crate::tp55_increment::increment(code))
        {
            return Some(found);
        }
        let (count, mut text) = crate::tp55_calls::direct_call(code, &self.procedures)
            .or_else(|| crate::tp55_far_calls::direct_far_call(code, &self.facts.far))
            .or_else(|| self.computed_call(code))?;
        if let Some((seg, off)) = code[count - 1].far_call {
            if self.facts.strings.contains(&(seg, off)) {
                return None;
            }
            if let Some(name) = self.facts.names.get(&(seg, off)) {
                let unit = if self.graph.contains(&seg) { "Graph" } else { "Crt" };
                text = text.replace(&format!("U{seg:04X}.P{off:04X}"), &format!("{unit}.{name}"));
            }
        }
        Some((count, text))
    }
}

// A stack argument setup can leave AX live. In particular MOV CX,imm
// precedes both shifts of the returned value and signed multiplication.
fn discarded_ax(code: &[MInsn]) -> bool {
    // Track the two halves separately: overwriting AL leaves AH live.
    // Follow both paths until each overwrites the result or exits.
    let mut pending = vec![(0, 3u8)];
    let mut seen = BTreeSet::new();
    while let Some((index, mut live)) = pending.pop() {
        if index == code.len() || live == 0 || !seen.insert((index, live)) { continue; }
        if seen.len() > 128 { return false; }
        let i = &code[index];
        match i.raw.as_slice() {
            [0xb8 | 0xa1 | 0xe8 | 0x9a, ..] | [0x31 | 0x33, 0xc0]
            | [0x8b, 0x06 | 0x46 | 0x85 | 0x86, ..] => continue,
            [0xa0 | 0xb0, ..] | [0x8a, 0x46 | 0x86 | 6, ..] => live &= 2,
            [0x30, 0xe4] => live &= 1,
            [0x3c | 0xa2, ..] | [8, 0xc0] if live & 1 == 0 => {}
            [0x80 | 0x81 | 0x83, 0x3e | 0x7e | 0xbe, ..] | [0xff, 0xb5, ..]
            | [0x8d | 0x8b, 0x7e | 0xbe | 0x3e, ..] | [0xd1, 0xe7]
            | [0xb9..=0xbf, ..] | [0x51..=0x57 | 0x0e | 0x16 | 0x1e]
            | [0xc6 | 0xc7 | 0xff, 0x06 | 0x46 | 0x86 | 0x36 | 0x76 | 0xb6 | 0x4e | 0x8e, ..] => {}
            [op @ (0x70..=0x7f | 0xeb | 0xe9), ..] => {
                let Some(target) = i.branch_target else { return false };
                if target != code.last().unwrap().end() {
                    let Ok(j) = code.binary_search_by_key(&target, |j| j.addr) else { return false };
                    pending.push((j, live));
                }
                if *op >= 0xe9 { continue; }
            }
            _ => return false,
        }
        pending.push((index + 1, live));
    }
    true
}

/// Only the exact result slot at the left of an assignment denotes the
/// function. In particular a Real result occupies more than one word.
fn result_statement(statement: String, result: Option<&str>, name: &str) -> String {
    let prefix = match result {
        Some("Integer") => "L0002 := ",
        Some("Boolean" | "Byte") => "L0001 := ",
        _ => return statement,
    };
    let Some(value) = statement.strip_prefix(prefix) else { return statement };
    let value = match (result, value) {
        (Some("Boolean"), "0;") => "False;",
        (Some("Boolean"), "1;") => "True;",
        _ => value,
    };
    format!("{name} := {value}")
}

fn string_copy(ctx: &Context, p: &Procedure) -> bool {
    let Some(prefix) = p.code.get(..9) else { return false };
    if p.locals < 256 || p.pop < 4 || !ctx.unit.is_some_and(|s| ctx.facts.strings.contains(&(s, p.start))) {
        return false;
    }
    let Some((seg, off)) = prefix[8].far_call else { return false };
    prefix[8].reloc && Some(seg) == ctx.facts.system
        && ctx.facts.helpers.get(&off) == Some(&"str_insert")
        && prefix[..8].iter().flat_map(|i| i.raw.iter().copied()).eq(
            [0xc4, 0x7e, 6, 6, 0x57, 0x8d, 0xbe, 0, 0xff, 0x16, 0x57, 0xb8, 0xff, 0, 0x50])
        && !p.code[9..].iter().any(|i| {
            i.branch_target.is_some_and(|t| t < prefix[8].end() && t >= prefix[0].addr)
                || matches!(i.raw.as_slice(), [0x88..=0x8f | 0xc4..=0xc7 | 0xff, m, 6..=9, ..] if m & 0xc7 == 0x46)
        })
}

fn render_case(ctx: &Context, code: &[MInsn], result: Option<&str>, name: &str, depth: usize)
    -> Option<(usize, Vec<String>)>
{
    let (selector, arms, end) = crate::tp55_case_arms::case_arms(code).or_else(|| {
        let call = code.first()?;
        if call.reloc && call.far_call.is_some_and(|t| ctx.facts.names.get(&t) == Some(&"ReadKey")) {
            let (arms, end) = crate::tp55_case_arms::byte_arms(code)?;
            return Some(("Ord(Crt.ReadKey)".into(), arms, end));
        }
        let (n, selector) = crate::tp55_random::expression(code, &ctx.facts)
            .or_else(|| crate::tp55_grid::expression(code))
            .or_else(|| crate::tp55_math::expression(code))?;
        let (arms, end) = crate::tp55_case_arms::arms(code, n)?;
        Some((selector, arms, end))
    })?;
    let mut lines = vec![format!("case {selector} of")];
    for (label, first, last) in arms {
        let statements = complete_arm(ctx, &code[first..last], result, name, depth + 1)?;
        if label.is_empty() {
            lines.push("else".into());
        } else {
            lines.push(format!("  {label}: begin"));
        }
        lines.extend(statements.iter().map(|s| format!("    {s}")));
        if !label.is_empty() { lines.push("  end;".into()); }
    }
    lines.push("end;".into());
    Some((end, lines))
}

fn branches(ctx: &Context, code: &[MInsn]) -> Option<(usize, String, usize, usize, usize)> {
    let (first, expr, other) = ctx.guard(code)?;
    let jump = code.get(other.checked_sub(1)?)?;
    if first >= other - 1 || jump.reloc || !matches!(jump.raw.first(), Some(0xeb | 0xe9)) {
        return None;
    }
    let end = code.binary_search_by_key(&jump.branch_target?, MInsn::end).ok()? + 1;
    (end > other).then_some((first, expr, other - 1, other, end))
}

fn complete_arm(ctx: &Context, mut code: &[MInsn], result: Option<&str>, name: &str, depth: usize)
    -> Option<Vec<String>>
{
    if depth > 8 { return None; }
    let mut out = Vec::new();
    while !code.is_empty() {
        if let Some((slot, low, high, first, last, end)) = crate::tp55_dyn_for::for_loop(code) {
            out.push(format!("for L{:04X} := {low} to {high} do begin", -slot));
            let inner = complete_arm(ctx, &code[first..last], result, name, depth + 1)?;
            out.extend(inner.iter().map(|s| format!("  {s}")));
            out.push("end;".into());
            code = &code[end..];
        } else if let Some((slot, low, high, first, last, end)) = crate::tp55_for_loop::for_loop(code) {
            let direction = if low > high { "downto" } else { "to" };
            out.push(format!("for L{:04X} := {low} {direction} {high} do begin", -slot));
            let inner = complete_arm(ctx, &code[first..last], result, name, depth + 1)?;
            out.extend(inner.iter().map(|s| format!("  {s}")));
            out.push("end;".into());
            code = &code[end..];
        } else if let Some((end, lines)) = render_case(ctx, code, result, name, depth) {
            out.extend(lines);
            code = &code[end..];
        } else if let Some((stop, expr, end)) = crate::tp55_repeat::repeat_loop(code) {
            out.push("repeat".into());
            let inner = complete_arm(ctx, &code[..stop], result, name, depth + 1)?;
            out.extend(inner.iter().map(|s| format!("  {s}")));
            out.push(format!("until {expr};"));
            code = &code[end..];
        } else if let Some((first, expr, last, other, end)) = branches(ctx, code) {
            let yes = complete_arm(ctx, &code[first..last], result, name, depth + 1)?;
            let no = complete_arm(ctx, &code[other..end], result, name, depth + 1)?;
            out.push(format!("if {expr} then begin"));
            out.extend(yes.iter().map(|s| format!("  {s}")));
            out.push("end else begin".into());
            out.extend(no.iter().map(|s| format!("  {s}")));
            out.push("end;".into());
            code = &code[end..];
        } else if let Some((first, header, stop, end)) = ctx.guarded_block(code) {
            out.push(header);
            let inner = complete_arm(ctx, &code[first..stop], result, name, depth + 1)?;
            out.extend(inner.iter().map(|s| format!("  {s}")));
            out.push("end;".into());
            code = &code[end..];
        } else {
            let (n, statement) = ctx.statement(code)?;
            out.extend(result_statement(statement, result, name).lines().map(str::to_owned));
            code = code.get(n..)?;
        }
    }
    Some(out)
}

fn emit_body(ctx: &mut Context, p: &Procedure, lines: &mut Vec<String>) -> usize {
    let result = result_type(&p.code);
    let name = format!("P{:04X}", p.start);
    let string = ctx.unit.is_some_and(|seg| ctx.facts.strings.contains(&(seg, p.start)));
    let params = if p.pop == 0 {
        String::new()
    } else {
        let base = if ctx.unit.is_some() { 6 } else { 4 };
        let first = if string { 2 } else { 0 };
        let args = (first..p.pop / 2).rev().map(|i| format!("A{:04X}", base + 2 * i)).collect::<Vec<_>>();
        let mut groups = Vec::new();
        if !args.is_empty() { groups.push(format!("{}: Integer", args.join(", "))); }
        if string { groups.push("A0006: String".into()); }
        format!("({})", groups.join("; "))
    };
    lines.push(match result {
        Some(ty) => format!("function {name}{params}: {ty};"),
        None => format!("procedure {name}{params};"),
    });
    let copy = string && result.is_none() && string_copy(ctx, p);
    let skip = if copy { 9 } else { 0 };
    let hidden = if copy { 256 } else { 0 };
    let drain = crate::tp55_keyboard::statement(&p.code, &ctx.facts)
        .is_some_and(|(n, _)| n == 14 && p.locals >= 256 && p.code[3].raw[2..] == (-p.locals as i16).to_le_bytes());
    let edits = p.code.iter().enumerate().find_map(|(i, _)| crate::tp55_char_edit::edited(&p.code[i..], &ctx.facts));
    // A single Char, aligned value string and trailing word followed by
    // the two 256-byte temporaries of the verified append.
    let edit_frame = edits.filter(|&(s,k)| k == 1 && s == (k + 1) / 2 * 2 + 256
        && p.locals == i64::from(s) + 2 + 2 * 256 && result.is_none());
    let vars = match ctx.table.as_ref().filter(|t| t.owner == p.start
        && (p.locals == hidden + 130 || (copy && p.locals == hidden + 386
            && p.code.iter().enumerate().any(|(i, _)| crate::tp55_str_concat::statement(&p.code[i..], &ctx.facts).is_some())))) {
        Some(t) => t.locals.clone(),
        None if drain => crate::tp55_frame_vars::declarations(&p.code[14..], p.locals - 256, result),
        None if edit_frame.is_some() => {
            let (s,k) = edit_frame.unwrap();
            vec![format!("L{k:04X}: Char;"), format!("L{s:04X}: String;"), format!("L{:04X}: Integer;", s+2)]
        }
        None => {
            let mut vars = crate::tp55_frame_vars::declarations(&p.code[skip..], p.locals,
                if copy { Some("String") } else { result });
            let size = crate::tp55_dyn_for::explicit_size(&p.code, p.locals);
            for depth in (size + 1..=p.locals).rev().step_by(2) {
                if !vars.last().is_some_and(|s| *s == format!("L{depth:04X}: Integer;")) { break; }
                vars.pop();
            }
            vars
        }
    };
    ctx.facts.real_locals = vars.iter().filter_map(|s| {
        i64::from_str_radix(s.strip_prefix('L')?.strip_suffix(": Real;")?, 16).ok()
    }).collect();
    if !vars.is_empty() {
        lines.push("var".into());
        lines.extend(vars.into_iter().map(|s| format!("  {s}")));
    }
    lines.push("begin".into());
    let first_line = lines.len();
    let body = &p.code[skip..p.code.len() - result_load_width(&p.code)];
    let targets: BTreeSet<_> = p.code.iter().filter(|i| i.mnemonic != "call")
        .filter_map(|i| i.branch_target).collect();
    let mut pos = 0;
    let mut pending = Vec::new();
    let mut lifted = 0;
    let mut loops = Vec::<(usize, usize, i64, String)>::new();
    while pos < body.len() {
        if let Some(&(last, end, _, ref close)) = loops.last() {
            if pos == last {
                lines.extend(crate::main_text::render_data_inline(&pending, &"  ".repeat(loops.len() + 1)));
                pending.clear();
                lines.push(format!("{}{close}", "  ".repeat(loops.len())));
                loops.pop();
                pos = end;
                continue;
            }
        }
        let indent = "  ".repeat(loops.len() + 1);
        let code = &body[pos..loops.last().map_or(body.len(), |l| l.0)];
        let counted = crate::tp55_for_loop::for_loop(code).map(|(slot, low, high, first, last, end)| {
            (slot, low.to_string(), high.to_string(), first, last, end, low > high)
        }).or_else(|| crate::tp55_dyn_for::for_loop(code)
            .map(|(slot, low, high, first, last, end)| (slot, low, high, first, last, end, false)))
            .or_else(|| crate::tp55_dyn_for::descending(code)
                .map(|(slot, low, high, first, last, end)| (slot, low, high, first, last, end, true)));
        if let Some((slot, low, high, first, last, end, down)) = counted {
            let inside = code[0].addr + 1..code[end - 1].end();
            let external = body[..pos].iter().chain(&body[pos + end..])
                .any(|i| i.branch_target.is_some_and(|t| inside.contains(&t)));
            let outer_repeat = targets.contains(&code[0].addr)
                && crate::tp55_repeat::keyboard_loop(code, &ctx.facts).is_some_and(|(test, _, stop)| {
                    test >= end && !body[..pos].iter().chain(&body[pos + stop..])
                        .any(|i| i.branch_target.is_some_and(|t| (code[0].addr + 1..code[stop - 1].end()).contains(&t)))
                });
            if !external && !outer_repeat && -slot <= p.locals && loops.len() < 32 && !loops.iter().any(|l| l.2 == slot) {
                lines.extend(crate::main_text::render_data_inline(&pending, &indent));
                pending.clear();
                let direction = if down { "downto" } else { "to" };
                lines.push(format!("{indent}for L{:04X} := {low} {direction} {high} do begin", -slot));
                loops.push((pos + last, pos + end, slot, "end;".into()));
                pos += first;
                lifted += first + end - last;
                continue;
            }
        }
        let closed = |end: usize| {
            let inside = code[0].addr + 1..code[end - 1].end();
            !body[..pos].iter().chain(&body[pos + end..])
                .any(|i| i.branch_target.is_some_and(|t| inside.contains(&t)))
        };
        if loops.len() < 32 && targets.contains(&code[0].addr) {
            let post = crate::tp55_repeat::repeat_loop(code)
                .or_else(|| crate::tp55_repeat::keyboard_loop(code, &ctx.facts))
                .or_else(|| code.iter().take(4096).enumerate().skip(1).find_map(|(i, ins)| {
                    if ins.far_call.is_none() { return None; }
                    let (n, expr, target) = crate::tp55_keyboard::until(&code[i..], &ctx.facts)?;
                    (target == code[0].addr && !targets.contains(&ins.addr)).then_some((i, expr, i + n))
                }));
            if let Some((last, expr, end)) = post.filter(|x| closed(x.2)) {
                lines.extend(crate::main_text::render_data_inline(&pending, &indent));
                pending.clear();
                lines.push(format!("{indent}repeat"));
                loops.push((pos + last, pos + end, 0, format!("until {expr};")));
                lifted += end - last;
                continue;
            }
        }
        let arm = |rest: &[MInsn]| complete_arm(ctx, rest, result, &name, 0);
        if let Some((end, rendered)) = render_case(ctx, code, result, &name, 0).filter(|x| closed(x.0)) {
            lines.extend(crate::main_text::render_data_inline(&pending, &indent));
            pending.clear();
            lines.extend(rendered.iter().map(|s| format!("{indent}{s}")));
            pos += end;
            lifted += end;
            continue;
        }
        let branches = crate::tp55_if_else::branches(code).or_else(||
            crate::tp55_if_else::from_condition(code, ctx.condition(code)?)).or_else(|| branches(ctx, code));
        if let Some((first, expr, last, other, end)) = branches {
            if closed(end) {
                if let (Some(yes), Some(no)) = (arm(&code[first..last]), arm(&code[other..end])) {
                    lines.extend(crate::main_text::render_data_inline(&pending, &indent));
                    pending.clear();
                    lines.push(format!("{indent}if {expr} then begin"));
                    lines.extend(yes.iter().map(|s| format!("{indent}  {s}")));
                    lines.push(format!("{indent}end else begin"));
                    lines.extend(no.iter().map(|s| format!("{indent}  {s}")));
                    lines.push(format!("{indent}end;"));
                    pos += end;
                    lifted += end;
                    continue;
                }
            }
        }
        if let Some((end, left, yes, right, no)) = ctx.else_if(code).filter(|x| closed(x.0)) {
            lines.extend(crate::main_text::render_data_inline(&pending, &indent));
            pending.clear();
            let yes = result_statement(yes, result, &name);
            lines.push(format!("{indent}if {left} then begin"));
            lines.push(format!("{indent}  {yes}"));
            lines.push(format!("{indent}end else if {right} then begin"));
            lines.push(format!("{indent}  {}", result_statement(no, result, &name)));
            lines.push(format!("{indent}end;"));
            pos += end;
            lifted += end;
            continue;
        }
        if let Some((n, expr, skip)) = ctx.condition(code) {
            if let Some((m, statement)) = ctx.statement(&code[n..]) {
                if code[n + m - 1].end() == skip && !code[1..n + m].iter().any(|i| targets.contains(&i.addr)) {
                    lines.extend(crate::main_text::render_data_inline(&pending, &indent));
                    pending.clear();
                    lines.push(format!("{indent}if {expr} then"));
                    lines.push(format!("{indent}  {}", result_statement(statement, result, &name)));
                    pos += n + m;
                    lifted += n + m;
                    continue;
                }
            }
        }
        if let Some((n, text)) = crate::tp55_keyboard::statement(code, &ctx.facts)
            .filter(|(n, _)| *n == 14 && closed(*n))
        {
            lines.extend(crate::main_text::render_data_inline(&pending, &indent));
            pending.clear();
            lines.push(format!("{indent}{text}"));
            lifted += n;
            pos += n;
            continue;
        }
        if loops.len() < 32 {
            if let Some((first, header, stop, end)) = ctx.guarded_block(code).filter(|x| closed(x.3)) {
                lines.extend(crate::main_text::render_data_inline(&pending, &indent));
                pending.clear();
                lines.push(format!("{indent}{header}"));
                loops.push((pos + stop, pos + end, 0, "end;".into()));
                lifted += first + end - stop;
                pos += first;
                continue;
            }
        }
        let found = ctx.statement(code).filter(|(count, _)| {
            if !code[1..*count].iter().any(|i| targets.contains(&i.addr)) {
                return true;
            }
            // A materialized Boolean contains its own internal branches.
            let inside = code[0].addr + 1..code[*count - 1].end();
            !body[..pos].iter().chain(&body[pos + count..])
                .any(|i| i.branch_target.is_some_and(|t| inside.contains(&t)))
        });
        if let Some((count, statement)) = found {
            lines.extend(crate::main_text::render_data_inline(&pending, &indent));
            pending.clear();
            let text = result_statement(statement, result, &name);
            lines.extend(text.lines().map(|line| format!("{indent}{line}")));
            lifted += count;
            pos += count;
        } else {
            pending.extend_from_slice(&code[0].raw);
            pos += 1;
        }
    }
    lines.extend(crate::main_text::render_data_inline(&pending, &"  ".repeat(loops.len() + 1)));
    while let Some((_, _, _, close)) = loops.pop() {
        lines.push(format!("{}{close}", "  ".repeat(loops.len() + 1)));
    }
    if let Some((s, key)) = edits {
        let var = format!("L{s:04X}");
        for line in &mut lines[first_line..] {
            if line.contains('\'') { continue; }
            *line = line.replace(&format!("Ord({var})"), &format!("Length({var})"))
                .replace(&format!("{var} := 0;"), &format!("{var} := '';"))
                .replace(&format!("({var} < "), &format!("(Length({var}) < "));
            if edit_frame.is_some() {
                for op in ["=", "<>"] {
                    let test = format!("L{key:04X} {op} ");
                    if line.split_once(&test).is_some_and(|(_,r)| r.starts_with(|c: char| c.is_ascii_digit())) {
                        *line = line.replace(&test, &format!("{test}#"));
                    }
                }
            }
        }
    }
    if copy {
        for line in &mut lines[first_line..] {
            // Generated identifiers outside quoted Pascal strings only.
            if line.contains("L0100") {
                *line = line.split('\'').enumerate().map(|(i, s)| {
                    if i % 2 == 0 { s.replace("L0100", "A0006") } else { s.to_owned() }
                }).collect::<Vec<_>>().join("'");
            }
        }
    }
    lines.push("end;".into());
    lifted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_halves_of_ax_must_be_dead_on_each_path() {
        let decode = |raw: &[u8]| crate::s6::disassemble_rs(raw, 0, &Default::default());
        assert!(!discarded_ax(&decode(b"\x8a\x46\xfe\x50")));
        assert!(discarded_ax(&decode(b"\x8a\x46\xfe\x30\xe4\x50")));
        assert!(!discarded_ax(&decode(b"\x75\x02\x31\xc0\x50")));
        assert!(discarded_ax(&decode(b"\x75\x02\x31\xc0\xb8\x01\x00\x50")));
    }

    #[test]
    fn cx_setup_preserves_a_return_value() {
        for op in [[0xd3, 0xe0], [0xf7, 0xe9], [0xd3, 0xe8]] {
            let code = crate::s6::disassemble_rs(&[0xb9, 5, 0, op[0], op[1]], 0, &Default::default());
            assert!(!discarded_ax(&code));
        }
    }

    #[test]
    fn result_slots_follow_width() {
        let render = |ty, s: &str| result_statement(s.to_owned(), Some(ty), "F");
        assert_eq!(render("Boolean", "L0001 := 1;"), "F := True;");
        assert_eq!(render("Byte", "L0001 := 1;"), "F := 1;");
        assert_eq!(render("Integer", "L0002 := 2;"), "F := 2;");
        assert_eq!(render("Real", "L0001 := 1;"), "L0001 := 1;");
    }
}

fn unit_sources(exe: &Mz, main: &MainCode, procs: &[Procedure], ctx: &mut Context, map: &mut String)
    -> BTreeMap<String, String>
{
    let mut files = BTreeMap::new();
    let (Some(system), Some(check)) = (main.system_segment, crate::tp55_frame::stack_check(main))
        else { return files };
    let relocs = exe.reloc_linear();
    // Near addresses are local to the new segment.
    ctx.procedures.clear();
    ctx.functions.clear();
    ctx.facts.near.clear();
    ctx.facts.results.clear();
    for (seg, end) in exe.relocation_segment_ranges() {
        if seg == exe.cs || seg >= system || ctx.facts.names.keys().any(|k| k.0 == seg) {
            continue;
        }
        let entries: BTreeSet<_> = procs.iter().flat_map(|p| &p.code).chain(&main.instructions)
            .filter(|i| i.reloc).filter_map(|i| i.far_call)
            .filter_map(|(s, off)| (s == seg).then_some(off)).collect();
        if entries.is_empty() { continue; }
        let base = seg * 16;
        let Some(data) = exe.image.get(base as usize..(end * 16) as usize) else { continue };
        let local = relocs.iter().filter(|&&at| (base..end * 16).contains(&at))
            .map(|&at| at - base).collect();
        let Some(routines) = crate::tp55_unit_spans::routines(data, &local, &entries, system, check)
            else { continue };
        if routines.iter().any(|p| p.pop > 128) { continue; }
        ctx.unit = Some(seg);
        ctx.facts.data = data.to_vec();
        for target in routines.iter().flat_map(|p| &p.code).filter_map(|i| i.far_call) {
            let Some(name) = ctx.facts.names.get(&target) else { continue };
            let words = match *name {
                "SetColor" => 1,
                "SetFillStyle" => 2,
                "Line" | "Rectangle" | "Bar" | "OutTextXY" => 4,
                _ => continue,
            };
            ctx.facts.far.insert(target, words);
            if *name == "OutTextXY" { ctx.facts.strings.insert(target); }
        }
        let mut lines = vec!["{ TP 5.5 unit. Names and storage inferred from machine code. }".into(),
            format!("unit U{seg:04X};"), "interface".into()];
        let mut bodies = vec!["implementation".into()];
        if routines.iter().flat_map(|p| &p.code).any(|i| i.far_call.is_some_and(|(s, _)| ctx.graph.contains(&s))) {
            bodies.push("uses Graph;".into());
        }
        ctx.table = crate::tp55_pointer_table::infer(&routines, &ctx.facts);
        if let Some(table) = &ctx.table { bodies.extend(table.globals.iter().cloned()); }
        let mut cursor = 0;
        for p in &routines {
            ctx.facts.pool = crate::tp55_strings::string_literals(data, cursor, p.start, &p.code)
                .unwrap_or_default();
            if cursor < p.start && ctx.facts.pool.is_empty() {
                bodies.push(format!("{{ CS:{cursor:04X} pre-procedure bytes }}"));
                bodies.extend(crate::main_text::render_data_inline(&data[cursor as usize..p.start as usize], "  "));
            }
            let header = bodies.len();
            let count = emit_body(ctx, p, &mut bodies);
            lines.push(bodies[header].clone());
            let implicit = if string_copy(ctx, p) && result_type(&p.code).is_none() { 9 } else { 0 };
            map.push_str(&format!("U{seg:04X}.P{:04X} matched={count} total={} implicit={implicit}\n", p.start, p.code.len()));
            cursor = p.end;
        }
        lines.extend(bodies);
        let padding = &data[cursor as usize..];
        if padding.len() >= 16 || padding.iter().any(|&b| b != 0) {
            lines.extend(crate::main_text::render_data_inline(padding, "  "));
        }
        lines.push("end.".into());
        files.insert(format!("U{seg:04X}.PAS"), lines.join("\n") + "\n");
    }
    files
}

pub(crate) fn emit(exe: &Mz, main: &MainCode, procs: &[Procedure], lines: &mut Vec<String>, map: &mut String)
    -> BTreeMap<String, String>
{
    let mut ctx = Context::new(exe, main, procs);
    let mut unmatched = Vec::new();
    for i in &main.instructions {
        if let Some((s,o)) = i.far_call {
            if ctx.facts.names.get(&(s,o)) == Some(&"CloseGraph") {
                map.push_str(&format!("U{s:04X}.P{o:04X} Graph.CloseGraph\n"));
            }
        }
    }
    let checked = crate::tp55_frame::stack_check(main).is_some();
    if checked {
        lines.extend(crate::tp55_records::declarations(main, procs, &ctx.facts));
    }
    if let Some(system) = main.system_segment {
        for (off, name) in &ctx.facts.helpers {
            map.push_str(&format!("{system:04X}:{off:04X} System.{name}\n"));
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
            let set = start-cursor == 32 && p.code.windows(7).enumerate().any(|(i,w)| {
                w[2].raw == [0xbf,cursor as u8,(cursor >> 8) as u8]
                    && crate::tp55_char_set::condition(&p.code[i..],&ctx.facts).is_some()
            });
            let mut gap = vec![format!("{{ CS:{cursor:04X} pre-procedure bytes }}")];
            gap.extend(crate::main_text::render_data_inline(&main.pre_entry[cursor..start], "  "));
            if pool.is_empty() && !set { lines.extend(gap); }
            else { unmatched.push((lines.len(), gap)); }
        }
        if checked && p.pop <= 128 {
            ctx.facts.pool = pool;
            let lifted = emit_body(&mut ctx, p, lines);
            map.push_str(&format!("P{start:04X} lifted instructions={lifted}\n"));
        } else {
            lines.extend(crate::main_text::render_data_inline(&main.pre_entry[start..end], "  "));
        }
        cursor = end;
    }
    lines.extend(crate::main_text::render_data_inline(&main.pre_entry[cursor..], "  "));
    let code: Vec<_> = procs.iter().flat_map(|p| p.code.iter().cloned()).collect();
    let globals = crate::tp55_global_refs::globals(&code);
    for (offset, ty) in &globals {
        map.push_str(&format!("DS:{offset:04X} {ty}\n"));
    }
    let mut files = unit_sources(exe, main, procs, &mut ctx, map);
    let units = files.keys().filter_map(|s| s.strip_suffix(".PAS").map(str::to_owned)).collect::<Vec<_>>();
    if let Some((bound,main_end)) = crate::tp55_bind::program(lines,&units,&globals) {
        *lines = bound;
        if files.len() == 1 && ctx.table.is_some() {
            if let Some(unit) = files.values_mut().next() {
                crate::tp55_bind::unit_gap(unit,main_end);
            }
        }
    } else {
        for (index,gap) in unmatched.into_iter().rev() { lines.splice(index..index,gap); }
    }
    files
}
