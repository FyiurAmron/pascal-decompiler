//! Self-contained BPC /CP programs with procedures in the entry segment.
use super::{routines, Image, Main};
use crate::s1b::SpanCtx;
use crate::s6::MInsn;
use std::collections::HashMap;
use std::fmt::Write;
use std::path::Path;

pub(super) fn attributes(flags: usize) -> String {
    let mobility = if flags & 0x10 != 0 { "MOVEABLE" } else { "FIXED" };
    let load = if flags & 0x40 != 0 { "PRELOAD" } else { "DEMANDLOAD" };
    let discard = if flags & 0x1000 != 0 { "DISCARDABLE" } else { "PERMANENT" };
    format!("{{$C {mobility} {load} {discard}}}")
}

pub(super) fn directives(image: &Image, main: &Main) -> Option<String> {
    let stack = image.segments.get(&image.stack)?;
    if !stack.data || !stack.code.is_empty() { return None; }
    let mut text = format!("{{$M {},0,655360}}\n", stack.mem);
    if let Some(desc) = &image.description {
        if desc.len() <= 100 && !desc.contains(['{', '}']) && !desc.contains("*)")
            && !image.module_name.as_ref().is_some_and(|name| *desc == format!("{name}.EXE"))
        {
            writeln!(text, "{{$D {desc}}}").unwrap();
        }
    }
    let sign = |flag| if flag { '+' } else { '-' };
    writeln!(text, "{{$G{},S{}}}", sign(main.g_plus), sign(main.stack_check)).unwrap();
    writeln!(text, "{}", attributes(image.segments[&image.cs].flags)).unwrap();
    Some(text)
}

// Each procedure and the main block can have their own preceding literal pool.
fn literals(ctx: &mut SpanCtx, code: &[u8], mut at: i64, end: i64) -> Option<()> {
    ctx.run_order.clear();
    while at < end {
        let next = at + 1 + i64::from(*code.get(at as usize)?);
        if next > end { return None; }
        ctx.record_text.insert(at, code[at as usize + 1..next as usize].to_vec());
        ctx.run_order.push(at);
        at = next;
    }
    (at == end).then_some(())
}

fn block(
    text: &mut String, mut ctx: SpanCtx, body: Vec<MInsn>, returns: &HashMap<i64, i64>,
    procedure: Option<i64>,
) -> Option<()> {
    let mut slots = Vec::new();
    if let Some(start) = procedure {
        slots = ctx.params.get(&start)?.clone();
        let params = crate::unit_text::parameter_declarations(&slots, false, &Default::default());
        writeln!(text, "procedure P{start:04X}{params};").unwrap();
    }
    if let (Some(first), Some(last)) = (body.first(), body.last()) {
        ctx.body_start = first.addr;
        ctx.body_end = last.end();
        ctx.main_body = procedure.is_none();
        let span = crate::span_text::convert_linked_span(body, ctx, returns, slots, true).ok()?;
        if span.assembly_bytes != 0 || !span.labels.is_empty() || span.function_type.is_some() {
            return None;
        }
        if !span.declarations.is_empty() {
            if procedure.is_none() { return None; }
            text.push_str("var\n");
            for (name, ty, _) in span.declarations {
                writeln!(text, "  {name}: {ty};").unwrap();
            }
        }
        text.push_str("begin\n");
        for line in span.lines { writeln!(text, "{line}").unwrap(); }
    } else {
        text.push_str("begin\n");
    }
    text.push_str(if procedure.is_some() { "end;\n\n" } else { "end.\n" });
    Some(())
}

pub(super) fn program(image: &Image, main: &Main, path: &Path) -> Option<String> {
    if main.startup.len() != 1 || image.segments.values().filter(|s| !s.data).count() != 2 {
        return None;
    }
    let segment = image.segments.get(&image.cs)?;
    let code = &segment.code;
    if !code.starts_with(&(image.cs as u16).to_le_bytes()) || main.range.end != code.len() as i64 {
        return None;
    }
    let system = &image.segments.get(&main.system)?.code;
    let mut ctx = SpanCtx {
        paragraph: image.cs, system_seg: Some(main.system), g_plus: main.g_plus,
        compose: true, allow_temps: true, rtl_safe: true,
        ..Default::default()
    };
    ctx.helpers = crate::helpers::runtime_shape_offsets(system).into_iter().map(|(at, h)| {
        (at, crate::model::HelperMirror { name: h.name, pops: h.pops, framed: h.framed, note: h.note })
    }).collect();
    // Protected System changes both the InOutRes address and the branch
    // to the error handler. The zero test and load must use the same word.
    for (at, bytes) in system.windows(14).enumerate() {
        if matches!(bytes, [0x83, 0x3e, lo, hi, 0, 0x75, 1, 0xcb, 0xa1, a, b, 0xe9, _, _]
            if (lo, hi) == (a, b))
        {
            ctx.helpers.insert(at as i64, crate::model::HelperMirror {
                name: "io_check".into(), pops: 0, framed: false, note: "InOutRes check".into(),
            });
        }
    }
    if let Some((input, output)) = crate::runtime_operands::system_files(system) {
        ctx.variables.insert(input, ("Input".into(), "text".into()));
        ctx.variables.insert(output, ("Output".into(), "text".into()));
        ctx.standard_files = Some([input, output].into());
    }
    let helpers = ctx.helpers.iter().map(|(&at, h)| (at, h.name.clone())).collect();
    let routines = routines::discover(code, &segment.targets, &segment.relocs, main.range.clone(), image.ds);
    let mut returns = HashMap::new();
    for r in &routines {
        let (slots, _) = crate::param_recovery::recover_parameters(
            &r.instructions, r.return_bytes, r.far, &[], &Default::default(), &helpers, &[],
        ).ok()?;
        if slots.iter().any(|s| s.is_link || s.is_result) { return None; }
        ctx.params.insert(r.start, slots);
        ctx.spans.push(r.start);
        returns.insert(r.start, r.return_bytes);
    }
    let name = crate::artifact::pascal_identifier(path, 'P', "Prog");
    let mut text = format!("program {name};\n");
    text.push_str(&directives(image, main)?);
    let sign = |flag| if flag { '+' } else { '-' };
    let mut at = 2;
    for r in routines {
        literals(&mut ctx, code, at, r.start)?;
        // Discovery keeps stack checks in the body. Now that System is
        // known, distinguish the check and local allocation from user code.
        let insns = crate::s6::disassemble_rs(
            code.get(r.start as usize..r.end as usize)?, r.start, &segment.relocs,
        );
        let shell = crate::exe::split_span_shell(&insns, r.start, r.end, Some(main.system))?;
        let middle = crate::exe::span_middle(&insns, r.start, &shell, true)?;
        if crate::exe::span_uses_gplus(&insns) != main.g_plus { return None; }
        ctx.sub_sp = shell.local_bytes;
        let body = middle.indices.into_iter().map(|i| insns[i].clone()).collect();
        let checked = shell.check_offset.is_some();
        if checked != main.stack_check { writeln!(text, "{{$S{}}}", sign(checked)).unwrap(); }
        if shell.far { text.push_str("{$F+}\n"); }
        block(&mut text, ctx.clone(), body, &returns, Some(r.start))?;
        if shell.far { text.push_str("{$F-}\n"); }
        if checked != main.stack_check { writeln!(text, "{{$S{}}}", sign(main.stack_check)).unwrap(); }
        at = r.end;
    }
    literals(&mut ctx, code, at, image.ip)?;
    ctx.sub_sp = 0;
    block(&mut text, ctx, main.body.clone(), &returns, None)?;
    Some(text)
}
