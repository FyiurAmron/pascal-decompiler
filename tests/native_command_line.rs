#![cfg(not(feature = "python"))]

use tpdecomp_rs::helpers::runtime_shape_offsets;
use tpdecomp_rs::model::HelperMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::{MInsn, disassemble_rs};
use tpdecomp_rs::span_text::{chain_temps_land, convert_linked_span};

// TPC 7.0 {$G+}: the four checks use indices 1,1,2,3. A standalone
// recompilation matched the 247-byte procedure after rebasing twelve
// System calls and the three Integer global addresses.
fn input() -> (Vec<MInsn>, SpanCtx) {
    let exe = include_bytes!("../corpus/DIGIWARR.EXE");
    let image = &exe[0x14f0..];
    let system = 0x1a34;
    let helpers = runtime_shape_offsets(&image[0x1a340..0x1a340 + 0x1c40]);
    assert_eq!(helpers[&0xc0c].name, "param_str");
    assert_eq!(helpers[&0xc5b].name, "param_count");
    assert_eq!(helpers[&0x1bc3].name, "val_core");
    let mut ctx = SpanCtx {
        body_start: 0x1199, body_end: 0x128a, sub_sp: 260, g_plus: true,
        allow_temps: true, rtl_safe: true, system_seg: Some(system),
        code_units: [(system, ("System".into(), "SysEntry".into()))].into(),
        helpers: helpers.into_iter().map(|(off, h)| (off, HelperMirror {
            name: h.name, pops: h.pops, framed: h.framed, note: h.note,
        })).collect(),
        ..Default::default()
    };
    for off in [0x85f4, 0x85f6, 0x85f8] {
        ctx.variables.insert(off, (format!("G{off:04X}"), "integer".into()));
    }
    let body = &image[0x1199..0x128a];
    let relocs = body.iter().enumerate().filter_map(|(i, b)| {
        (*b == 0x9a).then_some(ctx.body_start + i as i64 + 3)
    }).collect();
    (disassemble_rs(body, ctx.body_start, &relocs), ctx)
}

#[test]
fn repeated_param_str_results_share_the_frame_tail() {
    let (body, ctx) = input();
    let span = convert_linked_span(body, ctx, &Default::default(), vec![], false).unwrap();
    let text = span.lines.join("\n");
    for limit in 0..4 {
        assert!(text.contains(&format!("if ParamCount > {limit} then")), "{text}");
    }
    assert_eq!(text.matches("Val(ParamStr(1), L2, L4);").count(), 2, "{text}");
    for index in [2, 3] {
        assert!(text.contains(&format!("Val(ParamStr({index}), L2, L4);")), "{text}");
    }
    assert_eq!(text.matches("L2 <= 250").count(), 2, "{text}");
    for dest in ["G85F4", "G85F6", "G85F8"] {
        assert!(text.contains(&format!("{dest} := L2;")), "{text}");
    }
    assert_eq!(span.declarations.iter().map(|d| d.2).sum::<i64>(), 4);
    assert_eq!(span.engine.ctx.frame_ws, [1]);
    assert_eq!(span.engine.ctx.chain_temps, [(260, 1); 4]);
    assert!(chain_temps_land(&span.engine.ctx));
}

#[test]
fn reject_unproven_calls_and_overlapping_temporaries() {
    let (body, mut ctx) = input();
    ctx.frame_locals.insert(2, ("N".into(), "integer".into()));
    ctx.frame_locals.insert(4, ("Err".into(), "word".into()));
    for case in 0..9 {
        let mut e = Engine::new(body.clone(), ctx.clone(), false);
        match case {
            0 => e.ctx.g_plus = false,
            1 => e.ctx.allow_temps = false,
            2 => e.ctx.sub_sp += 2,
            3 => e.insns[7].far_call = Some((1, 0xc0c)),
            4 => e.insns[11].far_call = Some((1, 0x1bc3)),
            5 => { e.label_addrs.insert(e.insns[8].addr); }
            6 => { e.ctx.frame_locals.insert(100, ("Live".into(), "word".into())); }
            7 => e.insns[6].raw = vec![0x68, 1, 0],
            _ => e.insns.extend(disassemble_rs(&[0x8a, 0x46, 0xf0], e.ctx.body_end, &Default::default())),
        }
        assert_eq!(e.attempt_val(3), RowVerdict::Next, "case {case}");
        assert!(e.consumed.is_empty() && e.ctx.chain_temps.is_empty());
    }
    let mut e = Engine::new(body, ctx, false);
    e.insns[0].far_call = Some((1, 0xc5b));
    assert_eq!(e.attempt_val(0), RowVerdict::Next);
}
