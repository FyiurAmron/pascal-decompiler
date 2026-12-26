#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.0 G+: fixed arms from DIGIWARR:347-371 and TPD0176:2294-2310.
fn chain(to_owner: bool) -> Engine {
    let owner = [0x8b, 0x7e, 4, 0x81, 0xc7, 0xf0, 0xff, 0x16, 0x57];
    let local = [0x8d, 0xbe, 0, 0xff, 0x16, 0x57];
    let mut code = vec![0x8d, 0xbe, 0, 0xfe, 0x16, 0x57];
    code.extend_from_slice(if to_owner { &local } else { &owner });
    code.extend([0x9a, 1, 0, 7, 0, 0xbf, 10, 0, 0x0e, 0x57, 0x9a, 2, 0, 7, 0]);
    if to_owner {
        code.extend(owner);
        code.extend([0x6a, 14]);
    } else {
        code.extend([0xbf, 30, 0, 0x1e, 0x57, 0x9a, 2, 0, 7, 0]);
        code.extend([0xbf, 20, 0, 0x0e, 0x57, 0x9a, 2, 0, 7, 0]);
        code.extend(local);
        code.extend([0x68, 255, 0]);
    }
    code.extend([0x9a, 3, 0, 7, 0, 0x90]);
    let mut ctx = SpanCtx {
        g_plus: true, system_seg: Some(7), rtl_safe: true, spans: vec![0],
        body_end: code.len() as i64, allow_temps: true, sub_sp: 512,
        ..Default::default()
    };
    ctx.slots.push(ParamSlotMirror {
        offset: 4, size: 2, typename: "word".into(), is_link: true,
        is_var: false, is_result: false, capacity: None,
    });
    ctx.outer_frames.insert(0, tpdecomp_rs::nested::frame_of(&[("L16".into(), "string[14]".into(), 15)]));
    ctx.frame_locals.insert(256, ("L256".into(), "string".into()));
    ctx.variables.insert(30, ("Suffix".into(), "string".into()));
    ctx.record_text.insert(10, b"ab".to_vec());
    ctx.record_text.insert(20, b"cd".to_vec());
    for (off, name) in [(1, "str_copy"), (2, "str_append"), (3, "str_insert")] {
        ctx.helpers.insert(off, HelperMirror { name: name.into(), framed: false, pops: 0, note: String::new() });
    }
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

#[test]
fn owner_as_source_or_bounded_destination() {
    for (to_owner, text) in [
        (false, "  L256 := L16 + 'ab' + Suffix + 'cd';"),
        (true, "  L16 := L256 + 'ab';"),
    ] {
        let mut e = chain(to_owner);
        let stop = e.insns.len() as i64 - 1;
        assert_eq!(e.attempt_expr_chain(0), RowVerdict::Commit(stop));
        assert_eq!(e.found.flats[&0].1, [text]);
        assert_eq!(e.ctx.chain_temps, [(512, 1)]);
        assert_eq!(e.found.order, if to_owner { vec![10] } else { vec![10, 20] });
    }
}

#[test]
fn require_link_capacity_and_system_consumer() {
    let mut e = chain(false);
    e.ctx.slots.clear();
    assert_eq!(e.attempt_expr_chain(0), RowVerdict::Next);
    let mut e = chain(true);
    e.ctx.outer_frames.insert(0, tpdecomp_rs::nested::frame_of(&[("L16".into(), "string[12]".into(), 13)]));
    assert_eq!(e.attempt_expr_chain(0), RowVerdict::Next);
    let mut e = chain(false);
    let tail = e.insns.len() - 2;
    e.insns[tail].far_call = Some((8, 3));
    assert_eq!(e.attempt_expr_chain(0), RowVerdict::Next);
}

// Each arm rewrites the same temporary. The first DS operand's length
// byte is also used independently; the next two strings establish stride.
fn repeated() -> (Engine, i64) {
    let e = chain(false);
    let mut ctx = e.ctx;
    ctx.variables.insert(30, ("B001E".into(), "shortint".into()));
    for off in [39, 48] {
        ctx.variables.insert(off, (format!("G{off:04X}"), "string".into()));
        ctx.string_caps.insert(off, 8);
    }
    let code: Vec<u8> = e.insns.iter().flat_map(|i| i.raw.iter().copied()).collect();
    let mut second = code.clone();
    let ds = second.windows(5).position(|w| w == [0xbf, 30, 0, 0x1e, 0x57]).unwrap();
    second[ds + 1] = 39;
    let raw = [code, second].concat();
    ctx.body_end = raw.len() as i64;
    (Engine::new(disassemble_rs(&raw, 0, &Default::default()), ctx, false), e.insns.len() as i64)
}

#[test]
fn repeated_outer_concat_reuses_workspace_in_either_scan_order() {
    for reverse in [false, true] {
        let (mut e, second) = repeated();
        let starts = if reverse { [second, 0] } else { [0, second] };
        for start in starts {
            assert_eq!(e.attempt_expr_chain(start), RowVerdict::Commit(start + second - 1));
        }
        assert_eq!(e.found.flats[&0].1, ["  L256 := L16 + 'ab' + Str001E + 'cd';"]);
        assert_eq!(e.ctx.index_views["Str001E"], "string[8] absolute B001E");
        assert_eq!(e.ctx.frame_ws, [1]);
        assert_eq!(e.ctx.chain_temps, [(512, 1), (512, 1)]);
    }
}

#[test]
fn ordinary_string_sources_still_need_sibling_workspace_proof() {
    let (mut e, second) = repeated();
    e.ctx.variables.insert(30, ("First".into(), "string".into()));
    assert!(e.temp_slot_write(second, 512));
    assert_eq!(e.attempt_expr_chain(0), RowVerdict::Commit(second - 1));
    assert!(e.ctx.index_views.is_empty());
}

#[test]
fn decline_if_payload_is_named_or_another_use_reads_scratch() {
    let (mut e, _) = repeated();
    e.ctx.variables.insert(34, ("Other".into(), "word".into()));
    assert_eq!(e.attempt_expr_chain(0), RowVerdict::Next);
    assert!(e.ctx.index_views.is_empty());
    let (mut e, second) = repeated();
    e.insns[second as usize + 7].far_call = Some((7, 2));
    assert_eq!(e.attempt_expr_chain(0), RowVerdict::Next);
    assert!(e.ctx.index_views.is_empty());
}
