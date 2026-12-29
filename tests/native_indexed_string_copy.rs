#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::nested::frame_of;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

const LINK: [u8; 3] = [0x8b, 0x7e, 4];
const PARENT: [u8; 4] = [0x36, 0x8b, 0x7d, 4];

fn scan(mut code: Vec<u8>, size: i64) -> Engine {
    code.extend([0x9a, 4, 0, 7, 0, 0x90]);
    let link = ParamSlotMirror {
        offset: 4, size: 2, typename: "Word".into(), is_link: true,
        is_var: false, is_result: false, capacity: None,
    };
    let mut ctx = SpanCtx {
        g_plus: true, system_seg: Some(7), rtl_safe: true, spans: vec![0],
        body_end: code.len() as i64, allow_temps: true, sub_sp: size,
        slots: vec![link.clone()], nested_owners: [(0, 256), (256, 512)].into(),
        ..Default::default()
    };
    ctx.params.insert(256, vec![link.clone()]);
    ctx.params.insert(512, vec![ParamSlotMirror {
        offset: 10, size: 4, typename: "Pointer".into(), is_link: false, ..link
    }]);
    for (off, name) in [(1, "str_copy_fn"), (2, "str_of_char"), (3, "str_append"), (4, "str_insert")] {
        ctx.helpers.insert(off, HelperMirror { name: name.into(), framed: false, pops: 0, note: String::new() });
    }
    Engine::new(disassemble_rs(&code, 0, &Default::default()), ctx, false)
}

// TPC 7 G+, TPD0C6B:19F7, with explicit lexical and scalar declarations.
fn far(same_owner: bool) -> Engine {
    let mut code = vec![0x8d, 0xbe, 0xfe, 0xfe, 0x16, 0x57];
    code.extend(LINK);
    if same_owner { code.extend(PARENT); }
    code.extend([0x36, 0x8a, 0x85, 5, 0xfd, 0x30, 0xe4, 0x6b, 0xc0, 27]);
    code.extend(LINK);
    code.extend(PARENT);
    code.extend([0x36, 0xc4, 0x7d, 10, 3, 0xf8, 0x81, 0xc7, 0xe5, 0xff, 6, 0x57]);
    code.extend(LINK);
    code.extend([
        0x36, 0x8a, 0x45, 0xfc, 0x30, 0xe4, 0x50, 0x36, 0x8a, 0x45, 0xfc, 0x30, 0xe4,
        0x8b, 0xd0, 0x36, 0x8a, 0x45, 0xfb, 0x30, 0xe4, 0x2b, 0xc2, 0x50, 0x9a, 1, 0, 7, 0,
    ]);
    code.extend(LINK);
    code.extend([0x81, 0xc7, 0xfa, 0xfe, 0x16, 0x57, 0x68, 255, 0]);
    let mut e = scan(code, 258);
    e.ctx.outer_frames.insert(0, frame_of(&[
        ("L4".into(), "Byte".into(), 1), ("L5".into(), "Byte".into(), 1),
        ("L262".into(), "string".into(), 256),
    ]));
    e.ctx.outer_frames.entry(if same_owner { 256 } else { 0 }).or_default()
        .insert(763, ("L763".into(), "byte".into()));
    e
}

#[test]
fn repeated_link_to_the_index_owner_requires_a_var_array() {
    let mut e = far(true);
    assert_eq!(e.attempt_expr_chain(0), RowVerdict::Next);
    assert!(e.ctx.index_views.is_empty() && e.ctx.chain_temps.is_empty());
    let rows = &mut e.ctx.params[&512][0];
    rows.is_var = true;
    rows.typename = "Byte".into();
    assert_eq!(e.attempt_expr_chain(0), RowVerdict::Commit(e.insns.len() as i64 - 1));
    assert_eq!(e.found.flats[&0].1, ["  L262 := Copy(RowsA026[L763], L4, L5 - L4);"]);
}

#[test]
fn far_rows_require_a_typed_base_and_preserve_the_next_statement() {
    let mut e = far(false);
    let end = e.insns.len() as i64 - 1;
    assert_eq!(e.attempt_expr_chain(0), RowVerdict::Commit(end));
    assert_eq!(e.ctx.chain_temps, [(258, 1)]);
    assert_eq!(e.found.flats[&0].1, ["  L262 := Copy(TStringRows26(A0^)[L763], L4, L5 - L4);"]);
    assert_eq!(e.ctx.index_views["TStringRows26"], "type:array[1..255] of string[26]");
    assert!(!e.consumed.contains(&end));
    let procedure = tpdecomp_rs::unit_text::ProcedureText {
        start: 0, name: "ReadRow".into(), header: String::new(), result: None,
        locals: vec![("I".into(), "Byte".into(), 1),
            ("TStringRows26".into(), e.ctx.index_views["TStringRows26"].clone(), 0)],
        statements: e.found.flats[&0].1.clone(), labels: Default::default(),
        stack_check: false, recorded_line: None,
    };
    let source = tpdecomp_rs::unit_text::finish_unit(
        vec![], vec![procedure], None, &Default::default(), &Default::default(),
        &Default::default(), &Default::default(),
    );
    let words = source.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(words.contains("type TStringRows26 = array[1..255] of string[26]; var I: Byte;"));
    let mut bad = far(false);
    bad.ctx.params.get_mut(&512).unwrap()[0].size = 2;
    assert_eq!(bad.attempt_expr_chain(0), RowVerdict::Next);
    assert!(bad.ctx.index_views.is_empty() && bad.ctx.chain_temps.is_empty());
}

// TPD0C6B:A305: prefix + character + suffix. Length reuses the link.
fn split() -> Engine {
    let mut index = vec![0x36, 0x8a, 0x45, 0xfe, 0x98, 0x6b, 0xc0, 29];
    index.extend(LINK);
    index.extend(PARENT);
    index.extend([3, 0xf8]);
    let mut arm = LINK.to_vec();
    arm.extend(&index);
    arm.extend([0x81, 0xc7, 0x1f, 0xf7, 0x16, 0x57]);
    let mut code = vec![0x8d, 0xbe, 0, 0xff, 0x16, 0x57];
    code.extend(&arm);
    code.extend([0x6a, 1]);
    code.extend(LINK);
    code.extend([0x36, 0x8a, 0x45, 0xff, 0x98, 0x48, 0x50, 0x9a, 1, 0, 7, 0]);
    code.extend([0x8d, 0xbe, 0, 0xfe, 0x16, 0x57]);
    code.extend(LINK);
    code.extend([0x36, 0x8a, 0x45, 0xfc, 0x50, 0x9a, 2, 0, 7, 0, 0x9a, 3, 0, 7, 0]);
    code.extend([0x8d, 0xbe, 0, 0xfd, 0x16, 0x57]);
    code.extend(&arm);
    code.extend(LINK);
    code.extend([0x36, 0x8a, 0x45, 0xff, 0x98, 0x50, 0x36, 0x8a, 0x45, 0xff, 0x98, 0x8b, 0xd0]);
    code.extend(index);
    code.extend([0x36, 0x8a, 0x85, 0x1f, 0xf7, 0x30, 0xe4, 0x2b, 0xc2, 0x40, 0x50]);
    code.extend([0x9a, 1, 0, 7, 0, 0x9a, 3, 0, 7, 0]);
    code.extend(arm);
    code.extend([0x6a, 28]);
    let mut e = scan(code, 768);
    e.ctx.outer_frames.insert(0, frame_of(&[
        ("L1".into(), "Byte".into(), 1), ("L2".into(), "ShortInt".into(), 1),
        ("L4".into(), "Byte".into(), 1),
    ]));
    e.ctx.outer_frames.insert(256, frame_of(&[("L2244".into(), "array[1..11] of string[28]".into(), 319)]));
    e
}

#[test]
fn three_temps_share_one_row_and_column() {
    let mut e = split();
    let end = e.insns.len() as i64 - 1;
    assert_eq!(e.attempt_expr_chain(0), RowVerdict::Commit(end));
    assert_eq!(e.ctx.frame_ws[0], 3);
    assert_eq!(e.ctx.chain_temps, [(256, 3), (512, 3), (768, 3)]);
    assert_eq!(e.found.flats[&0].1, [
        "  L2244[L2] := Copy(L2244[L2], 1, ShortInt(L1) - 1) + Chr(L4) +",
        "    Copy(L2244[L2], ShortInt(L1), Length(L2244[L2]) - ShortInt(L1) + 1);",
    ]);
}

#[test]
fn reject_aliasing_wrong_length_wrong_destination_and_interior_entry() {
    for n in 0..7 {
        let mut e = split();
        let last = e.insns.len();
        match n {
            0 => e.insns.iter_mut().filter(|i| i.raw.starts_with(&[0x8d, 0xbe])).nth(1).unwrap().raw[3] = 0xff,
            1 => e.insns.iter_mut().find(|i| i.raw.starts_with(&[0x36, 0x8a, 0x85])).unwrap().raw[3] ^= 1,
            2 => e.insns[last - 6].raw[2] ^= 1,
            3 => { e.label_addrs.insert(e.insns[10].addr); }
            4 => { e.ctx.frame_locals.insert(400, ("Live".into(), "byte".into())); }
            5 => {
                let at = e.insns[last - 1].addr;
                e.insns[last - 1] = disassemble_rs(&[0x8a, 0x46, 0xff], at, &Default::default()).remove(0);
            }
            _ => e.insns[last - 2].far_call = Some((8, 4)),
        }
        assert_eq!(e.attempt_expr_chain(0), RowVerdict::Next);
        assert!(e.consumed.is_empty() && e.ctx.chain_temps.is_empty() && e.ctx.index_views.is_empty());
    }
}
