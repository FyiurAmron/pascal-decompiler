use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn slot(offset: i64, typename: &str) -> ParamSlotMirror {
    ParamSlotMirror {
        offset,
        size: 2,
        typename: typename.into(),
        is_var: false,
        is_link: false,
        is_result: false,
        capacity: None,
    }
}

fn local(code: &[u8]) -> Engine {
    local_with_slots(code, vec![slot(6, "Byte"), slot(4, "Byte")])
}

fn local_with_slots(code: &[u8], slots: Vec<ParamSlotMirror>) -> Engine {
    let ctx = SpanCtx {
        g_plus: true,
        paragraph: 1,
        body_end: code.len() as i64,
        spans: vec![32],
        entries: [(1, [(32, "Paint".into())].into())].into(),
        params: [(32, slots)].into(),
        ..SpanCtx::default()
    };
    Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false)
}

#[test]
fn pointer_components_require_word_formals_and_a_pointer() {
    let code = b"\xc4\x3e\x00\x02\x06\xc4\x3e\x00\x02\x57\x6a\x14\xe8\x11\x00";
    let mut e = local_with_slots(code, vec![slot(8, "Word"), slot(6, "Word"), slot(4, "Word")]);
    e.ctx.variables.insert(512, ("Buf".into(), "integer".into()));
    assert_eq!(e.attempt_param_call(0), RowVerdict::Next);
    e.ctx.variables.insert(512, ("Buf".into(), "pointer".into()));
    assert_eq!(e.attempt_param_call(0), RowVerdict::Commit(6));
    assert_eq!(e.found.flats[&0].1, ["  Paint(Seg(Buf^), Ofs(Buf^), 20);"]);
}

#[test]
fn byte_literals_in_near_and_far_procedures() {
    // TPC 7.0, TPD174C.PAS: P01DA(189, 0) emits 6A BD 6A 00.
    let mut near = local(b"\x6a\xbd\x6a\x00\xe8\x19\x00");
    assert_eq!(near.attempt_param_call(0), RowVerdict::Commit(3));
    assert_eq!(near.found.flats[&0].1, ["  Paint(189, 0);"]);

    let mut far = local_with_slots(b"\x6a\x01\x0e\xe8\x1a\x00", vec![slot(6, "Byte")]);
    assert_eq!(far.attempt_param_call(0), RowVerdict::Commit(3));
    assert_eq!(far.found.flats[&0].1, ["  Paint(1);"]);
}

#[test]
fn cross_unit_words_use_the_declared_signedness() {
    let code = b"\x68\xa0\x01\x6a\xff\x68\x7f\xff\x9a\x20\x00\x02\x00";
    let key = (2, 32);
    let ctx = SpanCtx {
        g_plus: true,
        paragraph: 1,
        body_end: code.len() as i64,
        entries: [(2, [(32, "Move".into())].into())].into(),
        cross_names: [(key, "Draw.Move".into())].into(),
        cross_bytes: [(0x20020, 6)].into(),
        cross_slots: [(key, vec![slot(10, "Word"), slot(8, "Word"), slot(6, "Integer")])].into(),
        ..SpanCtx::default()
    };
    let mut engine = Engine::new(disassemble_rs(code, 0, &[10].into()), ctx, false);
    assert_eq!(engine.attempt_param_call(0), RowVerdict::Commit(4));
    assert_eq!(engine.found.flats[&0].1, ["  Draw.Move(416, 65535, -129);"]);
    assert!(engine.found.crossed.contains(&key));
}

#[test]
fn reject_ambiguous_or_noncanonical_pushes() {
    for code in [
        &b"\x68\x01\x00\x6a\x00\xe8\x18\x00"[..],
        b"\x68\xbd\x00\x6a\x00\xe8\x18\x00",
        b"\x6a\x01\x55\xe8\x19\x00",
    ] {
        assert_eq!(local(code).attempt_param_call(0), RowVerdict::Next);
    }
    let scan = || local(b"\x6a\x01\x6a\x00\xe8\x19\x00");
    let mut engine = scan();
    engine.ctx.g_plus = false;
    assert_eq!(engine.attempt_param_call(0), RowVerdict::Next);
    let mut engine = scan();
    engine.ctx.results.insert(32, "Word".into());
    assert_eq!(engine.attempt_param_call(0), RowVerdict::Next);
    let mut engine = scan();
    engine.ctx.params.get_mut(&32).unwrap()[1].is_link = true;
    assert_eq!(engine.attempt_param_call(0), RowVerdict::Next);
}
