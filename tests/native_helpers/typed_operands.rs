use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::s1b::SpanCtx;
use tpdecomp_rs::s1b_help::{param_arg_text, real_parses};
use tpdecomp_rs::s6::disassemble_rs;

fn slot(offset: i64, size: i64, is_var: bool, typename: &str) -> ParamSlotMirror {
    ParamSlotMirror { offset, size, is_var, typename: typename.into(), capacity: None, is_link: false, is_result: false }
}

#[test]
fn longint_argument_shapes() {
    use tpdecomp_rs::{m1, param_recovery, s1a};
    use tpdecomp_rs::span::ProbeCtx;

    let body = disassemble_rs(b"\xa1\xac\x58\x99\x52\x50\x9a\xdc\x35\xed\x13", 0, &[8].into());
    let key = (0x13ed << 16) | 0x35dc;
    let probe = ProbeCtx {
        cross_bytes: Some([(key, 4)].into()),
        helper_names: Default::default(), span_starts: Default::default(), ret_bytes: Default::default(),
        helpers_id: 0, starts_id: 0, ret_id: 0, cross_id: None,
    };
    assert_eq!(m1::call_with_args(&body, &probe, 0, None, false, 0), Some((key, vec![("long", 2, 0)], 11)));
    let names = [(0x58ac, ("G58AC".into(), "integer".into()))].into();
    let argument = slot(6, 4, false, "LongInt");
    assert_eq!(param_arg_text(&body, 0, &argument, &names, &Default::default(), "", &mut Vec::new(),
        None, &[], None, None, None, None, None, None).as_deref(), Some("G58AC"));
    let entries = [(0x13ed, [(0x35dc, "P35DC".into())].into())].into();
    let (name, args, size) = s1a::trivial_call(&body, 0, &entries, &Default::default(), true).unwrap();
    assert_eq!((name.as_str(), args.as_slice(), size), ("P35DC", &[("longvar".into(), 0x58ac)][..], 11));
    assert_eq!(s1a::trivial_arg_text(&args, &names.into_iter().collect()).as_deref(), Some("G58AC"));
    let compare = disassemble_rs(b"\x3b\x56\x08\x3b\x46\x06", 0, &Default::default());
    let (recovered, _) = param_recovery::recover_parameters(
        &compare, 4, true, &[], &Default::default(), &Default::default(), &[],
    ).unwrap();
    assert_eq!((recovered[0].size, recovered[0].typename.as_str()), (4, "LongInt"));
}

#[test]
fn param_arg_text_records_var_string_relaxation() {
    let body = disassemble_rs(b"\xbf\x42\x01\x1e\x57", 0, &Default::default());
    let slot = slot(0xa, 4, true, "string");
    let names = [(0x142, ("G0142".into(), "string".into()))].into();
    assert!(param_arg_text(&body, 0, &slot, &names, &Default::default(), "", &mut Vec::new(),
        None, &[], None, None, None, None, None, None).is_none());
    assert!(param_arg_text(&body, 0, &slot, &names, &Default::default(), "", &mut Vec::new(),
        Some(&Default::default()), &[], None, None, Some(&Default::default()), None, None, None).is_none());
    let mut sink = Vec::new();
    let caps = [(0x142, 100)].into();
    assert_eq!(param_arg_text(&body, 0, &slot, &names, &Default::default(), "", &mut Vec::new(),
        Some(&Default::default()), &[], None, None, Some(&caps), Some(&mut sink), None, None).as_deref(),
        Some("G0142"));
    assert_eq!(sink, [true]);
}

#[test]
fn real_parser_reads_leaf_operands() {
    let body = disassemble_rs(
        b"\x8b\x46\x0c\x8b\x5e\x0e\x8b\x56\x10\x8b\x4e\x06\x8b\x76\x08\x8b\x7e\x0a\x9a\x8f\x10\xae\x1b",
        0x100, &[0x115].into(),
    );
    let mut ctx = SpanCtx {
        helpers: [(0x108f, HelperMirror {
            name: "real_mul".into(), pops: 0, framed: false, note: String::new(),
        })].into(),
        spans: vec![0x100], system_seg: Some(0x1bae), paragraph: -1,
        body_start: 0x100, body_end: 0x120,
        slots: vec![slot(0xc, 6, false, "Real"), slot(6, 6, false, "Real")],
        ..Default::default()
    };
    let helpers = [(0x108f, "real_mul".into())].into();
    assert!(real_parses(&mut ctx, &body, 0, &helpers).contains(&("A0 * A1".into(), 7, 1)));
}

#[test]
fn real_fed_numerator_parses_at_conversion() {
    let body = disassemble_rs(
        b"\xb8\x09\x00\x50\x9a\xc9\x10\xae\x1b\x40\x31\xd2\x9a\xa3\x10\xae\x1b\
          \x8b\x46\x5c\x99\x9a\xa3\x10\xae\x1b\x59\x5e\x5f\x9a\x95\x10\xae\x1b\x9a\xa7\x10\xae\x1b",
        0x1b00, &[0x1b07, 0x1b0f, 0x1b18, 0x1b20, 0x1b25].into(),
    );
    let helper_specs = [
        (0x10c9, "random_limit", 2), (0x10a3, "int_to_real", 0),
        (0x1095, "real_div", 0), (0x10a7, "real_trunc", 0),
    ];
    let mut ctx = SpanCtx {
        helpers: helper_specs.into_iter().map(|(offset, name, pops)| {
            (offset, HelperMirror { name: name.into(), pops, framed: false, note: String::new() })
        }).collect(),
        spans: vec![0x1b00], system_seg: Some(0x1bae), paragraph: -1,
        body_start: 0x1b00, body_end: 0x1b30,
        slots: vec![slot(0x5c, 2, false, "Word"), slot(0x5e, 2, false, "Word")],
        ..Default::default()
    };
    let helpers = helper_specs.into_iter().map(|(offset, name, _)| (offset, name.into())).collect();
    assert!(real_parses(&mut ctx, &body, 0, &helpers).contains(&("Random(9) + 1".into(), 6, 2)));
}
