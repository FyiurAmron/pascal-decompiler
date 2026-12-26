#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn example(prefix: &[u8]) -> Engine {
    let mut code = prefix.to_vec();
    let reloc = code.len() as i64 + 3;
    code.extend_from_slice(b"\x9a\x34\x12\x05\x00\x90");
    let ctx = SpanCtx {
        body_end: code.len() as i64, g_plus: true, rtl_safe: true, system_seg: Some(5),
        helpers: [(0x1234, HelperMirror {
            name: "str_of_long".into(), pops: 12, framed: true, note: String::new(),
        })].into(),
        spans: vec![0],
        slots: vec![ParamSlotMirror {
            offset: 4, size: 2, is_var: false, typename: "Word".into(),
            capacity: None, is_link: true, is_result: false,
        }],
        outer_frames: [(0, [(300, ("B".into(), "byte".into()))].into())].into(),
        frame_locals: [(1, ("I".into(), "byte".into())), (6, ("S".into(), "string".into()))].into(),
        frame_caps: [(6, 3)].into(),
        ..Default::default()
    };
    Engine::new(disassemble_rs(&code, 0, &[reloc].into()), ctx, false)
}

// TPD0176:897-908 and TPD0C6B:4249-4265, with synthetic displacements.
#[test]
fn outer_byte_and_sum_require_different_extensions() {
    let link = b"\x8b\x7e\x04\x36\x8a\x85\xd4\xfe\x30\xe4";
    let tail = b"\x52\x50\x6a\x03\x8d\x7e\xfa\x16\x57\x6a\x03";
    for (start, extension, wrong, line) in [
        (&[][..], &b"\x31\xd2"[..], &b"\x99"[..], "  Str(B:3, S);"),
        (&b"\x8a\x46\xff\x30\xe4\x8b\xd0"[..], &b"\x03\xc2\x48\x99"[..],
            &b"\x03\xc2\x48\x31\xd2"[..], "  Str(I + B - 1:3, S);"),
    ] {
        let code = [start, link, extension, tail].concat();
        let mut e = example(&code);
        assert_eq!(e.attempt_str_num(0), RowVerdict::Commit(e.insns.len() as i64 - 1));
        assert_eq!(e.found.flats[&0], (code.len() as i64 + 5, vec![line.into()]));
        let mut e = example(&[start, link, wrong, tail].concat());
        assert_eq!(e.attempt_str_num(0), RowVerdict::Next);
        let mut e = example(&code);
        e.ctx.slots.clear();
        assert_eq!(e.attempt_str_num(0), RowVerdict::Next);
    }
}

// TPD0176:2062-2071. A Word parameter needs an explicit cast for CWD.
#[test]
fn var_string_requires_full_capacity() {
    let mut e = example(b"\x8b\x46\x0a\x99\x52\x50\x6a\x00\xc4\x7e\x06\x06\x57\x68\xff\x00");
    e.ctx.slots[0].is_link = false;
    e.ctx.slots[0].offset = 10;
    e.ctx.slots.push(ParamSlotMirror {
        offset: 6, size: 4, is_var: true, typename: "string".into(),
        capacity: Some(20), is_link: false, is_result: false,
    });
    assert_eq!(e.attempt_str_num(0), RowVerdict::Next);
    e.ctx.slots[1].capacity = None;
    assert_eq!(e.attempt_str_num(0), RowVerdict::Commit(10));
    assert_eq!(e.found.flats[&0].1, ["  Str(Integer(A0), A1);"]);
}
