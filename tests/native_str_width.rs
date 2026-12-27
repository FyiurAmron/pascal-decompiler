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
            &b"\x03\xc2\x48\x31\xd2"[..], "  Str(B + I - 1:3, S);"),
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

// TPC 7.0 {$G+}: the same Boolean value is formatted and compared
// numerically. A Boolean truth test would lose the unsigned branch.
#[test]
fn boolean_as_unsigned_byte() {
    let code = b"\x8a\x46\x06\x30\xe4\x31\xd2\x52\x50\x6a\x00\x8d\x7e\xfa\x16\x57\x6a\x03";
    let mut e = example(code);
    e.ctx.slots.push(ParamSlotMirror {
        offset: 6, size: 2, is_var: true, typename: "Boolean".into(),
        capacity: None, is_link: false, is_result: false,
    });
    assert_eq!(e.attempt_str_num(0), RowVerdict::Next);
    e.ctx.slots[1].is_var = false;
    assert_eq!(e.attempt_str_num(0), RowVerdict::Commit(11));
    assert_eq!(e.found.flats[&0].1, ["  Str(Byte(A1), S);"]);

    let guard = b"\x80\x7e\x06\x00\x76\x03\x90\xeb\x01\x90\x90";
    e.ctx.body_end = guard.len() as i64;
    let mut e = Engine::new(disassemble_rs(guard, 0, &Default::default()), e.ctx, false);
    assert_eq!(e.attempt_param_cond(0), RowVerdict::Commit(2));
    assert_eq!(e.found.conds[&0].1, "  if Byte(A1) > 0 then");
    assert_eq!(e.found.elses[&0], (9, 10, 7));
}

#[test]
fn adjusted_byte_widens_as_integer() {
    let code = b"\x8a\x46\x06\x30\xe4\x40\x99\x52\x50\x6a\x00\x8d\x7e\xfa\x16\x57\x6a\x03";
    let mut e = example(code);
    e.ctx.slots.push(ParamSlotMirror {
        offset: 6, size: 2, is_var: false, typename: "Byte".into(),
        capacity: None, is_link: false, is_result: false,
    });
    assert_eq!(e.attempt_str_num(0), RowVerdict::Commit(12));
    assert_eq!(e.found.flats[&0].1, ["  Str(A1 + 1, S);"]);

    let mut local = code.to_vec();
    local[2] = 0xff;
    local[5] = 0x48;
    local[10] = 3;
    let mut e = example(&local);
    assert_eq!(e.attempt_str_num(0), RowVerdict::Commit(12));
    assert_eq!(e.found.flats[&0].1, ["  Str(I - 1:3, S);"]);
    for case in 0..5 {
        let mut e = example(&local);
        match case {
            0 => e.ctx.frame_locals.get_mut(&1).unwrap().1 = "word".into(),
            1 => e.insns[3].raw = vec![0x31, 0xd2],
            2 => e.insns[2].reloc = true,
            3 => { e.label_addrs.insert(e.insns[2].addr); }
            _ => e.ctx.system_seg = Some(6),
        }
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

mod captured_str {
    use super::*;

    // TPC 7.0 {$G+}, nested procedure, Byte operands. Matching file
    // offsets in DIGIWARR.EXE through 9A (example substitutes the target):
    // $3403, $1088A, $1310B. The saved right operand is loaded first.
    const SINGLE: &[u8] = b"\x8b\x7e\x04\x36\x8a\x85\x70\xf9\x30\xe4\x31\xd2\
        \x52\x50\x6a\x03\x8d\x7e\xfc\x16\x57\x6a\x03";
    const INDEX: &[u8] = b"\x8a\x46\xff\x30\xe4\x8b\xd0\x8b\x7e\x04\x36\x8a\x85\x15\xdf\
        \x30\xe4\x03\xc2\x48\x99\x52\x50\x6a\x03\x8d\x7e\xfa\x16\x57\x6a\x03";
    const PAIR: &[u8] = b"\x8b\x7e\x04\x36\x8a\x85\xb3\xef\x30\xe4\x8b\xd0\
        \x36\x8a\x85\xb1\xef\x30\xe4\x03\xc2\x99\x52\x50\x6a\x00\x8d\x7e\xfc\x16\x57\x6a\x02";

    fn scan(code: &[u8], depth: i64, capacity: i64) -> Engine {
        let mut e = example(code);
        e.ctx.outer_frames.insert(0, tpdecomp_rs::nested::frame_of(&[
            ("L1680".into(), "Byte".into(), 1), ("L8427".into(), "Byte".into(), 1),
            ("L4173".into(), "Byte".into(), 1), ("L4175".into(), "Byte".into(), 1),
        ]));
        e.ctx.frame_locals.clear();
        if depth == 6 {
            e.ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        }
        e.ctx.frame_locals.insert(depth, ("S".into(), "string".into()));
        e.ctx.frame_caps = [(depth, capacity)].into();
        e
    }

    #[test]
    fn tpc_operand_order_width_and_stop() {
        for (code, depth, capacity, text) in [
            (SINGLE, 4, 3, "  Str(L1680:3, S);"),
            (INDEX, 6, 3, "  Str(L8427 + I - 1:3, S);"),
            (PAIR, 4, 2, "  Str(L4175 + L4173, S);"),
        ] {
            let mut e = scan(code, depth, capacity);
            let next = e.insns.len() as i64 - 1;
            assert_eq!(e.attempt_str_num(0), RowVerdict::Commit(next));
            assert_eq!(e.found.flats[&0], (code.len() as i64 + 5, vec![text.into()]));
            assert!(!e.consumed.contains(&next));
        }
    }

    #[test]
    fn require_both_bytes_canonical_pushes_and_single_entry() {
        for case in 0..10 {
            let mut e = scan(PAIR, 4, 2);
            match case {
                0 => e.ctx.outer_frames.get_mut(&0).unwrap().get_mut(&4173).unwrap().1 = "word".into(),
                1 => e.ctx.frame_locals.get_mut(&4).unwrap().0 = "l4175".into(),
                2 => e.insns[7].raw = vec![0x31, 0xd2],
                3 => e.insns[10].raw = vec![0x68, 0, 0],
                4 => e.insns[14].raw = vec![0x68, 2, 0],
                5 => e.insns[14].raw[1] = 3,
                6 => { e.label_addrs.insert(e.insns[3].addr); }
                7 => e.ctx.system_seg = Some(6),
                8 => e.insns[3].reloc = true,
                _ => e.ctx.slots[0].is_link = false,
            }
            assert!(!matches!(e.attempt_str_num(0), RowVerdict::Commit(_)), "case {case}");
            assert!(e.found.flats.is_empty() && e.consumed.is_empty());
        }
    }
}
