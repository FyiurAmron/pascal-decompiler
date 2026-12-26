//! Static TPC 7.0 {$G+}: nested routines copying Real fields between
//! records with strides 13 and 7, and updating a matrix of those records.
use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

const COPY: &[u8] = b"\x8b\x7e\x04\x36\x8a\x45\xff\x98\x6b\xf8\x0d\
    \x8b\x85\xfe\x00\x8b\x9d\x00\x01\x8b\x95\x02\x01\x52\x53\x50\
    \x8b\x7e\x04\x36\x8a\x45\xff\x98\x6b\xf8\x07\x58\x5b\x5a\
    \x89\x85\xfe\x01\x89\x9d\x00\x02\x89\x95\x02\x02";

fn engine(code: &[u8]) -> Engine {
    let mut ctx = SpanCtx {
        spans: vec![0], bundle_rows: true, g_plus: true, rtl_safe: true,
        body_end: code.len() as i64, system_seg: Some(0x11),
        ..Default::default()
    };
    ctx.slots.push(ParamSlotMirror {
        offset: 4, size: 2, typename: "Word".into(), is_var: false,
        capacity: None, is_link: true, is_result: false,
    });
    ctx.outer_frames.insert(0, [(1, ("I".into(), "shortint".into())),
        (2, ("J".into(), "shortint".into()))].into());
    ctx.variables.insert(0x50, ("G".into(), "bytes".into()));
    ctx.helpers.insert(0x8a7, HelperMirror {
        name: "real_mul".into(), pops: 0, framed: false, note: String::new(),
    });
    let relocs = code.iter().enumerate().filter(|(_, b)| **b == 0x9a)
        .map(|(i, _)| i as i64 + 3).collect();
    Engine::new(disassemble_rs(code, 0, &relocs), ctx, false)
}

#[test]
fn copy_requires_all_three_words_and_a_closed_span() {
    let mut e = engine(COPY);
    assert!(matches!(e.attempt_real_store(0), RowVerdict::Commit(20)));
    assert_eq!(e.found.flats[&0].1[0], "  R01FE.A[I].V := R00FE.A[I].V;");
    for n in [2, 5, 6, 8, 14, 15, 16, 18, 19] {
        let mut e = engine(COPY);
        *e.insns[n].raw.last_mut().unwrap() ^= 1;
        assert!(matches!(e.attempt_real_store(0), RowVerdict::Next));
        assert!(e.ctx.index_views.is_empty());
    }
    let mut e = engine(COPY);
    e.jumpers.insert(e.insns[10].addr, vec![100]);
    assert!(matches!(e.attempt_real_store(0), RowVerdict::Next));
    let mut e = engine(COPY);
    e.ctx.g_plus = false;
    assert!(matches!(e.attempt_real_store(0), RowVerdict::Next));
}

#[test]
fn matrix_update_balances_real_operands_before_restoring_destination() {
    let code = b"\x8b\x7e\x04\x36\x8a\x45\xff\x98\x6b\xf8\x07\
        \x8b\x85\xfe\x01\x8b\x9d\x00\x02\x8b\x95\x02\x02\x52\x53\x50\
        \x8b\x7e\x04\x36\x8a\x45\xff\x98\x6b\xf8\x0d\
        \x8b\x85\xfe\x00\x8b\x9d\x00\x01\x8b\x95\x02\x01\
        \x59\x5e\x5f\x9a\xa7\x08\x11\x00\x52\x53\x50\
        \x8b\x7e\x04\x36\x8a\x45\xff\x98\x6b\xc0\x0d\x8b\xd0\
        \x36\x8a\x45\xfe\x98\x48\x6b\xf8\x75\x03\xfa\
        \x8b\x85\xfe\x02\x8b\x9d\x00\x03\x8b\x95\x02\x03\
        \x59\x5e\x5f\x9a\x95\x08\x11\x00\x52\x53\x50\
        \x8b\x7e\x04\x36\x8a\x45\xff\x98\x6b\xc0\x0d\x8b\xd0\
        \x36\x8a\x45\xfe\x98\x6b\xf8\x75\x03\xfa\x58\x5b\x5a\
        \x89\x85\xfe\x02\x89\x9d\x00\x03\x89\x95\x02\x03";
    let mut e = engine(code);
    assert!(matches!(e.attempt_real_store(0), RowVerdict::Commit(n) if n == e.insns.len() as i64));
    assert_eq!(e.found.flats[&0].1[0],
        "  R02FE.A[J,I].V := R02FE.A[J - 1,I].V + R00FE.A[I].V * R01FE.A[I].V;");
    let mut compare = *code;
    compare[53] = 0xb7;
    assert!(matches!(engine(&compare).attempt_real_store(0), RowVerdict::Next));
    let unbalanced = [&code[..26], &COPY[..]].concat();
    assert!(matches!(engine(&unbalanced).attempt_real_store(0), RowVerdict::Next));
}

#[test]
fn pointer_remainder_needs_both_local_words() {
    let code = b"\xc4\x7e\xfa\x26\x8a\x05\x30\xe4\x99\xb9\x10\x00\xf7\xf9\x92\
        \x8b\xf8\xd1\xe7\x8b\xf7\xd1\xe7\x01\xf7\
        \x8b\x85\x50\x00\x8b\x9d\x52\x00\x8b\x95\x54\x00\x52\x53\x50\
        \x8a\x46\xff\x98\x6b\xc0\x0d\x8b\xd0\x8a\x46\xfe\x98\x6b\xf8\x75\x03\xfa\
        \x58\x5b\x5a\x89\x85\xfe\x02\x89\x9d\x00\x03\x89\x95\x02\x03";
    let mut e = engine(code);
    e.ctx.sub_sp = 6;
    e.ctx.frame_locals = [(1, ("I".into(), "byte".into())), (2, ("J".into(), "byte".into())),
        (6, ("L".into(), "word".into()))].into();
    assert!(matches!(e.attempt_real_store(0), RowVerdict::Next));
    e.ctx.frame_locals.insert(4, ("H".into(), "word".into()));
    assert!(matches!(e.attempt_real_store(0), RowVerdict::Commit(_)));
    assert_eq!(e.found.flats[&0].1[0],
        "  R02FE.A[ShortInt(J),ShortInt(I)].V := R0050[Byte(PtrL^) mod 16];");
}
