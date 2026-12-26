//! Static TPC 7.0 {$G+,S-}: nine-byte rows (Real, three ShortInts),
//! a matrix of thirteen-byte rows and a signed array of Real.
use tpdecomp_rs::model::HelperMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict};
use tpdecomp_rs::s6::disassemble_rs;

fn engine(code: &[u8]) -> Engine {
    let mut ctx = tpdecomp_rs::s1b::SpanCtx {
        g_plus: true, bundle_rows: true, rtl_safe: true, system_seg: Some(0x1f),
        body_end: code.len() as i64, ..Default::default()
    };
    ctx.helpers.insert(0x84c, HelperMirror {
        name: "real_mul".into(), pops: 0, framed: false, note: String::new(),
    });
    ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
    ctx.frame_locals.insert(2, ("J".into(), "byte".into()));
    ctx.program_gaps.extend([(0x50, 144), (0xe0, 702), (0x39e, 246)]);
    let relocs = code.iter().enumerate().filter(|(_, b)| **b == 0x9a)
        .map(|(i, _)| i as i64 + 3).collect();
    Engine::new(disassemble_rs(code, 0, &relocs), ctx, false)
}

const PRODUCT: &[u8] = b"\x8a\x46\xff\x98\x6b\xf8\x09\x8a\x85\x57\x00\x98\x99\x9a\x60\x08\x1f\x00\x52\x53\x50\
    \x8a\x46\xff\x98\x6b\xf8\x09\x8a\x85\x56\x00\x98\x99\x9a\x60\x08\x1f\x00\x52\x53\x50\
    \x8a\x46\xff\x98\x6b\xf8\x09\x8b\x85\x50\x00\x8b\x9d\x52\x00\x8b\x95\x54\x00\
    \x59\x5e\x5f\x9a\x4c\x08\x1f\x00\x59\x5e\x5f\x9a\x4c\x08\x1f\x00";

#[test]
fn nested_product_and_previous_row_restore_before_store() {
    let code = [
        &b"\x8a\x46\xff\x98\x6b\xf8\x09\x8a\x85\x58\x00\x98\x99\x9a\x60\x08\x1f\x00\x52\x53\x50"[..],
        PRODUCT,
        b"\x59\x5e\x5f\x9a\x4c\x08\x1f\x00\xb9\x8e\x00\x31\xf6\xbf\x40\x03\x9a\x52\x08\x1f\x00\
          \x52\x53\x50\x8a\x46\xff\x98\x6b\xc0\x0d\x8b\xd0\x8a\x46\xfe\x98\x48\x6b\xf8\x75\x03\xfa\
          \x8b\x85\xe0\x00\x8b\x9d\xe2\x00\x8b\x95\xe4\x00\x59\x5e\x5f\x9a\x3a\x08\x1f\x00\
          \x52\x53\x50\x8a\x46\xff\x98\x6b\xc0\x0d\x8b\xd0\x8a\x46\xfe\x98\x6b\xf8\x75\x03\xfa\
          \x58\x5b\x5a\x89\x85\xe0\x00\x89\x9d\xe2\x00\x89\x95\xe4\x00\x90",
    ].concat();
    let mut e = engine(&code);
    let end = e.insns.len() as i64 - 1;
    assert!(matches!(e.attempt_real_store(0), RowVerdict::Commit(stop) if stop == end));
    let line = &e.found.flats[&0].1[0];
    assert!(line.lines().count() > 1 && line.lines().all(|l| l.len() <= 127));
    assert_eq!(line.split_whitespace().collect::<Vec<_>>().join(" "),
        "R00E0[ShortInt(J),ShortInt(I)].V := R00E0[ShortInt(J) - 1,ShortInt(I)].V + R0050[ShortInt(I)].V * S0056.A[ShortInt(I)].V * S0057.A[ShortInt(I)].V * S0058.A[ShortInt(I)].V / 8400.0;");
    assert!(!e.consumed.contains(&end));
    for (at, wrong) in [(14, 0x4c), (18, 0x50), (code.len() - 15, 0x5a)] {
        let mut bad = code.clone();
        bad[at] = wrong;
        let mut e = engine(&bad);
        assert!(matches!(e.attempt_real_store(0), RowVerdict::Next));
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }
}

#[test]
fn saved_signed_selector_is_the_subtrahend() {
    let code = b"\x8a\x46\xff\x98\x6b\xf8\x09\x8a\x85\x57\x00\x98\x8b\xd0\
        \x8a\x46\xff\x98\x6b\xf8\x09\x8a\x85\x56\x00\x98\x2b\xc2\
        \x8b\xf8\xd1\xe7\x8b\xf7\xd1\xe7\x01\xf7\x8b\x85\x16\x04\x8b\x9d\x18\x04\x8b\x95\x1a\x04\
        \x52\x53\x50\x8a\x46\xff\x98\x6b\xf8\x09\x8b\x85\x50\x00\x8b\x9d\x52\x00\x8b\x95\x54\x00\
        \x59\x5e\x5f\x9a\x4c\x08\x1f\x00\x52\x53\x50\x8a\x46\xff\x98\x6b\xf8\x09\
        \x58\x5b\x5a\x89\x85\x50\x00\x89\x9d\x52\x00\x89\x95\x54\x00";
    let mut e = engine(code);
    assert!(matches!(e.attempt_real_store(0), RowVerdict::Commit(_)));
    assert!(e.found.flats[&0].1[0].contains("R0416[S0056.A[ShortInt(I)].V - S0057.A[ShortInt(I)].V]"));
    let mut bad = *code;
    bad[27] = 0xc1;
    assert!(matches!(engine(&bad).attempt_real_store(0), RowVerdict::Next));

    // The same lookup in an initialized prefix, before any named gap.
    let mut low = *code;
    for (at, offset) in [(40, 8), (44, 10), (48, 12)] {
        low[at..at + 2].copy_from_slice(&[offset, 0]);
    }
    let mut fallback = engine(&low);
    assert!(matches!(fallback.attempt_real_store(0), RowVerdict::Next));
    assert!(fallback.ctx.index_views.is_empty() && fallback.consumed.is_empty());
    let mut trial = engine(&low);
    trial.ctx.linked_prefix_end = Some(20);
    assert!(matches!(trial.attempt_real_store(0), RowVerdict::Commit(_)));
    assert_eq!(trial.ctx.index_views["R0008"], "array[-1..1] of Real absolute LinkedDataPrefix");
}

#[test]
fn abs_difference_compared_with_product_leaves_increment_outside_header() {
    let code = [PRODUCT,
        b"\xb9\x8a\x00\x31\xf6\xbf\x00\x20\x9a\x52\x08\x1f\x00\x52\x53\x50\
          \x8a\x46\xff\x98\x6b\xf8\x09\x8b\x85\x50\x00\x8b\x9d\x52\x00\x8b\x95\x54\x00\x52\x53\x50\
          \x8a\x46\xff\x98\x6b\xc0\x0d\x8b\xd0\x8a\x46\xfe\x98\x6b\xf8\x75\x03\xfa\
          \x8b\x85\xe0\x00\x8b\x9d\xe2\x00\x8b\x95\xe4\x00\x59\x5e\x5f\x9a\x40\x08\x1f\x00\
          \x80\xe6\x7f\x59\x5e\x5f\x9a\x5c\x08\x1f\x00\x72\x03\xfe\x46\xff",
    ].concat();
    let mut e = engine(&code);
    let end = e.insns.len() as i64 - 1;
    assert!(matches!(e.attempt_real_if(0), RowVerdict::Commit(stop) if stop == end));
    let (target, line, stop) = &e.found.conds[&0];
    assert_eq!((*target, *stop), (code.len() as i64, code.len() as i64 - 3));
    assert!(line.lines().count() > 1 && line.lines().all(|l| l.len() <= 127));
    assert_eq!(line.split_whitespace().collect::<Vec<_>>().join(" "),
        "if Abs(R00E0[ShortInt(J),ShortInt(I)].V - R0050[ShortInt(I)].V) >= R0050[ShortInt(I)].V * S0056.A[ShortInt(I)].V * S0057.A[ShortInt(I)].V / 640.0 then");
    assert_eq!(e.ctx.index_views.len(), 4);
    assert!(!e.consumed.contains(&end));
    for (back, wrong) in [(14, 0x7e), (13, 0x58), (9, 0x4c), (5, 0x7c)] {
        let mut bad = code.clone();
        bad[code.len() - back] = wrong;
        let mut e = engine(&bad);
        assert!(matches!(e.attempt_real_if(0), RowVerdict::Next));
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }
}
