#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

const GRID: &[u8] = &[
    0x8a, 0x46, 0xfe, 0x98, 0x8b, 0xd0, 0x8a, 0x46, 0xff, 0x98, 0x6b, 0xc0, 50,
    0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 3, 0xf8, 3, 0xfa, 0x36, 0x8a, 0x85, 0xaa, 0xef,
];
const TRIPLE: &[u8] = &[
    0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12, 0x26, 0x8a, 5, 0x30, 0xe4, 0x8b, 0xf0,
    0xd1, 0xe0, 1, 0xf0, 3, 0xf8, 0x26, 0x8a, 0x45, 1,
];

fn scan(bytes: &[u8]) -> Engine {
    let mut ctx = SpanCtx {
        g_plus: true, spans: vec![0, 512, 1024], body_end: bytes.len() as i64,
        nested_owners: [(0, 512), (512, 1024)].into(), ..Default::default()
    };
    ctx.slots.push(ParamSlotMirror {
        offset: 4, size: 2, typename: "Word".into(), is_link: true,
        is_var: false, is_result: false, capacity: None,
    });
    ctx.params.insert(512, vec![ParamSlotMirror {
        offset: 12, size: 4, typename: "Byte".into(), is_link: false,
        is_var: true, is_result: false, capacity: None,
    }]);
    ctx.frame_locals.insert(1, ("L1".into(), "byte".into()));
    ctx.frame_locals.insert(2, ("L2".into(), "byte".into()));
    ctx.outer_buffers.insert(0, Default::default());
    ctx.outer_buffers.insert(512, [(4600, ("Pad2".into(), 2919))].into());
    Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
}

// Static TPC 7.0 /B /GD: replacing the SS guard in d10 TPD0176.P18F7
// at 1A9C and adding this view preserved the whole DIGIWARR.EXE.
#[test]
fn grandparent_grid_preserves_signed_indices_and_shared_body() {
    let mut bytes = [GRID, &[0x3c, 11, 0x74, 12, 0x3c, 15, 0x74, 8,
        0x3c, 19, 0x74, 4, 0x3c, 23, 0x75, 17]].concat();
    bytes.resize(bytes.len() + 17, 0x90);
    let mut e = scan(&bytes);
    assert!(matches!(e.attempt_range_test(0), RowVerdict::Commit(19)));
    assert_eq!(e.found.conds[&0].1,
        "  if OuterGrid2x4182x50.Rows[ShortInt(L1), ShortInt(L2)] in [11, 15, 19, 23] then");
    assert_eq!(e.ctx.index_views["OuterGrid2x4182x50"],
        "packed record Prefix: array[0..417] of Byte; Rows: array[0..49,0..49] of Byte end absolute Pad2");
    bytes[GRID.len() + 3] -= 1;
    let mut split = scan(&bytes);
    assert!(matches!(split.attempt_range_test(0), RowVerdict::Next));
    assert!(split.ctx.index_views.is_empty());
}

// Static TPC 7.0 -B -GD: replacing the two grid tests in d52 P29BD
// with [27..29] and [30..32] preserved DIGIWARR.EXE byte for byte.
#[test]
fn indexed_range_falls_through_only_between_shared_exits() {
    let bytes = [GRID, &[0x3c, 27, 0x72, 7, 0x3c, 29, 0x77, 3, 0xfe, 0x46, 0xff]].concat();
    let mut e = scan(&bytes);
    assert!(matches!(e.attempt_range_test(0), RowVerdict::Commit(15)));
    assert_eq!(e.found.conds[&0], (40,
        "  if OuterGrid2x4182x50.Rows[ShortInt(L1), ShortInt(L2)] in [27..29] then".into(), 37));
    for (offset, value) in [(3, 4), (5, 27), (6, 0x76), (7, 0)] {
        let mut bad = bytes.clone();
        bad[GRID.len() + offset] = value;
        let mut e = scan(&bad);
        assert!(matches!(e.attempt_range_test(0), RowVerdict::Next));
        assert!(e.ctx.index_views.is_empty() && e.consumed.is_empty());
    }
}

// Static TPC 7.0 in d10 P29BD: ShortInt(X) in [0,5..7] emitted JB/JA.
// The single case arm below emitted JL/JG and the same ES:DI triple.
#[test]
fn signed_comparisons_need_one_case_arm() {
    let bytes = [TRIPLE, &[0x3c, 0, 0x74, 8, 0x3c, 5, 0x7c, 7,
        0x3c, 7, 0x7f, 3, 0xfe, 0x46, 0xff]].concat();
    let mut e = scan(&bytes);
    assert!(matches!(e.attempt_range_test(0), RowVerdict::Commit(15)));
    let case = &e.found.cases[&0];
    assert_eq!(case.2, "  case ShortInt(RowsA0[A0, 1]) of");
    assert_eq!(case.3, [(24, 36, 39, None, "0, 5..7".into())]);
    assert_eq!(e.ctx.index_views["RowsA0"], "array[0..255, 0..2] of Byte absolute A0");
    let mut dispatch = bytes.clone();
    dispatch.extend([0x3c, 1, 0x75, 1, 0x90]);
    assert!(matches!(scan(&dispatch).attempt_range_test(0), RowVerdict::Next));
    for (at, value) in [(12, 0xd0), (30, 0x72), (31, 6), (34, 0x77)] {
        let mut bad = bytes.clone();
        bad[at] = value;
        let mut e = scan(&bad);
        assert!(matches!(e.attempt_range_test(0), RowVerdict::Next));
        assert!(e.ctx.index_views.is_empty());
    }
}

#[test]
fn near_range_exits_and_private_address_are_required() {
    let mut bytes = [TRIPLE, &[0x3c, 0, 0x74, 14, 0x3c, 5, 0x7d, 3, 0xe9, 137, 0,
        0x3c, 7, 0x7e, 3, 0xe9, 130, 0]].concat();
    bytes.resize(bytes.len() + 130, 0x90);
    let mut e = scan(&bytes);
    assert!(matches!(e.attempt_range_test(0), RowVerdict::Commit(17)));
    let mut e = scan(&bytes);
    e.jumpers.insert(7, vec![100]);
    assert!(matches!(e.attempt_range_test(0), RowVerdict::Next));
    bytes[TRIPLE.len() + 9] -= 1;
    let mut e = scan(&bytes);
    assert!(matches!(e.attempt_range_test(0), RowVerdict::Next));
    assert!(e.consumed.is_empty());
}

#[test]
fn packed_byte_row_registers_its_owner_only_on_success() {
    let bytes = [
        0x8a, 0x46, 0xff, 0x98, 0x6b, 0xc0, 10, 0x8b, 0x7e, 4,
        3, 0xf8, 0x36, 0x8a, 0x45, 0x9c,
        0x3c, 1, 0x74, 4, 0x3c, 4, 0x75, 1, 0x90,
    ];
    let mut e = scan(&bytes);
    let mut evidence = tpdecomp_rs::ancestor_arrays::Evidence::default();
    evidence.observe(&e.insns, 1);
    let mut locals = vec![("Frame".into(), "array[0..99] of Byte".into(), 100)];
    e.ctx.unit_arrays.insert(512, evidence.declare(&mut locals, 100));
    e.insns[9].reloc = true;
    assert!(matches!(e.attempt_range_test(0), RowVerdict::Next));
    assert!(e.found.array_refs.is_empty());
    e.insns[9].reloc = false;
    assert!(matches!(e.attempt_range_test(0), RowVerdict::Commit(10)));
    assert!(e.found.array_refs.contains(&(512, "Grid100R10C0D100".into())));
}

#[test]
fn backward_near_escapes_must_retry_the_same_loop() {
    let mut bytes = vec![0x90; 160];
    bytes.extend_from_slice(GRID);
    bytes.extend([0x3c, 0, 0x74, 14, 0x3c, 5, 0x73, 3, 0xe9]);
    bytes.extend((-(bytes.len() as i16) - 2).to_le_bytes());
    bytes.extend([0x3c, 7, 0x76, 3, 0xe9]);
    bytes.extend((-(bytes.len() as i16) - 2).to_le_bytes());
    bytes.push(0x90);
    let mut e = scan(&bytes);
    assert!(matches!(e.attempt_range_test(160), RowVerdict::Commit(179)));
    assert_eq!(e.found.repeats[&160].0, 0);
    bytes[160 + GRID.len() + 9] += 1;
    let mut e = scan(&bytes);
    assert!(matches!(e.attempt_range_test(160), RowVerdict::Next));
    assert!(e.ctx.index_views.is_empty());
}
