#![cfg(not(feature = "python"))]

use std::collections::HashSet;

use indexmap::IndexMap;
use tpdecomp_rs::data_layout::{
    carve_pointer_cells, carve_string_cells, carve_table_cells, global_record,
    pointer_type_decl, record_type_decl, DataItem, GlobalLayouts, GlobalRecord, PointerLayout, RecordLayout,
};

fn items<const N: usize>(data: [(&str, i64, i64); N]) -> Vec<DataItem> {
    data.into_iter().map(|(kind, off, size)| (kind.into(), off, size)).collect()
}

fn record(data: &[DataItem], base: i64, skip: &HashSet<i64>) -> Option<GlobalRecord> {
    record_with_layouts(data, base, skip, &IndexMap::new(), &IndexMap::new())
}

fn record_with_layouts(
    data: &[DataItem], base: i64, skip: &HashSet<i64>,
    pointers: &IndexMap<i64, PointerLayout>, records: &IndexMap<i64, RecordLayout>,
) -> Option<GlobalRecord> {
    global_record(data, base, skip, GlobalLayouts {
        pointers, records, tables: &IndexMap::new(), record_bases: &IndexMap::new(),
        overlays: &HashSet::new(),
    }, true)
}

#[test]
fn global_record_plain_pointer() {
    let got = record(&items([("word", 0x52, 2), ("pointer", 0x54, 4), ("word", 0x58, 2)]),
        0x52, &HashSet::new()).unwrap();
    assert!(got.fields.iter().any(|line| line.contains("G0054: Pointer;")));
    assert_eq!(got.names[&0x54], ("G0054".into(), "pointer".into()));
}

#[test]
fn pointer_type_decl_and_carves() {
    let (name, fields) = pointer_type_decl(0x304C, &[(0, ("string".into(), Some(8)))].into()).unwrap();
    assert_eq!(name, "T304C");
    assert_eq!(fields, ["  T304C = string[8];"]);
    let (_, fields) = pointer_type_decl(0x304C,
        &[(0, ("string".into(), Some(8))), (9, ("string".into(), Some(28)))].into()).unwrap();
    assert_eq!(fields, ["  T304C = record", "    F0000: string[8];", "    F0009: string[28];", "  end;"]);
    assert!(pointer_type_decl(0x50, &IndexMap::new()).is_none());
    assert!(pointer_type_decl(0x50, &[(0, ("string".into(), None))].into()).is_none());
    assert!(pointer_type_decl(0x50,
        &[(0, ("string".into(), Some(8))), (5, ("byte".into(), None))].into()).is_none());
    let input = items([("filler", 0x3040, 0x200)]);
    assert_eq!(carve_pointer_cells(input.clone(), &[0x304C]),
        items([("filler", 0x3040, 12), ("pointer", 0x304C, 4), ("filler", 0x3050, 0x1F0)]));
    assert_eq!(carve_pointer_cells(input.clone(), &[]), input);
    assert_eq!(carve_string_cells(input.clone(), &[(0x3048, 100)].into()),
        items([("filler", 0x3040, 8), ("string", 0x3048, 101), ("filler", 0x30AD, 0x193)]));
    assert_eq!(carve_string_cells(input.clone(), &IndexMap::new()), input);
}

#[test]
fn global_record_sized_strings() {
    let got = record(&items([("string", 0x100, 256), ("string", 0x200, 101)]), 0x52, &HashSet::new()).unwrap();
    assert_eq!(got.names[&0x100], ("G0100".into(), "string".into()));
    assert_eq!(got.names[&0x200], ("G0200".into(), "string".into()));
    assert!(got.fields.contains(&"  G0100: string; { ds:0100h }".into()));
    assert!(got.fields.contains(&"  G0200: string[100]; { ds:0200h }".into()));
    assert_eq!(got.size, 0x200 + 101 - 0x52);
    let pointers = [(0x300, [(0, ("string".into(), Some(8)))].into())].into();
    let got = record_with_layouts(&items([("filler", 0x200, 0x100), ("pointer", 0x300, 4)]),
        0x200, &HashSet::new(), &pointers, &IndexMap::new()).unwrap();
    assert_eq!(got.names[&0x300], ("G0300".into(), "pointer".into()));
    assert!(got.fields.contains(&"  G0300: ^T0300; { ds:0300h }".into()));
    let plain = record(&items([("pointer", 0x300, 4)]), 0x300, &HashSet::new()).unwrap();
    assert!(plain.fields.contains(&"  G0300: Pointer; { ds:0300h }".into()));
}

fn record_fields() -> Vec<(i64, String, Option<i64>)> {
    vec![(0, "word".into(), None), (2, "word".into(), None),
        (4, "word".into(), None), (6, "string".into(), Some(8))]
}

#[test]
fn record_type_decl_spells_packed_fields() {
    let (name, fields) = record_type_decl(0x46C1, &record_fields()).unwrap();
    assert_eq!(name, "T46C1");
    assert_eq!(fields, ["  T46C1 = record", "    F0000: Word;", "    F0002: Word;",
        "    F0004: Word;", "    F0006: string[8];", "  end;"]);
    for invalid in [vec![], vec![(2, "word".into(), None)],
        vec![(0, "word".into(), None), (4, "word".into(), None)],
        vec![(0, "string".into(), None)], vec![(0, "real".into(), None)]] {
        assert!(record_type_decl(0x46C1, &invalid).is_none());
    }
}

#[test]
fn record_cells_carve_and_declare() {
    let records = [(0x300, (2, 15, record_fields()))].into();
    let filler = items([("filler", 0x300, 30)]);
    let carved = carve_table_cells(filler.clone(), &IndexMap::new(), &records);
    assert_eq!(carved, items([("record", 0x300, 30)]));
    let got = record_with_layouts(&carved, 0x300, &HashSet::new(), &IndexMap::new(), &records).unwrap();
    assert_eq!(got.names[&0x300], ("G0300".into(), "record".into()));
    assert!(got.fields.contains(&"  G0300: array[0..1] of T0300; { ds:0300h }".into()));
    assert!(record(&carved, 0x300, &HashSet::new()).is_none());
    let split = items([("filler", 0x2F0, 16), ("integer", 0x300, 2),
        ("integer", 0x302, 2), ("integer", 0x304, 2), ("string", 0x306, 9), ("filler", 0x30F, 15)]);
    assert_eq!(carve_table_cells(split, &IndexMap::new(), &records),
        items([("filler", 0x2F0, 16), ("record", 0x300, 30)]));
    let text = items([("filler", 0x300, 2), ("text", 0x302, 28)]);
    assert_eq!(carve_table_cells(text.clone(), &IndexMap::new(), &records), text);
    assert_eq!(carve_table_cells(filler.clone(), &[(0x300, (2, 15, "word".into(), None))].into(), &records), filler);
}

#[test]
fn carved_string_cell_shrinks_to_capacity() {
    let input = items([("string", 0x1270, 256), ("filler", 0x1370, 16)]);
    assert_eq!(carve_string_cells(input, &[(0x1270, 70)].into()),
        items([("string", 0x1270, 71), ("filler", 0x12B7, 185), ("filler", 0x1370, 16)]));
}
