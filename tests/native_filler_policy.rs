#![cfg(not(feature = "python"))]

use std::sync::Mutex;

use tpdecomp_rs::data_layout::{
    drop_filler_lines, drop_padding_from_sources, gap_filler_type, global_record,
    padding_filler_offsets, set_unused_byte_type, DataItem, GlobalLayouts,
};

static FILLER_POLICY: Mutex<()> = Mutex::new(());

fn items(data: &[(&str, i64, i64)]) -> Vec<DataItem> {
    data.iter().map(|&(kind, offset, size)| (kind.to_owned(), offset, size)).collect()
}

fn declarations(data: &[DataItem]) -> String {
    let layouts = GlobalLayouts {
        pointers: &Default::default(), tables: &Default::default(),
        records: &Default::default(), record_bases: &Default::default(), overlays: &Default::default(),
    };
    let record = global_record(data, 0x52, &Default::default(), layouts, true).unwrap();
    format!("var\n{}\n", record.fields.join("\n"))
}

#[test]
fn unused_byte_type_is_configurable() {
    let _guard = FILLER_POLICY.lock().unwrap();
    assert_eq!(gap_filler_type(1, vec![]).as_deref(), Some("ShortInt"));
    set_unused_byte_type("byte").unwrap();
    let kind = gap_filler_type(1, vec![]);
    let section = declarations(&items(&[("filler", 0x52, 1)]));
    set_unused_byte_type("shortint").unwrap();
    assert_eq!(kind.as_deref(), Some("Byte"));
    assert!(section.contains("  F0052: Byte;"));
    assert_eq!(gap_filler_type(1, vec![]).as_deref(), Some("ShortInt"));
}

#[test]
fn padding_filler_candidates_and_drop_gate() {
    let _guard = FILLER_POLICY.lock().unwrap();
    for (end_kind, width, padding) in [
        ("word", 2, true), ("string", 4, true), ("bytes", 2, true),
        ("byte", 1, false), ("bytes", 1, false),
    ] {
        let data = items(&[("byte", 0x52, 1), ("filler", 0x53, 1), (end_kind, 0x54, width)]);
        let expected = if padding { [0x53].into() } else { Default::default() };
        assert_eq!(padding_filler_offsets(data, Default::default()), expected);
    }
    let even = items(&[("byte", 0x52, 1), ("filler", 0x54, 1), ("word", 0x56, 2)]);
    assert!(padding_filler_offsets(even, Default::default()).is_empty());

    let string_items = items(&[("byte", 0x52, 1), ("filler", 0x53, 1), ("string", 0x54, 4)]);
    let section = declarations(&string_items);
    assert!(section.contains("  F0053: ShortInt; { unreferenced gap at ds:0053h; possibly padding }"));
    let packed = declarations(&items(&[("byte", 0x52, 1), ("filler", 0x53, 1), ("byte", 0x54, 1)]));
    assert!(!packed.contains("possibly padding"));
    let offsets = padding_filler_offsets(string_items, Default::default());
    let dropped = drop_filler_lines(&section, &offsets);
    assert!(!dropped.contains("F0053") && dropped.contains("G0054"));

    let pure = format!("program PADSRC;\n{section}begin\nend.\n");
    let asm = format!("program PADSRC;\n{section}begin\n  asm\n    db 0\n  end;\nend.\n");
    for (source, enabled, kept) in [(pure.clone(), true, false), (asm, true, true), (pure, false, true)] {
        let mut sources = [("PADSRC.PAS".to_owned(), source)].into();
        drop_padding_from_sources(&mut sources, &offsets, enabled);
        assert_eq!(sources["PADSRC.PAS"].contains("F0053"), kept);
    }
}
