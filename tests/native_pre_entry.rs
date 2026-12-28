#![cfg(not(feature = "python"))]

#[test]
fn code_string_uses_names_cs_pointer_loads() {
    use tpdecomp_rs::exe::string_references;
    use tpdecomp_rs::s6::disassemble_rs;

    let code = b"\xbf\x00\x00\x0e\x57\xbf\xf3\x02\x0e\x57\xbf\xfa\x58\x1e\x57\
        \x8d\x76\x00\x16\x57\xbf\x01\x00\x0e\x56\xbf\x02\x00";
    let insns = disassemble_rs(code, 0, &Default::default());
    assert_eq!(string_references(&insns).1, [0, 0x2F3].into());
    assert_eq!(string_references(&insns[..3]).1, [0].into());
    assert!(string_references(&[]).1.is_empty());
}

#[test]
fn pascal_string_runs_admits_anchored_shorts() {
    use tpdecomp_rs::exe::pascal_string_runs;

    let blob = [b"\x01+\x01-".as_slice(), &[0; 20], b"\x03tst"].concat();
    let run = (0, vec![(0, b"+".to_vec()), (2, b"-".to_vec())]);
    let scan = |raw: &[u8], anchors| pascal_string_runs(raw, &Default::default(), &Default::default(), &anchors);
    assert_eq!(scan(&blob, [].into()), [run.clone()]);
    assert_eq!(scan(&blob, [0, 24].into()), [run.clone(), (24, vec![(24, b"tst".to_vec())])]);
    let chain = b"\x0aaaaaaaaaaa\x0abbbbbbbbbb";
    assert_eq!(scan(chain, [11].into()), [(0, vec![(0, vec![b'a'; 10]), (11, vec![b'b'; 10])])]);
    assert!(scan(b"\x02\xff\x00", [0].into()).is_empty());
    assert!(scan(b"\x01\x00", [0].into()).is_empty());
    assert_eq!(scan(&blob, [99].into()), [run]);
    let koniec = (1, vec![(1, b"koniec pliku!".to_vec())]);
    let text = b"\x00\x0dkoniec pliku!";
    assert_eq!(scan(text, [0].into()), [(0, vec![(0, Vec::new())]), koniec.clone()]);
    assert_eq!(scan(text, [].into()), [koniec]);
    assert!(pascal_string_runs(b"\x00", &[0].into(), &Default::default(), &[0].into()).is_empty());
}

use std::collections::HashSet;

use tpdecomp_rs::exe::{pascal_string_runs, pre_entry_layout, string_references, StringRuns};
use tpdecomp_rs::pre_entry_text::pre_entry_asm_items;
use tpdecomp_rs::s6::disassemble_rs;
use tpdecomp_rs::span_text::AssemblyContext;

fn runs(data: &[u8], anchors: &[i64]) -> StringRuns {
    pascal_string_runs(data, &HashSet::new(), &HashSet::new(), &anchors.iter().copied().collect())
}

fn listing(data: &[u8], references: &[i64]) -> Vec<String> {
    let layout = pre_entry_layout(data, &Default::default());
    pre_entry_asm_items(data, &layout, &references.iter().copied().collect(), &Default::default(),
        AssemblyContext {
            code_units: &Default::default(), entries: &Default::default(), system: None,
            far_names: None, labels: &Default::default(), procedure_starts: &Default::default(),
            paragraph: None, data_symbols: &Default::default(), data_names: &Default::default(),
            comments: true, assembler: true,
        },
    ).into_iter().map(|line| line.text).collect()
}

#[test]
fn pre_entry_listing_formats_pascal_short_strings_and_keeps_other_bytes_hex() {
    let data = b"\x0bHELLO TH\x01RE\x0bIT'S A T\xe0ST\xff\x00";
    assert_eq!(runs(data, &[]), [(0, vec![(0, b"HELLO TH\x01RE".to_vec()), (12, b"IT'S A T\xe0ST".to_vec())])]);
    assert_eq!(listing(data, &[]), [
        "{ possible Pascal short string at 0000h }",
        "    db 0Bh, 'HELLO TH', 01h, 'RE'",
        "{ Pascal short string at 000Ch }",
        "    db 0Bh, 'IT''S A T', 0E0h, 'ST'",
        "{ unclassified at 0018h..001Ah }",
        "    db 0FFh, 00h",
    ]);
}

#[test]
fn pre_entry_listing_accepts_short_pascal_strings_in_a_table() {
    let data = b"\x01A".repeat(10);
    let expected = (0..data.len() as i64).step_by(2).map(|offset| (offset, b"A".to_vec())).collect();
    assert_eq!(runs(&data, &[]), [(0, expected)]);
    assert_eq!(listing(&data, &[])[1], "    db 01h, 'A'");
}

#[test]
fn pascal_string_runs_admits_nulfree_anchored_tier2() {
    let data = b"\x02\xa6\xa7\x02\xc6\xc7";
    assert!(runs(data, &[]).is_empty());
    assert_eq!(runs(data, &[0]), [(0, vec![(0, b"\xa6\xa7".to_vec()), (3, b"\xc6\xc7".to_vec())])]);
    let controls = b"\x99\x03\x01\x02\x03";
    assert!(runs(controls, &[]).is_empty());
    assert_eq!(runs(controls, &[1]), [(1, vec![(1, b"\x01\x02\x03".to_vec())])]);
}

#[test]
fn pascal_string_runs_admits_printable_chains_any_size() {
    assert_eq!(runs(b"\x03ABC\x03DEF", &[]), [(0, vec![(0, b"ABC".to_vec()), (4, b"DEF".to_vec())])]);
    let data = b"\x03\xa6\xa7\xa8\x03\xc6\xc7\xc8";
    assert!(runs(data, &[]).is_empty());
    assert_eq!(runs(data, &[0]), [(0, vec![(0, b"\xa6\xa7\xa8".to_vec()), (4, b"\xc6\xc7\xc8".to_vec())])]);
}

#[test]
fn procedure_span_suppresses_inner_string_record() {
    let data = b"\x55\x89\xe5\xb8\x01\x00\x50\x58\x0cINTERRUPTED!\xb8\x02\x00\x50\x58\x8b\xe5\x5d\xc3";
    let records = runs(data, &[]);
    assert_eq!(records[0].1[0], (8, b"INTERRUPTED!".to_vec()));
    let lines = listing(data, &[]);
    assert_eq!(lines[0], "{ code at 0000h..001Eh }");
    assert!(lines.iter().all(|line| !line.contains("short string")));
}

#[test]
fn prologue_without_epilogue_is_not_code() {
    let data = [b"\x55\x89\xe5".to_vec(), b"\xb8\x01\x00\x50\x58".repeat(8)].concat();
    assert_eq!(listing(&data, &[])[0], format!("{{ unclassified at 0000h..{:04X}h }}", data.len()));
}

#[test]
fn pre_entry_region_without_code_evidence_is_unclassified() {
    assert_eq!(listing(&[0; 40], &[])[0], "{ unclassified at 0000h..0028h }");
}

#[test]
fn string_listing_emits_pascal_punctuation_literally() {
    let lines = listing(b"\x0cLEFT {RIGHT}\x05EXTRA\x04TAIL", &[]);
    assert_eq!(lines[1], "    db 0Ch, 'LEFT {RIGHT}'");
    assert_eq!(lines[3], "    db 05h, 'EXTRA'");
}

#[test]
fn pascal_string_detection_allows_cp437_control_and_high_bytes() {
    let data = b"\x06A\x01\x1b\xe0{B";
    assert_eq!(runs(data, &[]), [(0, vec![(0, b"A\x01\x1b\xe0{B".to_vec())])]);
    assert_eq!(listing(data, &[])[1], "    db 06h, 'A', 01h, 1Bh, 0E0h, '{B'");
}

#[test]
fn string_records_split_by_code_reference_and_content() {
    let clean = b"\x0bplain text!";
    assert_eq!(listing(clean, &[])[0], "{ Pascal short string at 0000h }");
    assert_eq!(listing(clean, &[0])[0], "{ code-referenced Pascal short string at 0000h }");
    assert_eq!(listing(b"\x01A", &[0])[0], "{ code-referenced Pascal short string at 0000h }");
}

#[test]
fn possible_string_records_flagged_by_content() {
    for data in [
        b"\x01A".as_slice(), b"\x04ab\x01c", b"\x04ab\x7fc", b"\x05ab\x80\x80\x80",
    ] {
        assert_eq!(listing(data, &[])[0], "{ possible Pascal short string at 0000h }");
    }
    assert_eq!(listing(b"\x05abcd\x80", &[])[0], "{ Pascal short string at 0000h }");
}

#[test]
fn direct_references_take_immediates_and_bare_memory_operands() {
    let instructions = disassemble_rs(
        b"\xbf\x10\x00\x8d\x36\x20\x00\xa1\x42\x00\x8b\x47\x30\x05\x40\x00", 0, &Default::default(),
    );
    assert_eq!(string_references(&instructions).0, [0x10, 0x20, 0x40, 0x42].into());
}
