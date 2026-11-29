#![cfg(not(feature = "python"))]

use std::path::Path;

use tpdecomp_rs::tpu_layout::{read_file_records, read_tpu, DosDateTime, ParsedTpu, TpuVersion};
use tpdecomp_rs::tpu_source::{reconstruct_tpu, sibling_units};

const CRT: &[u8] = include_bytes!("../corpus/TP70/TURBO.TPL/CRT.TPU");
const DOS: &[u8] = include_bytes!("../corpus/TP70/TURBO.TPL/DOS.TPU");
const OVERLAY: &[u8] = include_bytes!("../corpus/TP70/TURBO.TPL/OVERLAY.TPU");
const PRINTER: &[u8] = include_bytes!("../corpus/TP701/TURBO.TPL/PRINTER.TPU");
const MONSTRA: &[u8] = include_bytes!("../corpus/BOMBKI/MONSTRA.TPU");
const PRZEDM: &[u8] = include_bytes!("../corpus/BOMBKI/PRZEDM.TPU");
const SWIAT: &[u8] = include_bytes!("../corpus/BOMBKI/SWIAT.TPU");

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn parse(raw: &[u8]) -> ParsedTpu {
    read_tpu(raw, TpuVersion::Tp70).unwrap()
}

fn source(raw: &[u8], filename: &str) -> String {
    reconstruct_tpu(root(), raw, Path::new(filename), &Default::default(), &Default::default()).unwrap()
}

#[test]
fn crt_signatures_recover_from_records() {
    let unit = parse(CRT);
    let signatures: std::collections::HashMap<_, _> = unit.code_symbols.procs.iter()
        .filter_map(|proc| Some((proc.name.as_str(), proc.sig.as_ref()?))).collect();
    let expected: &[(&str, &[(&str, &str)], &str)] = &[
        ("AssignCrt", &[("Text", "var")], ""),
        ("KeyPressed", &[], "Boolean"),
        ("ReadKey", &[], "Char"),
        ("TextMode", &[("Integer", "value")], ""),
        ("Window", &[("Byte", "value"); 4], ""),
        ("GotoXY", &[("Byte", "value"); 2], ""),
        ("WhereX", &[], "Byte"),
        ("TextColor", &[("Byte", "value")], ""),
        ("Delay", &[("Word", "value")], ""),
        ("NoSound", &[], ""),
    ];
    for &(name, params, result) in expected {
        let sig = signatures[name];
        assert!(sig.params.iter().map(|p| (p.kind.as_str(), p.passing.as_str())).eq(params.iter().copied()), "{name}");
        assert_eq!(sig.result_kind, result, "{name}");
    }
    assert_eq!(signatures.len(), 20);
}

#[test]
fn crt_consts_recover_values_in_order() {
    let unit = parse(CRT);
    let constants: Vec<_> = unit.code_symbols.constants.iter()
        .map(|c| (c.name.as_str(), c.value)).collect();
    assert_eq!(constants, [
        ("BW40", 0), ("CO40", 1), ("BW80", 2), ("CO80", 3), ("Mono", 7),
        ("Font8x8", 256), ("C40", 1), ("C80", 3), ("Black", 0), ("Blue", 1),
        ("Green", 2), ("Cyan", 3), ("Red", 4), ("Magenta", 5), ("Brown", 6),
        ("LightGray", 7), ("DarkGray", 8), ("LightBlue", 9), ("LightGreen", 10),
        ("LightCyan", 11), ("LightRed", 12), ("LightMagenta", 13), ("Yellow", 14),
        ("White", 15), ("Blink", 128),
    ]);
}

#[test]
fn crt_file_records_carry_pas_stamp_and_obj_name() {
    let unit = parse(CRT);
    let header = &unit.layout.header;
    let files = read_file_records(&CRT[header["src_name"] as usize..header["line_count"] as usize]).unwrap();
    let stamp = DosDateTime { year: 1992, month: 8, day: 8, hour: 17, minute: 0, second: 26 };
    let records: Vec<_> = files.iter().map(|f| (f.kind, f.name.as_str(), f.modified)).collect();
    assert_eq!(records, [(4, "CRT.PAS", Some(stamp)), (5, "CRT.OBJ", None)]);
    assert_eq!(unit.build_time, Some(stamp));
    assert_eq!(unit.source_lines, Some(138));
    assert!(!unit.debug);
}

#[test]
fn crt_mixed_reconstruction_text() {
    let text = source(CRT, "CRT.TPU");
    assert_eq!(text.matches('\n').count(), 138);
    for expected in [
        "procedure AssignCrt(var P1: Text);", "function KeyPressed: Boolean;",
        "procedure Window(P1, P2, P3, P4: Byte);", "  Blink = 128;", "  WindMax: Word;",
        "{$L CRT.OBJ}", "procedure P21; external;", "function ReadKey; external;",
        "procedure P22;\nbegin\n  Halt(255);\nend;",
        "  P21;\n  AssignCrt(Input);\n  Reset(Input);\n", "imported from $L DATA",
    ] {
        assert!(text.contains(expected), "{expected}");
    }
}

#[test]
fn crt_unit_objects_synthesize_obj() {
    use tpdecomp_rs::tpu_objects::unit_objects;

    let objects = unit_objects(CRT);
    assert_eq!(objects.keys().map(String::as_str).collect::<Vec<_>>(), ["CRT.OBJ"]);
    let obj = &objects["CRT.OBJ"];
    for expected in [b"\x03P21".as_slice(), b"\x09ASSIGNCRT", b"\x04DATA"] {
        assert!(obj.windows(expected.len()).any(|bytes| bytes == expected));
    }
}

#[test]
fn unit_objects_staging_per_unit() {
    use tpdecomp_rs::sysentries::{system_data, system_entries};
    use tpdecomp_rs::tpu_objects::unit_objects;

    let entries = system_entries();
    let data = system_data();
    let has_refs = |version: &str| entries.contains_key(version) && data.contains_key(version);
    assert!(has_refs("7.0"));
    let dos = unit_objects(DOS);
    assert_eq!(dos.len(), 19);
    assert!(dos.contains_key("VERS.OBJ") && dos.contains_key("SWAP.OBJ"));
    let mut overlay: Vec<_> = unit_objects(OVERLAY).into_keys().collect();
    overlay.sort_unstable();
    assert_eq!(overlay, ["OVEREMS.OBJ", "OVERLAY.OBJ"]);
    assert!(unit_objects(PRINTER).is_empty());
    assert!(unit_objects(MONSTRA).is_empty());
    assert!(!has_refs("5.5"));
}

fn omf_records(mut object: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        if object.is_empty() {
            return None;
        }
        let len = usize::from(u16::from_le_bytes([object[1], object[2]]));
        let record = (object[0], &object[3..3 + len - 1]);
        object = &object[3 + len..];
        Some(record)
    })
}

fn segment_size(record: &[u8]) -> usize {
    usize::from(u16::from_le_bytes([record[1], record[2]]))
}

#[test]
fn dos_overlay_flag_and_data_scoping() {
    let dos = parse(DOS);
    assert!(dos.overlay);
    assert!(!parse(CRT).overlay);
    let objects = tpdecomp_rs::tpu_objects::unit_objects(DOS);
    assert_eq!(objects.len(), 19);
    let with_data: Vec<_> = objects.values().filter_map(|obj| {
        let mut sizes = omf_records(obj).filter(|(tag, _)| *tag == 0x98)
            .map(|(_, record)| segment_size(record));
        let code = sizes.next().unwrap();
        sizes.next().filter(|&size| size != 0).map(|data| (code, data))
    }).collect();
    assert_eq!(with_data.len(), 1);
    assert_eq!(with_data[0].1, 4);
    let matching_blocks: Vec<_> = dos.code.blocks.iter()
        .filter(|block| block.code.len() == with_data[0].0).map(|block| block.index).collect();
    assert_eq!(matching_blocks, [16]);
}

#[test]
fn overlay_objects_split_data_per_obj() {
    let overlay = parse(OVERLAY);
    let objects = tpdecomp_rs::tpu_objects::unit_objects(OVERLAY);
    assert_eq!(objects.len(), 2);
    for ((name, obj), (expected_name, block, data_size)) in objects.iter()
        .zip([("OVERLAY.OBJ", 1, 0), ("OVEREMS.OBJ", 2, 6)]) {
        assert_eq!(name, expected_name);
        let sizes: Vec<_> = omf_records(obj).filter(|(tag, _)| *tag == 0x98)
            .map(|(_, record)| segment_size(record)).collect();
        assert_eq!(sizes, [overlay.code.blocks[block].code.len(), data_size]);
        assert_ne!(sizes[0], overlay.code.blocks[3 - block].code.len());
        assert_eq!(omf_records(obj).last().unwrap().0, 0x8a);
    }
    let mut base = 0;
    let mut data_segments = Vec::new();
    for (tag, record) in omf_records(&objects["OVERLAY.OBJ"]) {
        if tag == 0xa0 {
            base = u16::from_le_bytes([record[1], record[2]]);
        } else if tag == 0x9c {
            for fixup in record.chunks_exact(4) {
                if fixup[0] & 0xfc == 0xc8 && fixup[2..] == [0x54, 2] {
                    let pos = u16::from_be_bytes([fixup[0] & 3, fixup[1]]);
                    data_segments.push(base + pos);
                }
            }
        }
    }
    assert_eq!(data_segments, [741]);
}

#[test]
fn provenance_partition_four_units() {
    use tpdecomp_rs::tpu_body::TpuBodyModel;

    for (raw, name, last) in [(CRT, "CRT.TPU", 21), (DOS, "DOS.TPU", 33),
        (OVERLAY, "OVERLAY.TPU", 7), (PRINTER, "PRINTER.TPU", 0)] {
        let unit = parse(raw);
        let model = TpuBodyModel::new(&unit, TpuVersion::Tp70);
        assert_eq!(model.external_entries().unwrap(), (1..=last).collect(), "{name}");
    }
}

#[test]
fn dos_mixed_reconstruction_text() {
    let text = source(DOS, "DOS.TPU");
    assert!(text.starts_with("{$D-}\n{$O+}\nunit Dos;\ninterface\n"));
    for expected in [
        "  PathStr = string[79];", "  TextBuf = array[0..127] of Char;",
        "  Registers = record\n    case Integer of\n",
        "      0: (AX, BX, CX, DX, BP, SI, DI, DS, ES, ",
        "      1: (AL, AH, BL, BH, CL, CH, DL, DH: Byte);", "    BufPtr: ^TextBuf;",
        "    Buffer: TextBuf;", "procedure Intr(P1: Byte; var P2: Registers);",
        "procedure GetFAttr(var P1; var P2: Word);", "function FSearch(P1: PathStr; P2: string): PathStr;",
    ] {
        assert!(text.contains(expected), "{expected}");
    }
    assert_eq!(text.matches("{$L ").count(), 19);
    assert!(!text.contains("unrecovered"));
}

#[test]
fn overlay_proctype_recovers_signature() {
    let unit = parse(OVERLAY);
    let types: Vec<_> = unit.types.iter().map(|ty| (ty.name.as_str(), ty.kind.as_str())).collect();
    assert_eq!(types, [("OvrReadFunc", "proc")]);
    let sig = unit.types[0].sig.as_ref().unwrap();
    assert_eq!(sig.result_kind, "Integer");
    let parameters: Vec<_> = sig.params.iter().map(|p| (p.kind.as_str(), p.passing.as_str())).collect();
    assert_eq!(parameters, [("Word", "value")]);
    let vars = &unit.data_symbols.variables;
    assert_eq!(vars.iter().map(|v| v.name.as_str()).collect::<Vec<_>>(), ["OvrReadBuf"]);
    assert_eq!(vars[0].kind, "OvrReadFunc");
}

#[test]
fn overlay_consts_name_blocks_and_gaps() {
    let unit = parse(OVERLAY);
    let constants: Vec<_> = unit.typed_constants.iter().map(|c| {
        (c.name.as_str(), c.block, c.offset, c.size, c.kind.as_str(), c.value, c.inferred)
    }).collect();
    assert_eq!(constants, [
        ("OvrResult", 0, 0, 2, "Integer", 0, false),
        ("OvrEmsPages", 0, 2, 2, "Word", 0, false),
        ("OvrTrapCount", 0, 4, 2, "Word", 0, false),
        ("OvrLoadCount", 0, 6, 2, "Word", 0, false),
        ("OvrFileMode", 0, 8, 1, "Byte", 0, false),
        ("C1_0", 1, 0, 2, "Word", 0, true),
        ("C1_1", 1, 2, 4, "LongInt", 0, true),
    ]);
}

#[test]
fn overlay_entry8_lifts_runerror() {
    use tpdecomp_rs::sysentries::{system_arity, system_entries};
    use tpdecomp_rs::tpu_body::TpuBodyModel;

    assert_eq!(system_entries()["7.0"]["RunError"], 2);
    assert_eq!(system_arity()["7.0"][&2], [("value".into(), "Word".into())]);
    let unit = parse(OVERLAY);
    let model = TpuBodyModel::new(&unit, TpuVersion::Tp70);
    let body = model.slice(8).unwrap();
    assert_eq!(model.pascal_sequence(&body, false).unwrap().0, ["RunError(209);"]);
}

#[test]
fn overlay_mixed_reconstruction_text() {
    let text = source(OVERLAY, "OVERLAY.TPU");
    for expected in [
        "  OvrResult: Integer = 0;", "  OvrReadFunc = function(P1: Word): Integer;",
        "  OvrReadBuf: OvrReadFunc;", "{$L OVERLAY.OBJ}\n{$L OVEREMS.OBJ}",
        "procedure OvrInitEMS; external;", "  C1_0: Word = 0;\n  C1_1: LongInt = 0;",
        "procedure P8;\nbegin\n  RunError(209);\nend;",
    ] {
        assert!(text.contains(expected), "{expected}");
    }
    assert!(!text.contains("unrecovered"));
}

#[test]
fn reconstruct_unit_splits_tpu_literals() {
    let text = source(MONSTRA, "MONSTRA.TPU");
    assert!(text.contains("uses crt;"));
    assert_eq!(text.matches("\nvar ").count(), 3);
    assert!(text.contains("MAXE, JAMNIK") && text.contains(": Integer;"));
    assert!(!text.contains("555 literal byte(s) before code"));
    assert!(text.contains("WriteLn('         |||||| ');"));
    assert!(!text.contains("adc byte ptr"));
}

#[test]
fn monstra_body_has_no_asm_statements() {
    use tpdecomp_rs::reindent::code_ratio;

    let text = source(MONSTRA, "MONSTRA.TPU");
    assert_eq!(code_ratio(&text).1, 0);
    assert!(!regex::Regex::new(r"\bgoto L[0-9A-F]{4};").unwrap().is_match(&text));
}

#[test]
fn swiat_lifts_with_siblings() {
    use tpdecomp_rs::reindent::code_ratio;

    let path = root().join("corpus/BOMBKI/SWIAT.TPU");
    let (siblings, skipped) = sibling_units(&path);
    assert!(skipped.is_empty(), "{skipped:?}");
    let text = reconstruct_tpu(root(), SWIAT, &path, &siblings, &Default::default()).unwrap();
    assert_eq!(code_ratio(&text), (434, 0));
    for expected in ["    Write(ENERGIA, '%.', KUNSZT, '>');", "    ReadLn(wpisz);", "      POISON := 10;"] {
        assert!(text.contains(expected), "{expected}");
    }
    let implementation = text.split_once("implementation").unwrap().1;
    assert!(!implementation.contains("PRZEDM."));
    assert!(!implementation.contains("MONSTRA."));
    assert!(!regex::Regex::new(r"\b[GB][0-9A-F]{4}\b").unwrap().is_match(&text));
}

#[test]
fn engine_tolerates_missing_siblings() {
    use tpdecomp_rs::reindent::code_ratio;

    assert_eq!(code_ratio(&source(PRZEDM, "PRZEDM.TPU")), (1815, 440));
    assert_eq!(code_ratio(&source(SWIAT, "SWIAT.TPU")), (426, 1964));
}
