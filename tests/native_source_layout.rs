#![cfg(not(feature = "python"))]

use std::path::Path;

use indexmap::IndexMap;
use tpdecomp_rs::{ledger, omf, reindent};

#[test]
fn reindent_nests_without_touching_bytes() {
    let text = "begin\nX := 1;\nif C then\nbegin\nY := 2;\nend;\nrepeat\nZ := 3;\nuntil K;\nend.\n";
    let (indented, _, skipped) = reindent::plan(text, 127);
    assert!(skipped.is_empty());
    assert_eq!(indented.lines().collect::<Vec<_>>(), [
        "begin", "  X := 1;", "  if C then", "  begin", "    Y := 2;", "  end;",
        "  repeat", "    Z := 3;", "  until K;", "end.",
    ]);
    let (again, more, _) = reindent::plan(&indented, 127);
    assert_eq!(again, indented);
    assert!(more.is_empty());
    let deep = "begin\n      X := 1;\nend.\n";
    assert_eq!(reindent::plan(deep, 127), (deep.into(), vec![], vec![]));
    let long = format!("begin\n{};\nend.\n", "X".repeat(126));
    assert_eq!(reindent::plan(&long, 127).2.len(), 1);
    let commented = concat!(
        "var\n  { Synthetic globals\n    data with file I/O otherwise. }\n",
        "  G: Integer;\nprocedure Q;\nassembler;\nasm\nend;\n",
        "begin\n  (* begin *)\n  X := 1;\nend.\n",
    );
    let (again, changed, _) = reindent::plan(commented, 127);
    assert_eq!(again, commented);
    assert!(changed.is_empty());
}

#[test]
fn emitted_names_cap_at_dos_83() {
    use tpdecomp_rs::artifact::pascal_identifier;
    use tpdecomp_rs::exe_bundle::main_program_file;

    let ident = |name| pascal_identifier(Path::new(name), 'P', "Prog");
    let unit = |name| pascal_identifier(Path::new(name), 'U', "Unit");
    assert_eq!(ident("OTCHLAN.CRACKED.EXE"), "Otchlan_");
    assert_eq!(main_program_file(Path::new("OTCHLAN.CRACKED.EXE")), "OTCHLAN_.PAS");
    assert_eq!(ident("OTCHLAN.EXE"), "Otchlan");
    assert_eq!(main_program_file(Path::new("DIGIWARR.EXE")), "DIGIWARR.PAS");
    assert_eq!(ident("9LIVES.EXE"), "P9lives");
    assert_eq!(ident("123456789.EXE"), "P1234567");
    assert_eq!(unit("OTCHLAN.CRACKED.EXE"), "Otchlan_");
    assert_eq!(unit("MYUNIT.TPU"), "Myunit");
}

#[test]
fn file_argument_implicit_standard_pair() {
    let offsets = [0x06a2, 0x07a2].into();
    for (name, offset, expected) in [
        ("G06A2", 0x06a2, ""), ("G07A2", 0x07a2, ""), ("Unit.Globals.G07A2", 0x07a2, ""),
        ("G007E", 0x007e, "G007E, "), ("T", 0x1234, "T, "),
    ] {
        assert_eq!(tpdecomp_rs::s1a::file_argument(&offsets, name, offset), expected);
    }
}

#[test]
fn stdlib_shim_classification() {
    for (text, expected) in [
        (concat!(
            "unit TPD1C71;\n{ System unit segment: binary object kept for linking, never decoded }\n",
            "interface\nprocedure TPDR1C71;\n{$L TPD1C71.OBJ}\nimplementation\nprocedure TPDR1C71; external;\nend.\n",
        ), Some(("System", false))),
        (concat!(
            "unit _TPD1C71;\n{ documentation only: System unit equivalent, never linked }\n",
            "interface\nprocedure TPDR1C71;\nend.\n",
        ), Some(("System", true))),
        ("unit _TPD1C0F;\n{ documentation only: stdlib Crt equivalent, never linked }\ninterface\nend.\n",
            Some(("Crt", true))),
        (concat!(
            "unit TPD1B4C;\n{ stock init match: Crt (7.0, 7.01) }\ninterface\n",
            "procedure TPDR1B4C;\nprocedure ClrScr; far;\n{$L TPD1B4C.OBJ}\nimplementation\n",
            "procedure ClrScr; external;\nend.\n",
        ), Some(("Crt", false))),
        (concat!(
            "unit Crt1;\n{ patch Crt.1 }\n{ original paragraph 1B4Ch }\ninterface\n",
            "procedure TPDR1B4C;\nprocedure ClrScr; far;\n{$L Crt1.OBJ}\nimplementation\n",
            "procedure ClrScr; external;\nend.\n",
        ), None),
        ("unit X;\ninterface\nend.\n", None),
    ] {
        assert_eq!(ledger::stdlib_shim(text), expected.map(|(unit, doc)| (unit.into(), doc)));
    }
}

#[test]
fn tpu_symbols_source() {
    assert_eq!(ledger::tpu_symbols_source("{ TPU symbols from PRZEDM.TPU }\nunit PRZEDM;\n").as_deref(),
        Some("PRZEDM.TPU"));
    assert_eq!(ledger::tpu_symbols_source("unit X;\ninterface\nend.\n"), None);
}

#[test]
fn ledger_program_detection_and_origin_notes() {
    assert!(ledger::is_program("program Otchlan;\nbegin\nend.\n"));
    assert!(ledger::is_program("  program Foo ;\n"));
    assert!(!ledger::is_program("unit Crt1;\ninterface\nend.\n"));
    assert!(!ledger::is_program("begin\nend.\n"));
    assert_eq!(ledger::origin_paragraph("{ original paragraph 1B4Ch }\n"), Some(0x1b4c));
    assert_eq!(ledger::origin_paragraph("unit Crt1;\n"), None);
    assert_eq!(ledger::origin_paragraph("{ original paragraph ZZQh }\n"), None);
}

#[test]
fn toolchain_records_parse() {
    let pins = tpdecomp_rs::toolchain::expected_hashes_at(Path::new(env!("CARGO_MANIFEST_DIR")));
    for (path, digest) in [
        ("tools/tp70/TPC.EXE", "970fa7aca0b85e773a9cabaca521b3790170297e797117d1312c00a30f2dd3e8"),
        ("tools/tp70/TURBO.TPL", "656ba42e0220e911277089e1f239d89f84abb8a06bdcf94a8a2c55340b53678d"),
        ("tools/tp701/TPC.EXE", "72211facc2159c758fd6db2a6076517568d82654f1a6b92539745af50274e3f0"),
        ("tools/tp701/TURBO.TPL", "025cf348b34b737f7db84e98b77041d25c7d62e6210e2c410e660f5149c05896"),
    ] {
        assert_eq!(pins[path], digest);
    }
}

fn has_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

#[test]
fn make_binary_object_segment_variants() {
    let data = b"\x90\x90\xc3";
    let emit = |name, align| omf::make_binary_object(data, "PPROBE", 0x400, 0,
        IndexMap::new(), IndexMap::new(), name, align, IndexMap::new(), IndexMap::new(),
        0, vec![], vec![], None).unwrap();
    let default = b"\x80\x04\x00\x02::\x06\x96\x08\x00\x00\x04CODE\x00C\
        \x98\x07\x00\x28\x03\x00\x02\x01\x01\x32\x90\x0d\x00\x00\x01\x06PPROBE\
        \x00\x00\x00\x94\xa0\x07\x00\x01\x00\x00\x90\x90\xc3\x75\x8a\x02\x00\x00\x74";
    assert_eq!(emit("CODE", 0x28), default);
    let renamed = emit("CODEX", 0x28);
    let codex = b"\x05CODEX";
    let segment = renamed.windows(codex.len()).position(|window| window == codex).unwrap();
    let rest = [&renamed[..segment], &renamed[segment + codex.len()..]].concat();
    assert!(!has_bytes(&rest, b"\x04CODE\x00"));
    let paragraph = emit("CODE", 0x68);
    assert_ne!(paragraph, default);
    assert_eq!(paragraph.len(), default.len());
    assert!(has_bytes(&paragraph, b"\x98\x07\x00\x68"));
    assert!(!has_bytes(&paragraph, b"\x98\x07\x00\x28"));
}

#[test]
fn make_binary_object_offset_fixups() {
    let emit = |data: &[u8], segment, offset, relative, size, data_off, data_seg| {
        omf::make_binary_object(data, "PPROBE", 0x400, 0, segment, IndexMap::new(), "CODE", 0x28,
            offset, relative, size, data_off, data_seg, None).unwrap()
    };
    let data = b"\xb8\x0e\x00\xbb\x00\x00";
    let obj = emit(data, [(4, None)].into(), [(1, None)].into(), IndexMap::new(), 0, vec![], vec![]);
    assert!(has_bytes(&obj, b"\xc4\x01\x54\x01\xc8\x04\x54\x01"));
    assert!(has_bytes(&obj, data));
    let ext = emit(data, IndexMap::new(), [(1, Some("SomeVar".into()))].into(), IndexMap::new(),
        0, vec![], vec![]);
    assert!(has_bytes(&ext, b"\xc4\x01\x56\x01"));
    assert!(has_bytes(&ext, b"\x07SOMEVAR\x00"));
    let rel = emit(b"\xe8\x00\x00\xc3", IndexMap::new(), IndexMap::new(),
        [(1, Some("SomeProc".into()))].into(), 0, vec![], vec![]);
    assert!(has_bytes(&rel, b"\x84\x01\x56\x01"));
    let bytes = b"\xb8\x04\x00\xbb\x00\x00\xc3";
    let two = emit(bytes, IndexMap::new(), IndexMap::new(), IndexMap::new(), 8, vec![1], vec![4]);
    assert!(has_bytes(&two, b"\x04DATA"));
    assert!(has_bytes(&two, b"\x98\x07\x00\x48\x08\x00\x03\x01\x01"));
    assert!(has_bytes(&two, b"\xc4\x01\x54\x02\xc8\x04\x54\x02"));
    assert!(has_bytes(&two, bytes));
}

#[test]
fn make_binary_object_data_fixup_boundary() {
    let emit = |chunk, offsets, segments| omf::make_binary_object(&[0; 1030], "PPROBE", chunk, 0,
        IndexMap::new(), IndexMap::new(), "CODE", 0x28, IndexMap::new(), IndexMap::new(),
        0, offsets, segments, None);
    for (site, start) in [(0x3FE, 0), (0x3FF, 0x3FF), (0x400, 0x400i64)] {
        for (offsets, segments, locat) in [(vec![site], vec![], 0xC4), (vec![], vec![site], 0xC8)] {
            let obj = emit(0x400, offsets.clone(), segments.clone()).unwrap();
            let at = site - start;
            let fixup = [0x9C, 5, 0, locat | (at >> 8) as u8, at as u8, 0x54, 2];
            assert!(has_bytes(&obj, &[1, start as u8, (start >> 8) as u8, 0, 0]), "{site:X}");
            assert_eq!(obj.windows(7).filter(|window| *window == fixup).count(), 1, "{site:X}");
            assert!(emit(0x401, offsets, segments).unwrap_err().to_string().contains("1024 data bytes"));
        }
    }
}
