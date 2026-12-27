#![cfg(not(feature = "python"))]

#[path = "native_corpus/inputs.rs"]
mod inputs;
use inputs::{instruction_digest, BOMBKI, DIGIWARR, OTCHLAN};

fn check_large_program_startup(raw: &[u8], expected_body: bool) {
    use tpdecomp_rs::exe::{decode_main, split_main};
    use tpdecomp_rs::mz::parse_mz_bytes;

    let main = decode_main(&parse_mz_bytes(raw).unwrap());
    let split = split_main(&main.instructions, true).expect("main startup glue");
    let prologue = &main.instructions[..split.body.start];
    let epilogue = &main.instructions[split.body.end..];
    assert_eq!(prologue[0].far_call.unwrap().1, 0);
    assert_eq!([prologue[2].text(), prologue[3].text()], ["push bp", "mov bp, sp"]);
    assert!(epilogue.last().unwrap().far_call.is_some());
    if expected_body {
        assert_eq!(prologue.len(), 6);
        let body = &main.instructions[split.body];
        assert_eq!([body[0].addr, body[1].addr, body[2].addr], [0xB0E3, 0xB0E8, 0xB0EB]);
        assert_eq!(body[0].far_call, Some((0x1C71, 0xC79)));
        assert_eq!(body[1].branch_target, Some(0x16EF));
        assert_eq!(body[2].far_call, Some((0x1C0F, 0x31A)));
    }
}

#[test]
fn large_program_startup_glue_is_recognised_bombki() {
    check_large_program_startup(BOMBKI, true);
}

#[test]
fn large_program_startup_glue_is_recognised_otchlan() {
    check_large_program_startup(OTCHLAN, false);
}

fn system_helpers(raw: &[u8]) -> indexmap::IndexMap<i64, tpdecomp_rs::helpers::HelperShape> {
    let image = tpdecomp_rs::mz::parse_mz_bytes(raw).unwrap();
    let segment = tpdecomp_rs::exe::decode_main(&image).system_segment.unwrap();
    let (_, end) = image.relocation_segment_ranges().into_iter()
        .find(|&(start, _)| start == segment).unwrap();
    tpdecomp_rs::helpers::shape_offsets(&image.image[segment as usize * 16..end as usize * 16])
}

#[test]
fn stock_copy_function_core() {
    for (raw, offset) in [(OTCHLAN, 0xAA8), (BOMBKI, 0x924)] {
        let found = system_helpers(raw);
        let core = &found[&offset];
        assert_eq!((core.name.as_str(), core.pops, core.framed), ("str_copy_fn", 8, false));
    }
}

#[test]
fn stock_char_to_string_core() {
    for (raw, offset) in [(OTCHLAN, 0xB86), (BOMBKI, 0xA02)] {
        let found = system_helpers(raw);
        let core = &found[&offset];
        assert_eq!((core.name.as_str(), core.pops, core.framed), ("str_of_char", 2, false));
        let hits: Vec<_> = found.iter().filter_map(|(&at, h)| (h.name == "str_of_char").then_some(at)).collect();
        assert_eq!(hits, [offset]);
    }
}

#[test]
fn stock_long_to_string_core() {
    for (raw, want) in [(OTCHLAN, &[0x124E][..]), (BOMBKI, &[][..])] {
        let found = system_helpers(raw);
        let hits: Vec<_> = found.iter().filter_map(|(&at, h)| (h.name == "str_of_long").then_some(at)).collect();
        assert_eq!(hits, want);
        for offset in want {
            assert_eq!((found[offset].pops, found[offset].framed), (12, true));
        }
    }
}

#[test]
fn stock_string_copy_append_cores() {
    for (raw, copy, append) in [(OTCHLAN, 0xA6A, 0xAE9), (BOMBKI, 0x8E6, 0x965)] {
        let found = system_helpers(raw);
        for (offset, name) in [(copy, "str_copy"), (append, "str_append")] {
            let core = &found[&offset];
            assert_eq!((core.name.as_str(), core.pops, core.framed), (name, 4, false));
        }
    }
}

#[test]
fn repeat_bool_far_end_shape() {
    use tpdecomp_rs::s1a::repeat_bool_far_end;
    use tpdecomp_rs::s6::disassemble_rs;

    let image = tpdecomp_rs::mz::parse_mz_bytes(BOMBKI).unwrap();
    let base = 0x1bc4 * 16;
    let insns = disassemble_rs(&image.image[base..base + 0x500], 0, &Default::default());
    let pos = insns.iter().position(|insn| insn.addr == 0x498).unwrap();
    assert_eq!(repeat_bool_far_end(&insns, pos as i64), Some((0x1c0f, 0x308, 0x3c8, 12, "jne".into())));
    let call = insns[pos].raw.as_slice();
    let back = insns[pos + 3].raw.as_slice();
    let scan = |base, code: &[&[u8]]| {
        repeat_bool_far_end(&disassemble_rs(&code.concat(), base, &Default::default()), 0)
    };
    assert!(scan(0, &[call, b"\x08\xc0\x74\x02", back]).is_none());
    assert_eq!(scan(0x200, &[call, b"\x08\xc0\x74\x03\xe9\x70\xff"]).unwrap().4, "je");
    assert!(scan(0, &[call, b"\x08\xc0\x75\x05", back]).is_none());
    assert!(scan(0, &[call, b"\x08\xc0\x75\x03\xe9\x00\x01"]).is_none());
    assert!(scan(0, &[call, b"\x08\xc0\x75\x03\xe9\x24\x00"]).is_none());
    assert!(scan(0, &[call, b"\x09\xc0\x75\x03", back]).is_none());
}

#[test]
fn word_const_assign_corpus_sweep() {
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s1a::word_const_assign;
    use tpdecomp_rs::s6::disassemble_rs;

    let inputs = [("BOMBKI", BOMBKI), ("OTCHLAN", OTCHLAN), ("DIGIWARR", DIGIWARR)];
    if let Some(path) = std::env::var_os("TPDECOMP_TEST_NATIVE_ORACLE") {
        type Row = (i64, Vec<u8>, i64, bool, Option<(i64, i64)>);
        let reference: Vec<Vec<Row>> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(reference.len(), inputs.len());
        let mut checked = 0;
        for ((name, raw), rows) in inputs.into_iter().zip(reference) {
            let image = parse_mz_bytes(raw).unwrap();
            let insns = disassemble_rs(&image.image, 0, &Default::default());
            assert_eq!(insns.len(), rows.len(), "{name}");
            for (insn, (address, bytes, id, reloc, expected)) in insns.iter().zip(rows) {
                assert_eq!(insn.addr, address, "{name}");
                assert_eq!(insn.raw, bytes, "{name} at {address:04X}h");
                assert_eq!(insn.id, id, "{name} at {address:04X}h");
                assert_eq!(insn.reloc, reloc, "{name} at {address:04X}h");
                assert_eq!(word_const_assign(insn), expected, "{name} at {address:04X}h");
            }
            checked += insns.len();
        }
        assert!(checked > 10000);
        return;
    }

    let cases = include_str!("fixtures/word-const-sweep.txt").split("\n@").skip(1).collect::<Vec<_>>();
    assert_eq!(cases.len(), 3);
    let mut checked = 0;
    for ((name, raw), case) in inputs.into_iter().zip(cases) {
        let mut lines = case.lines();
        let header: Vec<_> = lines.next().unwrap().split_whitespace().collect();
        assert_eq!(header[0], name);
        let image = parse_mz_bytes(raw).unwrap();
        let insns = disassemble_rs(&image.image, 0, &Default::default());
        assert_eq!(insns.len(), header[1].parse::<usize>().unwrap(), "{name}");
        assert_eq!(instruction_digest(&insns), header[2], "{name}");
        let expected = lines.map(|row| {
            let mut values = row.split_whitespace().map(|value| value.parse::<i64>().unwrap());
            (values.next().unwrap(), values.next().unwrap(), values.next().unwrap())
        }).collect::<Vec<_>>();
        let hits = insns.iter().filter_map(|insn| {
            word_const_assign(insn).map(|(offset, value)| (insn.addr, offset, value))
        }).collect::<Vec<_>>();
        assert_eq!(hits, expected, "{name}");
        checked += insns.len();
    }
    assert!(checked > 10000);
}

#[test]
fn slice_index_equivalence() {
    use tpdecomp_rs::m1::{str_char_operand, str_table_arm};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s6::disassemble_rs;

    let mut checked = 0;
    for (name, raw) in [("BOMBKI", BOMBKI), ("OTCHLAN", OTCHLAN), ("DIGIWARR", DIGIWARR)] {
        let image = parse_mz_bytes(raw).unwrap();
        let insns = disassemble_rs(&image.image, 0, &Default::default());
        let positions = (0..insns.len().min(1000)).chain((1000..insns.len()).step_by(13));
        for pos in positions {
            let suffix = &insns[pos..];
            assert_eq!(str_table_arm(suffix, 0), str_table_arm(&insns, pos as i64), "{name}:{pos}");
            assert_eq!(str_char_operand(suffix, 0), str_char_operand(&insns, pos as i64), "{name}:{pos}");
            checked += 1;
        }
    }
    assert!(checked > 10000);
}

#[test]
fn var_bundle_ledger() {
    use tpdecomp_rs::exe::{analyse_linked_code, decode_main};
    use tpdecomp_rs::helpers::shape_offsets;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s5::{var_core, LayoutFlags};
    use tpdecomp_rs::s6::disassemble_rs;

    if let Some(path) = std::env::var_os("TPDECOMP_TEST_NATIVE_ORACLE") {
        #[path = "support/instruction_rows.rs"]
        mod instruction_rows;
        #[derive(serde::Deserialize)]
        struct Case {
            entry: String,
            code: Vec<String>,
            kind_code: Vec<String>,
            data_size: i64,
            helpers: std::collections::HashMap<i64, String>,
            conservative: bool,
            scalar: bool,
            run_max: i64,
            expected: Option<Vec<(String, i64, i64)>>,
        }
        let cases: Vec<Case> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert!(cases.iter().any(|case| case.entry == "items"));
        assert!(cases.iter().any(|case| case.entry == "anchored"));
        for (index, case) in cases.into_iter().enumerate() {
            let parse = |rows: Vec<String>| {
                rows.iter().map(|row| instruction_rows::instruction(row)).collect::<Vec<_>>()
            };
            let code = parse(case.code);
            assert!(!code.is_empty() && case.data_size > 0);
            let flags = LayoutFlags {
                runtime_evidence: false,
                conservative_bytes: case.conservative,
                scalar_bytes: case.scalar,
                scalar_run_max: case.run_max,
            };
            assert_eq!(
                var_core(&code, &parse(case.kind_code), case.data_size, &case.helpers, &flags),
                case.expected, "live variable bundle {index} ({})", case.entry,
            );
        }
        return;
    }

    let fixture = include_str!("fixtures/s5-var-bundle.txt");
    let cases = fixture.split("\n@").skip(1).collect::<Vec<_>>();
    assert_eq!(cases.len(), 2);
    let hex = |text| i64::from_str_radix(text, 16).unwrap();
    let flags = LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32, runtime_evidence: false };
    for case in cases {
        let mut lines = case.lines();
        let name = lines.next().unwrap();
        let raw = match name {
            "BOMBKI" => BOMBKI,
            "OTCHLAN" => OTCHLAN,
            _ => panic!("unknown EXE: {name}"),
        };
        let image = parse_mz_bytes(raw).unwrap();
        let bounds: std::collections::HashMap<_, _> = image.relocation_segment_ranges().into_iter().collect();
        let code_info: Vec<_> = lines.next().unwrap().strip_prefix("code ").unwrap().split_whitespace().collect();
        let kind_info: Vec<_> = lines.next().unwrap().strip_prefix("kind ").unwrap().split_whitespace().collect();
        let decode = |paragraph: i64, start: i64, end: i64| {
            let base = (paragraph * 16) as usize;
            let relocs = image.relocs.iter().filter_map(|&(holder, offset)| {
                (holder == paragraph && start <= offset && offset < end).then_some(offset)
            }).collect();
            disassemble_rs(&image.image[base + start as usize..base + end as usize], start, &relocs)
        };
        let code = lines.next().unwrap().strip_prefix("ranges ").unwrap().split_whitespace()
            .flat_map(|range| {
                let (start, end) = range.split_once(':').unwrap();
                decode(image.cs, hex(start), hex(end))
            }).collect::<Vec<_>>();
        let kind = kind_info[2..].iter().map(|paragraph| hex(paragraph)).flat_map(|paragraph| {
            analyse_linked_code(&image, paragraph).unwrap().spans.into_iter()
                .flat_map(move |(start, end)| decode(paragraph, start, end))
        }).collect::<Vec<_>>();
        for (stream, expected) in [(&code, &code_info), (&kind, &kind_info)] {
            assert_eq!(stream.len(), expected[0].parse::<usize>().unwrap(), "{name}");
            assert_eq!(instruction_digest(stream), expected[1], "{name}");
        }

        let data_size = (image.ss - image.reloc_targets().into_iter().max().unwrap()) * 16;
        assert_eq!(data_size, lines.next().unwrap().strip_prefix("data ").unwrap().parse::<i64>().unwrap());
        let system = decode_main(&image).system_segment.unwrap();
        let helpers: std::collections::HashMap<_, _> =
            shape_offsets(&image.image[(system * 16) as usize..(bounds[&system] * 16) as usize])
                .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
        let expected_helpers: std::collections::HashMap<_, _> =
            lines.next().unwrap().strip_prefix("helpers ").unwrap().split_whitespace()
                .map(|entry| {
                    let (offset, name) = entry.split_once(':').unwrap();
                    (hex(offset), name.to_owned())
                }).collect();
        assert_eq!(helpers, expected_helpers, "{name}");
        let expected = lines.map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next().unwrap().to_owned(), fields.next().unwrap().parse::<i64>().unwrap(),
                fields.next().unwrap().parse::<i64>().unwrap())
        }).collect::<Vec<_>>();
        assert_eq!(var_core(&code, &kind, data_size, &helpers, &flags).unwrap(), expected, "{name}");
    }
}

#[test]
fn unit_string_candidates_avoid_spans_and_relocations() {
    use tpdecomp_rs::exe::{decode_main, linked_strings, procedure_spans, qualify_segments, SegmentKind};
    use tpdecomp_rs::mz::parse_mz_bytes;

    for (name, raw) in [("BOMBKI.EXE", BOMBKI), ("OTCHLAN.EXE", OTCHLAN)] {
        let image = parse_mz_bytes(raw).unwrap();
        let main = decode_main(&image);
        let ends: std::collections::HashMap<_, _> = image.relocation_segment_ranges().into_iter().collect();
        for segment in qualify_segments(&image, main.system_segment, &Default::default()) {
            if segment.kind != SegmentKind::Unit {
                continue;
            }
            let paragraph = segment.paragraph;
            let body = &image.image[paragraph as usize * 16..ends[&paragraph] as usize * 16];
            let spans = procedure_spans(body, 0x10000);
            let (_, records) = linked_strings(&image, paragraph).unwrap();
            for record in records {
                let start = record.offset;
                let end = start + record.bytes.len() as i64 + 1;
                let location = format!("{name} {paragraph:04X}:{start:04X}");
                assert!(!spans.iter().any(|&(lo, hi)| lo <= start && end <= hi), "{location}");
                assert!(!image.relocs.iter().any(|&(holder, offset)| {
                    holder == paragraph && offset + 2 <= body.len() as i64 && (start..end).contains(&offset)
                }), "{location}");
                assert_eq!(record.bytes.len(), usize::from(body[start as usize]), "{location}");
            }
        }
    }
}

#[test]
#[ignore = "requires the installed stock Turbo Pascal libraries"]
fn stock_init_identifies_crt_units() {
    use std::collections::BTreeSet;
    use std::path::Path;
    use tpdecomp_rs::exe::{decode_main, unit_init_entries};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::stock_catalog::StockCatalog;

    let catalog = StockCatalog::discover(Path::new(env!("CARGO_MANIFEST_DIR")));
    for (raw, paragraph, misses) in [
        (BOMBKI, 0x1C0F, &[0x0F5D, 0x1BC4][..]),
        (OTCHLAN, 0x1B4C, &[0x1CDD][..]),
    ] {
        let image = parse_mz_bytes(raw).unwrap();
        let main = decode_main(&image);
        let inits = unit_init_entries(&main.instructions);
        let bounds: std::collections::HashMap<_, _> = image.relocation_segment_ranges().into_iter().collect();
        let match_init = |target| {
            let size = (bounds[&target] - target) * 16;
            catalog.match_segment(&image, target, size, inits.get(&target).copied()).unwrap().initializers
        };
        let hits = match_init(paragraph);
        assert_eq!(hits.iter().map(|hit| hit.unit.as_str()).collect::<BTreeSet<_>>(), ["Crt"].into());
        if paragraph == 0x1C0F {
            let builds: BTreeSet<_> = hits.iter().map(|hit| hit.provider.build).collect();
            assert!(builds.contains("7.0") && builds.contains("7.01"));
        }
        for &target in misses {
            assert!(match_init(target).is_empty(), "{target:04X}");
        }
    }
}

#[test]
fn digiwarr_spans_and_enter_frames() {
    use tpdecomp_rs::exe::{decode_main, frame_of, procedure_spans};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s6::disassemble_rs;

    let main = decode_main(&parse_mz_bytes(DIGIWARR).unwrap());
    let spans = procedure_spans(&main.pre_entry, 0x10000);
    assert_eq!(spans, [
        (0xd, 0x117), (0x133, 0x1a9), (0x1a9, 0x285), (0x285, 0x2eb),
        (0x2f2, 0x5fa), (0x601, 0x7db), (0x8a3, 0xf0b), (0xf18, 0x111b),
        (0x1128, 0x1195), (0x1195, 0x128c), (0x128c, 0x12f7), (0x160b, 0x169f),
    ]);
    assert_eq!(&main.pre_entry[0xd..0x11], b"\xc8\x82\x00\x00");
    let decode = |start: usize, end| {
        disassemble_rs(&main.pre_entry[start..end], start as i64, &main.pre_entry_relocs)
    };
    assert_eq!(frame_of(&decode(0xd, 0x117)).size, Some(0x82));
    let tail = decode(0x160b, 0x169f);
    assert_eq!(tail[0].text(), "push bp");
    assert_eq!(tail[tail.len() - 2].text(), "leave");
}

#[test]
fn digiwarr_interrupt_handler_splits_span() {
    let image = tpdecomp_rs::mz::parse_mz_bytes(DIGIWARR).unwrap();
    let code = tpdecomp_rs::exe::analyse_linked_code(&image, 0x174c).unwrap();
    assert!(code.spans.contains(&(0x27f9, 0x28b0)));
    assert!(code.spans.contains(&(0x28b0, 0x28f4)));
}

#[test]
fn unit_strings_admit_tier2_gap_records() {
    let image = tpdecomp_rs::mz::parse_mz_bytes(DIGIWARR).unwrap();
    let (_, records) = tpdecomp_rs::exe::linked_strings(&image, 0xc6b).unwrap();
    assert_eq!(records.len(), 280);
    let by_offset: std::collections::HashMap<_, _> =
        records.iter().map(|record| (record.offset, record.bytes.as_slice())).collect();
    for (offset, expected) in [
        (0x3606, b"\xb1".as_slice()), (0x39db, b"Zapisa\x8a "), (0x3f14, b"\x98\x99"),
        (0x3f17, b"\xd8\xd9"), (0x8205, b"\xa6\xa7"), (0x8208, b"\xc6\xc7"),
        (0x820b, b"\xa4\xa5"), (0x820e, b"\xc4\xc5"),
    ] {
        assert_eq!(by_offset[&offset], expected, "{offset:04X}h");
    }
}

#[test]
fn helper_shapes_kept_system_untyped_file_family() {
    use tpdecomp_rs::helpers::{helper_shape, shape_offsets};

    let image = tpdecomp_rs::mz::parse_mz_bytes(DIGIWARR).unwrap();
    let system = &image.image[0x1a34 * 16..0x1c02 * 16];
    let found = shape_offsets(system);
    for (offset, name, pops, framed) in [
        (0x9da, "file_assign_untyped", 8, false), (0xa15, "file_open_reset_untyped", 6, true),
        (0xa1e, "file_open_rewrite_untyped", 6, true), (0xa96, "file_close_untyped", 4, true),
        (0xa7a, "file_truncate", 4, false), (0xb00, "file_block_read", 14, false),
        (0xb07, "file_block_write", 14, false), (0xb68, "file_seek", 8, true),
    ] {
        let shape = &found[&offset];
        assert_eq!((shape.name.as_str(), shape.pops, shape.framed), (name, pops, framed));
    }
    assert_eq!(found[&0x621].name, "file_close");
    for (prefix, expected) in [
        (b"\xa0\x4e\x00\xb4\x3d\x33\xd2\xeb\x06\xb8\x00\x3c\xba\x01\x00\x55", Some("file_open_reset_untyped")),
        (b"\xa0\xb4\x03\xb4\x3c\x33\xd2\xeb\x06\xb8\x00\x3c\xba\x01\x00\x55", None),
    ] {
        let patched = [&system[..0xa15], prefix, &system[0xa15 + 16..]].concat();
        assert_eq!(helper_shape(&patched, 0xa15).as_ref().map(|shape| shape.name.as_str()), expected);
    }
}

#[test]
fn helper_shapes_kept_system_move_fillchar() {
    use tpdecomp_rs::helpers::{helper_shape, shape_offsets};

    let image = tpdecomp_rs::mz::parse_mz_bytes(DIGIWARR).unwrap();
    let system = &image.image[0x1a34 * 16..0x1c02 * 16];
    let found = shape_offsets(system);
    for (offset, name, pops) in [(0x1c80, "move", 10), (0x1ca4, "fill_char", 8)] {
        let shape = &found[&offset];
        assert_eq!((shape.name.as_str(), shape.pops, shape.framed), (name, pops, false));
    }
    let copy = helper_shape(system, 0xc94).unwrap();
    assert_eq!((copy.name.as_str(), copy.pops, copy.framed), ("block_assign", 10, false));
    assert!(helper_shape(system, 0xddc).is_none());
}

#[test]
fn sweep_frame_bufs_pairs_recsize() {
    use std::collections::{HashMap, HashSet};
    use tpdecomp_rs::{exe, helpers, mz, s2, s6};

    let image = mz::parse_mz_bytes(DIGIWARR).unwrap();
    let ranges: HashMap<_, _> = image.relocation_segment_ranges().into_iter().collect();
    let helpers = helpers::shape_offsets(&image.image[0x1a34 * 16..(ranges[&0x1a34] * 16) as usize])
        .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
    for (paragraph, start, buffers, pointers, results) in [
        (0x176, 0x9fe5, HashMap::from([(904, 768)]), HashSet::from([132]), HashSet::new()),
        (0xbb0, 0x346, HashMap::from([(768, 768)]), HashSet::new(), HashSet::new()),
        (0xbb0, 0x771, HashMap::from([(1668, 768)]), HashSet::from([900]), HashSet::new()),
        (0x174c, 0x68b, HashMap::new(), HashSet::new(), HashSet::from([2])),
    ] {
        let end = exe::analyse_linked_code(&image, paragraph).unwrap().spans.into_iter()
            .find_map(|(entry, end)| (entry == start).then_some(end)).unwrap();
        let base = paragraph * 16;
        let body = s6::disassemble_rs(
            &image.image[(base + start) as usize..(base + end) as usize], start, &HashSet::new(),
        );
        assert_eq!(s2::sweep_frame_bufs(&body, &helpers), (buffers, pointers, results), "{paragraph:04X}:{start:04X}");
    }

    let tiny_helpers = [
        (0xb00, "file_block_read".into()), (0xa15, "file_open_reset_untyped".into()),
    ].into();
    let arm = s6::disassemble_rs(b"\x8d\xbe\x80\xff\x16\x57", 0x300, &HashSet::new());
    let mut block = s6::disassemble_rs(
        b"\x8d\xbe\x00\xfe\x16\x57\x6a\x64\x31\xc0\x50\x50\x9a\x00\x0b\x34\x1a", 0x306, &[0x315].into(),
    );
    for (insn, operands) in block[3..].iter_mut().zip(["push 100", "xor ax, ax", "push ax", "push ax", "x"]) {
        insn.op_str = operands.into();
    }
    let transfer = [arm.clone(), block].concat();
    let empty = (HashMap::new(), HashSet::new(), HashSet::new());
    assert_eq!(s2::sweep_frame_bufs(&transfer, &tiny_helpers), empty);
    let sized = |size| {
        let mut setup = s6::disassemble_rs(
            &[0x6a, size, 0x9a, 0x15, 0x0a, 0x34, 0x1a], 0x320, &[0x325].into(),
        );
        setup[0].op_str = "push size".into();
        setup[1].op_str = "x".into();
        [arm.clone(), setup].concat()
    };
    let body = [sized(1), transfer.clone()].concat();
    assert_eq!(s2::sweep_frame_bufs(&body, &tiny_helpers),
        (HashMap::from([(512, 100)]), HashSet::new(), HashSet::new()));
    let body = [sized(1), sized(2), transfer].concat();
    assert_eq!(s2::sweep_frame_bufs(&body, &tiny_helpers), empty);
}

#[test]
fn frame_of_reads_otchlan_frames() {
    use tpdecomp_rs::exe::{decode_main, frame_of, procedure_spans};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s6::disassemble_rs;

    let main = decode_main(&parse_mz_bytes(OTCHLAN).unwrap());
    let frames: Vec<_> = procedure_spans(&main.pre_entry, 0x10000).into_iter().map(|(start, end)| {
        frame_of(&disassemble_rs(&main.pre_entry[start as usize..end as usize], start, &main.pre_entry_relocs))
    }).collect();
    assert_eq!(frames.len(), 39);
    assert_eq!(frames.iter().filter(|frame| !frame.params.is_empty() || !frame.locals.is_empty()).count(), 36);
    assert_eq!(frames[0].params, [(4, 4)]);
    assert_eq!(frames[0].param_bytes, 4);
    assert_eq!(frames[0].size, Some(770));
    assert_eq!(frames[0].locals.first(), Some(&(-256, 2)));
    assert_eq!(frames[0].locals.last(), Some(&(-770, 2)));
    assert!(frames.iter().all(|frame| frame.size.is_none_or(|size| size % 2 == 0)));
}

#[test]
fn split_span_shell_cuts_17c6_shells() {
    use std::collections::{HashMap, HashSet};
    use tpdecomp_rs::exe::{analyse_linked_code, decode_main, split_span_shell};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s6::{disassemble_rs, MInsn};

    let image = parse_mz_bytes(OTCHLAN).unwrap();
    let main = decode_main(&image);
    let code = analyse_linked_code(&image, 0x17c6).unwrap();
    let base = 0x17c6 * 16;
    let relocs: HashSet<_> = image.relocs.iter().filter_map(|&(segment, offset)| {
        (segment == 0x17c6).then_some(offset)
    }).collect();
    let decode = |start, end| disassemble_rs(
        &image.image[(base + start) as usize..(base + end) as usize], start, &relocs,
    );
    let sizes = HashMap::from([
        (0x0004, 1798), (0x02c6, 516), (0x0386, 260), (0x0721, 2), (0x1570, 770),
        (0x180a, 258), (0x1ad0, 3110), (0x273f, 1640), (0x2c8e, 1028),
        (0x2ef6, 2574), (0x367d, 4),
    ]);
    for (start, end) in code.spans {
        let shell = split_span_shell(&decode(start, end), start, end, main.system_segment)
            .unwrap_or_else(|| panic!("{start:04X}h"));
        assert_eq!(shell.check_offset, Some(0x530), "{start:04X}h");
        assert_eq!(shell.local_bytes, sizes[&start], "{start:04X}h");
        assert!(shell.far);
        assert!([7, 8].contains(&(shell.check_end - (start + 3))));
        assert!([0, 3, 4].contains(&(shell.local_end - shell.check_end)));
        assert!(shell.epilogue >= shell.local_end);
    }
    let near = disassemble_rs(b"\x55\x89\xe5\x5d\xc3", 4, &Default::default());
    assert!(split_span_shell(&near, 0, 5, main.system_segment).is_none());
    let mut body = decode(4, 0x02c2);
    assert!(split_span_shell(&body, 4, 0x02c2, main.system_segment).is_some());
    body[2] = MInsn { raw: b"\xb8\x00\x00".to_vec(), op_str: "ax, 0".into(), ..body[2].clone() };
    assert!(split_span_shell(&body, 4, 0x02c2, main.system_segment).is_none());
}

#[test]
fn anchored_shorts_tile_17c6_gaps() {
    let image = tpdecomp_rs::mz::parse_mz_bytes(OTCHLAN).unwrap();
    let (_, records) = tpdecomp_rs::exe::linked_strings(&image, 0x17c6).unwrap();
    let by_offset: std::collections::HashMap<_, _> =
        records.iter().map(|record| (record.offset, record.bytes.as_slice())).collect();
    for (offset, text) in [(0, b"+".as_slice()), (2, b"-"), (0x2c2, b"tst")] {
        assert_eq!(by_offset[&offset], text);
    }
    for (start, end) in [(0, 4), (0x2c2, 0x2c6)] {
        let mut cursor = start;
        while cursor < end {
            cursor += by_offset[&cursor].len() as i64 + 1;
        }
        assert_eq!(cursor, end);
    }
}

#[test]
fn unit_strings_catalogue_unit_literal_pools() {
    use tpdecomp_rs::exe::{decode_main, linked_strings, qualify_segments, SegmentKind};
    use tpdecomp_rs::mz::parse_mz_bytes;

    let image = parse_mz_bytes(OTCHLAN).unwrap();
    let system = decode_main(&image).system_segment;
    let tallies: std::collections::BTreeMap<_, _> = qualify_segments(&image, system, &Default::default())
        .into_iter().filter(|segment| segment.kind == SegmentKind::Unit).map(|segment| {
            (segment.paragraph, linked_strings(&image, segment.paragraph).unwrap().1.len())
        }).collect();
    assert_eq!(tallies, [
        (0xcfb, 15), (0xd57, 193), (0x13ed, 171), (0x17c6, 201), (0x1b44, 1), (0x1b4c, 27), (0x1cdd, 48),
    ].into());
    let (_, records) = linked_strings(&image, 0x1cdd).unwrap();
    for (record, expected) in records[..3].iter().zip([b"a", b"b", b"c"]) {
        assert_eq!(&record.bytes, expected);
        assert_eq!(record.kind, "possible Pascal short string");
    }
}

#[test]
fn anchored_empty_strings_tile_0d57_13ed_gaps() {
    use tpdecomp_rs::{exe, mz};

    let image = mz::parse_mz_bytes(OTCHLAN).unwrap();
    for (paragraph, start, end) in [(0xd57, 0x1f25, 0x1f34), (0x13ed, 0x2ae7, 0x2b96)] {
        let (_, records) = exe::linked_strings(&image, paragraph).unwrap();
        let records: std::collections::HashMap<_, _> = records.iter()
            .map(|record| (record.offset, &record.bytes)).collect();
        assert!(records[&start].is_empty());
        let mut cursor = start;
        while cursor < end {
            let text = records.get(&cursor).unwrap_or_else(|| panic!("{paragraph:04X}:{cursor:04X}"));
            cursor += text.len() as i64 + 1;
        }
        assert_eq!(cursor, end);
    }
}

#[test]
fn otchlan_rtl_writeln_iocheck_variants() {
    use tpdecomp_rs::{exe, helpers, mz};

    let image = mz::parse_mz_bytes(OTCHLAN).unwrap();
    let system = exe::decode_main(&image).system_segment.unwrap();
    let ranges: std::collections::HashMap<_, _> = image.relocation_segment_ranges().into_iter().collect();
    let found = helpers::shape_offsets(&image.image[(system * 16) as usize..(ranges[&system] * 16) as usize]);
    for (offset, name, pops, framed) in [
        (0x840, "text_writeln", 4, true),
        (0x4f4, "io_check", 0, false),
        (0x861, "text_write_close", 4, true),
    ] {
        let shape = &found[&offset];
        assert_eq!((shape.name.as_str(), shape.pops, shape.framed), (name, pops, framed));
    }
}

#[test]
fn real_wrapper_fingerprints_pin_otchlan_offsets() {
    use std::collections::HashMap;
    use tpdecomp_rs::{helpers, mz};

    let image = mz::parse_mz_bytes(OTCHLAN).unwrap();
    let ranges: HashMap<_, _> = image.relocation_segment_ranges().into_iter().collect();
    let found = helpers::shape_offsets(&image.image[0x1bae * 16..(ranges[&0x1bae] * 16) as usize]);
    let expected = HashMap::from([
        ("real_mul", 0x108f), ("real_div", 0x1095), ("int_to_real", 0x10a3),
        ("real_trunc", 0x10a7), ("real_add", 0x1083), ("real_sub", 0x107d),
    ]);
    let found: HashMap<_, _> = found.iter()
        .filter(|(_, shape)| expected.contains_key(shape.name.as_str()))
        .map(|(&offset, shape)| (shape.name.as_str(), offset)).collect();
    assert_eq!(found, expected);
}

#[test]
fn reset_rewrite_unchecked_shape() {
    use std::collections::HashMap;
    use tpdecomp_rs::{helpers, mz, s1a, s6};

    let mut setup = s6::disassemble_rs(b"\xbf\x50\x00\x1e\x57\x9a\x69\x03\x04\x00", 0, &[8].into());
    setup[3].op_str = "x".into();
    let helpers = [(0x369, "file_open_rewrite".into()), (0x364, "file_open_reset".into())].into();
    assert_eq!(s1a::reset_rewrite_unchecked(&setup, 0, &helpers), Some((0x50, true, 10)));
    assert_eq!(s1a::reset_rewrite_unchecked(&setup, 1, &helpers), None);
    assert_eq!(s1a::reset_rewrite_unchecked(&setup, 0, &HashMap::new()), None);

    let image = mz::parse_mz_bytes(OTCHLAN).unwrap();
    let ranges: HashMap<_, _> = image.relocation_segment_ranges().into_iter().collect();
    let real_helpers = helpers::shape_offsets(&image.image[0x1bae * 16..(ranges[&0x1bae] * 16) as usize])
        .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
    let crt = s6::disassemble_rs(&image.image[0x1b4c * 16..0x1b4c * 16 + 1568], 0, &Default::default());
    for (address, expected) in [(0x1c, (0x5902, false, 10)), (0x2f, (0x5a02, true, 10))] {
        let index = crt.iter().position(|insn| insn.addr == address).unwrap();
        assert_eq!(s1a::reset_rewrite_unchecked(&crt, index as i64, &real_helpers), Some(expected));
    }
}

#[test]
fn string_capacity_sweep_reads_pre_entry_spans() {
    use std::collections::HashMap;
    use tpdecomp_rs::{exe, helpers, mz, s5, s6};

    let image = mz::parse_mz_bytes(OTCHLAN).unwrap();
    let main = exe::decode_main(&image);
    let system = main.system_segment.unwrap();
    let ranges: HashMap<_, _> = image.relocation_segment_ranges().into_iter().collect();
    let helpers = helpers::shape_offsets(&image.image[(system * 16) as usize..(ranges[&system] * 16) as usize])
        .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
    let split = exe::split_main(&main.instructions, true).unwrap();
    let mut streams = vec![main.instructions[split.body].to_vec()];
    for (start, end) in exe::procedure_spans(&main.pre_entry, 0x10000) {
        streams.push(s6::disassemble_rs(
            &main.pre_entry[start as usize..end as usize], start, &main.pre_entry_relocs,
        ));
    }
    let paragraph = 0xd57;
    let base = paragraph * 16;
    let relocs = image.relocs.iter().filter_map(|&(holder, offset)| (holder == paragraph).then_some(offset)).collect();
    for (start, end) in exe::analyse_linked_code(&image, paragraph).unwrap().spans {
        streams.push(s6::disassemble_rs(
            &image.image[(base + start) as usize..(base + end) as usize], start, &relocs,
        ));
    }
    let caps = s5::string_caps_sweep(&streams, &helpers);
    assert_eq!(caps.get(&0xdc), Some(&100));
    assert_eq!(caps.get(&0x1270), Some(&70));
}
