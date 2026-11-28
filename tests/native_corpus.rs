#![cfg(not(feature = "python"))]

const BOMBKI: &[u8] = include_bytes!("../corpus/BOMBKI/BOMBKI.EXE");
const OTCHLAN: &[u8] = include_bytes!("../corpus/OTCHLAN.EXE");
const DIGIWARR: &[u8] = include_bytes!("../corpus/DIGIWARR.EXE");

fn instruction_digest(stream: &[tpdecomp_rs::s6::MInsn]) -> String {
    use sha2::{Digest, Sha256};

    let mut digest = Sha256::new();
    for insn in stream {
        let raw = insn.raw.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let branch = insn.branch_target.map_or_else(|| "-".into(), |target| target.to_string());
        let far = insn.far_call.map_or_else(|| "-".into(), |(seg, off)| format!("{seg},{off}"));
        digest.update(format!("{}|{raw}|{}|{}|{}|{branch}|{far}|{}\n",
            insn.addr, insn.mnemonic, insn.op_str, u8::from(insn.reloc), insn.id));
    }
    format!("{:x}", digest.finalize())
}

#[test]
fn word_const_assign_corpus_sweep() {
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s1a::word_const_assign;
    use tpdecomp_rs::s6::disassemble_rs;

    let cases = include_str!("fixtures/word-const-sweep.txt").split("\n@").skip(1).collect::<Vec<_>>();
    assert_eq!(cases.len(), 3);
    let mut checked = 0;
    for ((name, raw), case) in [("BOMBKI", BOMBKI), ("OTCHLAN", OTCHLAN), ("DIGIWARR", DIGIWARR)]
        .into_iter().zip(cases)
    {
        let mut lines = case.lines();
        let header: Vec<_> = lines.next().unwrap().split_whitespace().collect();
        assert_eq!(header[0], name);
        let image = parse_mz_bytes(raw).unwrap();
        let insns = disassemble_rs(&image.image, 0, &Default::default());
        assert_eq!(insns.len(), header[1].parse().unwrap(), "{name}");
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
fn var_bundle_ledger() {
    use tpdecomp_rs::exe::{analyse_linked_code, decode_main};
    use tpdecomp_rs::helpers::shape_offsets;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s5::{var_core, LayoutFlags};
    use tpdecomp_rs::s6::disassemble_rs;

    let fixture = include_str!("fixtures/s5-var-bundle.txt");
    let cases = fixture.split("\n@").skip(1).collect::<Vec<_>>();
    assert_eq!(cases.len(), 2);
    let hex = |text| i64::from_str_radix(text, 16).unwrap();
    let flags = LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32 };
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
            assert_eq!(stream.len(), expected[0].parse().unwrap(), "{name}");
            assert_eq!(instruction_digest(stream), expected[1], "{name}");
        }

        let data_size = (image.ss - image.reloc_targets().into_iter().max().unwrap()) * 16;
        assert_eq!(data_size, lines.next().unwrap().strip_prefix("data ").unwrap().parse().unwrap());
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
