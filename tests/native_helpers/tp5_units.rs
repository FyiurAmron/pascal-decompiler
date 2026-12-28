//! Checks and generator for `stock_catalog/tp5.jsonl`.

use super::*;
use std::path::Path;

// TP 5.x units store names in capitals. The TP 7 metadata has the
// declared spelling for the units of TURBO.TPL; these are Graph's.
const GRAPH: &str = "Arc Bar Bar3D Circle ClearDevice ClearViewPort CloseGraph DetectGraph DrawPoly \
    Ellipse FillEllipse FillPoly FloodFill GetArcCoords GetAspectRatio GetBkColor GetColor \
    GetDefaultPalette GetDriverName GetFillPattern GetFillSettings GetGraphMode GetImage \
    GetLineSettings GetMaxColor GetMaxMode GetMaxX GetMaxY GetModeName GetModeRange GetPalette \
    GetPaletteSize GetPixel GetTextSettings GetViewSettings GetX GetY GraphDefaults GraphErrorMsg \
    GraphResult ImageSize InitGraph InstallUserDriver InstallUserFont Line LineRel LineTo MoveRel \
    MoveTo OutText OutTextXY PieSlice PutImage PutPixel Rectangle RegisterBGIDriver RegisterBGIFont \
    RestoreCrtMode Sector SetActivePage SetAllPalette SetAspectRatio SetBkColor SetColor \
    SetFillPattern SetFillStyle SetGraphBufSize SetGraphMode SetLineStyle SetPalette SetRGBPalette \
    SetTextJustify SetTextStyle SetUserCharSize SetViewPort SetVisualPage SetWriteMode TextHeight \
    TextWidth";

struct Library<'a> {
    name: String,
    blocks: Vec<(Vec<u8>, Vec<Reloc>)>,
    entries: Vec<(usize, usize)>,
    procedures: Vec<(String, usize)>,
    own: usize,
    /// Bytes per entry of the VAR block table, which `Reloc::block` indexes.
    var_record: usize,
    rest: &'a [u8],
}

struct Reloc {
    unit: usize,
    kind: u8,
    block: usize,
    field: i64,
    at: usize,
}

fn name_at(data: &[u8], at: usize) -> String {
    data[at + 1..at + 1 + usize::from(data[at])].iter().copied().map(char::from).collect()
}

/// The parts of a TPU5 (5.0) or TPU6 (5.5) unit that linking needs. The
/// 5.0 format has the block table before the entries and the relocations
/// before the constants, and stores a symbol's kind after its name.
fn read(data: &[u8]) -> Library<'_> {
    let tp50 = &data[..4] == b"TPU5";
    let header = |at: usize| word(data, at);
    let up = |size: usize| (size + 15) & !15;
    let (blocks, entries, sizes) = if tp50 {
        ((0x0c, 0x0e), (0x0e, 0x10), [0x18, 0x1a, 0x1c, 0x1e])
    } else {
        ((0x0e, 0x10), (0x0c, 0x0e), [0x1a, 0x1c, 0x1e, 0x20])
    };
    let own_name = name_at(data, header(8) + if tp50 { 2 } else { 3 });
    // 5.0 numbers the unit itself 0. 5.5 uses its offset in the unit list,
    // where each name follows a word.
    let (mut own, units) = (0, header(0x14));
    while !tp50 && name_at(data, units + own + 2) != own_name {
        own += 3 + usize::from(data[units + own + 2]);
    }
    let mut code = up(header(sizes[0]));
    let mut fixes = code + up(header(sizes[1])) + if tp50 { 0 } else { up(header(sizes[2])) };
    let blocks = (header(blocks.0)..header(blocks.1)).step_by(8).map(|at| {
        let (size, bytes) = (word(data, at + 2), word(data, at + 4));
        let relocs = data[fixes..fixes + bytes].chunks(8).map(|r| Reloc {
            unit: r[0].into(), kind: r[1], block: word(r, 2), field: word(r, 4) as i64, at: word(r, 6),
        }).collect();
        let body = data[code..code + size].to_vec();
        code += size;
        fixes += bytes;
        (body, relocs)
    }).collect();
    let entries = (header(entries.0)..header(entries.1)).step_by(4)
        .map(|at| (word(data, at), word(data, at + 2))).collect();
    let table = header(0x0a);
    let mut procedures = Vec::new();
    for bucket in 0..word(data, table) / 2 + 1 {
        let mut at = word(data, table + 2 + 2 * bucket);
        while at != 0 {
            let name = name_at(data, at + if tp50 { 2 } else { 3 });
            let info = at + if tp50 { 3 } else { 4 } + name.len();
            let entry = if tp50 {
                matches!(data[info], b'T' | b'U').then(|| word(data, info + 2))
            } else {
                (data[at + 2] == b'S').then(|| word(data, info + 1))
            };
            procedures.extend(entry.map(|entry| (name, entry / 4)));
            at = word(data, at);
        }
    }
    let size: usize = sizes.iter().map(|&at| up(header(at))).sum();
    Library {
        name: own_name, blocks, entries, procedures, own, var_record: if tp50 { 4 } else { 8 },
        rest: &data[size.min(data.len())..],
    }
}

fn libraries(directory: &Path) -> Vec<(String, Vec<Fingerprint>)> {
    let spelling: BTreeMap<_, _> = GRAPH.split_whitespace().map(str::to_owned)
        .chain(include_str!("../../tpdecomp/src/stock_catalog/tp7.jsonl").lines().flat_map(|line| {
            let unit: serde_json::Value = serde_json::from_str(line).unwrap();
            let names: Vec<_> = unit["signatures"].as_array().unwrap().iter()
                .map(|s| s["name"].as_str().unwrap().to_owned()).collect();
            names
        })).map(|name| (name.to_uppercase(), name)).collect();
    let mut result = Vec::new();
    for file in ["TURBO.TPL", "GRAPH.TPU"] {
        let data = std::fs::read(directory.join(file)).unwrap();
        let mut rest = &data[..];
        while rest.starts_with(b"TPU") {
            let unit = read(rest);
            rest = unit.rest;
            let mut blocks: Vec<_> = unit.blocks.iter().enumerate().map(|(index, (code, relocs))| {
                let mut masked: Vec<_> = relocs.iter().flat_map(|r| {
                    r.at..r.at + if (r.kind >> 4) & 3 == 3 { 4 } else { 2 }
                }).collect();
                masked.sort_unstable();
                let own = |kind| relocs.iter().filter(move |r| r.unit == unit.own && r.kind == kind);
                let mut entries: Vec<_> = unit.procedures.iter().filter_map(|(name, entry)| {
                    let &(block, offset) = unit.entries.get(*entry)?;
                    (block == 8 * index).then(|| {
                        (spelling.get(name).unwrap_or_else(|| panic!("spelling of {name}")).clone(), offset)
                    })
                }).collect();
                entries.sort_by_key(|entry| entry.1);
                Fingerprint {
                    size: code.len(), digest: digest(code, &masked), masked, entries,
                    data: own(0x90).map(|r| (r.at, (r.block / unit.var_record) as i64, r.field)).collect(),
                    calls: own(0).map(|r| {
                        let (block, offset) = unit.entries[r.block / 4];
                        (r.at, block / 8, offset)
                    }).collect(),
                }
            }).filter(|block| block.size != 0).collect();
            for index in 0..blocks.len() {
                if !(0..blocks.len()).any(|other| other != index && blocks[other].digest == blocks[index].digest) {
                    blocks[index].calls.clear();
                }
            }
            let name = match unit.name.as_str() {
                "DOS" => "Dos",
                _ => &format!("{}{}", &unit.name[..1], unit.name[1..].to_lowercase()),
            };
            result.push((name.to_owned(), blocks));
        }
    }
    result
}

#[test]
#[ignore = "requires the TP 5.0 and 5.5 libraries in tools/tp50 and tools/tp55"]
fn stock_metadata_matches_the_libraries() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut units: Vec<Unit> = Vec::new();
    for (directory, build) in [("tp50", "5.0"), ("tp55", "5.5")] {
        for (name, blocks) in libraries(&root.join("tools").join(directory)) {
            let text = serde_json::to_string(&blocks).unwrap();
            match units.iter_mut().find(|u| u.name == name && serde_json::to_string(&u.blocks).unwrap() == text) {
                Some(same) => same.builds.push(build.into()),
                None => units.push(Unit { name, builds: vec![build.into()], blocks }),
            }
        }
    }
    let records: String = units.iter().map(|unit| serde_json::to_string(unit).unwrap() + "\n").collect();
    if records != RECORDS {
        let path = root.join("build/tmp/tp5.jsonl");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, records).unwrap();
        panic!("review build/tmp/tp5.jsonl and update the offline stock metadata");
    }
}

fn segments() -> Vec<Vec<u8>> {
    let exe = crate::mz::parse_mz_bytes(include_bytes!("../../corpus/BUBBLE.EXE")).unwrap();
    exe.relocation_segment_ranges().into_iter()
        .map(|(start, end)| exe.image[start as usize * 16..(end as usize * 16).min(exe.image.len())].to_vec())
        .collect()
}

#[test]
fn bubble_links_the_tp50_libraries() {
    let found: Vec<_> = segments().iter().filter_map(|code| linked_unit(code)).collect();
    let summary: Vec<_> = found.iter().map(|unit| (unit.name, unit.builds.concat(), unit.entries.len())).collect();
    assert_eq!(summary, [("Graph", "5.0".into(), 44), ("Crt", "5.05.5".into(), 20), ("System", "5.0".into(), 0)]);
    // The manual reconstruction names the called entries independently.
    let mut checked = 0;
    for line in include_str!("../fixtures/tp55/bubble/targets.txt").lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let Some(unit) = found.iter().find(|unit| unit.name.eq_ignore_ascii_case(fields[2])) else { continue };
        if unit.name != "System" && fields[3] != "@" {
            let at = i64::from_str_radix(&fields[0][5..], 16).unwrap();
            assert!(unit.entries[&at].eq_ignore_ascii_case(fields[3]), "{line}");
            checked += 1;
        }
    }
    assert_eq!(checked, 13);
    // The bodies of four getters differ in the variable address only.
    assert_eq!((found[0].entries[&0xbf3], found[0].entries[&0xc06]), ("GetMaxX", "GetMaxY"));
    assert_eq!(found[0].entries[&0x15f8], "SetColor");
    assert_eq!((found[1].entries[&0x2fa], found[1].entries[&0x30c]), ("KeyPressed", "ReadKey"));
}

#[test]
fn a_changed_or_missing_byte_is_not_a_stock_unit() {
    let crt = segments().into_iter().find(|code| linked_unit(code).is_some_and(|u| u.name == "Crt")).unwrap();
    assert!(linked_unit(&crt[1..]).is_none());
    assert!(linked_unit(&crt[..crt.len() - 32]).is_none());
    let block = &UNITS.iter().find(|u| u.name == "Crt").unwrap().blocks[0];
    let fixed = (0..block.size).find(|at| !block.masked.contains(at)).unwrap();
    for (at, known) in [(block.masked[0], true), (fixed, false)] {
        let mut code = crt.clone();
        code[at] ^= 1;
        assert_eq!(linked_unit(&code).is_some(), known, "{at:04X}");
    }
    for empty in [&[][..], &[0; 8]] {
        assert!(linked_unit(empty).is_none());
    }
}
