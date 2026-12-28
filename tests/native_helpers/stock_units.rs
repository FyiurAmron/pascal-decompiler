//! Checks and generator for `stock_catalog/units.jsonl`.

use super::*;
use crate::stock_catalog::linked_unit;

// TP 5.x units store names in capitals. The TP 7 records has the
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
    /// Bytes per record of the VAR block and entry tables, which
    /// `Reloc::block` indexes.
    var_record: usize,
    entry_record: usize,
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
        .map(|at| (word(data, at) / 8, word(data, at + 2))).collect();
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
        name: own_name, blocks, entries, procedures, own, var_record: if tp50 { 4 } else { 8 }, entry_record: 4,
        rest: &data[size.min(data.len())..],
    }
}

fn word(data: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([data[at], data[at + 1]]))
}

impl Library<'_> {
    fn blocks(&self) -> Vec<Fingerprint> {
        let mut blocks: Vec<_> = self.blocks.iter().enumerate().map(|(index, (code, relocs))| {
            let mut masked: Vec<_> = relocs.iter().flat_map(|r| {
                r.at..r.at + if (r.kind >> 4) & 3 == 3 { 4 } else { 2 }
            }).collect();
            masked.sort_unstable();
            let own = |kind| relocs.iter().filter(move |r| r.unit == self.own && r.kind == kind);
            let mut entries: Vec<_> = self.procedures.iter().filter_map(|(name, entry)| {
                let &(block, offset) = self.entries.get(*entry)?;
                (block == index).then(|| (name.clone(), offset as i64))
            }).collect();
            entries.sort_unstable();
            // The first of the longest runs without relocations.
            let mut key = 0..0;
            let mut start = 0;
            for &end in masked.iter().chain([&code.len()]) {
                if end.saturating_sub(start) > key.len() {
                    key = start..end;
                }
                start = end + 1;
            }
            Fingerprint {
                index: index as i64, size: code.len(), digest: digest(code, &masked), masked, entries,
                anchor: (key.len() >= KEY && code.len() > KEY)
                    .then(|| (key.start, anchor(&code[key.start..key.start + KEY]))),
                data: own(0x90).filter(|r| r.block % self.var_record == 0)
                    .map(|r| (r.at, (r.block / self.var_record) as i64, r.field)).collect(),
                calls: own(0).map(|r| {
                    let (block, offset) = self.entries[r.block / self.entry_record];
                    (r.at, block as i64, offset as i64)
                }).collect(),
            }
        }).filter(|block| block.size != 0).collect();
        for index in 0..blocks.len() {
            if !(0..blocks.len()).any(|other| other != index && blocks[other].digest == blocks[index].digest) {
                blocks[index].calls.clear();
            }
        }
        blocks
    }
}

fn tp7_units(root: &Path) -> Vec<LibraryUnit> {
    let mut units: Vec<LibraryUnit> = Vec::new();
    for (directory, build) in [("TP70", "7.0"), ("TP701", "7.01")] {
        for name in ["CRT", "DOS", "OVERLAY", "PRINTER", "SYSTEM"] {
            let file = format!("{name}.TPU");
            let bytes = std::fs::read(root.join("corpus").join(directory).join("TURBO.TPL").join(&file)).unwrap();
            let sha256 = format!("{:x}", Sha256::digest(&bytes));
            if let Some(same) = units.iter_mut().find(|unit| unit.sha256 == sha256) {
                same.builds.push(build.into());
                continue;
            }
            let unit = read_tpu(&bytes, TpuVersion::Tp70).unwrap();
            let own = unit.code.units.iter().find(|(_, name)| name.eq_ignore_ascii_case(&unit.code.name)).unwrap().0;
            let library = Library {
                name: unit.code.name.clone(), own: *own as usize, var_record: 8, entry_record: 8, rest: &[],
                blocks: unit.code.blocks.iter().map(|block| (block.code.clone(), block.relocs.iter().map(|r| Reloc {
                    unit: r.unit_num as usize, kind: r.rtype as u8, block: r.rblock as usize,
                    field: r.roffset, at: r.offset as usize,
                }).collect())).collect(),
                entries: unit.code.entries.iter()
                    .map(|entry| (entry.block.map_or(usize::MAX, |block| block as usize), entry.offset as usize)).collect(),
                procedures: unit.code_symbols.procs.iter()
                    .map(|procedure| (procedure.name.clone(), procedure.entry as usize)).collect(),
            };
            let mut record = LibraryUnit {
                blocks: library.blocks(), name: library.name, builds: vec![build.into()], sha256,
                signatures: Vec::new(), types: Vec::new(), publics: BTreeMap::new(),
            };
            if name != "SYSTEM" {
                record.signatures = crate::tpu_signatures::extract_signatures(
                    &bytes, &unit, TpuVersion::Tp70, build, &file);
                record.types = unit.types.iter().map(|ty| (ty.self_ptr, StockType::from(ty))).collect();
            } else if build == "7.0" {
                record.publics = unit.code_symbols.public_offsets.into_iter().collect();
            }
            units.push(record);
        }
    }
    units
}

fn tp5_units(root: &Path, spelling: &BTreeMap<String, String>) -> Vec<LibraryUnit> {
    let mut units: Vec<LibraryUnit> = Vec::new();
    for (directory, build) in [("tp50", "5.0"), ("tp55", "5.5")] {
        for file in ["TURBO.TPL", "GRAPH.TPU"] {
            let data = std::fs::read(root.join("tools").join(directory).join(file)).unwrap();
            let mut rest = &data[..];
            while rest.starts_with(b"TPU") {
                let mut unit = read(rest);
                rest = unit.rest;
                for (name, _) in &mut unit.procedures {
                    *name = spelling.get(name).unwrap_or_else(|| panic!("spelling of {name}")).clone();
                }
                let name = format!("{}{}", &unit.name[..1], unit.name[1..].to_lowercase());
                let blocks = unit.blocks();
                let text = serde_json::to_string(&blocks).unwrap();
                match units.iter_mut().find(|u| u.name == name && serde_json::to_string(&u.blocks).unwrap() == text) {
                    Some(same) => same.builds.push(build.into()),
                    None => units.push(LibraryUnit {
                        name, builds: vec![build.into()], sha256: String::new(), blocks,
                        signatures: Vec::new(), types: Vec::new(), publics: BTreeMap::new(),
                    }),
                }
            }
        }
    }
    units
}

/// Compare the records of some builds with ones read from the libraries.
fn check_records(root: &Path, builds: &[&str], units: &[LibraryUnit]) {
    let text = |units: &mut dyn Iterator<Item = &LibraryUnit>| {
        units.map(|unit| serde_json::to_string(unit).unwrap() + "\n").collect::<String>()
    };
    let records = text(&mut units.iter());
    if records != text(&mut UNITS.iter().filter(|unit| unit.ships_with(builds))) {
        let path = root.join(format!("build/tmp/units-{}.jsonl", builds[0]));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, records).unwrap();
        panic!("review {} and update the stock metadata", path.display());
    }
}

#[test]
fn stock_metadata_matches_extracted_units() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    check_records(root, &["7.0", "7.01"], &tp7_units(root));
}

#[test]
#[ignore = "requires the TP 5.5 library in tools/tp55"]
fn stock_metadata_matches_the_5x_libraries() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tp7 = tp7_units(root);
    let spelling = GRAPH.split_whitespace().chain(tp7.iter().flat_map(|u| u.signatures.iter().map(|s| s.name.as_str())))
        .map(|name| (name.to_uppercase(), name.to_owned())).collect();
    check_records(root, &["5.0", "5.5"], &tp5_units(root, &spelling));
}

#[test]
fn whole_units_of_7x_are_recognized() {
    let exe = crate::mz::parse_mz_bytes(include_bytes!("../../corpus/BOMBKI/BOMBKI.EXE")).unwrap();
    let found: Vec<_> = exe.relocation_segment_ranges().into_iter().filter_map(|(start, end)| {
        let code = &exe.image[start as usize * 16..(end as usize * 16).min(exe.image.len())];
        Some((start, linked_unit(code, exe.profile.stock_builds)?.name))
    }).collect();
    assert_eq!(found, [(0x1c0f, "Crt"), (0x1c71, "System")]);
}

const TP5: &[&str] = &["5.0", "5.5"];

fn segments() -> Vec<Vec<u8>> {
    let exe = crate::mz::parse_mz_bytes(include_bytes!("../../corpus/BUBBLE.EXE")).unwrap();
    exe.relocation_segment_ranges().into_iter()
        .map(|(start, end)| exe.image[start as usize * 16..(end as usize * 16).min(exe.image.len())].to_vec())
        .collect()
}

#[test]
fn bubble_links_the_tp50_libraries() {
    let found: Vec<_> = segments().iter().filter_map(|code| linked_unit(code, TP5)).collect();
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
    let crt = segments().into_iter().find(|code| linked_unit(code, TP5).is_some_and(|u| u.name == "Crt")).unwrap();
    assert!(linked_unit(&crt[1..], TP5).is_none());
    assert!(linked_unit(&crt[..crt.len() - 32], TP5).is_none());
    let block = &UNITS.iter().find(|u| u.name == "Crt" && u.ships_with(TP5)).unwrap().blocks[0];
    let fixed = (0..block.size).find(|at| !block.masked.contains(at)).unwrap();
    for (at, known) in [(block.masked[0], true), (fixed, false)] {
        let mut code = crt.clone();
        code[at] ^= 1;
        assert_eq!(linked_unit(&code, TP5).is_some(), known, "{at:04X}");
    }
    for empty in [&[][..], &[0; 8]] {
        assert!(linked_unit(empty, TP5).is_none());
    }
}
