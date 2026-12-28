#![cfg(not(feature = "python"))]

use tpdecomp_rs::frame_layout::{partition_locals, FrameEvidence};
use tpdecomp_rs::s6::disassemble_rs;

#[test]
fn frame_arrays_follow_first_evidence_at_a_shared_depth() {
    use tpdecomp_rs::frame_layout::linked_frame_evidence;

    let arm = |stride| {
        [
            0x8a, 0x46, 0xfe, 0x30, 0xe4, 0xba, stride, 0, 0xf7, 0xe2,
            0x8b, 0xf8, 0x8d, 0xbb, 0xc0, 0xff, 0x80, 0x7e, 0xfe, 3, 0x75, 0xea,
        ]
    };
    for (first, last) in [(8, 4), (4, 8)] {
        let body = disassemble_rs(&[arm(first), arm(last)].concat(), 0, &Default::default());
        let evidence = linked_frame_evidence(
            &body, &Default::default(), &Default::default(), &Default::default(), 0, None,
        );
        assert_eq!(evidence.arrays.keys().copied().collect::<Vec<_>>(),
            [(64, i64::from(first)), (64, i64::from(last))]);
        let (_, locals) = partition_locals(&[], 64, 0, &evidence).unwrap();
        assert_eq!(locals[&64].1, format!("array:64:{first}:0"));
    }
}

#[test]
fn address_size_jcxz_is_string_branch_evidence() {
    use tpdecomp_rs::s5::{classify_256, shortstring_cmps};

    let args = b"\xbf\x60\x00\x1e\x57\xbf\x40\x00\x0e\x57\x9a\x10\x00\x01\x00";
    let sites = [(0x60, 0)];
    for (branch, expected) in [(b"\x67\xe3\x00".as_slice(), true), (b"\xf2\x67\xe3\x00", false)] {
        let body = disassemble_rs(&[args.as_slice(), branch].concat(), 0, &Default::default());
        assert_eq!(classify_256(&body, &sites).contains(&0x60), expected);
        assert_eq!(shortstring_cmps(&body, &sites).contains(&0x60), expected);
    }
}

#[test]
fn checked_file_open_survives_skipdata_in_another_span() {
    use tpdecomp_rs::{bundle_data, exe::MainCode, mz::Mz};

    let mut image = vec![0; 0x10];
    image[0] = 1; // Relocated segment word naming the unit.
    image.extend_from_slice(b"\x55\x89\xe5\xf0\x90\x5d\xcb");
    image.extend_from_slice(b"\x55\x89\xe5\xbf\x60\x00\x1e\x57\
                             \x9a\x10\x00\x03\x00\x9a\x20\x00\x03\x00\x5d\xcb");
    let image = Mz { image, relocs: vec![(0, 0)], cs: 0, ip: 0, ss: 0, sp: 0, profile: Default::default() };
    let main = MainCode {
        instructions: vec![], pre_entry: vec![], pre_entry_relocs: Default::default(), system_segment: None,
    };
    assert_eq!(disassemble_rs(b"\xf0\x90", 0, &Default::default())[0].mnemonic, "db");
    let code = bundle_data::variable_evidence(&image, 1).unwrap();
    // The span finder declines the first procedure but still locates the
    // checked open at the start of the second procedure's body.
    assert_eq!(code[0].addr, 10);
    let items = [("text".into(), 0x60, 256)];
    let control = bundle_data::classify_data_ownership(&image, &main, &items, &[1], &[], &Default::default());
    assert_eq!(control.standard_files, [0x60].into());
    let helpers = [(0x10, "file_open_reset".into()), (0x20, "io_check".into())].into();
    let opened = bundle_data::classify_data_ownership(&image, &main, &items, &[1], &[], &helpers);
    assert!(opened.standard_files.is_empty());
}

#[test]
fn owner_declarations_decline_an_indivisible_crossing_cell() {
    use tpdecomp_rs::{bundle_data::{BundleVariables, VarPartition}, data_layout::GlobalLayouts};

    let layouts = GlobalLayouts {
        pointers: &Default::default(), tables: &Default::default(), records: &Default::default(),
        record_bases: &Default::default(), overlays: &Default::default(),
    };
    let mut model = BundleVariables {
        system_files: None,
        items: [("word".into(), 0x50, 2), ("longint".into(), 0x52, 4), ("word".into(), 0x56, 2)].into(),
        partition: Some(VarPartition {
            cut: 0x52, model_end: 0x58, segments: vec![(0x52, 0x54, 1), (0x54, 0x58, 2)],
            legacy: false, edges: vec![],
        }),
        unit_streams: Default::default(),
    };
    assert!(model.declarations(&Default::default(), layouts, false).is_none());
    model.partition.as_mut().unwrap().segments = vec![(0x52, 0x56, 1), (0x56, 0x58, 2)];
    let aligned = model.declarations(&Default::default(), layouts, false).unwrap();
    assert_eq!((aligned.units[&1].size, aligned.units[&2].size), (4, 2));
}

#[test]
fn main_prefix_tiles_the_gap_up_to_the_first_owner() {
    use tpdecomp_rs::{bundle_data::{BundleVariables, VarPartition}, data_layout::GlobalLayouts};

    let layouts = GlobalLayouts {
        pointers: &Default::default(), tables: &Default::default(), records: &Default::default(),
        record_bases: &Default::default(), overlays: &Default::default(),
    };
    let mut model = BundleVariables {
        system_files: None,
        items: vec![("word".into(), 0x56, 2)],
        partition: Some(VarPartition {
            cut: 0x56, model_end: 0x58, segments: vec![(0x56, 0x58, 1)],
            legacy: false, edges: vec![],
        }),
        unit_streams: Default::default(),
    };
    let render = |model: &BundleVariables| model.declarations(&Default::default(), layouts, false).unwrap();
    assert_eq!(render(&model).main.unwrap().fields, ["  F0050: Real;"]);
    model.items.insert(0, ("integer".into(), 0x52, 2));
    let blocks = render(&model);
    assert_eq!(blocks.main.unwrap().fields, ["  G0052: Integer;", "  F0054: Integer;"]);
    assert_eq!(blocks.units[&1].fields, ["  G0056: Word;"]);
}

#[test]
fn demoted_write_unblocks_the_filler_an_application_reads() {
    use tpdecomp_rs::{bundle_data::{self, ForeignData}, exe::MainCode, mz::Mz};

    let mut image = vec![0; 0x20];
    image[0] = 2;
    image.extend_from_slice(b"\xa3\x62\x00");
    let image = Mz { image, relocs: vec![(0, 0)], cs: 0, ip: 0, ss: 0, sp: 0, profile: Default::default() };
    let main = MainCode {
        instructions: disassemble_rs(b"\xa1\x62\x00", 0, &Default::default()),
        pre_entry: vec![], pre_entry_relocs: Default::default(), system_segment: None,
    };
    let items = [("filler".into(), 0x60, 8), ("word".into(), 0x68, 2)];
    for demoted in [false, true] {
        let foreign = [ForeignData { paragraph: 2, range: None, demoted }];
        let ownership = bundle_data::classify_data_ownership(
            &image, &main, &items, &[], &foreign, &Default::default(),
        );
        assert_eq!(ownership.skip.contains(&0x62), demoted);
        assert_eq!(ownership.unblocked, ownership.skip);
    }
}

#[test]
fn same_base_table_strides_follow_evidence_order() {
    use tpdecomp_rs::{bundle_layout_evidence::LayoutEvidence, exe::MainCode, mz::Mz};

    // Both loops index DS:0100h with the same bounded counter. Each
    // independently provides valid element evidence at a different stride.
    let word = b"\x8b\x3e\x60\x00\xd1\xe7\x81\xc7\x00\x01\x8b\x45\x02\x83\x3e\x60\x00\x03\x75\xec";
    let pointer = b"\x8b\x3e\x60\x00\xd1\xe7\xd1\xe7\xc4\xbd\x00\x01\x83\x3e\x60\x00\x03\x75\xed";
    let image = Mz { image: vec![], relocs: vec![], cs: 0, ip: 0, ss: 0, sp: 0, profile: Default::default() };
    for (first, last, expected) in [
        (pointer.as_slice(), word.as_slice(), (4, 2, "word".into(), None)),
        (word.as_slice(), pointer.as_slice(), (4, 4, "pointer".into(), None)),
    ] {
        let main = MainCode {
            instructions: disassemble_rs(&[first, last].concat(), 0, &Default::default()),
            pre_entry: vec![], pre_entry_relocs: Default::default(), system_segment: None,
        };
        let tables = LayoutEvidence::new(&image, &main, &[], false).data_tables(&Default::default());
        assert_eq!(tables[&0x100], expected);
    }
}

#[test]
fn table_extent_that_overflows_declines() {
    use tpdecomp_rs::{bundle_layout_evidence::LayoutEvidence, exe::MainCode, mz::Mz};

    let mut code = b"\x8b\x3e\x60\x00".to_vec();
    code.extend_from_slice(&[0xd1, 0xe7].repeat(62));
    code.extend_from_slice(b"\x81\xc7\x00\x01\x8b\x45\x02\x83\x3e\x60\x00\x03\x75\xfc");
    let main = MainCode {
        instructions: disassemble_rs(&code, 0, &Default::default()),
        pre_entry: vec![], pre_entry_relocs: Default::default(), system_segment: None,
    };
    let image = Mz { image: vec![], relocs: vec![], cs: 0, ip: 0, ss: 0, sp: 0, profile: Default::default() };
    assert!(LayoutEvidence::new(&image, &main, &[], false).data_tables(&Default::default()).is_empty());
}

#[test]
fn system_data_range_split_and_randseed_alias() {
    use tpdecomp_rs::{bundle_data, mz::Mz};

    let mut image = Mz { image: vec![0; 0x200], relocs: vec![], cs: 0, ip: 0, ss: 0x20, sp: 0, profile: Default::default() };
    let fingerprint = b"\x00\x10\x40\x00\x00\xa0\x00\xb0\x00\xb8\x00\x00\x02\x00";
    image.image[0xc8..0xc8 + fingerprint.len()].copy_from_slice(fingerprint);
    let range = bundle_data::system_data_range(&image, 0).unwrap();
    assert_eq!(range, 0x88..0xd6);
    let items = vec![
        ("filler".into(), 0x52, 0x36), ("integer".into(), 0xc4, 2),
        ("integer".into(), 0xc6, 2), ("filler".into(), 0xc8, 0x10), ("byte".into(), 0xd8, 1),
    ];
    let (kept, system) = bundle_data::trim_system_items(items, range.clone(), 0);
    assert_eq!(system, [("integer".into(), 0xc4, 2), ("integer".into(), 0xc6, 2)]);
    assert_eq!(kept, [("filler".into(), 0x52, 0x36), ("byte".into(), 0xd8, 1)]);
    let (names, lines) = bundle_data::system_aliases(&system, Some(range), &[0xc4, 0xc6].into());
    assert_eq!(names, indexmap::IndexMap::from([
        (0xc4, ("G00C4[0]".to_owned(), "integer".to_owned())),
        (0xc6, ("G00C4[1]".to_owned(), "integer".to_owned())),
    ]));
    assert_eq!(lines, ["  G00C4: array[0..1] of Integer absolute System.RandSeed;"]);
}

#[test]
fn select_kind_votes_split_var_and_slot() {
    use tpdecomp_rs::{data_layout::select_kind_votes, s1b::VsinkVote};

    let items = [
        ("shortint".into(), 0x100, 1), ("integer".into(), 0x200, 2), ("integer".into(), 0x202, 2),
    ];
    let votes = [
        VsinkVote::Var(0x100, "byte".into()),
        VsinkVote::Slot(0xd57, 0x55ca, 6, "Integer".into(), 0x200),
        VsinkVote::Slot(-1, 0xa803, 6, "Integer".into(), 0x202),
    ];
    let (globals, slots) = select_kind_votes(&votes, &items, &Default::default(), &[0x200].into(),
        &Default::default(), &Default::default());
    assert_eq!(globals, indexmap::IndexMap::from([(0x100, "byte".to_owned())]));
    assert_eq!(slots, indexmap::IndexMap::from([((0xd57, 0x55ca, 6), "Integer".to_owned())]));
    let (globals, slots) = select_kind_votes(&votes, &items, &[(0x100, (1, 0, 0))].into(),
        &Default::default(), &Default::default(), &Default::default());
    assert!(globals.is_empty());
    assert!(slots.is_empty());
}

// Insert a linked unit at 0006 into the TP 7 EMPTY fixture. Keep its main
// shell and rebase System and its relocations past the new code.
fn linked_data_unit(main: &[u8], unit: &[u8]) -> String {
    linked_data_files(main, unit, None).sources["TPD0006.PAS"].clone()
}

fn linked_data_files(main: &[u8], unit: &[u8], init: Option<u16>) -> tpdecomp_rs::bundle_render::BundleFiles {
    use std::path::Path;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger(
        &linked_data_image(main, unit, init), Path::new("CELLS.EXE"), root, None,
    ).unwrap()
}

fn linked_data_image(main: &[u8], unit: &[u8], init: Option<u16>) -> Vec<u8> {
    use tpdecomp_rs::mz::parse_mz_bytes;

    let empty = include_bytes!("fixtures/tp70/EMPTY.EXE");
    let mz = parse_mz_bytes(empty).unwrap();
    let mut image = mz.image[..5].to_vec();
    if let Some(init) = init {
        image.push(0x9a);
        image.extend_from_slice(&init.to_le_bytes());
        image.extend_from_slice(&[6, 0]);
    }
    image.extend_from_slice(&mz.image[5..15]);
    image.extend_from_slice(main);
    image.extend_from_slice(&mz.image[15..23]);
    let mut relocs: Vec<_> = disassemble_rs(&image, 0, &Default::default()).iter()
        .filter(|insn| insn.far_call.is_some()).map(|insn| (0, insn.addr + 3)).collect();
    assert!(image.len() <= 6 * 16);
    image.resize(6 * 16, 0);
    image.extend_from_slice(unit);
    image.resize(image.len().next_multiple_of(16), 0);
    let shift = (image.len() / 16) as i64 - 2;
    image.extend_from_slice(&mz.image[2 * 16..]);
    relocs.extend(mz.relocs.iter().filter(|(seg, _)| *seg != 0).map(|&(seg, off)| (seg + shift, off)));

    let mut raw = empty[..28].to_vec();
    for &(seg, off) in &relocs {
        let at = (seg * 16 + off) as usize;
        let target = u16::from_le_bytes([image[at], image[at + 1]]);
        if seg != 0 || target == 2 {
            image[at..at + 2].copy_from_slice(&(target + shift as u16).to_le_bytes());
        }
        raw.extend_from_slice(&(off as u16).to_le_bytes());
        raw.extend_from_slice(&(seg as u16).to_le_bytes());
    }
    let header = raw.len().div_ceil(16);
    raw.resize(header * 16, 0);
    raw.extend_from_slice(&image);
    let size = raw.len();
    // Leave room above EMPTY's original DS:02A0 limit for the new globals.
    for (at, value) in [
        (2, size % 512), (4, size.div_ceil(512)), (6, relocs.len()),
        (8, header), (14, (mz.ss + shift + 6) as usize),
    ] {
        raw[at..at + 2].copy_from_slice(&(value as u16).to_le_bytes());
    }
    raw
}

#[test]
fn uncarved_main_globals_follow_the_first_decoded_host() {
    let main = b"\xb8\x01\0\x50\x9a\0\0\x06\0\xa3\xa0\x02";
    let load = b"\x55\x89\xe5\x8b\x46\x06\x5d\xca\x02\0";
    let files = linked_data_files(main, load, None);
    let host = &files.sources["TPD0006.PAS"];
    assert!(host.contains("P0050: Word;") && host.contains("G02A0: Integer;"), "{host}");
    assert!(!files.sources["CELLS.PAS"].contains("G02A0:"));

    let partial = [load.as_slice(), b"\x55\x89\xe5\x90\x89\xec\x5d\xcb"].concat();
    let files = linked_data_files(main, &partial, None);
    assert!(files.binaries.contains_key("TPD0006.OBJ"));
    assert!(files.sources["CELLS.PAS"].contains("G02A0: Integer;"));
    // An uncarved partial has no live host. Its documentary source still
    // describes the prospective unit record with the uncarved base.
    let (wrapper, audit) = files.sources["TPD0006.PAS"].split_once("end.\n").unwrap();
    assert!(!wrapper.contains("G02A0:"));
    assert!(audit.contains("F0052: array[0..589] of Byte;") && audit.contains("G02A0: Integer;"));
}

#[test]
fn uncarved_unit_anchored_record_survives_a_rejected_tail() {
    // The full ENTER span sees the load. Starting three bytes in instead
    // turns its opcode into the ModR/M of ADD, so ownership sees no global.
    let main = b"\x9a\0\0\x06\0";
    let unit = b"\xc8\x02\0\0\xa1\xa0\x02\x31\xd2\xc9\xcb\x90";
    let files = linked_data_files(main, unit, None);
    assert!(files.binaries.contains_key("TPD0006.OBJ"));
    let program = &files.sources["CELLS.PAS"];
    assert!(program.contains("F0050: array[0..591] of Byte;"), "{program}");
    assert!(program.contains("G02A0: Word;"), "{program}");
    assert!(!program.contains("P0050:"));
}

#[test]
fn uncarved_unit_needs_a_record_at_or_above_0052() {
    let main = b"\xb8\x01\0\x50\x9a\0\0\x06\0\xa1\x50\0";
    let load = b"\x55\x89\xe5\x8b\x46\x06\x5d\xca\x02\0";
    let files = linked_data_files(main, load, None);
    assert!(files.binaries.contains_key("TPD0006.OBJ"));
    // Input starts at 0050h in this System.
    assert!(files.sources["CELLS.PAS"].contains("mov ax, word ptr [50h]"));
    assert!(!files.sources["TPD0006.PAS"].contains("G0050:"));
    let wrapper = files.sources["TPD0006.PAS"].split_once("end.\n").unwrap().0;
    assert!(wrapper.contains("procedure P0000(A0: Word); far;"), "{wrapper}");
    assert!(files.sources["CELLS.PAS"].contains("P0000(1);"));
    for conflicting in [b"\x9a\0\0\x06\0".as_slice(), b"\x50\x50\x9a\0\0\x06\0"] {
        let files = linked_data_files(&[main.as_slice(), conflicting].concat(), load, None);
        assert!(files.sources["TPD0006.PAS"].contains("procedure P0000; far;"));
        assert!(!files.sources["CELLS.PAS"].contains("P0000(1);"));
    }

    let later = b"\xb8\x01\0\x50\x9a\0\0\x06\0\xa1\x54\0";
    let files = linked_data_files(later, load, None);
    let host = &files.sources["TPD0006.PAS"];
    assert!(host.contains("F0052: Integer;") && host.contains("G0054: Integer;"), "{host}");
    assert!(!host.contains("F0050:") && !host.contains("P0050:"));
    assert!(files.sources["CELLS.PAS"].contains("mov ax, word ptr [54h]"));

    // In this System the store from the unit also changes Input.
    let store = b"\x55\x89\xe5\x8b\x46\x06\xa3\x50\0\x5d\xca\x02\0";
    let files = linked_data_files(main, store, None);
    assert!(files.sources["TPD0006.PAS"].contains("mov word ptr [50h], ax"));
    assert!(files.sources.values().all(|source| !source.contains("G0050:")));
}

#[test]
fn failed_owner_retry_moves_the_whole_record_to_a_decoded_unit() {
    // 0006 owns 0054h but has a nonzero tail. 0007 can host both words.
    let main = b"\xb8\x01\0\x50\x9a\0\0\x06\0\xb8\x02\0\x50\x9a\0\0\x07\0\xa3\x52\0\xa1\x54\0";
    let unit = b"\x55\x89\xe5\x8b\x46\x06\xa3\x54\0\x5d\xca\x02\0\x90\0\0\
                 \x55\x89\xe5\x8b\x46\x06\x5d\xca\x02\0";
    let files = linked_data_files(main, unit, None);
    assert!(files.binaries.contains_key("TPD0006.OBJ"));
    let host = &files.sources["TPD0007.PAS"];
    assert!(host.contains("P0050: Word;") && host.contains("G0052: Integer;"), "{host}");
    assert!(host.contains("G0054: Integer;"));
    assert!(!files.sources["CELLS.PAS"].contains("G0052:"));

    // The failed object must not create a backward uses edge that
    // merges it into the earlier replacement host.
    let reversed = [&unit[16..], &[0; 6], &unit[..16]].concat();
    let files = linked_data_files(main, &reversed, None);
    assert!(files.binaries.contains_key("TPD0007.OBJ"));
    let host = &files.sources["TPD0006.PAS"];
    assert!(host.contains("G0052: Integer;") && host.contains("G0054: Integer;"), "{host}");
}

#[test]
fn uncarved_main_store_qualifies_the_single_host() {
    let main = b"\xb8\x01\0\x50\x9a\0\0\x06\0\xc7\x06\x54\0\x07\0";
    let load = b"\x55\x89\xe5\x8b\x46\x06\x5d\xca\x02\0";
    let files = linked_data_files(main, load, None);
    let program = &files.sources["CELLS.PAS"];
    assert!(program.contains("G0054 := 7;"), "{program}");
}

#[test]
fn parked_init_owner_does_not_get_a_live_base_pad() {
    let main = b"\xb8\x01\0\x50\x9a\0\0\x06\0\xa3\x52\0";
    let store = b"\x55\x89\xe5\x8b\x46\x06\xa3\x52\0\x5d\xca\x02\0";
    let locals = b"\x55\x89\xe5\x83\xec\x02\x90\x89\xec\x5d\xcb";
    let files = linked_data_files(main, &[store.as_slice(), locals].concat(), Some(store.len() as u16));
    assert!(!files.binaries.contains_key("TPD0006.OBJ"));
    let host = &files.sources["TPD0006.PAS"];
    assert!(host.contains("P0050: Word;") && host.contains("G0052: Integer;"), "{host}");
    assert!(!files.sources["CELLS.PAS"].contains("G0052: Integer;"));

    // Startup passes no argument, so this entry stays in the OBJ.
    let locals = b"\x55\x89\xe5\x83\xec\x02\x90\x89\xec\x5d\xca\x02\0";
    let unit = [store.as_slice(), locals].concat();
    let files = linked_data_files(main, &unit, Some(store.len() as u16));
    let (wrapper, audit) = files.sources["TPD0006.PAS"].split_once("end.\n").unwrap();
    assert!(audit.contains("2/2 spans convert; ineligible initialization section"));
    assert!(!wrapper.contains("P0050:"), "{wrapper}");
    assert!(wrapper.contains("procedure P0000(A0: Word); far;"));
    assert!(files.sources["CELLS.PAS"].contains("P0000(1);"));
    let per_owner = std::env::var_os("TPDECOMP_PER_OWNER_LINK").as_deref() == Some("1".as_ref());
    assert_eq!(wrapper.contains("G0052: Integer;"), per_owner);
    assert_eq!(files.sources["CELLS.PAS"].contains("G0052: Integer;"), !per_owner);
}

#[test]
fn non_section_init_keeps_its_body_and_startup_entry() {
    let main = b"\xb8\x01\0\x50\x9a\0\0\x06\0";
    let load = b"\x55\x89\xe5\x8b\x46\x06\x5d\xca\x02\0";
    let locals = b"\x55\x89\xe5\x83\xec\x02\x90\x89\xec\x5d\xcb";
    let files = linked_data_files(main, &[load.as_slice(), locals].concat(), Some(load.len() as u16));
    let unit = &files.sources["TPD0006.PAS"];
    assert!(!files.binaries.contains_key("TPD0006.OBJ"));
    assert!(unit.contains("procedure P0000(A0: Word);") && unit.contains("procedure P000A;"), "{unit}");
    assert!(unit.ends_with("{ tpdecomp init-entry: P000A }\nend.\n"), "{unit}");
    // A startup entry with a parameter cannot be a live startup call.
    let files = linked_data_files(main, load, Some(0));
    assert!(files.binaries.contains_key("TPD0006.OBJ"));
    assert!(files.sources["TPD0006.PAS"].contains("ineligible initialization section"));
}

#[test]
#[ignore = "requires the installed Turbo Pascal compiler and a DOS emulator"]
fn startup_procedures_link_without_an_object() {
    use std::path::Path;
    use tpdecomp_rs::bundle_link::{verify_prepared_bundle, BundleToolchain};
    use tpdecomp_rs::emu::{compiler_units_at, verified_compiler_at};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.0").unwrap();
    let units = compiler_units_at(&compiler);
    let toolchain = BundleToolchain {
        compiler: &compiler, units: units.as_deref(), work_root: &root.join("build/tmp"), timeout: Some(30),
    };
    let load = b"\x55\x89\xe5\x8b\x46\x06\x5d\xca\x02\0";
    let locals = b"\x55\x89\xe5\x83\xec\x02\x90\x89\xec\x5d\xcb";
    let plain = b"\x55\x89\xe5\x90\x5d\xcb";
    let call = b"\xb8\x01\0\x50\x9a\0\0\x06\0".as_slice();
    for (main, unit, init) in [
        (call.to_vec(), [load.as_slice(), locals].concat(), 10u16),
        // The startup entry precedes another procedure.
        ([b"\xb8\x01\0\x50\x9a\x0b\0\x06\0".as_slice()].concat(), [locals.as_slice(), load].concat(), 0),
        // Main calls the startup entry again.
        ([call, b"\x9a\x0a\0\x06\0"].concat(), [load.as_slice(), plain].concat(), 10),
    ] {
        let raw = linked_data_image(&main, &unit, Some(init));
        let files = linked_data_files(&main, &unit, Some(init));
        assert!(!files.binaries.contains_key("TPD0006.OBJ"));
        let source = &files.sources["TPD0006.PAS"];
        assert!(source.contains(&format!("{{ tpdecomp init-entry: P{init:04X} }}\nend.\n")), "{source}");
        let link = verify_prepared_bundle(&raw, &files, &toolchain).unwrap();
        let row = link.verification.rows.iter().find(|row| row.filename.starts_with("TPD0006.")).unwrap();
        assert_eq!((row.content_diffs, row.orig_size), (Some(0), row.linked_size));
        // The synthetic image pads main and moves the unit. Compare the
        // startup calls and the body without the relocated paragraphs.
        let main_code = |raw: &[u8]| {
            let mz = tpdecomp_rs::mz::parse_mz_bytes(raw).unwrap();
            let mut code = mz.image[..25 + main.len()].to_vec();
            let sites: Vec<_> = mz.relocs.iter().filter(|(seg, off)| *seg == 0 && (*off as usize) < code.len())
                .map(|&(_, off)| off as usize).collect();
            for &at in &sites {
                code[at..at + 2].fill(0);
            }
            (code, sites.into_iter().collect::<std::collections::BTreeSet<_>>())
        };
        assert_eq!(main_code(&raw), main_code(&link.link.executable), "{source}");
    }
}

#[test]
fn parked_procedure_keeps_audit_slots_out_of_main() {
    let main = b"\xb8\x01\0\x50\x9a\0\0\x06\0";
    let store = b"\x55\x89\xe5\x8b\x46\x06\xa3\xa0\x02\x5d\xca\x02\0";
    let live = linked_data_files(main, store, None);
    assert!(live.sources["TPD0006.PAS"].contains("procedure P0000(A0: Word);"));
    assert!(live.sources["CELLS.PAS"].contains("P0000(1);"));

    // The second shell has a redundant MOV SP,BP. It can also be the
    // startup entry, in which case its failure must not erase the first.
    let partial = [store.as_slice(), b"\x55\x89\xe5\x90\x89\xec\x5d\xcb"].concat();
    for init in [None, Some(store.len() as u16)] {
        let files = linked_data_files(main, &partial, init);
        let unit = &files.sources["TPD0006.PAS"];
        let count = files.span_counts["TPD0006.PAS"];
        assert_eq!((count.converted, count.total, count.blocked), (1, 2, true), "{unit}");
        let (wrapper, audit) = unit.split_once("end.\n").unwrap();
        assert!(wrapper.contains("procedure P0000; far;") && wrapper.contains("procedure P0000; external;"));
        assert!(audit.contains("procedure P0000(A0: Word);"), "{audit}");
        let program = &files.sources["CELLS.PAS"];
        assert!(program.contains("push ax") && program.contains("  P0000;"), "{program}");
    }
}

#[test]
fn enter_preserves_unit_anchored_longint_parameter() {
    // Main names no data. The first AX:DX load after ENTER is the only
    // evidence that the store from [BP+6] targets a LongInt.
    let source = linked_data_unit(
        b"\xb8\x01\x00\x50\xb8\x02\x00\x50\x9a\x00\x00\x06\x00",
        b"\xc8\x02\x00\x00\xa1\xa0\x02\x8b\x16\xa2\x02\
          \x8b\x46\x06\x8b\x56\x08\xa3\xa0\x02\xc9\xca\x04\x00",
    );
    assert!(source.contains("G02A0: LongInt;"), "{source}");
    assert!(source.contains("procedure P0000(A0: LongInt);"), "{source}");
}

// Main and a sibling pass the same global to P0000's var slot. Without a
// measured Integer the vote changes the global to Word instead of the slot.
fn linked_var_slot(callee: &[u8], teardown: u8, main_evidence: &[u8]) -> String {
    let store = b"\xc7\x06\xa0\x02\x04\x00";
    let actual = b"\xbf\xa0\x02\x1e\x57";
    let mut unit = [callee, b"\x55\x89\xe5", store, actual, b"\x0e\xe8"].concat();
    unit.extend_from_slice(&(-(unit.len() as i16) - 2).to_le_bytes());
    unit.extend_from_slice(&[teardown, 0xcb]);
    let sibling = [0x9a, callee.len() as u8, 0, 6, 0];
    let main = [store.as_slice(), main_evidence, &sibling, actual, b"\x9a\x00\x00\x06\x00"].concat();
    linked_data_unit(&main, &unit)
}

#[test]
fn enter_preserves_signed_load_for_linked_slot_vote() {
    // MOV AX,[02A0] / CWD immediately follows the four-byte ENTER.
    let source = linked_var_slot(
        b"\xc8\x02\x00\x00\xa1\xa0\x02\x99\xc4\x7e\x06\x26\x89\x05\xc9\xca\x04\x00", 0xc9, &[],
    );
    assert!(source.contains("G02A0: Integer;"), "{source}");
    assert!(source.contains("procedure P0000(var A0: Integer);"), "{source}");
}

#[test]
fn linked_slot_vote_follows_same_kind_comparison() {
    // Main measures 02A2. Only the callee compares it with 02A0, for
    // which the store supplies a generic Word note.
    for (comparison, kind) in [(b"\x3b\x06\xa0\x02\x75\x01".as_slice(), "Integer"), (&[][..], "Word")] {
        let callee = [
            b"\x55\x89\xe5\xc7\x06\xa0\x02\x04\x00\xa1\xa2\x02".as_slice(),
            comparison, b"\x90\xc4\x7e\x06\x26\x89\x05\x5d\xca\x04\x00",
        ].concat();
        let source = linked_var_slot(&callee, 0x5d, b"\xa1\xa2\x02\x99");
        assert!(source.contains(&format!("G02A0: {kind};")), "{source}");
        assert!(source.contains(&format!("procedure P0000(var A0: {kind});")), "{source}");
    }
}

#[test]
fn string_chain_levels_pin_frame_workspaces() {
    use tpdecomp_rs::s1a::string_chain_levels;
    use tpdecomp_rs::span::Val;
    let source = Val::Tuple(vec![Val::Str("src".into()), Val::Str("global".into()), Val::Int(0x1234)]);
    let call = Val::Tuple(vec![Val::Str("callsrc".into()), Val::Int(0x6912), Val::Tuple(vec![])]);
    let one = Val::Tuple(vec![Val::Str("lit".into()), Val::Int(1)]);
    let copy = Val::Tuple(vec![
        Val::Str("copyfn".into()), Val::Tuple(vec![Val::Str("frame".into()), Val::Int(0x100)]),
        one.clone(), one,
    ]);
    for (parts, expected) in [
        (vec![source.clone()], 0), (vec![source.clone(), source.clone()], 1),
        (vec![source.clone(), call.clone()], 2), (vec![call.clone(), source], 1),
        (vec![call.clone(), call.clone()], 2), (vec![call], 1), (vec![copy], 1),
    ] {
        assert_eq!(string_chain_levels(&parts), expected, "{parts:?}");
    }
}

#[test]
fn sweep_string_op_depths_names_operands() {
    use tpdecomp_rs::s2::sweep_string_op_depths;
    let helpers = [
        (0xb5b, "str_eq".into()), (0x964, "text_write_str".into()),
        (0x840, "text_writeln".into()), (0x4f4, "io_check".into()),
    ].into();
    let compare = disassemble_rs(
        b"\x8d\xbe\xfe\xfd\x16\x57\xbf\x42\x00\x0e\x57\x9a\x5b\x0b\xae\x1b\x74\x03",
        0, &[14].into(),
    );
    assert_eq!(sweep_string_op_depths(&compare, &helpers), [0x202].into());
    assert!(sweep_string_op_depths(&compare[..6], &helpers).is_empty());
    let write = disassemble_rs(
        b"\xbf\x02\x00\x1e\x57\x8d\xbe\xfe\xfd\x16\x57\x31\xc0\x50\
          \x9a\x64\x09\xae\x1b\x9a\x40\x08\xae\x1b\x9a\xf4\x04\xae\x1b",
        0, &[17, 22, 27].into(),
    );
    let depths = sweep_string_op_depths(&write, &helpers);
    assert_eq!(depths, [0x202].into());
    let evidence = FrameEvidence { operations: depths.into_iter().collect(), ..Default::default() };
    let (_, locals) = partition_locals(&write, 0x400, 0, &evidence).unwrap();
    assert_eq!(locals[&0x202], ("L514".into(), "string".into()));
}

#[test]
fn sweep_frame_caps_from_str_calls() {
    use tpdecomp_rs::s2::sweep_frame_caps;
    let helpers = [(0x124e, "str_of_long".into())].into();
    // The fixture supplies the resolved target separately from the raw
    // operand, including when the body is appended behind the setup.
    let mut body = disassemble_rs(
        b"\x8d\xbe\xf2\xfb\x16\x57\xb8\xff\x00\x50\x9a\x84\x0a\xae\x1b",
        0, &[13].into(),
    );
    body.last_mut().unwrap().far_call = Some((0x1bae, 0x124e));
    assert!(sweep_frame_caps(&body, &helpers).is_empty());
    let mut full = disassemble_rs(
        b"\x8a\x86\xff\xfd\x30\xe4\x31\xd2\x52\x50\x31\xc0\x50", 0, &Default::default(),
    );
    full.extend(body);
    let caps = sweep_frame_caps(&full, &helpers);
    assert_eq!(caps, [(0x40e, 0xff)].into());
    let evidence = FrameEvidence { caps: caps.into_iter().collect(), ..Default::default() };
    let (_, locals) = partition_locals(&full, 0x500, 0, &evidence).unwrap();
    assert_eq!(locals[&0x40e], ("L1038".into(), "string".into()));
}

#[test]
fn sweep_frame_arrays_sizes_from_bounds() {
    use tpdecomp_rs::s2::sweep_frame_arrays;
    let mut body = disassemble_rs(
        b"\x8a\x46\xfe\x30\xe4\xba\x51\x00\xf7\xe2\x8b\xf8\x8d\xbb\x51\xf9\x80\x7e\xfe\x0f\x75\xa0",
        0, &Default::default(),
    );
    body.last_mut().unwrap().branch_target = Some(0);
    assert_eq!(sweep_frame_arrays(&body, false), [((0x6af, 0x51), 15)].into());
    assert!(sweep_frame_arrays(&body[..body.len() - 2], false).is_empty());
}

#[test]
fn cdq_promotes_frame_integer() {
    let body = disassemble_rs(b"\x8b\x86\x00\xfe\x99\x8b\x9e\xfd\xfd\x99", 0x300, &Default::default());
    let (_, locals) = partition_locals(&body, 0x300, 0, &FrameEvidence::default()).unwrap();
    assert_eq!(locals[&0x200], ("L512".into(), "integer".into()));
    assert_eq!(locals[&0x203], ("L515".into(), "word".into()));
}

#[test]
fn partition_ff_tail_declares_open_string() {
    let instructions = disassemble_rs(
        b"\x8d\xbe\x00\xfd\x16\x57\xb8\xff\x00\x50\x9a\x84\x0a\xae\x1b", 0, &[13].into(),
    );
    let evidence = FrameEvidence { caps: [(0x300, 0xff)].into(), ..FrameEvidence::default() };
    let (decls, locals) = partition_locals(&instructions, 0x400, 0, &evidence).unwrap();
    assert_eq!(locals[&0x300], ("L768".into(), "string".into()));
    assert!(decls.contains(&("L768".into(), "string".into(), 256)));
    assert_eq!(decls.iter().map(|(_, _, size)| size).sum::<i64>(), 0x400);
}

#[test]
fn partition_no_phantom_byte_on_adjacent_entries() {
    let instructions = disassemble_rs(
        b"\xc6\x46\xff\x00\xc6\x46\xfe\x00", 0, &Default::default(),
    );
    let (decls, locals) = partition_locals(&instructions, 4, 0, &FrameEvidence::default()).unwrap();
    assert_eq!(locals, [(1, ("L1".into(), "byte".into())), (2, ("L2".into(), "byte".into()))].into());
    assert_eq!(decls.iter().map(|(_, _, size)| size).sum::<i64>(), 4);
}

#[test]
fn partition_sized_wins_over_open() {
    let instructions = disassemble_rs(b"\xc6\x86\xfa\xfd\x09\x8d\xbe\xfa\xfd", 0, &Default::default());
    let evidence = FrameEvidence { caps: [(0x206, 9)].into(), ..FrameEvidence::default() };
    let (decls, locals) = partition_locals(&instructions, 0x300, 0, &evidence).unwrap();
    assert_eq!(locals[&0x206], ("L518".into(), "string".into()));
    assert!(decls.contains(&("L518".into(), "string[9]".into(), 10)));
    assert_eq!(decls.iter().map(|(_, _, size)| size).sum::<i64>(), 0x300);
}

#[test]
fn pair_compare_sides_evidence_frame_strings() {
    let instructions = disassemble_rs(
        b"\x8d\x7e\xb6\x16\x57\x8d\xbe\x6e\xff\x16\x57\x9a\x5b\x0b\xae\x1b\x75\x03",
        0, &[14].into(),
    );
    let helpers = [(0x0b5b, "str_eq".into())].into();
    assert_eq!(tpdecomp_rs::s2::sweep_string_op_depths(&instructions, &helpers), [74, 146].into());
}

#[test]
fn partition_leaves_arg_only_byte_uncarved() {
    let instructions = disassemble_rs(b"\xc6\x46\xfe\x00\x8d\x7e\xfe\x16\x57", 0, &Default::default());
    let evidence = FrameEvidence { arguments: [2].into(), ..FrameEvidence::default() };
    let (decls, locals) = partition_locals(&instructions, 4, 0, &evidence).unwrap();
    assert!(decls.contains(&("L2".into(), "Byte".into(), 1)));
    assert_eq!(locals[&2], ("L2".into(), "byte".into()));
    assert!(locals.values().all(|(_, kind)| kind != "string"));
}

use std::collections::HashSet;

use indexmap::IndexMap;
use tpdecomp_rs::data_layout::{
    carve_pointer_cells, carve_string_cells, carve_table_cells, global_record,
    pointer_type_decl, record_type_decl, DataItem, GlobalLayouts, GlobalRecord, PointerLayout, RecordLayout,
};

fn items<const N: usize>(data: [(&str, i64, i64); N]) -> Vec<DataItem> {
    data.into_iter().map(|(kind, off, size)| (kind.into(), off, size)).collect()
}

#[test]
fn scrub_var_evidence_keeps_honest() {
    use tpdecomp_rs::data_layout::scrub_var_evidence;

    let model = items([("filler", 0x100, 8), ("string", 0x200, 256), ("word", 0x300, 2)]);
    let evidence = [(0x102, "word"), (0x103, "word"), (0x204, "word"), (0x300, "word"), (0x400, "word")].into();
    assert_eq!(scrub_var_evidence(&model, &evidence, &Default::default()), [(0x102, "word"), (0x300, "word")].into());
}

#[test]
fn byte_evidence_carves_one_byte_cells() {
    use tpdecomp_rs::data_layout::{refine_global_items, scrub_var_evidence};

    let model = items([("filler", 0x100, 4), ("word", 0x110, 2)]);
    let evidence = [(0x101, "byte")].into();
    assert_eq!(refine_global_items(&model, &evidence, None).unwrap(), items([
        ("filler", 0x100, 1), ("byte", 0x101, 1), ("filler", 0x102, 2), ("word", 0x110, 2),
    ]));
    assert!(scrub_var_evidence(&model, &evidence, &[0x101].into()).is_empty());
    assert!(scrub_var_evidence(&model, &[(0x110, "byte")].into(), &Default::default()).is_empty());
    assert_eq!(refine_global_items(
        &items([("filler", 0x100, 4)]), &[(0x100, "word"), (0x101, "byte")].into(), None,
    ).unwrap(), items([("word", 0x100, 2), ("filler", 0x102, 2)]));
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
fn pointer_table_uses_the_same_pointee_as_its_field_accesses() {
    use tpdecomp_rs::data_layout::linked_type_declarations;

    let data = items([("table", 0x54, 12)]);
    let tables = [(0x54, (3, 4, "pointer".into(), None))].into();
    for (probes, expected) in [
        (vec![0x58, 0x54], Some("T0054")),
        (vec![0x54], Some("T0054")),
        (vec![0x58], Some("T0058")),
        (vec![0x55, 0x5c], Some("T005C")),
        (vec![0x50, 0x55, 0x60], None),
    ] {
        let pointers = probes.iter().map(|&at| (at, [(0, ("string".into(), Some(8)))].into())).collect();
        let types = linked_type_declarations(&data, &pointers, &tables, &IndexMap::new(), None).unwrap();
        let block = global_record(&data, 0x54, &HashSet::new(), GlobalLayouts {
            pointers: &pointers, tables: &tables, records: &IndexMap::new(),
            record_bases: &IndexMap::new(), overlays: &HashSet::new(),
        }, false).unwrap();
        let element = if let Some(name) = expected {
            assert_eq!(types, [format!("  {name} = string[8];")]);
            format!("^{name}")
        } else {
            assert!(types.is_empty());
            "Pointer".into()
        };
        assert_eq!(block.fields, [format!("  G0054: array[0..2] of {element};")], "{probes:?}");
    }

    // Two LES stores and an indexed LES over the same pair of pointers.
    // A second field outside the first record must stay in the assembly.
    for field in [9, 11] {
        let main = [
            b"\xb8\x01\0\x50\x9a\0\0\x06\0\xa1\x52\0".as_slice(),
            b"\xc4\x3e\x54\0\x26\xc6\x45\x09\0",
            &[0xc4, 0x3e, 0x58, 0, 0x26, 0xc6, 0x45, field, 0],
            b"\x8b\x3e\x64\0\xd1\xe7\xd1\xe7\xc4\xbd\x54\0\x83\x3e\x64\0\x01\x75\xed",
        ].concat();
        let files = linked_data_files(&main, b"\x55\x89\xe5\x8b\x46\x06\x5d\xca\x02\0", None);
        let unit = &files.sources["TPD0006.PAS"];
        assert!(unit.contains("T0054 = record") && unit.contains("F0009: Byte;"), "{unit}");
        assert!(unit.contains("P0050: Word;") && unit.contains("G0052: Integer;"), "{unit}");
        assert!(unit.contains("G0054: array[0..1] of ^T0054;"), "{unit}");
        let program = &files.sources["CELLS.PAS"];
        assert!(program.contains("G0054[0]^.F0009 := 0;"), "{program}");
        assert_eq!(program.contains("G0054[1]^.F0009 := 0;"), field == 9, "{program}");
        assert_eq!(program.contains("mov byte ptr es:[di + 0Bh], 0"), field == 11, "{program}");
    }
}

#[test]
fn overlay_requires_a_declared_filler_in_the_same_block() {
    let data = items([("filler", 0x53, 3), ("integer", 0x56, 2)]);
    for (base, skip, declared) in [
        (0x53, HashSet::new(), true),
        (0x53, [0x53].into(), true),
        (0x53, (0x53..0x56).collect(), false),
        (0x56, HashSet::new(), false),
    ] {
        let block = global_record(&data, base, &skip, GlobalLayouts {
            pointers: &IndexMap::new(), records: &IndexMap::new(), record_bases: &IndexMap::new(),
            tables: &[(0x53, (3, 1, "byte".into(), None))].into(), overlays: &[0x53].into(),
        }, false).unwrap();
        assert_eq!(block.fields.iter().any(|line| line.starts_with("  F0053:")), declared);
        assert_eq!(block.fields.iter().any(|line| line.ends_with(" absolute F0053;")), declared);
        assert_eq!(block.names.contains_key(&0x53), declared);
        assert_eq!(block.size, 0x58 - base);
    }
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

#[test]
fn bounded_main_data_keeps_unmodelled_unit_references() {
    use std::path::Path;
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let symbols = tpdecomp_rs::toolchain::system_symbols_at(root);
    for address in [0x50, 0x52] {
        let mut raw = include_bytes!("../corpus/BOMBKI/MONSTRAM.EXE").to_vec();
        // Insert MOV AX,[address] before the main epilogue and shift
        // the Halt relocation. The unit writes 0052h and pushes 0178h.
        raw.copy_within(393..400, 396);
        raw[393..396].copy_from_slice(&[0xa1, address, 0]);
        raw[44] += 3;
        let bundle = reconstruct_exe_bundle_without_ledger(
            &raw, Path::new("Bounded.EXE"), root, symbols.as_ref(),
        ).unwrap();
        let unit = &bundle.sources["TPD0003.PAS"];
        if address == 0x50 {
            assert!(bundle.sources["BOUNDED.PAS"].contains("  G0050: "));
            // The cells below Input leave a block for the unit.
            assert!(unit.contains("  G0052: Integer;"));
            assert!(!bundle.binaries.contains_key("TPD0003.OBJ"));
        } else {
            assert!(unit.contains("  G0052: Integer;"));
            assert!(!unit.contains("mov di, 178h"));
            assert!(!bundle.binaries.contains_key("TPD0003.OBJ"));
            // Per-owner mode falls back to one complete record here.
            let per_owner = std::env::var_os("TPDECOMP_PER_OWNER_LINK").as_deref() == Some("1".as_ref());
            assert_eq!(bundle.sources["BOUNDED.PAS"].contains("F0050: Integer;"), !per_owner);
        }
    }
}

#[test]
fn uncovered_numeric_references_allow_an_uncarved_host() {
    use std::path::Path;
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;

    let mut raw = include_bytes!("../corpus/BOMBKI/MONSTRAM.EXE").to_vec();
    raw.copy_within(393..400, 396);
    raw[393..396].copy_from_slice(b"\xa1\x52\0");
    raw[44] += 3;
    raw[0x3dc] = 0x54; // The store now falls just beyond main's last word.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = reconstruct_exe_bundle_without_ledger(&raw, Path::new("Numeric.EXE"), root, None).unwrap();
    let host = &files.sources["TPD0003.PAS"];
    assert!(!files.binaries.contains_key("TPD0003.OBJ"));
    // Input at 0078h ends the data, so each block has its own word. This
    // source links exactly.
    assert!(host.contains("G0054: Integer;") && !host.contains("G0052:"), "{host}");
    assert!(host.contains("G0054 := 50;") && !host.contains("mov di, 178h"));
    assert!(files.sources["NUMERIC.PAS"].contains("G0052: Integer;"));
}

fn split_word_image() -> Vec<u8> {
    let mut raw = include_bytes!("../corpus/BOMBKI/MONSTRAM.EXE").to_vec();
    raw.copy_within(393..400, 399);
    raw[393..399].copy_from_slice(b"\xa3\x52\0\xa1\x78\x01");
    raw[44] += 6;
    raw[0x3dc] = 0x54;
    raw
}

fn index_split_word(raw: &mut [u8], base: u8, opcode: u8) {
    raw[0x3fc..0x409].copy_from_slice(b"\x83\x3e\x54\0\x03\x75\xdd\x90\x90\x90\x90\x90\x90");
    raw[0x3e0..0x3ed].copy_from_slice(&[
        0x8b, 0x3e, 0x54, 0, opcode, 0x85, base, 0, 0x90, 0x90, 0x90, 0x90, 0x90,
    ]);
}

#[test]
fn refined_word_leaves_only_foreign_filler_behind() {
    use std::path::Path;
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;

    let mut raw = split_word_image();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let per_owner = std::env::var_os("TPDECOMP_PER_OWNER_LINK").as_deref() == Some("1".as_ref());
    for marked in [true, false] {
        if !marked {
            raw[0x1452] ^= 1;
        }
        let files = reconstruct_exe_bundle_without_ledger(&raw, Path::new("Pad.EXE"), root, None).unwrap();
        let program = &files.sources["PAD.PAS"];
        let host = &files.sources["TPD0003.PAS"];
        // Output at 0178h belongs to System.
        assert!(host.contains("G0054: Integer;") && !host.contains("G0178:"));
        assert!(program.contains("mov ax, word ptr [178h]"));
        // The measured System end requires a per-owner block starting at
        // 0052h. A cut at 0054h needs a single host for the complete record.
        if marked && per_owner {
            assert!(!program.contains("G0052: Integer;"));
            assert!(host.contains("P0050: Word;") && host.contains("G0052: Integer;"));
            assert!(!host.contains("F0056:"));
        } else {
            assert!(program.contains("G0052: Integer;") && !program.contains("P0050:"));
            // The data of Crt follows at 0064h.
            assert!(host.contains("F0056: array[0..13] of Byte;"), "{host}");
        }
    }

    // With the fingerprint removed, index four bytes using G0054. A
    // foreign read at 0064h can hide that anchor, but not one at 0056h.
    for base in [0x56, 0x64] {
        index_split_word(&mut raw, base, 0x8a);
        let files = reconstruct_exe_bundle_without_ledger(&raw, Path::new("Pad.EXE"), root, None).unwrap();
        let host = &files.sources["TPD0003.PAS"];
        let program = &files.sources["PAD.PAS"];
        assert!(program.contains("mov word ptr [G0052], ax"), "{program}");
        assert!(program.contains("mov ax, word ptr [178h]"), "{program}");
        // Each owner has its own block, so no split storage is necessary.
        assert!(!host.contains("P0050:") && !host.contains("TPDGap:"), "{host}");
        assert!(host.contains("G0054: Integer;"), "{host}");
        // 0064h belongs to Crt.
        assert!(!host.contains("F0064:"), "{host}");
        assert_eq!(host.contains("G0056: array[0..3] of Byte absolute F0056;"), base == 0x56, "{host}");
    }
}

#[test]
#[ignore = "requires the installed Turbo Pascal compiler and a DOS emulator"]
fn split_word_keeps_main_unit_and_library_operands() {
    use std::path::Path;
    use tpdecomp_rs::bundle_link::{verify_prepared_bundle, BundleToolchain};
    use tpdecomp_rs::emu::{compiler_units_at, verified_compiler_at};
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.01").unwrap();
    let units = compiler_units_at(&compiler);
    let toolchain = BundleToolchain {
        compiler: &compiler, units: units.as_deref(), work_root: &root.join("build/tmp"), timeout: Some(30),
    };
    let mut raw = split_word_image();
    raw[0x1452] ^= 1;
    for base in [0x56, 0x64, 0x80] {
        for opcode in [0x8a, 0x88] {
            index_split_word(&mut raw, base, opcode);
            let files = reconstruct_exe_bundle_without_ledger(&raw, Path::new("Pad.EXE"), root, None).unwrap();
            assert!(!files.binaries.contains_key("TPD0003.OBJ"));
            let link = verify_prepared_bundle(&raw, &files, &toolchain).unwrap();
            for para in [0, 3, 0x4e] {
                let row = link.verification.rows.iter().find(|r| r.linked_para == Some(para)).unwrap();
                assert_eq!(row.content_diffs, Some(0), "{} {base:X} {opcode:X}", row.filename);
                assert_eq!(row.orig_size, row.linked_size);
                assert_eq!(row.orig_relocs, row.new_relocs);
            }
        }
    }
}

#[test]
fn low_tables_stop_at_the_first_refined_word_without_a_fingerprint() {
    use std::path::Path;
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;

    let mut raw = include_bytes!("../corpus/BOMBKI/MONSTRAM.EXE").to_vec();
    // Main sees only 0178h. WSTEP stores at 0054h and indexes a two-byte
    // table at zero. Only 0060h initialized bytes exist in the image.
    raw.copy_within(393..400, 396);
    raw[393..396].copy_from_slice(b"\xa1\x78\x01");
    raw[44] += 3;
    raw[0x3dc] = 0x54;
    raw[0x3e0..0x3ed].copy_from_slice(b"\x8b\x3e\x54\0\xd1\xe7\x81\xc7\0\0\x1e\x57\x90");
    raw[0x1452] ^= 1;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = reconstruct_exe_bundle_without_ledger(&raw, Path::new("Low.EXE"), root, None).unwrap();
    assert!(files.sources["TPD0003.PAS"].contains("G0054: Integer;"));
    let low = files.sources.get("TPDLOW.PAS").expect("missing table at DS:0000h");
    assert!(low.contains("Bytes: array[0..81] of Byte);") && low.contains("K0002: array[1..41] of string[1]"), "{low}");
    assert!(files.sources["TPD0003.PAS"].lines().any(|line| line.starts_with("uses ") && line.contains("TPDLOW")));
}

#[test]
fn low_table_needs_only_complete_elements_in_the_image() {
    use std::path::Path;
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;

    let mut raw = include_bytes!("../corpus/BOMBKI/MONSTRAM.EXE").to_vec();
    raw.copy_within(393..400, 396);
    raw[44] += 3;
    raw[0x1452] ^= 1;
    // Tripling DI gives 32 whole elements below 0062h, exactly the
    // initialized extent. At 0064h one additional element would be needed.
    raw[0x3da..0x3ed].copy_from_slice(b"\x90\x90\x90\x8b\x3e\x62\0\x8b\xf7\xd1\xe7\x01\xf7\x81\xc7\0\0\x1e\x57");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for limit in [0x62, 0x64] {
        raw[393..396].copy_from_slice(&[0xa1, limit, 0]);
        raw[0x3df] = limit;
        let files = reconstruct_exe_bundle_without_ledger(&raw, Path::new("Low.EXE"), root, None).unwrap();
        assert!(!files.binaries.contains_key("TPD0003.OBJ"));
        let low = files.sources.get("TPDLOW.PAS");
        assert_eq!(low.is_some(), limit == 0x62);
        if let Some(low) = low {
            assert!(low.contains("Bytes: array[0..93] of Byte);") && low.contains("K0003: array[1..31] of string[2]"), "{low}");
        }
    }
}
