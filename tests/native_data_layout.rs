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
    let image = Mz { image, relocs: vec![(0, 0)], cs: 0, ip: 0, ss: 0, sp: 0 };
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
fn demoted_write_unblocks_the_filler_an_application_reads() {
    use tpdecomp_rs::{bundle_data::{self, ForeignData}, exe::MainCode, mz::Mz};

    let mut image = vec![0; 0x20];
    image[0] = 2;
    image.extend_from_slice(b"\xa3\x62\x00");
    let image = Mz { image, relocs: vec![(0, 0)], cs: 0, ip: 0, ss: 0, sp: 0 };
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
    let image = Mz { image: vec![], relocs: vec![], cs: 0, ip: 0, ss: 0, sp: 0 };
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
    let image = Mz { image: vec![], relocs: vec![], cs: 0, ip: 0, ss: 0, sp: 0 };
    assert!(LayoutEvidence::new(&image, &main, &[], false).data_tables(&Default::default()).is_empty());
}

#[test]
fn system_data_range_split_and_randseed_alias() {
    use tpdecomp_rs::{bundle_data, mz::Mz};

    let mut image = Mz { image: vec![0; 0x200], relocs: vec![], cs: 0, ip: 0, ss: 0x20, sp: 0 };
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
