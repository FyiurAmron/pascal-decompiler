#![cfg(not(feature = "python"))]

const RAW: &[u8] = include_bytes!("../corpus/DIGIWARR.EXE");

#[test]
fn decodes_digiwarr_startup_and_segments() {
    use tpdecomp_rs::{exe, mz};

    let exe = mz::parse_mz_bytes(RAW).unwrap();
    let (start, end) = mz::main_segment(&exe);
    assert!(0 <= start && start < end && end <= exe.image.len() as i64 + 15);
    let main = exe::decode_main(&exe);
    let split = exe::split_main(&main.instructions, true).unwrap();
    assert_eq!(split.body, 9..52);
    assert_eq!(main.instructions.len(), 55);
    assert_eq!(main.pre_entry.len(), 5791);
    assert_eq!(main.pre_entry_relocs.len(), 214);
    assert_eq!(main.system_segment, Some(6708));
    assert_eq!(
        tpdecomp_rs::bundle_plan::startup_init_order(&main.instructions[..split.body.start], 6708),
        Some(vec![6698, 6655, 5964, 3179, 2992, 374]),
    );
    assert!(split.g_plus);
    assert!(!split.stack_check);
    let segments = exe::qualify_segments(&exe, main.system_segment, &Default::default());
    assert_eq!(segments.len(), 10);
    assert_eq!(segments[0].kind, exe::SegmentKind::Main);
    let system = segments.iter().find(|s| s.kind == exe::SegmentKind::System).unwrap();
    assert_eq!(system.paragraph, 6708);
    let layout = exe::bundle_layout(&exe, |paragraph| {
        segments.iter().find(|s| s.paragraph == paragraph).map(|s| s.kind)
    });
    assert_eq!(layout.units[&system.paragraph].0, "TPD1A34");
    assert!(!layout.units.contains_key(&segments.last().unwrap().paragraph));
    assert_eq!(Some(layout.data_paragraph), exe.reloc_targets().into_iter().max());
}

#[test]
fn digiwarr_startup_glue_is_recognised() {
    use tpdecomp_rs::{exe, mz};

    let image = mz::parse_mz_bytes(RAW).unwrap();
    let main = exe::decode_main(&image);
    let split = exe::split_main(&main.instructions, true).unwrap();
    let (prologue, epilogue) = (
        &main.instructions[..split.body.start],
        &main.instructions[split.body.end..],
    );
    let calls = prologue[..7].iter().map(|insn| insn.far_call.unwrap()).collect::<Vec<_>>();
    assert_eq!(calls, [(0x1A34, 0), (0x1A2A, 0x2F), (0x19FF, 0x10F),
        (0x174C, 0x29B1), (0x0C6B, 0xADFE), (0x0BB0, 0xB8F), (0x176, 0xA398)]);
    assert_eq!(prologue[7..].iter().map(|insn| insn.text()).collect::<Vec<_>>(),
        ["push bp", "mov bp, sp"]);
    assert_eq!(epilogue[..2].iter().map(|insn| insn.text()).collect::<Vec<_>>(),
        ["leave", "xor ax, ax"]);
    assert_eq!(epilogue.last().unwrap().far_call, Some((0x1A34, 0x116)));
    assert!(split.g_plus && !split.stack_check);
    assert_eq!(split.body.len(), 43);
    assert_eq!(main.instructions[split.body.start].addr, 0x16C5);
}

#[test]
fn digiwarr_unit_inits_traced_at_any_offset() {
    use tpdecomp_rs::{exe, mz};

    let image = mz::parse_mz_bytes(RAW).unwrap();
    let main = exe::decode_main(&image);
    let expected = indexmap::IndexMap::from([
        (0x1A34, 0), (0x1A2A, 0x2F), (0x19FF, 0x10F), (0x174C, 0x29B1),
        (0x0C6B, 0xADFE), (0x0BB0, 0xB8F), (0x176, 0xA398),
    ]);
    assert_eq!(exe::unit_init_entries(&main.instructions), expected);
}

#[test]
fn digiwarr_unit_refs_survive_degenerate_span() {
    use tpdecomp_rs::bundle_data::{data_references, variable_evidence};
    use tpdecomp_rs::mz::parse_mz_bytes;

    let image = parse_mz_bytes(RAW).unwrap();
    let instructions = variable_evidence(&image, 0x19FF).expect("empty init tail is not a decode failure");
    assert!(data_references(&instructions).contains(&0xC826));
}

#[test]
fn digiwarr_trivial_cross_call_renders_qualified() {
    use std::path::Path;
    use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_with_policy;
    use tpdecomp_rs::toolchain::system_symbols_at;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let symbols = system_symbols_at(root);
    let bundle = reconstruct_exe_bundle_with_policy(
        RAW, Path::new("DIGIWARR.EXE"), root, symbols.as_ref(), None, &Default::default(),
    ).unwrap();
    let text = &bundle.sources["TPD0176.PAS"];
    assert!(text.contains("  TPD0BB0.P0000;"));
    assert!(!text.lines().any(|line| line == "  P0000;"));
}

#[test]
#[ignore = "requires the installed Turbo Pascal 7.0 runtime library"]
fn recovers_digiwarr_system_tpu() {
    use sha2::{Digest, Sha256};
    use std::path::Path;
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::system_recovery::{recover_system, stock_coverage};
    use tpdecomp_rs::toolchain::bundled_tpls_at;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let libraries = bundled_tpls_at(root).unwrap();
    let library = &libraries["7.0"];
    let image = parse_mz_bytes(RAW).unwrap();
    let sys = 0x1A34;
    let recovered = recover_system(&image, sys, library).unwrap();
    assert!(recovered.data_prefix.len() > 2);
    assert_eq!(format!("{:x}", Sha256::digest(&recovered.tpu)),
        "0329a6a017dea4b16d8fd683260c2f4250e42f55b09ed7b1711bc5d9059e9556");
    let coverage = stock_coverage(RAW, RAW, sys, sys, library).unwrap();
    assert_eq!((coverage.kept, coverage.required), (26, 26));
    assert_eq!(coverage.calls_to_missing, 0);
    assert!(coverage.byte_perfect);
}

#[test]
fn plans_digiwarr_linked_procedure_bodies() {
    use tpdecomp_rs::bundle_render::prepare_unit_routines;
    use tpdecomp_rs::exe::{bundle_layout, decode_main, plan_linked_bodies, plan_linked_unit, qualify_segments};
    use tpdecomp_rs::mz::parse_mz_bytes;
    use tpdecomp_rs::s1b::SpanCtx;
    use tpdecomp_rs::unit_text::{render_linked_procedures, LinkedProcedureOptions, UnitDeclarations, UnitPreamble};

    let exe = parse_mz_bytes(RAW).unwrap();
    let main = decode_main(&exe);
    let segments = qualify_segments(&exe, main.system_segment, &Default::default());
    let layout = bundle_layout(&exe, |paragraph| {
        segments.iter().find(|segment| segment.paragraph == paragraph).map(|segment| segment.kind)
    });
    let program_units = prepare_unit_routines(&exe, &main, &layout, &[6655], &Default::default()).unwrap();
    let routines = program_units[&6655].as_ref().unwrap();
    assert_eq!(routines.bodies.procedures.len(), 3);
    assert!(routines.slots.contains_key(&271));
    let plan = plan_linked_unit(&exe, 6655, Default::default(), Default::default()).unwrap();
    let base = 6655 * 16;
    let segment = &exe.image[base..base + plan.code.size as usize];
    let bodies = plan_linked_bodies(segment, &plan, exe.ss).unwrap();
    assert!(bodies.procedures.iter().any(|body| body.start == 271));
    let rendered = render_linked_procedures(&plan, bodies, SpanCtx {
        paragraph: 6655, rtl_safe: true, ..SpanCtx::default()
    }, LinkedProcedureOptions {
        data_paragraph: exe.ss, slots: &Default::default(), string_aliases: &Default::default(),
        recorded_lines: &Default::default(), line_tables: &Default::default(),
        renames: &Default::default(), comments: false,
    }).unwrap();
    assert_eq!(rendered.procedures.len(), 3);
    assert!(rendered.procedures[0].statements.iter().any(|line| line.trim() == "asm"));
    assert_eq!(rendered.procedures[2].start, 271);
    let source = rendered.render(UnitPreamble {
        unit_name: "Example", source: None, directives: (false, false, false),
        interface_uses: &[], aliases: &[], types: &[], fields: &[], declares_block: false,
        comments: false,
    }, UnitDeclarations {
        procedures: &[], publics: &Default::default(), near_forwards: &Default::default(),
        special: &Default::default(), implementation_uses: &[], absolute_tables: &Default::default(),
        absolute_vars: &Default::default(), absolute_lines: &[], init_labels: &Default::default(),
    });
    assert!(source.starts_with("unit Example;\n"));
    assert!(source.contains("function P0000: Boolean; far;"));
    assert!(source.ends_with("end.\n"));
}
