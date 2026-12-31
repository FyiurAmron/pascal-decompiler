use std::path::Path;
use tpdecomp_rs::ne::{is_protected, reconstruct_main, reconstruct_project};

#[test]
fn protected_local_jazz_converts_every_detected_span() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/JAZZ.EXE");
    if !path.exists() { return; }
    let raw = std::fs::read(&path).unwrap();
    let (files, report) = reconstruct_project(&raw, &path, &mut |_| {}).unwrap();
    let minimum = [25, 71, 22, 58, 48, 92, 51, 18, 78];
    for (i, count) in minimum.into_iter().enumerate() {
        let name = format!("TPD{:04X}.PAS", i + 1);
        let spans = &files.span_counts[&name];
        assert!(spans.total >= count, "{name}: {report}");
        assert_eq!(spans.converted, spans.total, "{name}: {report}");
    }
}

// Two startup calls, two calls sharing a fixup chain, shutdown and the
// beginning of the next procedure. The DOS entry is deliberately empty.
fn protected_image() -> Vec<u8> {
    let mut raw = vec![0; 256];
    raw[..2].copy_from_slice(b"MZ");
    raw[24] = 64;
    raw[60] = 64;
    let h = &mut raw[64..];
    h[..2].copy_from_slice(b"NE");
    h[20] = 2;
    h[22] = 1;
    h[28] = 2;
    h[30] = 1;
    h[34] = 64;
    h[40] = 80;
    h[42] = 82;
    h[50] = 4;
    h[64] = 16;
    h[66] = 34;
    h[69] = 1;
    h[82..86].copy_from_slice(b"\x03RTM");
    raw.extend_from_slice(b"\x01\0\x9a\xff\xff\0\0\x9a\xff\xff\0\0\x55\x89\xe5");
    raw.extend_from_slice(b"\x9a\x15\0\0\0\x9a\xff\xff\0\0\xc9\x31\xc0\x9a\xff\xff\0\0\x55");
    raw.extend_from_slice(&[4, 0]);
    for (flags, at, segment, offset) in [(1, 3, 1, 91), (0, 8, 2, 7), (0, 16, 1, 33), (0, 29, 2, 9)] {
        raw.extend_from_slice(&[3, flags, at, 0, segment, 0, offset, 0]);
    }
    raw
}

#[test]
fn protected_main_stops_at_shutdown_and_follows_chains() {
    let raw = protected_image();
    assert!(is_protected(&raw));
    let source = reconstruct_main(&raw, Path::new("sample.exe")).unwrap();
    assert_eq!(source.matches("P0001_0021;").count(), 2);
}

#[test]
fn malformed_protected_fixups_fail_cleanly() {
    let mut raw = protected_image();
    let path = Path::new("sample.exe");
    for end in 0..raw.len() {
        assert!(reconstruct_main(&raw[..end], path).is_err());
    }
    raw[256 + 16] = 16;
    assert!(reconstruct_main(&raw, path).is_err());
}

// Extend the far call target at 0021h. Keep a second code segment and
// the auto-data segment separate from the entry segment.
pub(super) fn project_image(body: &[u8], extra: &[[u8; 8]]) -> Vec<u8> {
    let mut raw = protected_image();
    let h = &mut raw[64..];
    h[14] = 3;
    h[28] = 3;
    h[40] = 88;
    h[42] = 90;
    h[66] = 33 + body.len() as u8;
    h[72] = 32;
    h[74] = 16;
    h[80..88].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 2]);
    h[90..94].copy_from_slice(b"\x03RTM");
    raw[256 + 34] += extra.len() as u8;
    raw.splice(256 + 33..256 + 34, body.iter().copied());
    raw.extend_from_slice(extra.as_flattened());
    raw.resize(512 + 16, 0);
    raw
}

#[test]
fn protected_project_tracks_near_calls_and_separate_data() {
    // CALL 0029; LEAVE; RETF. The near routine stores a global Word.
    let raw = project_image(b"\x55\x89\xe5\xe8\x02\0\xc9\xcb\x55\x89\xe5\xc7\x06\x60\0\x07\0\xc9\xc3", &[]);
    let (files, _) = reconstruct_project(&raw, Path::new("sample.exe"), &mut |_| {}).unwrap();
    assert_eq!(files.span_counts["TPD0001.PAS"].total, 2);
    assert!(!files.sources.contains_key("TPD0002.PAS"));
    assert!(files.sources["TPD0003.PAS"].contains("G0060"));
    assert!(files.sources["TPD0001.PAS"].contains("G0060 := 7;"));
}

#[test]
fn protected_project_resolves_callbacks_and_ordinal_imports() {
    // MOV AX,002F; MOV DX,SEG callback; RETF. The callback has an imported
    // call; three bytes of unreferenced data separate the two procedures.
    let raw = project_image(b"\x55\x89\xe5\xb8\x2f\0\xba\xff\xff\xc9\xcb\x55\x89\xe5\
        \x55\x8b\xec\x9a\xff\xff\0\0\x5d\xcb",
        &[[2, 0, 40, 0, 1, 0, 47, 0], [3, 1, 51, 0, 1, 0, 42, 0]]);
    let (files, _) = reconstruct_project(&raw, Path::new("sample.exe"), &mut |_| {}).unwrap();
    assert_eq!(files.span_counts["TPD0001.PAS"].total, 2);
    let unit = &files.sources["TPD0001.PAS"];
    assert!(unit.contains("P0001_002F"));
    assert!(unit.contains("Imp_RTM_1_42"));
    assert!(unit.contains("Unassigned 002C..002E"));
}

#[test]
fn protected_body_coverage_excludes_frame_and_retained_instructions() {
    // A six-byte assignment and one NOP between the frame and LEAVE.
    let raw = project_image(b"\x55\x89\xe5\xc7\x06\x60\0\x07\0\x90\xc9\xcb", &[]);
    let (_, report) = reconstruct_project(&raw, Path::new("sample.exe"), &mut |_| {}).unwrap();
    assert!(report.contains("Body bytes outside assembly: 6 / 7"), "{report}");
}

#[test]
fn protected_case_vector_is_data_and_bad_arm_declines() {
    // The vector at 0029h points to two NOPs before LEAVE.
    let mut raw = project_image(b"\x55\x89\xe5\x2e\xff\xa7\x29\0\x2d\0\x2e\0\x90\x90\xc9\xcb", &[]);
    let project = |raw: &[u8]| reconstruct_project(raw, Path::new("sample.exe"), &mut |_| {}).unwrap().0;
    let units = project(&raw);
    assert_eq!(units.span_counts["TPD0001.PAS"].total, 1);
    assert!(units.sources["TPD0001.PAS"].contains("db $2D, $00"));
    raw[256 + 0x2b] = 0xff;
    assert_eq!(project(&raw).span_counts["TPD0001.PAS"].total, 0);
}

#[test]
fn protected_near_helper_can_branch_past_a_return_and_rejoin() {
    let raw = project_image(b"\xe8\x01\0\xcb\x09\xc0\x75\x01\xc3\x48\xeb\xf8", &[]);
    let (files, report) = reconstruct_project(&raw, Path::new("sample.exe"), &mut |_| {}).unwrap();
    let unit = &files.sources["TPD0001.PAS"];
    assert_eq!(files.span_counts["TPD0001.PAS"].converted, 2, "{unit}");
    assert!(report.contains("0 unassigned"), "{report}");
    assert!(unit.contains("dec ax"), "{unit}");
}

#[test]
fn protected_copy_after_si_replacement_does_not_type_the_input_as_string() {
    let code = tpdecomp_rs::s6::disassemble_rs(
        b"\xc5\x76\x06\xac\xee\xbe\x06\0\xb9\x80\x01\xf3\xa5", 0, &Default::default());
    let (slot, _) = tpdecomp_rs::param_recovery::far_slot(&code, 6, &Default::default()).unwrap();
    assert_eq!(slot.typename, "Pointer");
}

#[test]
fn protected_interrupt_with_locals_keeps_the_call_and_lifts_the_store() {
    let raw = project_image(b"\x50\x53\x51\x52\x56\x57\x1e\x06\xc8\x02\0\0\
        \xb8\xff\xff\x8e\xd8\xc7\x06\x60\0\x07\0\x9a\xff\xff\0\0\
        \xc9\x07\x1f\x5f\x5e\x5a\x59\x5b\x58\xcf",
        &[[2, 0, 46, 0, 3, 0, 0, 0], [3, 0, 57, 0, 2, 0, 11, 0]]);
    let (files, _) = reconstruct_project(&raw, Path::new("sample.exe"), &mut |_| {}).unwrap();
    let source = &files.sources["TPD0001.PAS"];
    assert_eq!(files.span_counts["TPD0001.PAS"].converted, 1, "{source}");
    assert!(source.contains("P0001_0021; interrupt;"), "{source}");
    assert!(source.contains("G0060 := 7;") && source.contains("call SysEntry + 000Bh"), "{source}");
}
