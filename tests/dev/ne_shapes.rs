use tpdecomp_rs::s1b::SpanCtx;
use tpdecomp_rs::s1b_drive::linked_shapes;
use tpdecomp_rs::s6::disassemble_rs;

#[test]
fn referenced_literal_after_unassigned_bytes() {
    // CALL 002C; LEAVE; RETF. Two unknown bytes precede an empty string.
    let project = |length| {
        let mut body = *b"\x55\x89\xe5\xe8\x05\0\xc9\xcb\xfe\x80\0\
                          \x55\x89\xe5\xbf\x2b\0\x0e\x57\x83\xc4\x04\xc7\x06\x60\0\x07\0\xc9\xc3";
        body[10] = length;
        let raw = super::executable::project_image(&body, &[]);
        tpdecomp_rs::ne::reconstruct_project(&raw, std::path::Path::new("sample.exe"), &mut |_| {}).unwrap().0
    };
    let files = project(0);
    let unit = &files.sources["TPD0001.PAS"];
    assert!(unit.contains("Unassigned 0029..002A"), "{unit}");
    assert!(unit.contains("G0060 := 7;"), "{unit}");
    assert_eq!(files.span_counts["TPD0001.PAS"].converted, 2, "{unit}");
    // A length that crosses the routine boundary still fails the pool gate.
    let bad = project(1);
    let unit = &bad.sources["TPD0001.PAS"];
    assert!(unit.contains("Unassigned 0029..002B"), "{unit}");
    assert!(unit.contains("assembly fallback (shapes)"), "{unit}");
}

#[test]
fn branch_can_supply_ax_to_a_shared_frame_store() {
    for (skip, copy) in [(3, false), (6, true)] {
        let code = [
            0x7c, skip, // jl store or past the copy
            0x8b, 0x46, 0xfe, // mov ax,[bp-2]
            0x89, 0x46, 0xfc, // mov [bp-4],ax
            0xff, 0x46, 0xfa, // inc word ptr [bp-6]
        ];
        let ctx = SpanCtx {
            body_end: code.len() as i64,
            g_plus: true,
            bundle_rows: true,
            frame_locals: [2, 4, 6].map(|d| (d, (format!("L{d}"), "word".into()))).into(),
            ..Default::default()
        };
        let (engine, ok) = linked_shapes(disassemble_rs(&code, 0, &Default::default()), ctx, Default::default());
        assert!(ok);
        assert_eq!(engine.found.flats.contains_key(&2), copy);
        assert!(engine.found.flats.contains_key(&8));
    }
}
