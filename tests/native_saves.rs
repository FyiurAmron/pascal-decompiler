//! Evidence for explicit and likely machine code in residual assembly.
use tpdecomp_rs::reindent::code_counts;
use tpdecomp_rs::s6::disassemble_rs;
use tpdecomp_rs::span_text::{assembler_lines, AssemblyContext};

fn render(bytes: &[u8], assembler: bool) -> String {
    let insns = disassemble_rs(bytes, 0, &Default::default());
    assembler_lines(&insns, AssemblyContext {
        code_units: &Default::default(), entries: &Default::default(), system: None,
        far_names: None, labels: &Default::default(), procedure_starts: &Default::default(),
        paragraph: None, data_symbols: &Default::default(), data_names: &Default::default(),
        comments: true, assembler,
    }).into_iter().map(|line| line.text).collect::<Vec<_>>().join("\n")
}

#[test]
fn counted_reads_and_adjacent_port_write() {
    let bytes = b"\xb9\x19\x00\xec\xe2\xfd\xb0\x76\x42\xee\x8b\x4e\xfe\xec\xe2\xfd";
    for assembler in [true, false] {
        let text = render(bytes, assembler);
        assert!(text.contains("advance DX to next port"), "{text}");
        let counts = code_counts(&text);
        assert_eq!((counts.provable, counts.likely, counts.unknown), (2, 7, 0), "{text}");
    }
}

#[test]
fn loop_alone_does_not_imply_a_port_delay() {
    for bytes in [
        &b"\xb9\x03\x00\xec\xe2\xfe"[..], // targets LOOP itself
        b"\xbb\x03\x00\xec\xe2\xfd", // wrong counter
        b"\xeb\x03\xb9\x03\x00\xec\xe2\xfd", // skips count
        b"\xb9\x03\x00\xee\xe2\xfd", // write loop
        b"\xe2\x09", // unresolved target, rendered as data
    ] {
        let text = render(bytes, true);
        let counts = code_counts(&text);
        assert_eq!((counts.provable, counts.likely), (1, 0), "{text}");
    }
    let text = render(b"\xb9\x19\x00\xec\xe2\xfd\xb0\x76\x40\xee\xb9\x05\x00\xec\xe2\xfd", true);
    assert_eq!(code_counts(&text).likely, 4, "{text}");
    assert_eq!(code_counts(&render(b"\xe1\xfe\xe0\xfe", true)).provable, 0);
}

#[test]
fn direct_dos_break_control_explains_the_call_and_arguments() {
    for assembler in [true, false] {
        let text = render(b"\xb8\x01\x33\xb2\x00\xcd\x21", assembler);
        assert!(text.contains("SetCBreak(False) emits a far call"), "{text}");
        assert!(text.contains("disable extended break checking"), "{text}");
        let counts = code_counts(&text);
        assert_eq!((counts.provable, counts.likely, counts.unknown), (1, 2, 0));
    }
}

#[test]
fn unrelated_vectors_and_partial_setups_get_no_break_explanation() {
    for (bytes, provable) in [
        (&b"\xb8\x01\x33\xb2\x00\xcd\x20"[..], 0),
        (b"\xb8\x01\x33\xb2\x01\xcd\x21", 1),
        (b"\xeb\x03\xb8\x01\x33\xb2\x00\xcd\x21", 1),
    ] {
        let text = render(bytes, true);
        assert!(!text.contains("SetCBreak"), "{text}");
        let counts = code_counts(&text);
        assert_eq!((counts.provable, counts.likely), (provable, 0), "{text}");
    }
}

#[test]
fn outer_saves_share_the_nop_note() {
    let bytes = b"\x9c\x50\x53\x90\x50\x5b\x5b\x58\x9d";
    let text = render(bytes, true);
    assert!(text.contains("pushf { matched save; no known lifting exists }"));
    assert!(text.contains("popf { matched restore; no known lifting exists }"));
    assert!(text.contains("pop bx { likely machine code: between saves and restores }"));
    let counts = code_counts(&text);
    assert_eq!((counts.asm, counts.provable, counts.likely, counts.unknown), (11, 7, 2, 0));
    assert_eq!(code_counts(&render(bytes, false)).provable, 7);
    let counts = code_counts("inline(\n$9C/ { pushf  no known lifting exists }\n$EE { out dx, al }\n);");
    assert_eq!((counts.provable, counts.unknown), (1, 1));
    assert_eq!(code_counts(&render(b"\x9c\x9d", true)).provable, 2);
    assert_eq!(code_counts(&render(b"\x50\x53\x52\x1e\xee\x1f\x5a\x5b\x58", true)).provable, 8);
}

#[test]
fn mismatches_temporaries_and_interrupt_frames_stay_unmarked() {
    for bytes in [
        &b"\x9c\x50\x53\x58\x5b\x9d"[..], b"\x50\xee\x58", b"\x9c\x50\x58",
        b"\x9c\xc3\x9d", b"\x50\x53\x51\x52\x56\x57\x1e\x06\x55\x89\xe5\xc9\x07\x1f\x5f\x5e\x5a\x59\x5b\x58\xcf",
    ] {
        let text = render(bytes, true);
        assert_eq!(code_counts(&text).provable, 0, "{text}");
    }
}

#[test]
fn labels_comments_and_delimiters_are_not_instructions() {
    let source = "asm\n@L1:\n{ nop }\nnop { no known lifting exists }\njmp @L1\nend;\n";
    let report = tpdecomp_rs::report::unit_ratio("U.PAS", source, false, false);
    assert!(report.contains("5 asm (0.0% pas)"));
    assert!(report.contains("2 (1 provable, 0 likely, 1 unknown)"));
}
