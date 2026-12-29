#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::pre_entry_text::{splice_pre_entry_spans, PreEntryCandidate, PreEntryShell};
use tpdecomp_rs::s4::MirrorLine;

fn line(text: &str, size: i64, start: i64, stop: i64) -> MirrorLine {
    MirrorLine { text: text.into(), nbytes: size, span: Some((start, stop)), ..Default::default() }
}

fn statement(text: &str, size: i64, start: i64, stop: i64) -> MirrorLine {
    MirrorLine { stmt: true, ..line(text, size, start, stop) }
}

fn note(comment: bool) -> MirrorLine {
    MirrorLine { text: "{ head }".into(), is_comment: comment, ..Default::default() }
}

fn candidate(start: i64, end: i64, run_start: i64, lines: Vec<MirrorLine>) -> PreEntryCandidate {
    PreEntryCandidate {
        start, end, run_start, lines, records: Vec::new(), labels: Default::default(),
        slots: Vec::new(), shell: None, sized_frame: false, has_params: false,
        needs_vrelax: false, votes: Vec::new(),
    }
}

fn slot(offset: i64) -> ParamSlotMirror {
    ParamSlotMirror {
        offset, size: 2, is_var: false, typename: "Word".into(),
        capacity: None, is_link: false, is_result: false,
    }
}

fn texts(lines: &[MirrorLine]) -> Vec<&str> {
    lines.iter().map(|line| line.text.as_str()).collect()
}

mod main_prefix {
    use std::path::Path;
    use tpdecomp_rs::{main_text::reconstruct_main_70, mz::parse_mz_bytes};

    // Keep EMPTY's startup and shutdown, moving System and its relocation
    // sites past the new prefix and optional near call in the main body.
    fn image_with_prefix(prefix: &[u8], call: Option<usize>) -> Vec<u8> {
        let empty = include_bytes!("fixtures/tp70/EMPTY.EXE");
        let mz = parse_mz_bytes(empty).unwrap();
        let mut image = [prefix, &mz.image[..15]].concat();
        if let Some(target) = call {
            let displacement = (target as u16).wrapping_sub((image.len() + 3) as u16);
            image.push(0xE8);
            image.extend_from_slice(&displacement.to_le_bytes());
        }
        let body_end = image.len();
        image.extend_from_slice(&mz.image[15..23]);
        image.resize(image.len().next_multiple_of(16), 0);
        let shift = image.len() / 16 - 2;
        image.extend_from_slice(&mz.image[32..]);
        let mut raw = empty[..28].to_vec();
        for &(seg, off) in &mz.relocs {
            let (seg, off) = match (seg as usize, off as usize) {
                (0, off) if off < 15 => (0, prefix.len() + off),
                (0, off) => (0, body_end + off - 15),
                (seg, off) => (seg + shift, off),
            };
            let at = seg * 16 + off;
            let target = u16::from_le_bytes([image[at], image[at + 1]]);
            image[at..at + 2].copy_from_slice(&(target + shift as u16).to_le_bytes());
            raw.extend_from_slice(&(off as u16).to_le_bytes());
            raw.extend_from_slice(&(seg as u16).to_le_bytes());
        }
        raw.resize(raw.len().next_multiple_of(16), 0);
        raw.extend_from_slice(&image);
        let size = raw.len();
        for (at, value) in [(2, size % 512), (4, size.div_ceil(512)), (14, mz.ss as usize + shift), (20, prefix.len())] {
            raw[at..at + 2].copy_from_slice(&(value as u16).to_le_bytes());
        }
        // TPC 7.0 with eight global Words moves Input, Output, the saved
        // vectors and the end of data by 16 bytes relative to EMPTY.
        let system = (raw.len() - image.len()) + (shift + 2) * 16;
        for offset in [0x4A, 0x89, 0x9D, 0x18C, 0x195, 0x19E, 0x586] {
            raw[system + offset] += 16;
        }
        for at in [10, 12, 14] {
            let word = u16::from_le_bytes([raw[at], raw[at + 1]]);
            raw[at..at + 2].copy_from_slice(&(word + 1).to_le_bytes());
        }
        raw
    }

    fn source(prefix: &[u8], call: Option<usize>, comments: bool) -> Result<String, String> {
        reconstruct_main_70(&image_with_prefix(prefix, call), Path::new("PREFIX.EXE"), comments)
    }

    // Both paths restore BP: JE skips PUSH BP / POP BP to land on C3.
    const RETURN: &[u8] = b"\x55\x89\xe5\xff\x06\x56\x00\x5d\x74\x02\x55\x5d\xc3";

    #[test]
    fn referenced_return_survives_whole_shell_splice() {
        let text = source(RETURN, Some(0), true).unwrap();
        assert!(text.contains("Inc(G0056);"), "{text}");
        assert!(text.contains("db $74, $02"), "{text}");
        assert_eq!(text.lines().filter(|line| line.trim() == "pop bp").count(), 1, "{text}");
        assert!(!text.contains("@L000C"));
        assert!(!text.lines().any(|line| line.trim() == "ret"));
    }

    #[test]
    fn referenced_return_keeps_raw_displacement_without_a_shell() {
        let text = source(RETURN, None, false).unwrap();
        // Nothing calls the procedure, so main has to keep it linked.
        assert!(text.contains("  Inc(G0056);\n  asm\n    pop bp\n    db $74, $02\n    push bp\n  end;"), "{text}");
        assert!(text.contains("  asm call P0000 end;\nend."), "{text}");
        assert!(!text.contains("@L000C"));
        assert!(!text.lines().any(|line| line.trim() == "ret"));
    }

    #[test]
    fn incompatible_teardown_retries_without_the_splice() {
        // The main frame uses POP BP, so a Pascal wrapper cannot stand in
        // for the original LEAVE at the fall-through edge.
        let frame = b"\x55\x89\xe5\xff\x06\x56\x00\x74\x01\xc9\xc3";
        let text = source(frame, Some(0), false).unwrap();
        assert!(text.contains("assembler;"), "{text}");
        // The label stands for the RET that TPC adds.
        assert!(text.contains("je @L000A\n    db $C9\n    @L000A:\n  end;"), "{text}");
        assert!(!text.contains("Inc(G0056);"));
    }

    /// A prefix without an exact procedure form stays complete in main.
    fn listing(data: &[u8], call: Option<usize>) -> String {
        let text = source(data, call, false).unwrap();
        assert!(!text.contains("\nprocedure ") && !text.contains("TPDPFX"), "{text}");
        assert!(!text.contains("call near ptr P"), "{text}");
        text
    }

    #[test]
    fn referenced_return_requires_a_local_near_target() {
        // The JE in the first procedure targets the second procedure's C3.
        let foreign = b"\x55\x89\xe5\x74\x07\x5d\xc3\x55\x89\xe5\x90\x5d\xc3";
        for data in [foreign.as_slice(), b"\x55\x89\xe5\x74\x01\x5d\xcb"] {
            let text = source(data, Some(0), false).unwrap();
            let frames = data.windows(3).filter(|code| *code == b"\x55\x89\xe5").count();
            assert_eq!(text.matches("\nprocedure P0").count(), frames, "{text}");
            assert!(text.contains(&format!("db $74, ${:02X}", data[4])) && !text.contains("je @L"), "{text}");
        }
    }

    const INC: &[u8] = b"\x55\x89\xe5\xff\x06\x56\x00\x5d\xc3";
    const RECORDS: &[u8] = b"\x03abc\x03def";

    #[test]
    fn cross_piece_jump_keeps_bytes_when_a_shell_drops_its_target_label() {
        // The second frame's JE at 001Ch targets 0003h in the first.
        // Local JNEs inside the shell still have their own BASM labels.
        let prefix = b"\x55\x89\xe5\x75\x07\x83\x3e\x52\0\0\x75\x01\x90\
                       \x75\x07\x83\x3e\x54\0\0\x75\x01\x90\x5d\xc3\
                       \x55\x89\xe5\x74\xe5\x5d\xc3";
        let text = source(prefix, Some(0), true).unwrap();
        let (first, second) = text.split_once("procedure P0019;").unwrap();
        assert!(first.contains("procedure P0000;\nbegin"), "{text}");
        assert!(first.contains("jne @L000C") && first.contains("@L000C:"), "{text}");
        assert!(second.contains("db $74, $E5"), "{text}");
        assert!(!second.contains("@L0003"), "{text}");
    }

    #[test]
    fn bare_call_stays_in_the_assembler_only_caller() {
        // The E8 hints the callee, but the caller has no entry hint.
        let caller = b"\x55\x89\xe5\xe8\xf1\xff\x83\x3e\x52\0\0\x75\x04\xff\x06\x54\0\x5d\xc3";
        let text = source(&[INC, caller].concat(), None, false).unwrap();
        assert!(text.contains("Inc(G0056);"), "{text}");
        let (_, second) = text.split_once("procedure P0009;").unwrap();
        let (body, _) = second.split_once("\nend;").unwrap();
        assert_eq!(body, "\nbegin\n  P0000;\n  if G0052 = 0 then Inc(G0054);", "{text}");
    }

    #[test]
    fn raw_begin_splice_keeps_only_the_explicit_stack_adjustments() {
        // Odd local size forces the mixed, non-shell path. TPC supplies
        // PUSH BP / MOV BP,SP and POP BP around the resulting begin body.
        let prefix = b"\x55\x89\xe5\x83\xec\x03\xff\x06\x54\0\x89\xec\x5d\xc3";
        for comments in [false, true] {
            let text = source(prefix, Some(0), comments).unwrap();
            // TPC rounds locals up to a word, so no declaration gives 3.
            assert!(text.contains("procedure P0000; assembler;"), "{text}");
            for line in ["push bp", "mov bp, sp", "sub sp, 3", "inc word ptr [54h]", "mov sp, bp", "pop bp"] {
                assert_eq!(text.lines().filter(|text| text.trim() == line).count(), 1, "{text}");
            }
        }
    }

    const GUARD: &[u8] = b"\x55\x89\xe5\x83\x3e\x52\0\0\x75\x04\xff\x06\x54\0\x5d\xc3";

    #[test]
    fn adjacent_numeric_guards_share_a_join_without_an_entry_hint() {
        let frame = b"\x55\x89\xe5\x83\x3e\x52\0\0\x75\x0b\x83\x3e\x54\0\0\x75\x04\xff\x06\x56\0\x5d\xc3";
        for call in [None, Some(0)] {
            let text = source(frame, call, true).unwrap();
            assert!(text.contains("if (G0052 = 0) and (G0054 = 0) then"), "{text}");
            assert!(!text.contains("@L0015") && !text.contains("jne "), "{text}");
            assert!(!text.lines().any(|line| matches!(line.trim(), "push bp" | "mov bp, sp" | "pop bp")), "{text}");
            assert!(text.contains("Inc(G0056);"), "{text}");
        }
        // The variable-free metric still charges the raw frame, two CMP/JNE
        // pairs, one shared local label, INC and one assembler opener.
        let costs = tpdecomp_rs::main_text::asm_group_metrics(&image_with_prefix(frame, None)).unwrap();
        assert_eq!(costs.pre_entry.len(), 1);
        assert!((costs.pre_entry[0] - 40.46).abs() < 1e-6, "{costs:?}");
    }

    #[test]
    fn mixed_numeric_gotos_consume_the_skip_and_the_transfer() {
        // TGFWD and TGBCK without an
        // entry hint. The direct conditional branch alone is not a goto.
        for (frame, label) in [
            (b"\x55\x89\xe5\x80\x3e\x50\0\0\x74\x02\xeb\x06\xc7\x06\x52\0\x01\0\xc7\x06\x52\0\x02\0\x5d\xc3".as_slice(), "Lbl0012"),
            (b"\x55\x89\xe5\xc7\x06\x52\0\x01\0\x80\x3e\x50\0\0\x74\x02\xeb\xf1\x5d\xc3", "Lbl0003"),
        ] {
            let text = source(frame, None, true).unwrap();
            assert!(text.contains(&format!("if B0050 <> 0 then goto {label};")), "{text}");
            assert!(text.contains(&format!("label {label};")), "{text}");
            assert_eq!(text.matches(&format!("{label}:")).count(), 1);
            assert!(!text.contains("jmp ") && !text.contains("je ") && !text.contains("@L"), "{text}");
        }
        // LONGTWIN: the preceding AX:DX load
        // supplies independent LongInt evidence. JNE skips the taken JMP.
        // The goto also targets an instruction that stays in assembly.
        for tail in [b"\x90".as_slice(), b"\xff\x06\x56\0"] {
            let long = [b"\x55\x89\xe5\xa1\x52\0\x8b\x16\x54\0\xa1\x52\0\x0b\x06\x54\0\x75\x02\xeb\x04\xff\x06\x56\0".as_slice(),
                tail, b"\x5d\xc3"].concat();
            let text = source(&long, None, true).unwrap();
            assert!(text.contains("G0052: LongInt;") && text.contains("if G0052 = 0 then goto Lbl0019;"), "{text}");
            assert_eq!(text.matches("Lbl0019:").count(), 1);
            assert!(!text.contains("jmp ") && !text.contains("jne "), "{text}");
        }
        // Jump into the transfer from a second site: do not swallow it.
        let shared = b"\x55\x89\xe5\x75\x07\x80\x3e\x50\0\0\x74\x02\xeb\x01\x90\x90\x5d\xc3";
        let text = source(shared, None, false).unwrap();
        assert!(text.contains("jne @L000C") && text.contains("@L000C:"), "{text}");
        assert!(!text.contains("then goto"), "{text}");
    }

    #[test]
    fn mixed_guards_win_against_a_more_expensive_shell() {
        // Each leading JNE enters a NOP past the compare. The shell keeps
        // eight instructions; the mixed victim costs seven including frame.
        let frame = b"\x55\x89\xe5\x75\x07\x83\x3e\x52\0\0\x75\x01\x90\
                       \x75\x07\x83\x3e\x54\0\0\x75\x01\x90\x5d\xc3";
        for call in [None, Some(0)] {
            let text = source(frame, call, false).unwrap();
            // A branch into the guarded statement keeps the guards in assembly.
            for label in ["@L000C", "@L000D", "@L0016", "@L0017"] {
                assert!(text.contains(&format!("jne {label}")) && text.contains(&format!("{label}:")), "{text}");
            }
            assert!(!text.contains("if G005"), "{text}");
        }
        // A live call must also follow the mixed frame past a leading pool.
        let text = source(&[b"\x03ABC".as_slice(), frame].concat(), Some(4), false).unwrap();
        assert!(text.contains("Write('ABC');") && text.contains("jne @L"), "{text}");
        assert!(text.lines().any(|line| line.trim() == "P0004;"), "{text}");
        assert!(!text.contains("P0004 +"), "{text}");
    }

    #[test]
    fn crossing_joins_keep_their_distinct_targets() {
        let frame = b"\x55\x89\xe5\x83\x3e\x52\0\0\x75\x08\x83\x3e\x54\0\0\x75\x02\x90\x90\x5d\xc3";
        for call in [None, Some(0)] {
            let text = source(frame, call, false).unwrap();
            assert!(text.contains("jne @L0012") && text.contains("jne @L0013"), "{text}");
            assert!(text.contains("@L0012:") && text.contains("@L0013:"), "{text}");
            assert!(!text.contains("if G0052") && !text.contains(") and ("), "{text}");
        }
    }

    #[test]
    fn mixed_frame_requires_an_uncontested_matching_teardown() {
        // The first JE enters the compare's JNE or the shared POP BP. A
        // Pascal label before `end` stands for the POP BP; TPC 7.0 rebuilds
        // both forms byte for byte.
        for (displacement, expected) in [
            (5, "    @L000A:\n    jne Lbl0010\n  end;\n  Inc(G0054);\n  Lbl0010:\nend;"),
            (11, "    je Lbl0010\n  end;\n  if G0052 = 0 then Inc(G0054);\n  Lbl0010:\nend;"),
        ] {
            let frame = [&GUARD[..3], &[0x74, displacement], &GUARD[3..]].concat();
            let text = source(&frame, None, false).unwrap();
            assert!(text.contains(expected), "{text}");
        }
        let mut leave = GUARD.to_vec();
        leave[GUARD.len() - 2] = 0xC9;
        let text = source(&leave, None, false).unwrap();
        assert!(text.contains("assembler;") && text.contains("db $C9"), "{text}");
    }

    #[test]
    fn mixed_frame_pools_its_own_records_before_the_guard() {
        for comments in [false, true] {
            let text = source(&[b"\x03ABC".as_slice(), GUARD].concat(), None, comments).unwrap();
            let (before, after) = text.split_once("if False then Write('ABC');").unwrap();
            assert!(before.contains("procedure P0004;\nbegin"), "{text}");
            assert!(after.contains("if G0052 = 0 then Inc(G0054);"), "{text}");
            assert_eq!(text.contains("Pascal short string at 0000h"), comments);
            assert!(!text.contains("db 03h") && !text.contains("P0004 +"), "{text}");
            assert!(text.lines().any(|line| line.trim() == "asm call P0004 end;"), "{text}");
        }
        let text = source(&[INC, RECORDS, GUARD].concat(), None, false).unwrap();
        let (first, second) = text.split_once("procedure P0011;").unwrap();
        assert!(!first.contains("Write("), "{text}");
        let (_, tail) = second.split_once("Write('abc');").unwrap();
        assert!(tail.contains("Write('def');") && tail.contains("if G0052 = 0 then"), "{text}");
        assert!(!second.contains("P0011 +"), "{text}");
    }

    #[test]
    fn unsafe_leading_records_keep_the_assembler_layout() {
        // TPC pools a repeated string once, so dead statements cannot do it.
        for (records, call) in [(b"\x03abc\x03abc".as_slice(), None), (RECORDS, Some(1))] {
            let text = source(&[records, GUARD].concat(), call, false).unwrap();
            assert!(text.contains("db 03h, 'abc'") && !text.contains("\nprocedure "), "{text}");
            assert!(!text.contains("if False then") && !text.contains("if G0052"), "{text}");
        }
    }

    #[test]
    fn oversized_mixed_piece_retries_as_one_raw_frame() {
        // Repeated statement and ASM openers exceed the procedure budget;
        // the original single ASM run fits without cutting the frame.
        let mut frame = GUARD[..3].to_vec();
        for _ in 0..1000 {
            frame.extend_from_slice(b"\x83\x3e\x52\0\0\x75\x01\x90");
        }
        frame.extend_from_slice(b"\x5d\xc3");
        // The probe onedecoder_probe.py compiles this form, GRD1000.
        let text = source(&frame, None, false).unwrap();
        assert_eq!(text.matches("\nprocedure ").count(), 1);
        assert_eq!(text.matches("if G0052 = 0 then\n    asm\n").count(), 1000);
    }

    #[test]
    fn unreferenced_records_belong_to_main_not_a_second_procedure() {
        for (frame, comments) in [(INC, true), (RETURN, false)] {
            let text = source(&[frame, RECORDS].concat(), Some(0), comments).unwrap();
            assert_eq!(text.matches("\nprocedure ").count(), 1, "{text}");
            assert!(text.contains("Inc(G0056);"), "{text}");
            assert_eq!(text.contains("2 dead statements"), comments);
            let main = text.rsplit_once("\nbegin\n").unwrap().1;
            let statements: Vec<_> = main.lines().map(str::trim).filter(|line| !line.starts_with('{')).collect();
            assert_eq!(statements, [
                "if False then Write('abc');", "if False then Write('def');", "P0000;", "end.",
            ]);
        }
    }

    #[test]
    fn last_byte_of_a_record_is_not_a_return() {
        let data = [INC, b"\x0cabcdefghijk\xc3"].concat();
        let text = source(&data, Some(0), false).unwrap();
        assert!(text.contains("if False then Write('abcdefghijk'#195);"), "{text}");
        assert_eq!(text.matches("\nprocedure ").count(), 1, "{text}");
    }

    #[test]
    fn trailing_pool_requires_distinct_whole_unclaimed_records() {
        for tail in [b"\x03abc\x03abc".as_slice(), b"\x03abc\x04def"] {
            assert!(!listing(&[INC, tail].concat(), Some(0)).contains("if False"), "{tail:?}");
        }
        let single = source(&[INC, b"\x01a\x01b"].concat(), Some(0), false).unwrap();
        assert!(single.contains("if False then string(Ptr(0, 0)^) := 'a';"), "{single}");
        let targeted = [INC, RECORDS].concat();
        assert!(!listing(&targeted, Some(INC.len())).contains("if False"));
    }

    #[test]
    fn duplicate_records_fall_back_to_the_intact_prefix_in_a_project() {
        use tpdecomp_rs::exe_bundle::reconstruct_exe_bundle_without_ledger;

        let prefix = [INC, b"\x03abc\x03abc"].concat();
        let raw = image_with_prefix(&prefix, Some(0));
        let files = reconstruct_exe_bundle_without_ledger(
            &raw, Path::new("PREFIX.EXE"), Path::new(env!("CARGO_MANIFEST_DIR")), None,
        ).unwrap();
        let main = &files.sources["PREFIX.PAS"];
        assert!(main.contains("{$L TPDPFX.OBJ}"), "{main}");
        assert_eq!(main.matches("\nprocedure ").count(), 1, "{main}");
        assert!(!main.contains("Write('abc')"));
        // The object names the variable F0050 and adds 6 to reach 0056h.
        assert!(main.contains("  F0050: array[0..15] of Byte;"), "{main}");
        let mut linked = prefix;
        linked[5] = 6;
        assert!(files.binaries["TPDPFX.OBJ"].windows(linked.len()).any(|window| window == linked.as_slice()));
    }

    #[test]
    fn split_main_cannot_absorb_a_trailing_pool() {
        let mut data = b"\x55\x89\xe5\x90\x5d\xc3".to_vec();
        for index in 0..1900 {
            data.push(4);
            data.extend_from_slice(format!("{index:04}").as_bytes());
        }
        let text = listing(&data, Some(0));
        assert_eq!(text.matches("    db 04h, '").count(), 1900);
        assert!(!text.contains("if False"));
    }
}

mod cross_chunk {
    use super::*;
    use tpdecomp_rs::pre_entry_text::bind_pre_entry_calls;
    use tpdecomp_rs::s6::disassemble_rs;

    fn label(address: i64) -> MirrorLine {
        MirrorLine { text: format!("  @L{address:04X}:"), defs: vec![address], ..Default::default() }
    }

    fn instruction(text: &str, raw: &[u8], address: i64, target: Option<i64>) -> MirrorLine {
        let mut instruction = disassemble_rs(raw, address, &Default::default()).remove(0);
        if let Some(target) = target {
            instruction.branch_target = Some(target);
            instruction.op_str = format!("{target:#x}");
        }
        MirrorLine {
            insn: Some(instruction), refs: target.into_iter().collect(),
            ..line(text, raw.len() as i64, address, address + raw.len() as i64)
        }
    }

    #[test]
    fn convert_cross_chunk_rewrites_crossing_reference() {
        let mut chunks = vec![
            vec![label(16), instruction("    nop", b"\x90", 16, None)],
            vec![instruction("    je @L0010", b"\x74\x00", 20, Some(16))],
        ];
        bind_pre_entry_calls(&mut chunks, &mut Vec::new(), true);
        assert_eq!(texts(&chunks[0]), ["  @L0010:", "    nop"]);
        assert_eq!(texts(&chunks[1]), [
            "    db 74h, 00h { je 0x10 -- label in another asm statement, emitted as data }",
        ]);
    }

    #[test]
    fn convert_cross_chunk_turns_cross_piece_call_into_offset_call() {
        let mut chunks = vec![
            vec![line("    db 01h, 02h, 03h, 04h", 4, 0, 4), label(4), instruction("    nop", b"\x90", 4, None)],
            vec![instruction("    call @L0004", b"\xe8\xde\xff", 20, Some(4))],
        ];
        bind_pre_entry_calls(&mut chunks, &mut Vec::new(), true);
        assert_eq!(chunks[1][0].text, "    call TPD_CODE_PREFIX_00 + 4h");
        assert_eq!(chunks[1][0].nbytes, 3);
        assert!(chunks[1][0].insn.is_some());
    }

    #[test]
    fn convert_cross_chunk_plain_call_to_piece_start() {
        let mut chunks = vec![
            vec![label(0), instruction("    nop", b"\x90", 0, None)],
            vec![instruction("    call @L0000", b"\xe8\xdb\xff", 20, Some(0))],
            vec![instruction("    call @L0020", b"\xe8\x0b\x00", 24, Some(32))],
            vec![label(32)],
        ];
        bind_pre_entry_calls(&mut chunks, &mut Vec::new(), true);
        assert_eq!(chunks[1][0].text, "    call TPD_CODE_PREFIX_00");
        assert_eq!(texts(&chunks[2]), [
            "    db 0E8h, 0Bh, 00h { call 0x20 -- label in another asm statement, emitted as data }",
        ]);
    }
}

#[test]
fn trim_piece_drops_ret_n() {
    use tpdecomp_rs::exe::PreEntryLayout;
    use tpdecomp_rs::pre_entry_text::split_pre_entry_pieces;

    let data = b"\x90\x90\x90\x5d\xc2\x02\x00\x90";
    let layout = PreEntryLayout { spans: vec![(0, 7)], regions: Vec::new() };
    for (end, reference, expected) in [
        (Some(7), None, &[][..]),
        (None, None, &["    ret 2"][..]),
        (Some(7), Some(5), &["    ret 2"][..]),
    ] {
        let mut ret = line("    ret 2", 3, 4, 7);
        ret.refs.extend(reference);
        let groups = split_pre_entry_pieces(data, &layout, vec![ret], &end.into_iter().collect()).unwrap();
        let kept: Vec<_> = groups.iter().flatten().map(|line| line.text.as_str()).collect();
        assert_eq!(kept, expected);
    }
}

#[test]
fn trim_piece_drops_last_piece_ret() {
    use tpdecomp_rs::exe::PreEntryLayout;
    use tpdecomp_rs::pre_entry_text::split_pre_entry_pieces;

    let data = b"\x90\x90\xc9\xc3";
    let layout = PreEntryLayout { spans: vec![(0, 4)], regions: Vec::new() };
    let mut ret = line("    ret", 1, 3, 4);
    let group = split_pre_entry_pieces(data, &layout, vec![line("    db 0C9h", 1, 2, 3), ret.clone()],
        &Default::default()).unwrap();
    assert_eq!(texts(&group[0]), ["    db 0C9h"]);
    ret.refs.push(3);
    let group = split_pre_entry_pieces(data, &layout, vec![ret], &Default::default()).unwrap();
    assert_eq!(group[0].len(), 1);
}

const PARAM_FRAME: &[u8] =
    b"\x55\x89\xe5\xb8\x04\x00\x9a\x00\x00\x00\x00\x83\xec\x04\x90\x90\x5d\xc2\x02\x00";

#[test]
fn splice_records_param_headers() {
    let end = PARAM_FRAME.len() as i64;
    let body = statement("    nop", 1, 3, end - 3);
    let head = vec![note(false), line("    push bp", 1, 0, 1), line("    mov bp, sp", 2, 1, 3), body.clone()];
    let mut recovered = candidate(0, end, 0, vec![body.clone()]);
    recovered.sized_frame = true;
    recovered.has_params = true;
    recovered.slots = vec![slot(4)];
    let result = splice_pre_entry_spans(PARAM_FRAME, &mut vec![head], &mut [(0, 0)].into(),
        &[recovered], &Default::default(), &mut Default::default());
    assert_eq!(result.applied, [0].into());
    assert_eq!(result.headers, [(0, ("(A0: Word)".into(), None))].into());
    assert_eq!(result.bases, [(0, 0)].into());
    let mut empty = candidate(0, end, 0, vec![body.clone()]);
    empty.sized_frame = true;
    empty.has_params = true;
    let result = splice_pre_entry_spans(PARAM_FRAME, &mut vec![vec![note(false), body]], &mut [(0, 0)].into(),
        &[empty], &Default::default(), &mut Default::default());
    assert!(result.applied.is_empty());
    assert!(result.headers.is_empty());
    assert!(result.bases.is_empty());
}

#[test]
fn splice_resolves_p_calls_into_tpd_piece_calls() {
    let data = [
        &[0; 0x10][..], b"\x55\x89\xe5\xb8\x01\x00\x50\xe8\x09\x00\x5d\xc3",
        &[0; 7], b"\x55\x89\xe5\x90\x5d\xc3",
    ].concat();
    let call = statement("  P0023(1);", 7, 0x13, 0x1a);
    let mut groups = vec![vec![
        note(false), line("    push bp", 1, 0x10, 0x11), line("    mov bp, sp", 2, 0x11, 0x13),
        call.clone(), line("    pop bp", 1, 0x1a, 0x1b),
    ], vec![line("    nop", 1, 0x23, 0x24)]];
    let result = splice_pre_entry_spans(&data, &mut groups, &mut [(0x10, 0), (0x23, 1)].into(),
        &[candidate(0x10, 0x1c, 0, vec![call])], &Default::default(), &mut Default::default());
    assert_eq!(result.applied, [0x10].into());
    assert!(result.headers.is_empty());
    assert_eq!(result.bases, [(0, 0x10)].into());
    let got = texts(&groups[0]);
    assert!(!got.contains(&"  P0023(1);"));
    assert!(got.contains(&"    push ax"));
    assert!(got.contains(&"    call TPD_CODE_PREFIX_01"));
}

#[test]
fn splice_declines_dangling_p_calls() {
    let end = PARAM_FRAME.len() as i64;
    let body = vec![statement("  P0000(1);", 6, 3, 9), statement("    nop", 1, 9, end - 3)];
    let group = vec![note(false), line("    push bp", 1, 0, 1), line("    mov bp, sp", 2, 1, 3)];
    let mut groups = vec![group.clone()];
    let mut recovered = candidate(0, end, 0, body);
    recovered.sized_frame = true;
    recovered.has_params = true;
    recovered.slots = vec![slot(4)];
    let result = splice_pre_entry_spans(PARAM_FRAME, &mut groups, &mut [(0, 0)].into(),
        &[recovered], &Default::default(), &mut Default::default());
    assert!(result.applied.is_empty());
    assert!(result.headers.is_empty());
    assert_eq!(texts(&groups[0]), texts(&group));
}

const FUSED: &[u8] = b"\xc8\x04\x00\x00\x90\x90\x90\x90\xc9\xc2\x02\x00\xc8\x02\x00\x00\x90\x90\xc9\xc3";
const MID: i64 = 12;
const END: i64 = 20;

fn fused_group() -> Vec<MirrorLine> {
    vec![
        note(true), line("    enter 4, 0", 4, 0, 4), line("    ret 2", 3, MID - 3, MID),
        line("    enter 2, 0", 4, MID, MID + 4), line("    ret", 1, END - 1, END),
    ]
}

fn shell_candidate(start: i64, end: i64, run_start: i64, body: MirrorLine) -> PreEntryCandidate {
    let mut candidate = candidate(start, end, run_start, vec![body]);
    candidate.shell = Some(PreEntryShell { checked: false, locals: Vec::new(), result: None });
    candidate
}

fn fused_candidates(first: MirrorLine) -> [PreEntryCandidate; 2] {
    let mut head = shell_candidate(0, MID, 0, first);
    head.slots = vec![slot(4)];
    [head, shell_candidate(MID, END, MID, statement("  A0 := 2;", 3, MID + 4, END - 2))]
}

#[test]
fn splice_splits_fused_shell_chain() {
    let mut groups = vec![fused_group()];
    let candidates = fused_candidates(statement("  A0 := 1;", 9, 4, MID - 3));
    let result = splice_pre_entry_spans(FUSED, &mut groups, &mut [(0, 0)].into(), &candidates,
        &Default::default(), &mut [(0, 0)].into());
    assert_eq!(result.applied, [0, MID].into());
    assert_eq!(groups.len(), 2);
    assert_eq!(result.headers, [(0, ("(A0: Word)".into(), None))].into());
    assert_eq!(result.bases, [(0, 0), (1, MID)].into());
    assert_eq!(texts(&groups[0]), ["{ head }", "  A0 := 1;"]);
    assert_eq!(texts(&groups[1]), ["  A0 := 2;"]);
}

#[test]
fn splice_reverts_declined_split() {
    let original = fused_group();
    let mut groups = vec![original.clone()];
    let mut entries = [(0, 0)].into();
    let mut starts = [(0, 0)].into();
    let candidates = fused_candidates(MirrorLine {
        defs: vec![5], plabel: true, ..line("L0005: nop", 1, 5, 6)
    });
    let result = splice_pre_entry_spans(FUSED, &mut groups, &mut entries, &candidates, &Default::default(), &mut starts);
    assert!(result.applied.is_empty());
    assert!(result.headers.is_empty());
    assert!(result.bases.is_empty());
    assert_eq!(groups.len(), 1);
    assert_eq!(texts(&groups[0]), texts(&original));
    assert_eq!(entries, [(0, 0), (MID, 0)].into());
    assert_eq!(starts, [(0, 0)].into());
}

#[test]
fn splice_finds_span_inside_piece() {
    use tpdecomp_rs::exe::{PreEntryKind, PreEntryLayout, PreEntryRegion};
    use tpdecomp_rs::pre_entry_text::pre_entry_asm_items;
    use tpdecomp_rs::span_text::AssemblyContext;

    let data = b"\x03ABC\xc8\x02\x00\x00\x90\x90\xc9\xc3";
    let layout = PreEntryLayout {
        spans: vec![(4, 12)],
        regions: vec![PreEntryRegion { start: 0, end: 4, kind: PreEntryKind::Literal(b"ABC".to_vec()) }],
    };
    let mut group = pre_entry_asm_items(data, &layout, &[0].into(), &Default::default(), AssemblyContext {
        code_units: &Default::default(), entries: &Default::default(), system: None,
        far_names: None, labels: &Default::default(), procedure_starts: &Default::default(),
        paragraph: None, data_symbols: &Default::default(), data_names: &Default::default(),
        comments: true, assembler: true,
    });
    assert_eq!(group[0].text, "{ code-referenced Pascal short string at 0000h }");
    group.extend([
        note(true),
        line("    enter 2, 0", 4, 4, 8), line("    ret", 1, 11, 12),
    ]);
    let mut groups = vec![group.clone()];
    let mut candidate = shell_candidate(4, 12, 0, statement("  Assign(f, 'ABC');", 3, 8, 11));
    candidate.records = vec![0];
    let mut reference_groups = vec![vec![
        line("    db 03h, 'ABC'", 4, 0, 4),
        line("    enter 2, 0", 4, 4, 8),
        line("    ret", 1, 11, 12),
    ]];
    let reference = splice_pre_entry_spans(
        data, &mut reference_groups, &mut [(0, 0)].into(), std::slice::from_ref(&candidate),
        &Default::default(), &mut [(0, 0)].into(),
    );
    assert_eq!(reference.applied, [4].into());
    assert!(reference.headers.is_empty());
    assert_eq!(reference.bases, [(0, 4)].into());
    assert_eq!(texts(&reference_groups[0]), ["  Assign(f, 'ABC');"]);
    let result = splice_pre_entry_spans(data, &mut groups, &mut [(0, 0)].into(), std::slice::from_ref(&candidate),
        &Default::default(), &mut [(0, 0)].into());
    assert_eq!(result.applied, [4].into());
    assert!(result.headers.is_empty());
    assert_eq!(result.bases, [(0, 4)].into());
    assert_eq!(texts(&groups[0]), ["{ head }", "  Assign(f, 'ABC');"]);

    // A replacement whose call cannot be resolved restores the raw listing.
    candidate.lines = vec![statement("  P0004(f);", 3, 8, 11)];
    let mut groups = vec![group.clone()];
    let result = splice_pre_entry_spans(data, &mut groups, &mut [(0, 0)].into(), &[candidate],
        &Default::default(), &mut Default::default());
    assert!(result.applied.is_empty());
    assert_eq!(texts(&groups[0]), texts(&group));
}

#[test]
fn split_statements_convert_cross_mark_jump() {
    use tpdecomp_rs::s4::split_main_source;
    use tpdecomp_rs::s6::disassemble_rs;
    let jump = disassemble_rs(b"\x74\x02", 0x1c, &Default::default()).remove(0);
    let tail = disassemble_rs(b"\x89\xd8", 0x26, &Default::default()).remove(0);
    let lines = vec![
        MirrorLine { text: "    je @L0020".into(), nbytes: 2, refs: vec![0x20], insn: Some(jump), ..Default::default() },
        statement("  G := 1;", 6, 0x20, 0x26),
        MirrorLine { text: "    @L0020:".into(), defs: vec![0x20], ..Default::default() },
        MirrorLine { text: "    mov ax, bx".into(), nbytes: 2, insn: Some(tail), ..Default::default() },
    ];
    let groups = split_main_source(lines, true).unwrap();
    assert_eq!(groups.len(), 1);
    let body = &groups[0];
    let text = texts(body);
    assert_eq!(&text[..3], ["    je L0020", "  L0020:", "  G := 1;"]);
    assert!(text.iter().all(|line| !line.contains("label in another asm statement")));
    assert!(!text.join("\n").contains("@L0020"));
    assert!(body[1].plabel);
    assert_eq!(body[1].defs, [0x20]);
}

#[test]
fn far_gotoif_pins_name_its_head() {
    use tpdecomp_rs::s4::{split_tape, MetricConsts, SplitOutcome};
    use tpdecomp_rs::s6::disassemble_rs;
    let mut items: Vec<_> = (0..85).map(|addr| MirrorLine {
        text: "    nop".into(), nbytes: 1,
        insn: Some(disassemble_rs(b"\x90", addr, &Default::default()).remove(0)),
        ..Default::default()
    }).collect();
    items[10] = MirrorLine {
        text: "  if S = 'AA' then goto L9999;".into(), nbytes: 18, stmt: true,
        refs: vec![999], site: Some(0x1234), ..Default::default()
    };
    items[75] = MirrorLine {
        text: "  L9999:".into(), plabel: true, defs: vec![999], ..Default::default()
    };
    let metric = MetricConsts { def_extra: 1.9, stmt_extra: 5.0, if_extra: 18.3, numif_extra: 13.0 };
    let tape = split_tape(items, 0.0, 190.0, &metric, false);
    assert_eq!(tape.outcome, SplitOutcome::FarBlocked(vec![0x1234]));
}
