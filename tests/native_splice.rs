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
        comments: true,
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
