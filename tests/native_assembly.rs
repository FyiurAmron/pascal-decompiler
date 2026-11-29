#![cfg(not(feature = "python"))]

use std::collections::HashMap;

use tpdecomp_rs::s1a::{basm, db_note, shortenable_jump};
use tpdecomp_rs::s6::{disassemble_rs, MInsn};
use tpdecomp_rs::span_text::{assembler_lines, AssemblyContext};

fn insn(raw: &[u8], addr: i64) -> MInsn {
    disassemble_rs(raw, addr, &Default::default()).remove(0)
}

fn note(insn: &MInsn, labels: &HashMap<i64, String>) -> Option<String> {
    db_note(insn, labels, None, None)
}

fn instruction_text(insn: &MInsn) -> String {
    basm(insn, &HashMap::new(), None, None, None, None, None, None)
}

fn block(insn: MInsn) -> Vec<String> {
    assembler_lines(&[insn], AssemblyContext {
        code_units: &HashMap::new(), entries: &HashMap::new(), system: None,
        far_names: None, labels: &HashMap::new(), procedure_starts: &Default::default(),
        paragraph: None, data_symbols: &HashMap::new(), data_names: &HashMap::new(),
        comments: true,
    }).into_iter().map(|line| line.text).collect()
}

#[test]
fn chunk_bounds_align_on_ret_bytes() {
    let data = [vec![0x90; 11000], vec![0xC3], vec![0x90; 20000]].concat();
    let end = data.len() as i64;
    assert_eq!(tpdecomp_rs::exe::chunk_bounds(&data, &[], 0, end), [(0, 11001), (11001, end)]);
}

#[test]
fn chunk_bounds_without_candidate_covers_all() {
    let data = vec![0x90; 20000];
    assert_eq!(tpdecomp_rs::exe::chunk_bounds(&data, &[], 0, 20000), [(0, 20000)]);
}

#[test]
fn chunk_bounds_skip_cuts_inside_instructions() {
    let mut modeled = insn(b"\x90", 100);
    modeled.raw = b"\x90\x90\xc3\x90\x90".to_vec();
    let data = [vec![0x90; 100], modeled.raw.clone(), vec![0x90; 20000]].concat();
    let end = data.len() as i64;
    assert_eq!(tpdecomp_rs::exe::chunk_bounds(&data, &[modeled], 0, end), [(0, end)]);
}

#[test]
fn data_byte_hex_style() {
    for (byte, spelling) in [(0x00, "00h"), (0x8B, "8Bh"), (0xF8, "0F8h"), (0xFF, "0FFh")] {
        assert_eq!(tpdecomp_rs::s4::data_byte_text(byte), spelling);
    }
}

#[test]
fn small_word_immediate_alu_is_emitted_as_data() {
    for raw in [b"\x81\xc7\x09\x00".as_slice(), b"\x81\xc7\xf6\xff", b"\x81\x3e\x50\x00\x05\x00"] {
        assert_eq!(note(&insn(raw, 0), &HashMap::new()).as_deref(),
            Some("word immediate TPC would shorten, emitted as data"));
    }
    for raw in [b"\x81\xc7\x00\x01".as_slice(), b"\x83\xc7\x09"] {
        assert!(note(&insn(raw, 0), &HashMap::new()).is_none());
    }
}

#[test]
fn near_jump_to_label_is_emitted_as_data() {
    let labels = [(5, "@L0005".into()), (5000, "@L1388".into())].into();
    let mut near = insn(b"\xe9\x05\x00", 0);
    near.branch_target = Some(5);
    assert_eq!(note(&near, &labels).as_deref(), Some("TPC shortens near jumps, emitted as data"));
    let far = MInsn { branch_target: Some(5000), op_str: "0x1388".into(), ..near };
    assert!(note(&far, &labels).is_none());
    assert!(note(&insn(b"\xeb\x05", 0), &[(7, "@L0007".into())].into()).is_none());
    let mut call = insn(b"\xe8\x05\x00", 0);
    call.branch_target = Some(5);
    assert!(note(&call, &labels).is_none());
}

#[test]
fn nop_carries_no_known_lifting_note() {
    let nop = insn(b"\x90", 0);
    assert!(note(&nop, &HashMap::new()).is_none());
    assert_eq!(instruction_text(&nop), "nop { no known lifting exists }");
    assert_eq!(instruction_text(&insn(b"\x40", 1)), "inc ax");
}

#[test]
fn asm_block_trails_db_note_on_data_line() {
    let moved = MInsn { reloc: true, ..insn(b"\x8c\xd8", 0) };
    assert_eq!(block(moved), ["  asm",
        "    db $8C, $D8 { mov ax, ds -- segment reloc, emitted as data }", "  end;"]);
}

#[test]
fn asm_block_trails_db_note_on_out_of_range_branch() {
    assert_eq!(block(insn(b"\x75\x2c", 0)), ["  asm",
        "    db $75, $2C { jne 0x2e -- no label at target, emitted as data }", "  end;"]);
}

#[test]
fn asm_block_leaves_undecodable_bytes_silent() {
    let raw = MInsn { op_str: String::new(), ..insn(b"\xff", 0) };
    assert_eq!(block(raw), ["  asm", "    db $FF", "  end;"]);
}

#[test]
fn far_names_db_note_names_system_transfer() {
    let call = MInsn { reloc: true, ..insn(b"\x9a\x9d\x05\x71\x1c", 0) };
    let labels = HashMap::new();
    let names = [(0x59D, "ParamCount".into())].into();
    assert_eq!(db_note(&call, &labels, Some(0x1C71), Some(&names)).as_deref(),
        Some("far transfer to System.ParamCount, emitted as data"));
    for names in [None, Some(&HashMap::new())] {
        assert_eq!(db_note(&call, &labels, Some(0x1C71), names).as_deref(), Some("segment reloc, emitted as data"));
    }
}

#[test]
fn shortenable_jump_margin() {
    for (raw, base, target, expected) in [
        (b"\xe9\x24\xff".as_slice(), 0x4A1, Some(0x3C8), false),
        (b"\xe9\x7f\x00", 0x100, Some(0x182), true),
        (b"\x0f\x84\x10\x00", 0x100, Some(0x114), true),
        (b"\x75\x02", 0x100, Some(0x104), false),
        (b"\x9a\x00\x00\x71\x1c", 0x100, None, false),
    ] {
        assert_eq!(shortenable_jump(&MInsn { branch_target: target, ..insn(raw, base) }), expected);
    }
}

#[test]
fn tpc_rejected_spellings_become_data() {
    let xlat = insn(b"\xd7", 0);
    assert!(note(&xlat, &HashMap::new()).is_none());
    assert_eq!(instruction_text(&xlat), "xlat");
    assert_eq!(note(&insn(b"\xf1", 0), &HashMap::new()).as_deref(),
        Some("mnemonic rejected by TPC, emitted as data"));
    for raw in [b"\xd4\x0a", b"\xd4\x7f"] {
        assert!(note(&insn(raw, 0), &HashMap::new()).is_none());
    }
    for raw in [b"\xd4\x80", b"\xd4\xfe", b"\xd5\xfe"] {
        assert_eq!(note(&insn(raw, 0), &HashMap::new()).as_deref(),
            Some("aam/aad operand over 7Fh, emitted as data"));
    }
}

#[test]
fn s6_has_pfx_walk() {
    for (raw, want, hit) in [
        (b"\xf0\x01\x06\x00\x00".as_slice(), b"\xf0".as_slice(), true),
        (b"\x26\xf0\x01\x06\x00\x00", b"\xf0", true),
        (b"\x66\xf2\xc2\x00\x00", b"\xf2", true),
        (b"\x26\xf3\xa4", b"\xf2\xf3", true),
        (b"\xf3\xa4", b"\xf2\xf3", true),
        (b"\x26\xc3", b"\xf2", false),
        (b"\x04\xf0", b"\xf0", false),
        (b"\x05\x12\xf0", b"\xf0", false),
        (b"\xb8\x12\x34", b"\xf0\xf2\xf3", false),
        (b"", b"\xf0", false),
    ] {
        assert_eq!(tpdecomp_rs::span::has_pfx(raw, want), hit, "{raw:X?}, {want:X?}");
    }
}

#[test]
fn s6_reloc_last_byte_excluded() {
    let code = b"\xb8\x64\x00\xc3";
    assert!(disassemble_rs(code, 0, &[1].into())[0].reloc);
    assert!(!disassemble_rs(code, 0, &[2].into())[0].reloc);
}

#[test]
fn str_const_assign_gplus_push() {
    let helpers = [(0x458, "str_insert".into())].into();
    let gplus = b"\xbf\x00\x00\x0e\x57\xbf\x50\x00\x1e\x57\x6a\x15\x9a\x58\x04\x04\x00";
    let gminus = b"\xbf\x00\x00\x0e\x57\xbf\x50\x00\x1e\x57\xb8\x15\x00\x50\x9a\x58\x04\x04\x00";
    assert_eq!(tpdecomp_rs::s1a::str_const_assign(&disassemble_rs(gplus, 0, &[16].into()), 0, &helpers),
        Some((0x50, 0, 21, 17)));
    assert_eq!(tpdecomp_rs::s1a::str_const_assign(&disassemble_rs(gminus, 0, &[17].into()), 0, &helpers),
        Some((0x50, 0, 21, 19)));
}

#[test]
fn element_refs_accept_inc_dec() {
    for raw in [b"\xfe\x06\xd0\x04", b"\xfe\x0e\xd0\x04"] {
        let body = disassemble_rs(raw, 0, &Default::default());
        assert_eq!(tpdecomp_rs::s5::element_refs(&[&body]), [0x4D0].into());
    }
}
