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
        comments: true, assembler: true,
    }).into_iter().map(|line| line.text).collect()
}

#[test]
fn unit_asm_block_names_same_unit_near_calls() {
    let render = |insns: &[MInsn], starts: &[i64]| {
        assembler_lines(insns, AssemblyContext {
            code_units: &HashMap::new(), entries: &HashMap::new(), system: None,
            far_names: None, labels: &HashMap::new(), procedure_starts: &starts.iter().copied().collect(),
            paragraph: None, data_symbols: &HashMap::new(), data_names: &HashMap::new(), comments: true, assembler: true,
        }).into_iter().map(|line| line.text).collect::<Vec<_>>()
    };
    let mut pair = disassemble_rs(b"\x0e\xe8\x20\x12", 0x10, &Default::default());
    pair[1].branch_target = Some(0x1234);
    let text = render(&pair, &[0x1234]);
    assert!(text.iter().any(|line| line == "    call near ptr P1234"));
    assert!(!text.iter().any(|line| line.contains("db $E8")));
    assert_eq!(text.first().unwrap(), "  asm");
    assert_eq!(text.last().unwrap(), "  end;");
    let unlocated = render(&pair, &[]);
    assert!(unlocated.iter().any(|line| line.contains("db $E8")));
    let local = disassemble_rs(b"\xe8\x00\x00\xc3", 0x20, &Default::default());
    assert!(!render(&local, &[0x23]).iter().any(|line| line.contains("call P0023")));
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

#[test]
fn interrupt_shell_drops_regenerated_ds_reload() {
    use tpdecomp_rs::exe::special_span_shell;

    let head = b"\x50\x53\x51\x52\x56\x57\x1e\x06\x55\x89\xe5";
    let tail = b"\xc9\x07\x1f\x5f\x5e\x5a\x59\x5b\x58\xcf";
    for (register, reloc, data, expected) in [
        (0xd8, true, 0x1c02, vec!["nop"]),
        (0xd8, false, 0x1c02, vec!["mov ax, 0x1c02", "mov ds, ax", "nop"]),
        (0xd8, true, 0x1c56, vec!["mov ax, 0x1c02", "mov ds, ax", "nop"]),
        (0xc0, true, 0x1c02, vec!["mov ax, 0x1c02", "mov es, ax", "nop"]),
    ] {
        let raw = [head.as_slice(), &[0xb8, 0x02, 0x1c, 0x8e, register, 0x90], tail].concat();
        let mut instructions = disassemble_rs(&raw, 0, &Default::default());
        instructions[10].reloc = reloc;
        let (kind, body) = special_span_shell(&instructions, 0, raw.len() as i64, data).unwrap();
        assert_eq!(kind, "interrupt");
        assert_eq!(instructions[body].iter().map(MInsn::text).collect::<Vec<_>>(), expected);
    }
}

#[test]
fn offset_spelling_skips_byte_immediates() {
    use tpdecomp_rs::exe::{rewrite_link_constants, SpanLinkSymbols};

    let code_names = [(0x1e, "P001E".into())].into();
    for (raw, original, expected) in [
        (b"\x36\xc6\x85\xaa\xef\x1e".as_slice(), "byte ptr ss:[di - 0x1056], 0x1e",
            "byte ptr ss:[di - 0x1056], 0x1e"),
        (b"\xb0\x1e", "al, 0x1e", "al, 0x1e"),
        (b"\x36\xc7\x85\xaa\xef\x1e\x00", "word ptr ss:[di - 0x1056], 0x1e",
            "word ptr ss:[di - 0x1056], offset P001E"),
        (b"\xb8\x1e\x00", "ax, 0x1e", "ax, offset P001E"),
        (b"\x83\xc0\x1e", "ax, 0x1e", "ax, 0x1e"),
    ] {
        let original = MInsn { op_str: original.to_owned(), ..insn(raw, 0) };
        // Code takes the address of a procedure together with its segment.
        let segment = insn(b"\x0e", 6);
        let out = rewrite_link_constants(&[original, segment], SpanLinkSymbols {
            paragraph: 0, data_paragraph: 0, data_symbol: None, code_symbol: "", code_names: &code_names,
        }).unwrap();
        assert_eq!(out[0].op_str, expected);
    }
}

#[test]
fn copy_widths_parse() {
    use tpdecomp_rs::s1a::{byte_copy, dword_copy, word_copy};

    let decode = |raw: &[u8]| disassemble_rs(raw, 0, &Default::default());
    assert_eq!(byte_copy(&decode(b"\xa0\x00\x01\xa2\x02\x01"), 0), Some((0x102, 0x100, 6)));
    let long = b"\xa1\x00\x01\x8b\x16\x02\x01\xa3\x04\x01\x89\x16\x06\x01";
    assert_eq!(dword_copy(&decode(long), 0), Some((0x104, 0x100, 14)));
    let mut shifted = *long;
    shifted[5] = 3;
    assert_eq!(dword_copy(&decode(&shifted), 0), None);
    assert_eq!(byte_copy(&decode(b"\xa0\x00\x01\xa3\x02\x01"), 0), None);
    assert_eq!(word_copy(&decode(b"\xa1\x00\x01\xa3\x02\x01"), 0), Some((0x102, 0x100, 6)));
}

#[test]
fn word_const_assign_shape() {
    use tpdecomp_rs::s1a::word_const_assign;
    use tpdecomp_rs::x86_ids::X86_INS_MOV;

    for (addr, raw, op_str, reloc, expected) in [
        (0x1748, b"\xc7\x06\x8e\x01\x0a\x00".as_slice(), "word ptr [0x18e], 0xa", false, Some((0x18e, 10))),
        (0, b"\xc7\x06\x50\x00\xf4\x01", "word ptr [0x50], 0x1f4", false, Some((0x50, 500))),
        (0, b"\xc7\x00\x0a\x00", "word ptr [bx+si], 0xa", false, None),
        (0, b"\xc7\x06\x8e\x01\x0a\x00", "word ptr [0x18e], 0xa", true, None),
        (0, b"\x89\x06\x50\x00", "word ptr [0x50], ax", false, None),
        (0, b"\xc7\x06\x50", "word ptr [0x50]", false, None),
    ] {
        let model = MInsn {
            addr, raw: raw.to_vec(), mnemonic: "mov".into(), op_str: op_str.into(),
            reloc, branch_target: None, far_call: None, id: X86_INS_MOV, original: None,
        };
        assert_eq!(word_const_assign(&model), expected);
    }
}

#[test]
fn word_copy_shape() {
    use tpdecomp_rs::s1a::word_copy;

    let mut items = disassemble_rs(
        b"\xa1\xd6\x01\xa3\x80\x01\xa3\xd6\x01", 0x311e, &Default::default(),
    );
    assert_eq!(word_copy(&items, 0), Some((0x180, 0x1d6, 6)));
    assert_eq!(word_copy(&items[1..], 0), None);
    assert_eq!(word_copy(&items[..1], 0), None);
    items[0].reloc = true;
    assert_eq!(word_copy(&items, 0), None);
    items[0].reloc = false;
    items.truncate(2);
    items[1] = insn(b"\xc7\x06\x80\x01\x00\x00", 0);
    assert_eq!(word_copy(&items, 0), None);
}

#[test]
fn noncanonical_direction_emits_data() {
    let expected = Some("non-canonical direction, emitted as data");
    for raw in [b"\x8b\xc8", b"\x2b\xc1"] {
        assert_eq!(note(&insn(raw, 0), &HashMap::new()).as_deref(), expected);
    }
    for raw in [b"\x89\xc1".as_slice(), b"\x31\xc0", b"\x8b\x06\x00\x01"] {
        assert_eq!(note(&insn(raw, 0), &HashMap::new()), None);
    }
}

#[test]
fn shortenable_disp16_emits_data() {
    for (raw, shorten) in [
        (b"\xff\xb5\x5c\x00".as_slice(), true), (b"\xff\x75\x5c", false),
        (b"\x8b\x86\xfc\xff", true), (b"\x8b\x86\x34\x12", false),
        (b"\x36\xff\xb5\x82\xff", true), (b"\x36\xff\xb5\x7e\xff", false),
        (b"\x8b\x06\x00\x01", false), (b"\x01\x85\x5c\x00", true),
    ] {
        assert_eq!(note(&insn(raw, 0), &HashMap::new()).as_deref(),
            shorten.then_some("displacement TPC would shorten, emitted as data"), "{raw:02x?}");
    }
}

#[test]
fn writeln_call_rejects_near_shape() {
    use tpdecomp_rs::s1a::writeln_call;

    let mut body = disassemble_rs(
        b"\xbf\xa2\x07\x1e\x57\xbf\x86\x51\x0e\x57\x31\xc0\x50\x9a\x01\x07\x71\x1c\x9a\xdd\x05\x71\x1c\x9a\x91\x02\x71\x1c",
        0, &[16, 21, 26].into(),
    );
    let helpers = HashMap::from([
        (0x701, "text_write_str".into()), (0x5dd, "text_writeln".into()), (0x291, "io_check".into()),
    ]);
    assert_eq!(writeln_call(&body, 0, &helpers), Some((0x7a2, 0x5186, 28)));
    assert_eq!(writeln_call(&body, 0, &HashMap::new()), None);
    let mut wrong = helpers.clone();
    wrong.insert(0x5dd, "io_check".into());
    assert_eq!(writeln_call(&body, 0, &wrong), None);
    assert_eq!(writeln_call(&body[..body.len() - 1], 0, &helpers), None);
    assert_eq!(writeln_call(&body, 1, &helpers), None);
    body[0].reloc = true;
    assert_eq!(writeln_call(&body, 0, &helpers), None);
}

#[test]
fn random_seed_store_shapes() {
    use tpdecomp_rs::s1a::random_seed_store;

    let helpers = [(0x10c9, "random_limit".into())].into();
    let raw = b"\xb8\x73\x14\x50\x9a\xc9\x10\xae\x1b\x31\xd2\xa3\xc4\x00\x89\x16\xc6\x00";
    let body = disassemble_rs(raw, 0, &Default::default());
    assert_eq!(random_seed_store(&body, 0, &helpers), Some((0xc4, "imm", 0x1473, 0, 18)));
    assert_eq!(random_seed_store(&body, 0, &HashMap::new()), None);
    assert_eq!(random_seed_store(&body[1..], 0, &helpers), None);
    let mut broken = *raw;
    broken[16] = 0xc8;
    assert_eq!(random_seed_store(&disassemble_rs(&broken, 0, &Default::default()), 0, &helpers), None);
}

#[test]
fn assign_file_depth_accepts_dynamic_name() {
    use tpdecomp_rs::s1a::assign_file_depth;

    let body = disassemble_rs(
        b"\x8d\xbe\x00\xfd\x16\x57\x8b\x46\x06\x50\x50\x9a\x49\x05\xae\x1b",
        0x300, &[0x30e].into(),
    );
    assert_eq!(assign_file_depth(&body, 0, &[(0x549, "file_assign".into())].into()), Some(0x300));
    assert_eq!(assign_file_depth(&body, 0, &[(0x549, "io_check".into())].into()), None);
}
