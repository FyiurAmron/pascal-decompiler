use tpdecomp_rs::mz::parse_mz_bytes;
use tpdecomp_rs::s1a::{self_op_cell, value_operand};
use tpdecomp_rs::s6::disassemble_rs;

#[path = "native_corpus/inputs.rs"]
#[allow(dead_code)]
mod inputs;
#[path = "support/match_value.rs"]
#[allow(dead_code)]
mod match_value;

type Operand = Option<(&'static str, i64)>;

fn check_corpus(col: usize, scan: impl Fn(&[u8]) -> Operand) {
    let mut sections = include_str!("fixtures/operand-batteries.txt").split("\n@").skip(1);
    for (name, raw) in [("BOMBKI", inputs::BOMBKI), ("OTCHLAN", inputs::OTCHLAN), ("DIGIWARR", inputs::DIGIWARR)] {
        let mut rows = sections.next().unwrap().lines();
        let (label, count) = rows.next().unwrap().split_once(' ').unwrap();
        assert_eq!(label, name);
        let image = parse_mz_bytes(raw).unwrap();
        let insns = disassemble_rs(&image.image, 0, &Default::default());
        assert_eq!(insns.len(), count.parse::<usize>().unwrap());
        let sampled = insns.iter().step_by(97);
        assert_eq!(rows.clone().count(), sampled.len());
        for (row, insn) in rows.zip(sampled) {
            let fields: Vec<_> = row.split_whitespace().collect();
            assert_eq!(fields.len(), 4);
            assert_eq!(insn.addr, fields[0].parse::<i64>().unwrap());
            let bytes = insn.raw.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
            assert_eq!(bytes, fields[1]);
            let expected = fields[col].split_once(':')
                .map(|(kind, value)| (kind, value.parse().unwrap()));
            assert_eq!(scan(&insn.raw), expected, "{name}:{:04X}", insn.addr);
        }
    }
    assert!(sections.next().is_none());
}

#[test]
fn value_operand_battery() {
    for (code, want) in [
        (b"\xa1\x34\x12".as_slice(), Some(("mem", 0x1234))),
        (b"\xb8\x05\x00", Some(("imm", 5))), (b"\xa1\x34", None),
        (b"\xa1\x34\x12\x00", None), (b"\xa0\x34\x12", None), (b"", None),
        (b"\xb8\xff\xff", Some(("imm", 0xffff))),
    ] {
        assert_eq!(value_operand(code), want, "{code:02X?}");
    }
    check_corpus(2, value_operand);
}

#[test]
fn self_op_cell_battery() {
    for (code, want) in [
        (b"\xa0\x34\x12".as_slice(), Some(("global", 0x1234))),
        (b"\xa1\x34\x12", Some(("global", 0x1234))),
        (b"\xa2\x34\x12", Some(("global", 0x1234))),
        (b"\xa3\x34\x12", Some(("global", 0x1234))),
        (b"\xa0\x34", None), (b"\x8a\x46\xf0", Some(("local", 16))),
        (b"\x8a\x86\x00\xf0", Some(("local", 4096))),
        (b"\x8a\x46\x10", None), (b"\x8a\x4e\xf0", None),
        (b"\x8a\x06\x34\x12", None), (b"\x90", None), (b"", None), (b"\xa0", None),
    ] {
        assert_eq!(self_op_cell(code), want, "{code:02X?}");
    }
    check_corpus(3, self_op_cell);
}
