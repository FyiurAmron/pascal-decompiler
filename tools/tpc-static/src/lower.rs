//! Emit statements for a relocated instruction. The caller has advanced IP.
use crate::{operand, Insn, Op};

fn far_transfer(call: bool, ops: &[Op]) -> Option<String> {
    let target = match ops {
        [Op::Imm(seg), Op::Imm(off)] => {
            let seg = u16::try_from(*seg).ok()?;
            let off = u16::try_from(*off).ok()?;
            format!("uint16_t dest_ip = {off}, dest_cs = {seg};")
        }
        [mem @ Op::Mem { seg, width: 4, .. }] => {
            if !matches!(seg.as_str(), "es" | "cs" | "ss" | "ds") {
                return None;
            }
            // Read the complete pointer before a push can overwrite it.
            let seg = seg.to_ascii_uppercase();
            let off = operand::address(mem)?;
            format!(
                "uint32_t ptr = sregs[{seg}] * 16u + {off}; \
                 uint16_t dest_ip = GetMemAbsW(ptr), dest_cs = GetMemAbsW(ptr + 2);"
            )
        }
        _ => return None,
    };
    let save = if call {
        "PushWord(sregs[CS]); PushWord(ip); "
    } else {
        ""
    };
    Some(format!("{target} {save}ip = dest_ip; sregs[CS] = dest_cs;"))
}

// Capstone string operands include an implicit ES destination and its
// mnemonic includes the repeat prefix. Use the encoding for both prefixes.
fn string_op(bytes: &[u8]) -> Option<String> {
    let (&opcode, prefixes) = bytes.split_last()?;
    let name = match opcode {
        0xa4 => "movsb",
        0xa5 => "movsw",
        0xa6 => "cmpsb",
        0xa7 => "cmpsw",
        0xaa => "stosb",
        0xab => "stosw",
        0xac => "lodsb",
        0xad => "lodsw",
        0xae => "scasb",
        0xaf => "scasw",
        0xd7 => "xlat",
        _ => return None,
    };
    let mut seg = "DS";
    let mut rep = 0;
    for prefix in prefixes {
        match prefix {
            0x26 => seg = "ES",
            0x2e => seg = "CS",
            0x36 => seg = "SS",
            0x3e => seg = "DS",
            0xf3 => rep = 1,
            0xf2 => rep = 2,
            _ => return None,
        }
    }
    if name == "xlat" {
        return (rep == 0).then(|| {
            format!("SetModRMRegB(0, GetMemB({seg}, (uint16_t)(wregs[BX] + GetModRMRegB(0))));")
        });
    }
    Some(format!("str_{name}({seg}, {rep});"))
}

pub fn lower(i: &Insn) -> Option<String> {
    if i.mnemonic.is_empty() || i.bytes.is_empty() {
        return None;
    }
    if let Some(code) = tpc_aot::lower(i) {
        return Some(code);
    }
    let body = match (i.mnemonic.as_str(), i.ops.as_slice()) {
        ("lcall" | "ljmp", ops) => far_transfer(i.mnemonic == "lcall", ops)?,
        ("retf", []) => "ip = PopWord(); sregs[CS] = PopWord();".into(),
        ("retf", [Op::Imm(count)]) => {
            let count = u16::try_from(*count).ok()?;
            format!("ip = PopWord(); sregs[CS] = PopWord(); wregs[SP] += {count};")
        }
        ("iret", []) => "ip = PopWord(); sregs[CS] = PopWord(); do_popf();".into(),
        ("int", [Op::Imm(n @ 0..=255)]) => format!("dos_interrupt({n});"),
        ("int3", []) => "dos_interrupt(3);".into(),
        ("into", []) => "if (OF) dos_interrupt(4);".into(),
        (name @ ("div" | "idiv"), [src]) => {
            let suffix = match operand::width(src)? {
                1 => 'b',
                2 => 'w',
                _ => return None,
            };
            let value = operand::read(src)?;
            format!("i_{name}{suffix}({value});")
        }
        // No coprocessor is attached. The x87 presence probe leaves its
        // sentinel word intact; do not generalize this to x87 arithmetic.
        ("fninit", []) | ("fnstcw", [Op::Mem { width: 2, .. }]) | ("wait", []) => {
            "/* no x87 */".into()
        }
        _ => string_op(&i.bytes)?,
    };
    Some(format!("{{ {body} }}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Image;

    fn emit(bytes: &[u8]) -> Option<String> {
        let image = Image {
            code: bytes.to_vec(),
            cs: 0,
            ip: 0,
            relocs: Default::default(),
        };
        lower(&tpc_aot::decode::discover(&image)[&0])
    }

    #[test]
    fn far_targets_and_stack_order() {
        let call = emit(&[0x9a, 2, 0, 0x10, 0x10]).unwrap();
        assert!(call.contains("dest_ip = 2, dest_cs = 4112;"));
        assert!(call.contains("PushWord(sregs[CS]); PushWord(ip); ip = dest_ip;"));
        let indirect = emit(&[0x36, 0xff, 0x1f]).unwrap();
        assert!(indirect.contains("sregs[SS] * 16u"));
        assert!(indirect.find("GetMemAbsW(ptr + 2)").unwrap() < indirect.find("PushWord").unwrap());
        for jmp in [&[0xea, 2, 0, 1, 0][..], &[0xff, 0x2f]] {
            assert!(!emit(jmp).unwrap().contains("PushWord"));
        }
        assert_eq!(
            emit(&[0xca, 6, 0]).unwrap(),
            "{ ip = PopWord(); sregs[CS] = PopWord(); wregs[SP] += 6; }"
        );
        assert_eq!(
            emit(&[0xcf]).unwrap(),
            "{ ip = PopWord(); sregs[CS] = PopWord(); do_popf(); }"
        );
    }

    #[test]
    fn source_override_and_repeat_condition_are_independent() {
        for (bytes, code) in [
            (&[0x26, 0xad][..], "str_lodsw(ES, 0)"),
            (&[0xf3, 0x2e, 0xa4], "str_movsb(CS, 1)"),
            (&[0x36, 0xf2, 0xa7], "str_cmpsw(SS, 2)"),
            (&[0xf2, 0xae], "str_scasb(DS, 2)"),
            (&[0xf3, 0xab], "str_stosw(DS, 1)"),
            (&[0x26, 0xd7], "GetMemB(ES,"),
        ] {
            assert!(emit(bytes).unwrap().contains(code));
        }
    }

    #[test]
    fn synchronous_interrupts_and_division() {
        assert_eq!(emit(&[0xcd, 0x21]).unwrap(), "{ dos_interrupt(33); }");
        assert_eq!(emit(&[0xcc]).unwrap(), "{ dos_interrupt(3); }");
        for (bytes, code) in [
            ([0xf6, 0xf1], "i_divb(GetModRMRegB(8))"),
            ([0xf7, 0xf1], "i_divw(wregs[CX])"),
            ([0xf6, 0xff], "i_idivb(GetModRMRegB(56))"),
            ([0xf7, 0x3f], "i_idivw(GetMemW(DS,"),
        ] {
            assert!(emit(&bytes).unwrap().contains(code));
        }
    }

    #[test]
    fn absent_x87_probe_only() {
        assert!(emit(&[0xdb, 0xe3]).is_some());
        assert!(emit(&[0xd9, 0x3f]).is_some());
        assert!(emit(&[0xd9, 0xe8]).is_none());
        assert!(emit(&[0x66, 0x90]).is_none());
    }
}
