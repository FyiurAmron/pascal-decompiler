//! C operands for inclusion in emu2's cpu.c.
use crate::Op;

// GetModRMRegB and SetModRMRegB take the register in ModR/M bits 3..5.
fn byte_reg(name: &str) -> Option<usize> {
    ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]
        .iter()
        .position(|&reg| reg == name)
        .map(|code| code << 3)
}

fn segment(name: &str) -> Option<&'static str> {
    match name {
        "es" => Some("ES"),
        "cs" => Some("CS"),
        "ss" => Some("SS"),
        "ds" => Some("DS"),
        _ => None,
    }
}

fn word_reg(name: &str) -> Option<String> {
    match name {
        "ax" | "cx" | "dx" | "bx" | "sp" | "bp" | "si" | "di" => {
            Some(format!("wregs[{}]", name.to_ascii_uppercase()))
        }
        _ => Some(format!("sregs[{}]", segment(name)?)),
    }
}

pub fn width(op: &Op) -> Option<u8> {
    match op {
        Op::Reg(name) if byte_reg(name).is_some() => Some(1),
        Op::Reg(name) => word_reg(name).map(|_| 2),
        Op::Mem { width, .. } if matches!(width, 1 | 2) => Some(*width),
        _ => None,
    }
}

/// LEA and memory accesses wrap the offset before adding the segment base.
pub fn address(op: &Op) -> Option<String> {
    let Op::Mem {
        base, index, disp, ..
    } = op
    else {
        return None;
    };
    let mut sum = format!("{:#06x}", *disp as u16);
    match (base.as_str(), index.as_str()) {
        ("", "") => {}
        ("bx" | "bp" | "si" | "di", "") => sum += &format!(" + {}", word_reg(base)?),
        ("", "si" | "di") => sum += &format!(" + {}", word_reg(index)?),
        ("bx" | "bp", "si" | "di") => {
            sum += &format!(" + {} + {}", word_reg(base)?, word_reg(index)?);
        }
        _ => return None,
    }
    Some(format!("(uint16_t)({sum})"))
}

fn memory(op: &Op) -> Option<(char, String)> {
    let Op::Mem { seg, width, .. } = op else {
        return None;
    };
    let suffix = match width {
        1 => 'B',
        2 => 'W',
        _ => return None,
    };
    Some((suffix, format!("{}, {}", segment(seg)?, address(op)?)))
}

pub fn read(op: &Op) -> Option<String> {
    match op {
        Op::Reg(name) => match byte_reg(name) {
            Some(code) => Some(format!("GetModRMRegB({code})")),
            None => word_reg(name),
        },
        Op::Imm(value) if (-32768..=65535).contains(value) => Some(format!("({value})")),
        Op::Imm(_) => None,
        Op::Mem { .. } => {
            let (suffix, args) = memory(op)?;
            Some(format!("GetMem{suffix}({args})"))
        }
    }
}

pub fn write(op: &Op, value: &str) -> Option<String> {
    match op {
        Op::Reg(name) if name == "cs" => None,
        Op::Reg(name) => match byte_reg(name) {
            Some(code) => Some(format!("SetModRMRegB({code}, (uint8_t)({value}));")),
            None => Some(format!("{} = (uint16_t)({value});", word_reg(name)?)),
        },
        Op::Imm(_) => None,
        Op::Mem { .. } => {
            let (suffix, args) = memory(op)?;
            let bits = width(op)? * 8;
            Some(format!("SetMem{suffix}({args}, (uint{bits}_t)({value}));"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem(seg: &str, base: &str, index: &str, width: u8) -> Op {
        Op::Mem {
            seg: seg.into(),
            base: base.into(),
            index: index.into(),
            disp: -2,
            width,
        }
    }

    #[test]
    fn byte_aliases_use_modrm_reg_field() {
        for (reg, code) in [("al", 0), ("bl", 24), ("ah", 32), ("bh", 56)] {
            let op = Op::Reg(reg.into());
            assert_eq!(width(&op), Some(1));
            assert_eq!(read(&op).unwrap(), format!("GetModRMRegB({code})"));
            assert_eq!(
                write(&op, "x + 1").unwrap(),
                format!("SetModRMRegB({code}, (uint8_t)(x + 1));")
            );
        }
    }

    #[test]
    fn overrides_affect_memory_but_not_lea() {
        let op = mem("es", "bp", "di", 2);
        let off = "(uint16_t)(0xfffe + wregs[BP] + wregs[DI])";
        assert_eq!(address(&op).unwrap(), off);
        assert_eq!(read(&op).unwrap(), format!("GetMemW(ES, {off})"));
        assert_eq!(
            write(&op, "x").unwrap(),
            format!("SetMemW(ES, {off}, (uint16_t)(x));")
        );
        assert_eq!(
            read(&mem("ds", "", "", 1)).unwrap(),
            "GetMemB(DS, (uint16_t)(0xfffe))"
        );
    }

    #[test]
    fn signed_immediates_and_word_registers() {
        let imm = Op::Imm(-1);
        assert_eq!(width(&imm), None);
        assert_eq!(write(&imm, "0"), None);
        let sp = Op::Reg("sp".into());
        assert_eq!(width(&sp), Some(2));
        assert_eq!(
            write(&sp, &read(&imm).unwrap()).unwrap(),
            "wregs[SP] = (uint16_t)((-1));"
        );
        let cs = Op::Reg("cs".into());
        assert_eq!(read(&cs).unwrap(), "sregs[CS]");
        assert_eq!(write(&cs, "0"), None);
    }

    #[test]
    fn unsupported_operands_decline() {
        for op in [
            Op::Reg("eax".into()),
            mem("fs", "bx", "", 1),
            mem("ds", "sp", "", 2),
            mem("ss", "bp", "bx", 2),
            mem("ds", "si", "", 4),
            Op::Imm(65536),
        ] {
            assert_eq!(read(&op), None);
            assert_eq!(write(&op, "0"), None);
        }
    }
}
