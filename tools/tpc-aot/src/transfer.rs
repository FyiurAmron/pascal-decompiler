//! Data transfers, stack operations and flag manipulation in emu2's CPU scope.

use crate::operand::{address, read, width, write};
use crate::{Insn, Op};

fn segment(op: &Op) -> bool {
    matches!(op, Op::Reg(r) if matches!(r.as_str(), "cs" | "ds" | "es" | "ss"))
}

fn writable(op: &Op) -> bool {
    !matches!(op, Op::Imm(_)) && !matches!(op, Op::Reg(r) if r == "cs")
}

fn exchange(a: &Op, b: &Op) -> Option<String> {
    // Store memory before changing any register used in its address.
    let (dst, reg) = match (a, b) {
        (_, Op::Reg(_)) => (a, b),
        (Op::Reg(_), _) => (b, a),
        _ => return None,
    };
    if segment(dst) || segment(reg) || width(dst)? != width(reg)? {
        return None;
    }
    let saved = read(dst)?;
    let first = write(dst, &read(reg)?)?;
    let second = write(reg, "tpc_saved")?;
    Some(format!("uint16_t tpc_saved = {saved}; {first} {second}"))
}

fn far_load(dst: &Op, src: &Op, target: &str) -> Option<String> {
    let Op::Mem { seg, width: 2 | 4, .. } = src else {
        return None;
    };
    // emu2 reads the second word at the next physical address, even when
    // the offset would wrap. Capture the address before replacing DS or BX.
    if !matches!(seg.as_str(), "cs" | "ds" | "es" | "ss") {
        return None;
    }
    let seg = seg.to_ascii_uppercase();
    let off = address(src)?;
    let store = write(dst, "GetMemAbsW(tpc_ptr)")?;
    Some(format!(
        "uint32_t tpc_ptr = sregs[{seg}] * 16u + {off}; \
         {store} sregs[{target}] = GetMemAbsW(tpc_ptr + 2);"
    ))
}

pub fn lower(i: &Insn) -> Option<String> {
    let body = match (i.mnemonic.as_str(), i.ops.as_slice()) {
        ("mov", [dst, src]) if writable(dst) => {
            let size = width(dst)?;
            if matches!((dst, src), (Op::Mem { .. }, Op::Mem { .. }))
                || (segment(dst) && (segment(src) || matches!(src, Op::Imm(_))))
                || (!matches!(src, Op::Imm(_)) && width(src)? != size)
            {
                return None;
            }
            write(dst, &read(src)?)?
        }
        ("xchg", [a, b]) => exchange(a, b)?,
        (name @ ("lea" | "lds" | "les"), [dst @ Op::Reg(_), src @ Op::Mem { .. }])
            if width(dst)? == 2 && !segment(dst) =>
        {
            match name {
                "lea" => write(dst, &address(src)?)?,
                "lds" => far_load(dst, src, "DS")?,
                _ => far_load(dst, src, "ES")?,
            }
        }
        // The pinned cpu.h enables CPU_PUSH_80286: PUSH SP saves the old SP.
        ("push", [src]) if matches!(src, Op::Imm(_)) || width(src)? == 2 => {
            format!("PushWord({});", read(src)?)
        }
        ("pop", [dst]) if writable(dst) && width(dst)? == 2 => write(dst, "PopWord()")?,
        ("pushaw" | "pusha", []) => "i_pusha();".into(),
        ("popaw" | "popa", []) => "i_popa();".into(),
        ("enter", [Op::Imm(size), Op::Imm(0)]) => format!(
            "PushWord(wregs[BP]); wregs[BP] = wregs[SP]; wregs[SP] -= {};",
            *size as u16
        ),
        ("leave", []) => "i_leave();".into(),
        ("pushf", []) => "PushWord(CompressFlags());".into(),
        // do_popf may execute another instruction and trap. Never continue
        // through a statically compiled fallthrough after it.
        ("popf", []) if i.control => "do_popf();".into(),
        ("lahf", []) => "i_lahf();".into(),
        ("sahf", []) => "i_sahf();".into(),
        ("clc", []) => "CF = 0;".into(),
        ("stc", []) => "CF = 1;".into(),
        ("cmc", []) => "CF = !CF;".into(),
        ("cld", []) => "DF = 0;".into(),
        ("std", []) => "DF = 1;".into(),
        ("cli", []) => "IF = 0;".into(),
        ("sti", []) => "i_sti();".into(),
        // Capstone can report the 32-bit names for these 16-bit opcodes.
        ("cbw" | "cwde", []) if i.bytes == [0x98] => "wregs[AX] = (int8_t)wregs[AX];".into(),
        ("cwd" | "cdq", []) if i.bytes == [0x99] => {
            "wregs[DX] = (wregs[AX] & 0x8000) ? 0xffff : 0;".into()
        }
        // Only bare opcodes: the helpers use implicit DS and advance once.
        ("xlatb" | "xlat", _) if i.bytes == [0xd7] => "i_xlat();".into(),
        ("movsb", _) if i.bytes == [0xa4] => "i_movsb();".into(),
        ("movsw", _) if i.bytes == [0xa5] => "i_movsw();".into(),
        ("stosb", _) if i.bytes == [0xaa] => "i_stosb();".into(),
        ("stosw", _) if i.bytes == [0xab] => "i_stosw();".into(),
        ("lodsb", _) if i.bytes == [0xac] => "i_lodsb();".into(),
        ("lodsw", _) if i.bytes == [0xad] => "i_lodsw();".into(),
        ("nop", []) if i.bytes == [0x90] => String::new(),
        _ => return None,
    };
    Some(format!("{{ {body} }}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insn(bytes: &[u8], mnemonic: &str, ops: Vec<Op>) -> Insn {
        Insn {
            at: 0,
            bytes: bytes.to_vec(),
            mnemonic: mnemonic.into(),
            ops,
            targets: vec![],
            fallthrough: true,
            control: false,
        }
    }

    fn reg(name: &str) -> Op {
        Op::Reg(name.into())
    }

    fn indirect(width: u8) -> Op {
        Op::Mem {
            seg: "ds".into(),
            base: "bx".into(),
            index: String::new(),
            disp: 0,
            width,
        }
    }

    #[test]
    fn exchange_preserves_address_register_until_store() {
        let mut i = insn(&[0x87, 0x1f], "xchg", vec![indirect(2), reg("bx")]);
        let code = lower(&i).unwrap();
        let store = write(&indirect(2), &read(&reg("bx")).unwrap()).unwrap();
        let update = write(&reg("bx"), "tpc_saved").unwrap();
        assert!(code.find(&store).unwrap() < code.find(&update).unwrap());
        i.ops.reverse();
        assert_eq!(lower(&i).unwrap(), code);
    }

    #[test]
    fn far_load_uses_original_physical_address() {
        let i = insn(&[0xc5, 0x1f], "lds", vec![reg("bx"), indirect(4)]);
        let code = lower(&i).unwrap();
        assert!(code.contains("sregs[DS] * 16u"));
        assert!(code.contains("sregs[DS] = GetMemAbsW(tpc_ptr + 2);"));
    }

    #[test]
    fn stack_and_trap_boundaries() {
        let mut i = insn(&[0x9d], "popf", vec![]);
        assert!(lower(&i).is_none());
        i.control = true;
        assert_eq!(lower(&i).unwrap(), "{ do_popf(); }");
        assert!(lower(&insn(&[0x54], "push", vec![reg("sp")])).is_some());
        assert!(lower(&insn(&[0x5c], "pop", vec![reg("sp")])).is_some());
        assert!(lower(&insn(&[0x0f], "pop", vec![reg("cs")])).is_none());
    }

    #[test]
    fn declines_unsafe_forms() {
        assert!(lower(&insn(&[0x8e, 0xc8], "mov", vec![reg("cs"), reg("ax")])).is_none());
        assert!(lower(&insn(&[0x26, 0xac], "lodsb", vec![])).is_none());
        assert!(lower(&insn(&[0x66, 0x98], "cwde", vec![])).is_none());
        assert!(lower(&insn(&[0x98], "cwde", vec![])).is_some());
    }
}
