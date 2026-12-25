//! Static translation of 16-bit DOS code into an emu2 dispatch include.

use std::collections::BTreeSet;

pub mod alu;
pub mod blocks;
pub mod branch;
pub mod decode;
pub mod emit;
pub mod mz;
pub mod operand;
pub mod transfer;

/// Unrelocated MZ load image. Relocations identify the first byte of each word.
#[derive(Clone, Debug)]
pub struct Image {
    pub code: Vec<u8>,
    pub cs: u16,
    pub ip: u16,
    pub relocs: BTreeSet<usize>,
}

/// `at` and `targets` are linear byte offsets within `Image::code`.
#[derive(Clone, Debug)]
pub struct Insn {
    pub at: usize,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub ops: Vec<Op>,
    pub targets: Vec<usize>,
    pub fallthrough: bool,
    pub control: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Reg(String),
    /// Near branches carry a signed displacement relative to the next IP.
    Imm(i64),
    /// The segment includes the default; absent base or index names are empty.
    Mem {
        seg: String,
        base: String,
        index: String,
        disp: i64,
        width: u8,
    },
}

/// Return C statements for an already advanced IP, or defer to emu2.
pub fn lower(i: &Insn) -> Option<String> {
    if i.mnemonic.is_empty() {
        return None;
    }
    transfer::lower(i)
        .or_else(|| alu::lower(i))
        .or_else(|| branch::lower(i))
}

pub fn translate(data: &[u8]) -> Result<String, String> {
    let image = mz::parse(data)?;
    let decoded = decode::discover(&image);
    let blocks = blocks::plan(&image, &decoded);
    let mut output = format!("#define TPC_ENTRY_CS 0x{:04X}u\n", image.cs);
    output.push_str(&emit::generate(&image, &blocks));
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_instruction_defers_to_emu2() {
        let i = Insn {
            at: 0,
            bytes: vec![0x66, 0x90],
            mnemonic: String::new(),
            ops: vec![],
            targets: vec![],
            fallthrough: false,
            control: true,
        };
        assert_eq!(lower(&i), None);
    }

    #[test]
    fn include_uses_entry_segment() {
        // Two header paragraphs, one padding paragraph, then mov/inc/jmp.
        let mut exe = vec![0u8; 48];
        exe.extend([0xb8, 1, 0, 0x40, 0xeb, 0xfa]);
        exe[..10].copy_from_slice(b"MZ\x36\0\x01\0\0\0\x02\0");
        exe[22] = 1;
        exe[24] = 28;
        let output = translate(&exe).unwrap();
        assert!(output.starts_with("#define TPC_ENTRY_CS 0x0001u\n"));
        assert!(output.contains("tpc_dispatch(void)"));
    }
}
