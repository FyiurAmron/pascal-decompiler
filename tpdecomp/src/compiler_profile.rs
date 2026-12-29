//! Code generation differences between the compilers of the shared pipeline.
//!
//! The matchers know the instruction forms of TPC 7.0. A profile describes
//! where an older compiler deviates, and `normalize` rewrites its register
//! forms once, before any matcher runs. Only same-length synonyms are
//! rewritten: addresses, sizes, branch targets and the assembler text stay
//! as they are, and `MInsn::encoded` keeps the bytes of the image.

use crate::s6::MInsn;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CompilerVersion {
    Tp50,
    Tp55,
    #[default]
    Tp70,
}

impl CompilerVersion {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tp50 => "5.0",
            Self::Tp55 => "5.5",
            Self::Tp70 => "7.0",
        }
    }
}

/// When the epilogue contains `mov sp, bp`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StackRestore {
    /// Only if the routine has locals or its body moves SP.
    #[default]
    WithLocals,
    Always,
}

/// The default is TPC 7.0, for which every step is the identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompilerProfile {
    pub version: CompilerVersion,
    pub stack_restore: StackRestore,
    /// `add di, si` is `03 FE`, where TPC 7.0 writes `01 F7`.
    pub load_direction_add: bool,
    /// A value string is copied on entry by a call into System.
    pub copies_strings_by_call: bool,
    /// The first program variable in DS, if System's own data has one size.
    /// TPC 7.0 places it behind data that depends on the linked routines.
    pub data_base: Option<i64>,
    /// The library builds to compare linked units with, best first. A 5.x
    /// program does not always show which of the two versions it is from.
    pub stock_builds: &'static [&'static str],
    /// `asm` statements exist. Without them only `inline` holds raw code.
    pub assembler: bool,
    /// An OBJ or a unit alias can give a source the segment of System.
    pub names_system: bool,
    /// `case` of a Byte compares AL. TPC 5.0 widens it to a word and
    /// compares only a Char or a Boolean in AL.
    pub byte_case: bool,
    /// A power of two in `*` and `div` shifts by a count in CL, `shl` and
    /// `shr` by one in CX. TPC 5.x multiplies with the code of `shl` and
    /// divides with `div`.
    pub products_shift_by_cl: bool,
    /// A call can drop the result of its function.
    pub extended_syntax: bool,
    /// Not a property of the compiler but of our matchers: which of them
    /// tries a body first. The rows know the statements of TPC 7.0 and take
    /// parts of others, so the scan of nested word expressions mostly does
    /// better before them for TPC 5.x. `span_text` tries the other order
    /// where this one leaves assembly.
    pub scan_before_rows: bool,
}

impl CompilerProfile {
    pub const TP70: Self = Self {
        version: CompilerVersion::Tp70, stack_restore: StackRestore::WithLocals,
        load_direction_add: false, copies_strings_by_call: false, data_base: None, stock_builds: &["7.01", "7.0"], assembler: true,
        names_system: true, byte_case: true, products_shift_by_cl: true, extended_syntax: true, scan_before_rows: false,
    };
    pub const TP55: Self = Self {
        version: CompilerVersion::Tp55, stack_restore: StackRestore::Always,
        load_direction_add: true, copies_strings_by_call: true, data_base: Some(0x3E), stock_builds: &["5.5", "5.0"], assembler: false,
        names_system: false, byte_case: true, products_shift_by_cl: false, extended_syntax: false, scan_before_rows: true,
    };
    pub const TP50: Self = Self {
        version: CompilerVersion::Tp50, data_base: Some(0x3C), stock_builds: &["5.0", "5.5"], byte_case: false, ..Self::TP55
    };
}

impl Default for CompilerProfile {
    fn default() -> Self {
        Self::TP70
    }
}

impl CompilerProfile {
    /// The profile of a version string of `artifact::detect`.
    pub fn for_version(version: &str) -> Option<Self> {
        match version {
            "5.0" => Some(Self::TP50),
            "5.5" => Some(Self::TP55),
            "7.0" => Some(Self::TP70),
            _ => None,
        }
    }

    /// The profile of an executable, or TPC 7.0's if it is not recognized.
    pub fn detect(raw: &[u8]) -> Self {
        crate::artifact::detect_default(raw).and_then(|artifact| Self::for_version(&artifact.version?))
            .unwrap_or_default()
    }

    /// Decode code of the program for the matchers.
    pub fn decode(&self, code: &[u8], base: i64, relocations: &std::collections::HashSet<i64>) -> Vec<MInsn> {
        self.decode_span(code, base, relocations, false)
    }

    pub(crate) fn decode_span(
        &self, code: &[u8], base: i64, relocations: &std::collections::HashSet<i64>, coprocessor: bool,
    ) -> Vec<MInsn> {
        let decode = if coprocessor { crate::s6::disassemble_x87 } else { crate::s6::disassemble_rs };
        let mut insns = decode(code, base, relocations);
        self.normalize(&mut insns);
        insns
    }

    /// Rewrite the instructions into the forms that TPC 7.0 emits.
    pub fn normalize(&self, insns: &mut [MInsn]) {
        if !self.load_direction_add {
            return;
        }
        for insn in insns {
            // TPC 7.0 loads the other sums too: `03 C2` and `03 F8` are common.
            if insn.raw == [0x03, 0xFE] {
                insn.rewrite(vec![0x01, 0xF7]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: [u8; 9] = [0x03, 0xFE, 0x03, 0xC2, 0x8B, 0xF7, 0x01, 0xF7, 0xC3];

    #[test]
    fn versions_have_separate_profiles() {
        assert_eq!(CompilerProfile::default(), CompilerProfile::TP70);
        assert_eq!(CompilerProfile::for_version("5.0"), Some(CompilerProfile::TP50));
        assert_eq!(CompilerProfile::for_version("5.5"), Some(CompilerProfile::TP55));
        assert_ne!(CompilerProfile::TP50, CompilerProfile::TP55);
        assert_eq!(CompilerProfile::for_version("6.0"), None);
    }

    #[test]
    fn normalization_keeps_layout_and_image_bytes() {
        let plain = CompilerProfile::TP70.decode(&CODE, 0x100, &Default::default());
        assert!(plain.iter().all(|insn| insn.original.is_none()));
        for profile in [CompilerProfile::TP50, CompilerProfile::TP55] {
            let insns = profile.decode(&CODE, 0x100, &Default::default());
            assert_eq!(insns[0].raw, [0x01, 0xF7]);
            assert_eq!(insns[0].encoded(), [0x03, 0xFE]);
            assert_eq!(insns[0].op_str, plain[0].op_str);
            assert!(insns[1..].iter().all(|insn| insn.original.is_none()));
            let layout = |insns: &[MInsn]| insns.iter()
                .map(|insn| (insn.addr, insn.raw.len())).collect::<Vec<_>>();
            assert_eq!(layout(&insns), layout(&plain));
            let bytes: Vec<u8> = insns.iter().flat_map(|insn| insn.encoded().to_vec()).collect();
            assert_eq!(bytes, CODE);
        }
    }
}
