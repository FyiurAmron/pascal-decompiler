//! Coprocessor instructions of `{$N+}` code.
//!
//! TPC writes an x87 instruction as `int 34h..3Dh` with the operand bytes
//! after it, so that the emulator can replace a missing 8087. A program that
//! links such code also calls a second startup routine of System.

use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::s6::MInsn;

/// The x87 encoding of an emulator interrupt and the bytes that precede its
/// ModR/M byte. A segment override follows `int 3Ch` as the top two bits.
pub(crate) fn emulated(code: &[u8]) -> Option<(Vec<u8>, usize)> {
    let (prefix, escape, skip) = match *code {
        [0xCD, 0x3D, ..] => return Some((vec![0x9B], 2)),
        [0xCD, kind @ 0x34..=0x3B, ..] => (None, kind - 0x34, 2),
        [0xCD, 0x3C, byte, ..] if byte & 0x38 == 0x18 => {
            (Some([0x3E, 0x36, 0x2E, 0x26][usize::from(byte >> 6)]), byte & 7, 3)
        }
        _ => return None,
    };
    let operand = code.get(skip..)?;
    let mut bytes: Vec<u8> = prefix.into_iter().chain([0xD8 + escape]).collect();
    bytes.extend(&operand[..operand.len().min(3)]);
    Some((bytes, skip))
}

pub(crate) fn is_emulated(insn: &MInsn) -> bool {
    matches!(insn.raw.as_slice(), [0xCD, 0x34..=0x3D, ..]) && insn.mnemonic != "int"
}

/// Whether BASM accepts the text and chooses the same operand size.
pub(crate) fn assembles(insn: &MInsn) -> bool {
    if insn.mnemonic == "fwait" {
        return true;
    }
    let skip = if insn.raw[1] == 0x3C { 3 } else { 2 };
    let displacement = match insn.raw[skip..] {
        [modrm] => modrm >> 6 == 0 && modrm & 7 != 6 || matches!(insn.mnemonic.as_str(), "fldz" | "fld1"),
        [modrm, low] => modrm >> 6 == 1 && (low != 0 || modrm & 7 == 6),
        [modrm, low, high] => {
            let value = i16::from_le_bytes([low, high]);
            modrm >> 6 == 0 || modrm >> 6 == 2 && i8::try_from(value).is_err()
        }
        _ => false,
    };
    displacement && matches!(insn.mnemonic.as_str(),
        "fadd" | "fsub" | "fsubr" | "fmul" | "fdiv" | "fdivr" | "fcom" | "fcomp" | "fld" | "fst" | "fstp"
        | "fild" | "fist" | "fistp" | "fldz" | "fld1")
}

const ANCHOR: &str = "  if False then Extended(Ptr(0, 0)^) := Extended(Ptr(0, 0)^);";

/// Enable x87 code where a source uses it. If the program starts the
/// coprocessor but only objects use it, a dead statement of the program
/// makes TPC write the startup call.
pub(crate) fn declare(sources: &mut IndexMap<String, String>, main_file: &str, starts: bool) {
    static CODE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?m)^\s+f(?:wait|ldz|ld1|(?:add|subr?|mul|divr?|comp?|ld|stp?|ild|istp?) [a-z]+ ptr .*)$").unwrap()
    });
    static HEADING: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^(?:program|unit) \w+;$").unwrap());
    let enable = |text: &mut String| {
        if let Some(at) = HEADING.find(text).map(|found| found.end()) {
            text.insert_str(at, "\n{$N+}");
        }
    };
    let mut used = false;
    for (_, text) in sources.iter_mut().filter(|(file, text)| !file.starts_with('_') && CODE.is_match(text)) {
        enable(text);
        used = true;
    }
    if let Some(text) = sources.get_mut(main_file).filter(|_| starts && !used) {
        if let Some(at) = text.rfind("\nbegin\n") {
            text.insert_str(at + "\nbegin\n".len(), &format!("{ANCHOR}\n"));
            enable(text);
        }
    }
}

impl crate::mz::Mz {
    /// A second startup call into System marks code with emulator interrupts.
    pub(crate) fn coprocessor(&self) -> bool {
        let entry = (self.cs * 16 + self.ip) as usize;
        self.profile.assembler && matches!(self.image.get(entry..),
            Some([0x9A, 0, 0, a, b, 0x9A, low, high, c, d, ..])
                if (a, b) == (c, d) && (*low, *high) != (0, 0))
    }

    pub(crate) fn decode(&self, code: &[u8], base: i64, relocations: &std::collections::HashSet<i64>) -> Vec<MInsn> {
        self.profile.decode_span(code, base, relocations, self.coprocessor())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(code: &[u8]) -> Vec<(String, usize)> {
        crate::s6::disassemble_x87(code, 0, &Default::default()).iter()
            .map(|insn| (insn.text(), insn.raw.len())).collect()
    }

    #[test]
    fn decodes_the_emulator_interrupts() {
        // `fadd qword ptr [bx + si]`, `fmul dword ptr cs:[2]`,
        // `fld tbyte ptr es:[di + 200h]`, `fldz`, `fwait` and `nop` from TPC 7.01.
        let code = [
            0xcd, 0x38, 0x00, 0xcd, 0x3c, 0x98, 0x0e, 0x02, 0x00, 0xcd, 0x3c, 0xdb, 0xad, 0x00, 0x02,
            0xcd, 0x35, 0xee, 0xcd, 0x3d, 0x90,
        ];
        let expected = [
            ("fadd qword ptr [bx + si]", 3), ("fmul dword ptr cs:[2]", 6), ("fld tbyte ptr es:[di + 0x200]", 6),
            ("fldz", 3), ("fwait", 2), ("nop", 1),
        ];
        assert_eq!(crate::s6::disassemble_rs(&code, 0, &Default::default())[0].text(), "int 0x38");
        assert_eq!(decode(&code), expected.map(|(text, size)| (text.to_owned(), size)));
        assert_eq!(decode(&[0xcd, 0x21, 0xcd, 0x10])[0].0, "int 0x21");
    }

    #[test]
    fn anchors_the_startup_call_of_object_code() {
        let main = "program T;\nuses U;\nbegin\n  P;\nend.\n";
        let mut sources = IndexMap::from([("T.PAS".to_owned(), main.to_owned())]);
        declare(&mut sources, "T.PAS", false);
        assert_eq!(sources["T.PAS"], main);
        declare(&mut sources, "T.PAS", true);
        assert_eq!(sources["T.PAS"], format!("program T;\n{{$N+}}\nuses U;\nbegin\n{ANCHOR}\n  P;\nend.\n"));
        let mut sources = IndexMap::from([
            ("T.PAS".to_owned(), main.to_owned()),
            ("U.PAS".to_owned(), "unit U;\ninterface\nimplementation\nbegin\n  asm\n    fldz\n  end;\nend.\n".to_owned()),
        ]);
        declare(&mut sources, "T.PAS", true);
        assert!(sources["T.PAS"] == main && sources["U.PAS"].starts_with("unit U;\n{$N+}\n"));
    }
}
