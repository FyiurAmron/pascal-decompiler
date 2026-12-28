//! Whether the words of a program are Integers or Words.
//!
//! Many locals and parameters are only loaded and stored, which compiles to
//! the same code for both types. The rest of the program shows which of them
//! its author uses.

use crate::config::WordType;
use crate::mz::Mz;
use crate::s6::MInsn;
use crate::source_types::WordRules;

/// The uses of words as signed and as unsigned numbers.
fn votes(code: &[MInsn]) -> (usize, usize) {
    let (mut signed, mut unsigned) = (0, 0);
    for pair in code.windows(2) {
        let compares = match pair[0].raw.as_slice() {
            [0x39 | 0x3b | 0x3d, ..] => true,
            [0x81 | 0x83, modrm, ..] => modrm & 0x38 == 0x38,
            _ => false,
        };
        match (pair[0].raw.as_slice(), pair[1].raw.first()) {
            (_, Some(0x7c..=0x7f)) if compares => signed += 1,
            (_, Some(0x72 | 0x73 | 0x76 | 0x77)) if compares => unsigned += 1,
            // The high word of a LongInt or of a dividend.
            ([0x99], _) => signed += 1,
            ([0x31 | 0x33, 0xd2], _) => unsigned += 1,
            _ => {}
        }
    }
    (signed, unsigned)
}

/// The type of the words without evidence of their own.
pub fn rules(image: &Mz) -> WordRules {
    WordRules {
        preferred: match crate::config::active().word_type {
            WordType::Integer => Some("Integer"),
            WordType::Word => Some("Word"),
            WordType::Auto => prevailing(image),
        },
        signed_products: !image.profile.products_shift_by_cl,
    }
}

/// Whether to declare such words as Integers before their statements are
/// recovered. The scan of word expressions reads both types and needs the
/// final one for its casts. The rows only know Word, so where they run first
/// `source_types::words` changes the finished sources. A program too small
/// to show a type gets Integer, the older one. The option does not matter
/// here, because the finished sources follow it.
pub fn decide_early(image: &Mz) -> bool {
    image.profile.scan_before_rows && prevailing(image) != Some("Word")
}

/// A few uses can be chance, and so can a narrow majority. OTCHLAN.EXE,
/// DIGIWARR.EXE, BOMBKI.EXE and BUBBLE.EXE have over 200 uses, with 2.5 or
/// more signed ones for each unsigned one.
fn majority(signed: usize, unsigned: usize) -> Option<&'static str> {
    const VOTES: usize = 10;
    let (most, least, kind) = if signed > unsigned { (signed, unsigned, "Integer") } else { (unsigned, signed, "Word") };
    (most >= VOTES && most >= 2 * least).then_some(kind)
}

/// The type that most of the code uses, or None if it does not show one.
fn prevailing(image: &Mz) -> Option<&'static str> {
    let system = crate::exe::decode_main(image).system_segment?;
    let none = std::collections::HashSet::new();
    let (mut signed, mut unsigned) = (0, 0);
    // TPC links System behind the units, whose segments start at zero.
    let mut starts: Vec<_> = image.reloc_targets().into_iter().chain([image.cs])
        .filter(|&start| (0..system).contains(&start)).collect();
    starts.sort_unstable();
    for (at, &start) in starts.iter().enumerate() {
        let end = starts.get(at + 1).copied().unwrap_or(system) as usize * 16;
        let Some(code) = image.image.get(start as usize * 16..end) else { continue };
        if crate::stock_catalog::linked_unit(code, image.profile.stock_builds).is_some() {
            continue;
        }
        let found = votes(&crate::s6::disassemble_rs(code, 0, &none));
        signed += found.0;
        unsigned += found.1;
    }
    majority(signed, unsigned)
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;

    #[test]
    fn the_games_prefer_integers() {
        for raw in [&include_bytes!("../../corpus/OTCHLAN.EXE")[..], include_bytes!("../../corpus/DIGIWARR.EXE"),
            include_bytes!("../../corpus/BOMBKI/BOMBKI.EXE"), include_bytes!("../../corpus/BUBBLE.EXE")]
        {
            let mut image = crate::mz::parse_mz_bytes(raw).unwrap();
            image.profile = crate::compiler_profile::CompilerProfile::detect(raw);
            assert_eq!(prevailing(&image), Some("Integer"));
            // Only a 5.x program decides before the statements are recovered.
            assert_eq!(decide_early(&image), image.profile.scan_before_rows);
        }
    }

    #[test]
    fn a_narrow_majority_decides_nothing() {
        assert_eq!(majority(460, 142), Some("Integer"));
        assert_eq!(majority(3, 40), Some("Word"));
        assert_eq!(majority(4, 0), None);
        assert_eq!(majority(30, 20), None);
        assert_eq!(majority(0, 0), None);
    }

    #[test]
    fn a_use_of_the_sign_is_a_vote() {
        let count = |code: &[u8]| votes(&crate::s6::disassemble_rs(code, 0, &Default::default()));
        // cmp ax,5; jl | cmp [50],5; jbe | cwd; nop | xor dx,dx; nop
        assert_eq!(count(&[0x3d, 5, 0, 0x7c, 0]), (1, 0));
        assert_eq!(count(&[0x83, 0x3e, 0x50, 0, 5, 0x76, 0]), (0, 1));
        assert_eq!(count(&[0x99, 0x90]), (1, 0));
        assert_eq!(count(&[0x31, 0xd2, 0x90]), (0, 1));
        // A byte comparison and a test for equality tell nothing.
        assert_eq!(count(&[0x3c, 5, 0x72, 0, 0x3d, 5, 0, 0x74, 0]), (0, 0));
    }
}
