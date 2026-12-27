//! TP 5.5 near functions reload their result just before restoring SP.

use crate::s6::MInsn;

// A comparison materializes its Boolean in AL on both short branches.
fn boolean_value(before: &[MInsn]) -> bool {
    let [.., branch, zero, skip, one] = before else {
        return false;
    };
    matches!(branch.raw.as_slice(), [0x70..=0x7f, 4])
        && zero.raw == [0xb0, 0]
        && skip.raw == [0xeb, 2]
        && one.raw == [0xb0, 1]
        && before[before.len() - 4..].iter().all(|i| !i.reloc)
}

/// Infer a Pascal spelling from the result load and matching stores. The
/// caller supplies the body up to (but excluding) the frame restoration.
/// Signedness is ambiguous for AX; use the same Integer convention as locals.
pub fn result_type(code: &[MInsn]) -> Option<&'static str> {
    let (load, body) = code.split_last()?;
    if load.reloc || load.mnemonic != "mov" {
        return None;
    }
    match load.raw.as_slice() {
        [0x8b, 0x46, 0xfe] => {
            let mut stored = false;
            for insn in body {
                match insn.raw.as_slice() {
                    [0x89, 0x46, 0xfe] | [0xc7, 0x46, 0xfe, _, _] => {
                        if insn.reloc || insn.mnemonic != "mov" {
                            return None;
                        }
                        stored = true;
                    }
                    [0x88, 0x46, 0xfe | 0xff] | [0xc6, 0x46, 0xfe | 0xff, _] => return None,
                    _ => {}
                }
            }
            stored.then_some("Integer")
        }
        [0x8a, 0x46, 0xff] => {
            let mut kind = None;
            for (index, insn) in body.iter().enumerate() {
                match insn.raw.as_slice() {
                    [0xc6, 0x46, 0xff, 0 | 1] => {
                        kind.get_or_insert("Boolean");
                    }
                    [0x88, 0x46, 0xff] if boolean_value(&body[..index]) => {
                        kind.get_or_insert("Boolean");
                    }
                    [0x88, 0x46, 0xff] | [0xc6, 0x46, 0xff, _] => kind = Some("Byte"),
                    [0x89, 0x46, 0xfe] | [0xc7, 0x46, 0xfe, _, _] => return None,
                    _ => continue,
                }
                if insn.reloc || insn.mnemonic != "mov" {
                    return None;
                }
            }
            kind
        }
        [0x8b, 0x56, 0xfe] if crate::exe::real_result(code) => Some("Real"),
        // TP 5.5 emits LES AX,[BP-4]; MOV DX,ES for both LongInt and
        // Pointer. The body alone does not distinguish these results.
        _ => None,
    }
}

/// Number of trailing instructions consumed by the inferred result.
pub fn result_load_width(code: &[MInsn]) -> usize {
    match result_type(code) {
        Some("Real") => 3,
        Some(_) => 1,
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn check(bytes: &[u8], kind: Option<&str>, width: usize) {
        let code = disassemble_rs(bytes, 0, &Default::default());
        assert_eq!(result_type(&code), kind);
        assert_eq!(result_load_width(&code), width);
    }

    #[test]
    fn integer_requires_a_matching_store() {
        check(&[0x89, 0x46, 0xfe, 0x8b, 0x46, 0xfe], Some("Integer"), 1);
        check(&[0xc7, 0x46, 0xfe, 2, 0, 0x8b, 0x46, 0xfe], Some("Integer"), 1);
        check(&[0x89, 0x46, 0xfc, 0x8b, 0x46, 0xfe], None, 0);
        check(&[0x89, 0x46, 0xfc, 0x8b, 0x46, 0xfc], None, 0);
        check(&[], None, 0);
    }

    #[test]
    fn byte_values_and_boolean_branches() {
        check(&[0xc6, 0x46, 0xff, 1, 0x8a, 0x46, 0xff], Some("Boolean"), 1);
        check(&[0xc6, 0x46, 0xff, 2, 0x8a, 0x46, 0xff], Some("Byte"), 1);
        check(&[0x88, 0x46, 0xff, 0x8a, 0x46, 0xff], Some("Byte"), 1);
        check(
            &[0x77, 4, 0xb0, 0, 0xeb, 2, 0xb0, 1, 0x88, 0x46, 0xff, 0x8a, 0x46, 0xff],
            Some("Boolean"), 1,
        );
    }

    #[test]
    fn rejects_relocated_or_conflicting_slots() {
        let bytes = [0x89, 0x46, 0xfe, 0x8b, 0x46, 0xfe];
        for index in 0..2 {
            let mut code = disassemble_rs(&bytes, 0, &Default::default());
            code[index].reloc = true;
            assert_eq!(result_load_width(&code), 0);
        }
        check(
            &[0x89, 0x46, 0xfe, 0xc6, 0x46, 0xff, 1, 0x8a, 0x46, 0xff],
            None, 0,
        );
    }

    #[test]
    fn real_triple_and_ambiguous_far_pair() {
        check(
            &[
                0x89, 0x46, 0xfa, 0x89, 0x5e, 0xfc, 0x89, 0x56, 0xfe,
                0x8b, 0x46, 0xfa, 0x8b, 0x5e, 0xfc, 0x8b, 0x56, 0xfe,
            ],
            Some("Real"), 3,
        );
        check(
            &[0x89, 0x46, 0xfc, 0x89, 0x56, 0xfe, 0xc4, 0x46, 0xfc, 0x8c, 0xc2],
            None, 0,
        );
    }
}
