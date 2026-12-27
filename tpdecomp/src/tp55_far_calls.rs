//! Direct calls to known TP 5.5 unit procedures.

use std::collections::BTreeMap;

use crate::s6::MInsn;
use crate::tp55_calls::arguments;

/// Match a statement prefix. The caller supplies word counts for scalar
/// procedures only; a return stack adjustment alone does not establish types.
pub fn direct_far_call(
    code: &[MInsn], arity: &BTreeMap<(i64, i64), usize>,
) -> Option<(usize, String)> {
    let index = code.iter().position(|ins| {
        ins.reloc || ins.branch_target.is_some() || ins.far_call.is_some()
    })?;
    let call = &code[index];
    // The decoder also sets far_call for an immediate far jump (EA).
    let &[0x9a, lo, hi, sl, sh] = call.raw.as_slice() else { return None };
    let target = (
        i64::from(u16::from_le_bytes([sl, sh])),
        i64::from(u16::from_le_bytes([lo, hi])),
    );
    if !call.reloc || call.far_call != Some(target) || call.branch_target.is_some() {
        return None;
    }
    let &words = arity.get(&target)?;
    if words > index || code[..=index].windows(2).any(|pair| pair[0].end() != pair[1].addr) {
        return None;
    }
    let args = arguments(&code[..index])?;
    if args.len() != words {
        return None;
    }
    let (segment, offset) = target;
    let name = format!("U{segment:04X}.P{offset:04X}");
    let statement = if args.is_empty() {
        format!("{name};")
    } else {
        format!("{name}({});", args.join(", "))
    };
    Some((index + 1, statement))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        disassemble_rs(bytes, 0, &[(bytes.len() - 2) as i64].into())
    }

    #[test]
    fn consumes_only_the_call_and_its_arguments() {
        let mut code = decode(&[
            0xb8, 7, 0, 0x50, 0xff, 0x36, 0x34, 0x12, 0xff, 0x76, 0xfe,
            0xff, 0x76, 4, 0x9a, 0xcd, 0xab, 0x0f, 0,
        ]);
        code.extend(disassemble_rs(&[0x90], 19, &Default::default()));
        let arity = BTreeMap::from([((15, 0xabcd), 4)]);
        assert_eq!(direct_far_call(&code, &arity),
            Some((6, "U000F.PABCD(7, G1234, L0002, A0004);".into())));
        code[5].addr += 1;
        assert_eq!(direct_far_call(&code, &arity), None);
    }

    #[test]
    fn requires_a_relocated_call_to_the_exact_entry() {
        let arity = BTreeMap::from([((1, 2), 0)]);
        let mut code = decode(&[0x9a, 2, 0, 1, 0]);
        assert_eq!(direct_far_call(&code, &arity), Some((1, "U0001.P0002;".into())));
        code[0].reloc = false;
        assert_eq!(direct_far_call(&code, &arity), None);
        for bytes in [[0xea, 2, 0, 1, 0], [0x9a, 2, 0, 3, 0], [0x9a, 3, 0, 1, 0]] {
            assert_eq!(direct_far_call(&decode(&bytes), &arity), None);
        }
    }

    #[test]
    fn does_not_skip_an_earlier_transfer_or_relocated_argument() {
        let arity = BTreeMap::from([((1, 2), 1)]);
        let mut code = decode(&[0xb8, 1, 0, 0x50, 0x9a, 2, 0, 1, 0]);
        code[0].reloc = true;
        assert_eq!(direct_far_call(&code, &arity), None);
        let near = decode(&[0xe8, 1, 0, 0x50, 0x9a, 2, 0, 1, 0]);
        assert_eq!(direct_far_call(&near, &arity), None);
    }

    #[test]
    fn rejects_wrong_arity_and_unsupported_pushes() {
        let code = decode(&[0x31, 0xc0, 0x50, 0x9a, 2, 0, 1, 0]);
        for words in [0, 2] {
            assert_eq!(direct_far_call(&code, &BTreeMap::from([((1, 2), words)])), None);
        }
        let arity = BTreeMap::from([((1, 2), 1)]);
        assert_eq!(direct_far_call(&code, &arity), Some((3, "U0001.P0002(0);".into())));
        assert_eq!(direct_far_call(&decode(&[0x53, 0x9a, 2, 0, 1, 0]), &arity), None);
    }
}
