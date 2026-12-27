//! Direct scalar argument pushes in TP 5.5 call order.

use std::collections::BTreeMap;

use crate::s6::MInsn;

fn frame_word(offset: i64) -> Option<String> {
    // Exclude the saved BP and near return address, including overlaps.
    match offset {
        ..=-2 => Some(format!("L{:04X}", -offset)),
        4.. => Some(format!("A{offset:04X}")),
        _ => None,
    }
}

fn pushes(code: &[MInsn]) -> Option<(usize, Vec<String>)> {
    let mut args = Vec::new();
    let mut count = 0;
    while let Some(insn) = code.get(count) {
        let value = match insn.raw.as_slice() {
            [0xff, 0x36, lo, hi] => format!("G{:04X}", u16::from_le_bytes([*lo, *hi])),
            [0xff, 0x76, disp] => frame_word(i64::from(*disp as i8))?,
            [0xff, 0xb6, lo, hi] => frame_word(i64::from(i16::from_le_bytes([*lo, *hi])))?,
            [0x31, 0xc0] | [0xb8, _, _] => {
                count += 1;
                let push = code.get(count)?;
                if push.reloc || push.raw != [0x50] {
                    return None;
                }
                match insn.raw.as_slice() {
                    [0xb8, lo, hi] => i16::from_le_bytes([*lo, *hi]).to_string(),
                    _ => "0".to_string(),
                }
            }
            _ => break,
        };
        if insn.reloc {
            return None;
        }
        count += 1;
        args.push(value);
    }
    if code[..count].windows(2).any(|pair| pair[0].end() != pair[1].addr) {
        return None;
    }
    Some((count, args))
}

/// Decode exactly the instructions before a call, excluding the call itself.
/// Each argument occupies one word. TP pushes the leftmost argument first.
pub fn arguments(code: &[MInsn]) -> Option<Vec<String>> {
    let (count, args) = pushes(code)?;
    (count == code.len()).then_some(args)
}

/// Match a leading sequence of argument pushes and a known near call.
/// The returned instruction count includes the call.
pub fn direct_call(code: &[MInsn], arity: &BTreeMap<i64, usize>) -> Option<(usize, String)> {
    let (count, args) = pushes(code)?;
    let call = code.get(count)?;
    if call.reloc || !matches!(call.raw.as_slice(), [0xe8, _, _])
        || code[..count].last().is_some_and(|last| last.end() != call.addr)
    {
        return None;
    }
    let target = call.branch_target?;
    if args.len() != *arity.get(&target)? {
        return None;
    }
    let name = format!("P{target:04X}");
    let statement = if args.is_empty() { format!("{name};") } else {
        format!("{name}({});", args.join(", "))
    };
    Some((count + 1, statement))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn decode(bytes: &[u8]) -> Vec<MInsn> {
        disassemble_rs(bytes, 0x100, &Default::default())
    }

    #[test]
    fn decodes_only_complete_word_pushes_in_source_order() {
        let code = decode(b"\xb8\xfe\xff\x50\x31\xc0\x50\xff\x36\x6a\x02\
                            \xff\x76\xfe\xff\x76\x04\xff\xb6\x70\xff\xff\xb6\x80\x00");
        assert_eq!(arguments(&code).unwrap(),
            ["-2", "0", "G026A", "L0002", "A0004", "L0090", "A0080"]);
        assert!(arguments(&[]).unwrap().is_empty());
        assert!(arguments(&code[..1]).is_none());
        assert!(arguments(&code[1..]).is_none());
    }

    #[test]
    fn matches_known_call_and_leaves_following_instructions() {
        let code = decode(b"\xff\x76\xfe\xb8\x17\x00\x50\xe8\xf6\xfe\x40");
        let known = BTreeMap::from([(0, 2)]);
        assert_eq!(direct_call(&code, &known), Some((4, "P0000(L0002, 23);".into())));
        assert!(arguments(&code[..4]).is_none());
        assert!(direct_call(&code, &BTreeMap::new()).is_none());
        for n in [0, 1, 3] {
            assert!(direct_call(&code, &BTreeMap::from([(0, n)])).is_none());
        }
    }

    #[test]
    fn zero_arguments_use_no_parentheses() {
        let code = decode(b"\xe8\xab\x00");
        assert_eq!(direct_call(&code, &BTreeMap::from([(0x1ae, 0)])),
            Some((1, "P01AE;".into())));
    }

    #[test]
    fn rejects_other_operands_and_transfers() {
        for bytes in [
            &b"\xff\x76\xff"[..], b"\xff\x76\x00", b"\xff\x76\x02", b"\xff\x76\x03",
            b"\xff\x37", b"\xff\x70\xfe", b"\x26\xff\x36\x04\x00", b"\x53",
            b"\xb8\x01\x00\x53", b"\x31\xc0\x40\x50", b"\x6a\x01",
        ] {
            assert!(arguments(&decode(bytes)).is_none());
        }
        let known = BTreeMap::from([(0, 0)]);
        assert!(direct_call(&decode(b"\x9a\x00\x00\x04\x00"), &known).is_none());
        assert!(direct_call(&decode(b"\xff\xd0"), &known).is_none());
        assert!(direct_call(&decode(b"\xe9\xfd\xfe"), &known).is_none());
    }

    #[test]
    fn rejects_relocations_and_gaps() {
        let code = decode(b"\x31\xc0\x50\xe8\xfa\xfe");
        let known = BTreeMap::from([(0, 1)]);
        assert!(direct_call(&code, &known).is_some());
        for i in 0..code.len() {
            let mut changed = code.clone();
            changed[i].reloc = true;
            assert!(direct_call(&changed, &known).is_none());
            changed[i].reloc = false;
            changed[i].addr += 1;
            assert!(direct_call(&changed, &known).is_none());
        }
    }
}
