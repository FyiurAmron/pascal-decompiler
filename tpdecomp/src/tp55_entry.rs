//! Small TP 5.5 main bodies after removal of compiler startup and shutdown.

use std::collections::HashMap;

use crate::s6::MInsn;

fn name(value: &str) -> Option<&str> {
    let valid = value.split('.').all(|part| {
        part.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    });
    valid.then_some(value)
}

/// Render a complete split body, with two spaces of indentation inside `begin`.
/// The caller supplies Pascal names for parameterless routines and DS Bytes.
/// A call used as a loop test must denote a Boolean function. Far keys are
/// (paragraph, offset). Decline the entire body on any unrecognized statement.
pub fn lift_entry_body(
    body: &[MInsn],
    near: &HashMap<i64, String>,
    far: &HashMap<(i64, i64), String>,
    bytes: &HashMap<i64, String>,
) -> Option<Vec<String>> {
    let entry = body.first()?.addr;
    let mut next = entry;
    for insn in body {
        if insn.addr != next || !(0..=0xffff).contains(&next) {
            return None;
        }
        next = insn.end();
    }
    if next > 0x10000 {
        return None;
    }

    let mut lines = Vec::new();
    // Since the last loop, each instruction has produced exactly one statement.
    let mut first = 0;
    let mut pos = 0;
    while let Some(insn) = body.get(pos) {
        let routine = match (insn.raw.as_slice(), insn.reloc, insn.branch_target, insn.far_call) {
            ([0xe8, lo, hi], false, Some(target), None) => {
                let delta = i64::from(i16::from_le_bytes([*lo, *hi]));
                if target != ((insn.end() + delta) & 0xffff) || target >= entry {
                    return None;
                }
                name(near.get(&target)?)?
            }
            ([0x9a, a, b, c, d], true, None, Some(target)) => {
                let offset = i64::from(u16::from_le_bytes([*a, *b]));
                let segment = i64::from(u16::from_le_bytes([*c, *d]));
                if target != (segment, offset) {
                    return None;
                }
                name(far.get(&target)?)?
            }
            ([0xc6, 0x06, lo, hi, value], false, None, None) => {
                let offset = i64::from(u16::from_le_bytes([*lo, *hi]));
                let variable = name(bytes.get(&offset)?)?;
                lines.push(format!("  {variable} := {value};"));
                pos += 1;
                continue;
            }
            _ => return None,
        };
        let Some(test) = body.get(pos + 1).filter(|i| i.raw == [0x08, 0xc0]) else {
            lines.push(format!("  {routine};"));
            pos += 1;
            continue;
        };
        let jump = body.get(pos + 2)?;
        if test.reloc || test.branch_target.is_some() || test.far_call.is_some()
            || jump.reloc || jump.far_call.is_some()
        {
            return None;
        }
        // OR AL,AL; JE repeats on false, JNE repeats on true.
        let (negation, disp) = match jump.raw.as_slice() {
            [0x74, disp] => ("", *disp),
            [0x75, disp] => ("not ", *disp),
            _ => return None,
        };
        let target = jump.branch_target?;
        if jump.end() + i64::from(disp as i8) != target {
            return None;
        }
        let head = body[first..=pos].binary_search_by_key(&target, |i| i.addr).ok()?;
        let start = lines.len() - (pos - first) + head;
        for line in &mut lines[start..] {
            line.insert_str(0, "  ");
        }
        lines.insert(start, "  repeat".into());
        lines.push(format!("  until {negation}{routine};"));
        pos += 3;
        first = pos;
    }
    Some(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn lift(body: &[MInsn]) -> Option<Vec<String>> {
        lift_entry_body(
            body,
            &HashMap::from([(0x10, "Start".into()), (0x20, "Step".into()), (0x30, "Done".into())]),
            &HashMap::from([((3, 8), "Screen.Close".into())]),
            &HashMap::from([(0x1234, "Mode".into())]),
        )
    }

    #[test]
    fn calls_store_repeat_and_relocated_far_call() {
        let mut code = [
            0xe8, 0x0d, 0xff, 0xc6, 0x06, 0x34, 0x12, 0xff,
            0xe8, 0x15, 0xff, 0xe8, 0x22, 0xff, 0x08, 0xc0, 0x75, 0xf6,
            0x9a, 8, 0, 3, 0,
        ];
        let relocs = [0x115].into_iter().collect();
        let decode = |code: &[u8]| disassemble_rs(code, 0x100, &relocs);
        assert_eq!(lift(&decode(&code)).unwrap(), [
            "  Start;", "  Mode := 255;", "  repeat", "    Step;", "  until not Done;", "  Screen.Close;",
        ]);
        code[16] = 0x74;
        code[17] = 0xf1;
        assert_eq!(lift(&decode(&code)).unwrap(), [
            "  Start;", "  repeat", "    Mode := 255;", "    Step;", "  until Done;", "  Screen.Close;",
        ]);
        code[17] = 0xf2; // Inside the store.
        assert!(lift(&decode(&code)).is_none());
    }

    #[test]
    fn rejects_missing_names_bad_relocations_and_partial_matches() {
        for code in [
            &[0xe8, 0x0e, 0xff][..], &[0xc6, 6, 1, 0, 0], &[0x9a, 8, 0, 3, 0],
            &[0xe8, 0x0d, 0xff, 0x90], &[0xe8, 0x2d, 0xff, 8, 0xc0],
        ] {
            assert!(lift(&disassemble_rs(code, 0x100, &Default::default())).is_none());
        }
        let code = [0xe8, 0x0d, 0xff, 0xc6, 6, 0x34, 0x12, 0];
        for offset in [0x101, 0x105] {
            assert!(lift(&disassemble_rs(&code, 0x100, &[offset].into_iter().collect())).is_none());
        }
        let mut body = disassemble_rs(&code, 0x100, &Default::default());
        body[1].addr += 1;
        assert!(lift(&body).is_none());
    }

    #[test]
    fn checks_far_function_target_and_loop_metadata() {
        let code = [0x9a, 8, 0, 3, 0, 8, 0xc0, 0x74, 0xf7];
        let mut body = disassemble_rs(&code, 0x100, &[0x103].into_iter().collect());
        assert_eq!(lift(&body).unwrap(), ["  repeat", "  until Screen.Close;"]);
        body[2].branch_target = Some(0x101);
        assert!(lift(&body).is_none());
        body[2].branch_target = Some(0x100);
        body[0].raw[1] = 9;
        assert!(lift(&body).is_none());
        body[0].far_call = Some((3, 9));
        assert!(lift(&body).is_none());
    }

    #[test]
    fn disjoint_loops_only() {
        let mut code = [
            0xe8, 0x2d, 0xff, 8, 0xc0, 0x74, 0xf9,
            0xe8, 0x26, 0xff, 8, 0xc0, 0x75, 0xf9,
        ];
        let decode = |code: &[u8]| disassemble_rs(code, 0x100, &Default::default());
        assert_eq!(lift(&decode(&code)).unwrap(), [
            "  repeat", "  until Done;", "  repeat", "  until not Done;",
        ]);
        code[13] = 0xf2;
        assert!(lift(&decode(&code)).is_none());
    }
}
