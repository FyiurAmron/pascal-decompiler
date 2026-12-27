//! TP 5.5 passes Halt's Word exit code in AX.

use crate::s6::MInsn;
use crate::tp55_context::{word, Facts};

/// Match a complete argument load and a relocated call to System.Halt.
/// The caller controls whether the synthetic program exit is in scope.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let [load, call, ..] = code else { return None };
    let &[0x9a, lo, hi, sl, sh] = call.raw.as_slice() else { return None };
    let segment = i64::from(u16::from_le_bytes([sl, sh]));
    let offset = i64::from(u16::from_le_bytes([lo, hi]));
    if load.reloc || load.branch_target.is_some() || load.far_call.is_some()
        || load.end() != call.addr || !call.reloc || call.branch_target.is_some()
        || call.far_call != Some((segment, offset)) || segment != ctx.system?
        || ctx.helpers.get(&offset)? != &"halt"
    {
        return None;
    }

    let text = match load.raw.as_slice() {
        // Halt and Halt(0) both clear AX. MOV AX,0 would not round-trip.
        [0x31, 0xc0] => "Halt;".into(),
        // Signed immediates such as Halt(-1) fail TP 5.5 range checking.
        &[0xb8, lo, hi] => {
            let value = u16::from_le_bytes([lo, hi]);
            if value == 0 { return None; }
            format!("Halt({value});")
        }
        [0xa1, ..] | [0x8b, ..] => {
            let (1, arg) = word(&code[..1])? else { return None };
            format!("Halt({arg});")
        }
        _ => return None,
    };
    Some((2, text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn sample(load: &[u8]) -> (Vec<MInsn>, Facts) {
        let mut bytes = load.to_vec();
        bytes.extend([0x9a, 0x34, 0x12, 0x56, 0]);
        let code = disassemble_rs(&bytes, 0, &[load.len() as i64 + 3].into());
        let mut ctx = Facts::default();
        ctx.system = Some(0x56);
        ctx.helpers.insert(0x1234, "halt");
        (code, ctx)
    }

    #[test]
    fn uses_unsigned_exit_codes_and_direct_word_arguments() {
        for (load, expected) in [
            (&[0x31, 0xc0][..], "Halt;"),
            (&[0xb8, 0xff, 0xff], "Halt(65535);"),
            (&[0x8b, 0x46, 4], "Halt(A0004);"),
            (&[0xa1, 0x46, 2], "Halt(G0246);"),
        ] {
            let (code, ctx) = sample(load);
            assert_eq!(statement(&code, &ctx), Some((2, expected.into())));
        }
    }

    #[test]
    fn requires_exact_load_and_system_call() {
        for load in [&[0xb8, 0, 0][..], &[0xb0, 1], &[0x8b, 0xc3], &[0x90]] {
            let (code, ctx) = sample(load);
            assert_eq!(statement(&code, &ctx), None);
        }
        for case in 0..7 {
            let (mut code, mut ctx) = sample(&[0x31, 0xc0]);
            match case {
                0 => code[0].reloc = true,
                1 => code[1].reloc = false,
                2 => code[1].raw[0] = 0xea,
                3 => code[1].addr += 1,
                4 => code[1].far_call = Some((0x56, 0)),
                5 => ctx.system = Some(0x57),
                _ => { ctx.helpers.insert(0x1234, "io_check"); }
            }
            assert_eq!(statement(&code, &ctx), None);
        }
    }
}
