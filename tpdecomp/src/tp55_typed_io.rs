//! Checked single-component transfers between a typed file and a DS variable.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

fn system_call(ins: &MInsn, ctx: &Facts) -> Option<&'static str> {
    let &[0x9a, lo, hi, sl, sh] = ins.raw.as_slice() else { return None };
    let segment = i64::from(u16::from_le_bytes([sl, sh]));
    let offset = i64::from(u16::from_le_bytes([lo, hi]));
    if !ins.reloc || ctx.system != Some(segment) || ins.far_call != Some((segment, offset)) {
        return None;
    }
    ctx.helpers.get(&offset).copied()
}

/// The transfer consumes the component pointer but leaves the file pointer
/// for another component. Require the caller to discard it before IOCheck.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let span = code.get(..9)?;
    if span.windows(2).any(|p| p[0].end() != p[1].addr)
        || span.iter().any(|i| i.branch_target.is_some())
        || span[7].raw != [0x83, 0xc4, 4] || span[7].reloc
    {
        return None;
    }
    let (file, _) = crate::m1::text_file_arm(span, 0)?;
    let (record, _) = crate::m1::text_file_arm(span, 3)?;
    if file < 0 || record < 0 || file == record || system_call(&span[8], ctx)? != "io_check" {
        return None;
    }
    let verb = match system_call(&span[6], ctx)? {
        "file_read_typed" => "Read",
        "file_write_typed" => "Write",
        _ => return None,
    };
    Some((span.len(), format!("{verb}(F{file:04X}, R{record:04X});")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s6::disassemble_rs;

    fn sample() -> (Vec<MInsn>, Facts) {
        let code = disassemble_rs(&[
            0xbf, 0x34, 0x12, 0x1e, 0x57, 0xbf, 0x78, 0x56, 0x1e, 0x57,
            0x9a, 1, 0, 3, 0, 0x83, 0xc4, 4, 0x9a, 2, 0, 3, 0, 0x90,
        ], 0, &[13, 21].into());
        let mut ctx = Facts::default();
        ctx.system = Some(3);
        ctx.helpers.insert(1, "file_read_typed");
        ctx.helpers.insert(2, "io_check");
        (code, ctx)
    }

    #[test]
    fn consumes_the_check_and_stops_before_the_next_statement() {
        let (code, mut ctx) = sample();
        assert_eq!(statement(&code, &ctx), Some((9, "Read(F1234, R5678);".into())));
        ctx.helpers.insert(1, "file_write_typed");
        assert_eq!(statement(&code, &ctx), Some((9, "Write(F1234, R5678);".into())));
    }

    #[test]
    fn requires_both_system_calls_and_exact_cleanup() {
        let (mut code, mut ctx) = sample();
        assert!(statement(&code[..8], &ctx).is_none());
        ctx.system = Some(4);
        assert!(statement(&code, &ctx).is_none());
        ctx.system = Some(3);
        ctx.helpers.insert(2, "ioresult");
        assert!(statement(&code, &ctx).is_none());
        ctx.helpers.insert(2, "io_check");
        ctx.helpers.insert(1, "file_block_read");
        assert!(statement(&code, &ctx).is_none());
        ctx.helpers.insert(1, "file_read_typed");
        code[7].raw[2] = 8;
        assert!(statement(&code, &ctx).is_none());
    }

    #[test]
    fn rejects_relocated_data_missing_fixups_and_broken_sequences() {
        let (code, ctx) = sample();
        for i in 0..9 {
            let mut changed = code.clone();
            changed[i].reloc = !changed[i].reloc;
            assert!(statement(&changed, &ctx).is_none());
        }
        let mut changed = code.clone();
        changed[4].raw[0] = 0x0e;
        assert!(statement(&changed, &ctx).is_none());
        let mut changed = code.clone();
        changed[6].raw[0] = 0xea;
        assert!(statement(&changed, &ctx).is_none());
        let mut changed = code;
        changed[8].addr += 1;
        assert!(statement(&changed, &ctx).is_none());
    }
}
