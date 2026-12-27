//! Checked text output. Assign, Reset, Rewrite and Close use tp55_file_io.

use crate::s6::MInsn;
use crate::tp55_context::Facts;

fn helper(call: &MInsn, ctx: &Facts) -> Option<&'static str> {
    let &[0x9a, lo, hi, sl, sh] = call.raw.as_slice() else { return None };
    let seg = i64::from(u16::from_le_bytes([sl, sh]));
    let off = i64::from(u16::from_le_bytes([lo, hi]));
    if !call.reloc || call.branch_target.is_some() || seg != ctx.system?
        || call.far_call != Some((seg, off))
    {
        return None;
    }
    ctx.helpers.get(&off).copied()
}

/// One CS literal with default width. The string arm leaves the file
/// pointer on the stack for the terminator, which must also be present.
pub fn statement(code: &[MInsn], ctx: &Facts) -> Option<(usize, String)> {
    let [addr, seg, di, load, cs, offset, zero, ax, write, finish, check, ..] = code else {
        return None;
    };
    if di.raw != [0x57] || cs.raw != [0x0e] || offset.raw != [0x57]
        || zero.raw != [0x31, 0xc0] || ax.raw != [0x50]
        || code[..8].iter().any(|i| i.reloc || i.far_call.is_some() || i.branch_target.is_some())
        || code[..11].windows(2).any(|p| p[0].end() != p[1].addr)
        || helper(write, ctx)? != "text_write_str" || helper(check, ctx)? != "io_check"
    {
        return None;
    }
    let action = match helper(finish, ctx)? {
        "text_writeln" => "WriteLn",
        "text_write_close" => "Write",
        _ => return None,
    };
    let file = match (addr.raw.as_slice(), seg.raw.as_slice()) {
        (&[0xbf, lo, hi], [0x1e]) => format!("F{:04X}", u16::from_le_bytes([lo, hi])),
        (&[0x8d, 0xbe, lo, hi], [0x16]) => {
            let disp = i16::from_le_bytes([lo, hi]);
            if disp > -256 { return None; }
            format!("L{:04X}", disp.unsigned_abs())
        }
        _ => return None,
    };
    let &[0xbf, lo, hi] = load.raw.as_slice() else { return None };
    let text = ctx.pool.get(&i64::from(u16::from_le_bytes([lo, hi])))?;
    Some((11, format!("{action}({file}, {text});")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (Vec<MInsn>, Facts) {
        let code = crate::s6::disassemble_rs(&[
            0xbf, 0x20, 3, 0x1e, 0x57, 0xbf, 4, 0, 0x0e, 0x57, 0x31, 0xc0, 0x50,
            0x9a, 1, 0, 7, 0, 0x9a, 2, 0, 7, 0, 0x9a, 3, 0, 7, 0,
        ], 0, &[16, 21, 26].into());
        let ctx = Facts {
            system: Some(7),
            pool: [(4, "'test'".into())].into(),
            helpers: [(1, "text_write_str"), (2, "text_writeln"), (3, "io_check")].into(),
            ..Default::default()
        };
        (code, ctx)
    }

    #[test]
    fn terminator_selects_the_operation() {
        let (code, mut ctx) = sample();
        assert_eq!(statement(&code, &ctx), Some((11, "WriteLn(F0320, 'test');".into())));
        ctx.helpers.insert(2, "text_write_close");
        assert_eq!(statement(&code, &ctx), Some((11, "Write(F0320, 'test');".into())));
        ctx.helpers.insert(2, "file_close");
        assert!(statement(&code, &ctx).is_none());
    }

    #[test]
    fn requires_literal_and_complete_checked_sequence() {
        let (mut code, mut ctx) = sample();
        assert!(statement(&code[..10], &ctx).is_none());
        code[8].reloc = false;
        assert!(statement(&code, &ctx).is_none());
        code[8].reloc = true;
        ctx.pool.clear();
        assert!(statement(&code, &ctx).is_none());
    }
}
