#![cfg(not(feature = "python"))]

use tpdecomp_rs::model::HelperMirror;
use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

#[test]
fn append_upper_byte_requires_character_conversion() {
    let code = b"\x8d\xbe\xf2\xfc\x16\x57\x8d\xbe\xf4\xfe\x16\x57\x9a\x01\0\x07\0\
        \x8d\xbe\xf2\xfd\x16\x57\x8a\x86\xf2\xfe\x50\x9a\x02\0\x07\0\x50\
        \x9a\x03\0\x07\0\x9a\x04\0\x07\0\x8d\xbe\xf4\xfe\x16\x57\x6a\x08\x9a\x05\0\x07\0";
    for converter in ["str_of_char", "unknown"] {
        let mut ctx = SpanCtx {
            g_plus: true, compose: true, system_seg: Some(7), rtl_safe: true,
            body_end: code.len() as i64, allow_temps: true, sub_sp: 782,
            ..Default::default()
        };
        ctx.frame_locals.insert(268, ("S".into(), "string".into()));
        ctx.frame_caps.insert(268, 8);
        ctx.frame_locals.insert(270, ("B".into(), "byte".into()));
        for (off, name) in [(1, "str_copy"), (2, "upcase"), (3, converter), (4, "str_append"), (5, "str_insert")] {
            ctx.helpers.insert(off, HelperMirror { name: name.into(), framed: false, pops: 0, note: String::new() });
        }
        let mut e = Engine::new(disassemble_rs(code, 0, &Default::default()), ctx, false);
        let result = e.attempt_compose(0);
        if converter == "unknown" {
            assert_eq!(result, RowVerdict::Next);
        } else {
            assert_eq!(result, RowVerdict::Commit(e.insns.len() as i64));
            assert_eq!(e.found.flats[&0].1, ["  S := S + UpCase(Char(B));"]);
        }
    }
}
