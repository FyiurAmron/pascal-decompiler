use crate::s1b::{Engine, RowVerdict, SpanCtx};

// TPC 7.01, B := Ord(S[I]) with Byte locals and a copied string argument;
// V := Ord(S[I]) with Integer or Word locals and a local string.
const BYTE: &[u8] = b"\x8a\x86\xff\xfe\x30\xe4\x8b\xf8\x8a\x83\x00\xff\x88\x86\xfe\xfe";
const WORD: &[u8] = b"\x8b\xbe\xfe\xfe\x8a\x83\x00\xff\x30\xe4\x89\x86\xfc\xfe";

fn scan(bytes: &[u8], byte: bool, dest: &str) -> Option<String> {
    let mut ctx = SpanCtx::default();
    ctx.body_end = bytes.len() as i64;
    if byte {
        ctx.param_temps.insert(256, "A0".into());
        ctx.frame_locals.insert(257, ("I".into(), "byte".into()));
        ctx.frame_locals.insert(258, ("B".into(), dest.into()));
    } else {
        ctx.frame_locals.insert(256, ("S".into(), "string".into()));
        ctx.frame_locals.insert(258, ("I".into(), "integer".into()));
        ctx.frame_locals.insert(260, ("V".into(), dest.into()));
    }
    let code = crate::s6::disassemble_rs(bytes, 0, &Default::default());
    let mut engine = Engine::new(code, ctx, false);
    if let RowVerdict::Commit(stop) = engine.attempt_indexed_assign(0) {
        assert_eq!(stop as usize, engine.insns.len());
        return Some(engine.found.flats[&0].1[0].clone());
    }
    None
}

#[test]
fn ord_reads_direct_and_adjusted_indices() {
    assert_eq!(scan(BYTE, true, "byte").as_deref(), Some("  B := Ord(A0[I]);"));
    let mut adjusted = BYTE.to_vec();
    adjusted.splice(6..6, [0x40, 0x40]);
    assert_eq!(scan(&adjusted, true, "byte").as_deref(), Some("  B := Ord(A0[I + 2]);"));
    for kind in ["integer", "word"] {
        assert_eq!(scan(WORD, false, kind).as_deref(), Some("  V := Ord(S[I]);"));
    }
}

#[test]
fn ord_read_requires_matching_width_and_zero_extension() {
    assert_eq!(scan(BYTE, true, "integer"), None);
    assert_eq!(scan(WORD, false, "byte"), None);
    let mut wrong = WORD.to_vec();
    wrong[9] = 0xc0; // xor al, al
    assert_eq!(scan(&wrong, false, "integer"), None);
    assert_eq!(scan(&WORD[..10], false, "integer"), None);
}
