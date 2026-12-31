use tpdecomp_rs::s1b::{Engine, RowVerdict::Commit, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

fn scan(bytes: &[u8]) -> Engine {
    let mut ctx = SpanCtx {
        g_plus: true, spans: vec![0], body_end: bytes.len() as i64, ..Default::default()
    };
    ctx.frame_locals.insert(2, ("X".into(), "word".into()));
    ctx.frame_locals.insert(4, ("Y".into(), "word".into()));
    Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
}

#[test]
fn frame_steps_preserve_flags_and_width() {
    let mut e = scan(b"\x8b\x46\xfc\x01\x46\xfe\x8b\x46\xfe\x29\x46\xfc\x83\x46\xfe\x02");
    for (pos, stop, addr, line) in [
        (0, 2, 0, "  Inc(X, Y);"), (2, 4, 6, "  Dec(Y, X);"), (4, 5, 12, "  Inc(X, 2);"),
    ] {
        assert_eq!(e.attempt_word_arith(pos), Commit(stop));
        assert_eq!(e.found.flats[&addr].1[0], line);
    }
    let mut branch = scan(b"\x8b\x46\xfc\x01\x46\xfe\x72\x00");
    assert_ne!(branch.attempt_word_arith(0), Commit(2));
    let mut byte = scan(b"\x8b\x46\xfc\x01\x46\xfe");
    byte.ctx.frame_locals.get_mut(&4).unwrap().1 = "byte".into();
    assert_ne!(byte.attempt_word_arith(0), Commit(2));
}

#[test]
fn word_ports_keep_register_order_and_port_width() {
    let mut e = scan(b"\xb8\x34\x12\xe7\x0a\x8b\x46\xfe\xba\x23\x01\xef\xba\x23\x01\xed\x89\x46\xfc");
    for (pos, stop, addr, line) in [
        (0, 2, 0, "  PortW[$000A] := $1234;"),
        (2, 5, 5, "  PortW[$0123] := X;"),
        (5, 8, 12, "  Y := PortW[$0123];"),
    ] {
        assert_eq!(e.attempt_ptr_store(pos), Commit(stop));
        assert_eq!(e.found.flats[&addr].1[0], line);
    }
    for bytes in [b"\xba\x23\x01\xb8\x34\x12\xef", b"\xb8\x34\x12\xba\x0a\x00\xef"] {
        assert_ne!(scan(bytes).attempt_ptr_store(0), Commit(3));
    }
}
