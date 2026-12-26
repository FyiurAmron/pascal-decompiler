use crate::model::ParamSlotMirror;
use crate::s1b::{Engine, RowVerdict, SpanCtx};

// TPC 7.01: var L: LongInt; S: string; T,U: string[100];
// Store.Put(L,S,T,U,L) with the final LongInt passed by reference.
fn mixed_call(destination: u16) -> Engine {
    let mut bytes = *b"\xff\x36\x52\x00\xff\x36\x50\x00\
                  \xbf\x54\x00\x1e\x57\xbf\x54\x01\x1e\x57\
                  \xbf\xba\x01\x1e\x57\xbf\x50\x00\x1e\x57\
                  \x9a\x00\x00\x04\x00";
    bytes[24..26].copy_from_slice(&destination.to_le_bytes());
    let code = crate::s6::disassemble_rs(&bytes, 0, &[31].into());
    let mut ctx = SpanCtx::default();
    ctx.body_end = bytes.len() as i64;
    for (addr, name, kind) in [
        (0x50, "L", "longint"), (0x54, "S", "string"),
        (0x154, "T", "string"), (0x1ba, "U", "string"),
    ] {
        ctx.variables.insert(addr, (name.into(), kind.into()));
    }
    let slot = |offset, typename: &str, is_var| ParamSlotMirror {
        offset, size: 4, typename: typename.into(), is_var,
        capacity: None, is_link: false, is_result: false,
    };
    ctx.cross_slots.insert((4, 0), vec![
        slot(22, "LongInt", false), slot(18, "string", false),
        slot(14, "string", false), slot(10, "string", false),
        slot(6, "LongInt", true),
    ]);
    ctx.cross_bytes.insert(4 << 16, 20);
    ctx.cross_names.insert((4, 0), "Store.Put".into());
    ctx.entries.entry(4).or_default().insert(0, "Put".into());
    Engine::new(code, ctx, false)
}

#[test]
fn global_longint_by_value_and_reference() {
    let mut engine = mixed_call(0x50);
    assert_eq!(engine.attempt_param_call(0), RowVerdict::Commit(15));
    assert_eq!(engine.found.flats[&0].1, ["  Store.Put(L, S, T, U, L);"]);
    assert!(engine.found.crossed.contains(&(4, 0)));
}

#[test]
fn rejects_non_longint_address_and_wrong_passing_mode() {
    let mut engine = mixed_call(0x54); // address of S
    assert_eq!(engine.attempt_param_call(0), RowVerdict::Next);
    let mut engine = mixed_call(0x50);
    engine.ctx.cross_slots.get_mut(&(4, 0)).unwrap()[4].is_var = false;
    assert_eq!(engine.attempt_param_call(0), RowVerdict::Next);
}
