#![cfg(not(feature = "python"))]

use tpdecomp_rs::s1b::{Engine, RowVerdict, SpanCtx};
use tpdecomp_rs::s6::disassemble_rs;

// TPC 7.01: Status: Word after a string local. Each test assigns
// a global Word and jumps to Done, just ahead of the third store.
const PAIR: &[u8] = &[
    0x83, 0xbe, 0xfe, 0xfe, 0, 0x75, 8, 0xc7, 6, 0x50, 0, 1, 0, 0xeb, 15,
    0x83, 0xbe, 0xfe, 0xfe, 0, 0x74, 8, 0xc7, 6, 0x50, 0, 2, 0, 0xeb, 0,
    0xc7, 6, 0x50, 0, 3, 0,
];

fn example(bytes: &[u8]) -> Engine {
    let mut ctx = SpanCtx { body_end: bytes.len() as i64, ..Default::default() };
    ctx.frame_locals.insert(258, ("Status".into(), "word".into()));
    Engine::new(disassemble_rs(bytes, 0, &Default::default()), ctx, false)
}

#[test]
fn complementary_guards_preserve_both_gotos() {
    let mut e = example(PAIR);
    assert!(matches!(e.attempt_local_if(0), RowVerdict::Commit(2)));
    assert_eq!(e.found.conds[&0], (15, "  if Status = 0 then".into(), 7));
    assert_eq!(e.found.conds[&15], (30, "  if Status <> 0 then".into(), 22));
    assert_eq!(e.consumed, std::collections::HashSet::from([0, 1, 4, 5]));
    for pos in [3, 7] {
        assert!(matches!(e.attempt_bare_goto(pos), RowVerdict::Commit(_)));
        assert_eq!(e.found.gotos[&e.insns[pos as usize].addr].0, 30);
    }
}

#[test]
fn pair_requires_same_local_opposite_tests_and_shared_join() {
    for (index, replacement) in [(17, 0xfc), (20, 0x75), (14, 14), (29, 1)] {
        let mut bytes = PAIR.to_vec();
        bytes[index] = replacement;
        let mut e = example(&bytes);
        assert!(matches!(e.attempt_local_if(0), RowVerdict::Next));
        assert!(e.found.conds.is_empty());
        assert!(e.consumed.is_empty());
    }
}
