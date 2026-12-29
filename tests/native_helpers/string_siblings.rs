use super::*;
use crate::exe::LinkedProcedureBody;
use crate::s1b::{Engine, RowVerdict};

// DIGIWARR.PAS:180-191. Procedures 04 and 05 receive BP from 06;
// they forward it to 03, which calls 02 for each character.
#[test]
fn iterator_and_character_consumer_share_the_anchored_frame() {
    let exe = crate::mz::parse_mz_bytes(include_bytes!("../../corpus/DIGIWARR.EXE")).unwrap();
    let bodies: Vec<_> = [(0x1a9, 0x285), (0x285, 0x2eb), (0x2f2, 0x5fa),
        (0x601, 0x7db), (0x8a3, 0xf0b)].into_iter().map(|(start, end)| {
        let mut instructions = disassemble_rs(&exe.image[start as usize..end as usize], start, &exe.reloc_linear());
        let shell = crate::exe::split_span_shell(&instructions, start, end, None).unwrap();
        instructions.retain(|i| (shell.local_end..shell.epilogue).contains(&i.addr));
        LinkedProcedureBody {
            start, end, body_start: shell.local_end, body_end: shell.epilogue, instructions,
            sub_sp: shell.local_bytes, return_bytes: shell.return_bytes, far: shell.far,
            stack_check: shell.check_offset.is_some(), needs_recovery: true, special: None,
        }
    }).collect();
    let word = |offset| ParamSlotMirror {
        offset, size: 2, typename: "Word".into(), is_var: false, is_link: false,
        is_result: false, capacity: None,
    };
    let mut params: IndexMap<_, _> = [
        (0x1a9, vec![word(10), word(8), ParamSlotMirror { typename: "Byte".into(), ..word(6) }, word(4)]),
        (0x285, vec![word(12), word(10), ParamSlotMirror { typename: "string".into(), size: 4, ..word(6) }, word(4)]),
        (0x2f2, vec![word(4)]), (0x601, vec![word(4)]),
    ].into();
    let mut owners = crate::nested::owners(&bodies, &[]);
    let mut excluded = owners.clone();
    extend_string_siblings(&bodies, &[], &params, &[0x285].into(), &mut excluded);
    assert_eq!(excluded, owners);
    extend_string_siblings(&bodies, &[], &params, &HashSet::new(), &mut owners);
    assert_eq!(owners.keys().copied().collect::<Vec<_>>(), [0x1a9, 0x285, 0x2f2, 0x601]);
    for (&child, &owner) in &owners {
        assert_eq!(owner, 0x8a3);
        assert!(crate::nested::mark_link(params.get_mut(&child).unwrap()));
    }
    let iterator = &bodies[1];
    let mut ctx = SpanCtx {
        g_plus: true, compose: true, body_start: iterator.body_start, body_end: iterator.body_end,
        spans: bodies.iter().map(|b| b.start).collect(), slots: params[&iterator.start].clone(),
        params: params.into(), nested_owners: owners.into_iter().collect(), ..Default::default()
    };
    ctx.param_temps.insert(256, "A2".into());
    ctx.frame_locals.insert(257, ("L257".into(), "byte".into()));
    let mut e = Engine::new(iterator.instructions.clone(), ctx, false);
    let call = e.insns.iter().position(|i| i.branch_target == Some(0x1a9)).unwrap();
    let start = call - 9;
    assert_eq!(e.attempt_param_call(start as i64), RowVerdict::Commit(call as i64 + 1));
    assert_eq!(e.found.flats[&e.insns[start].addr].1, ["  P01A9(A0, A1, Ord(A2[L257]));"]);
}
