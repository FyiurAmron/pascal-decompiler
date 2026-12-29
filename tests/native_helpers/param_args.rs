use std::sync::OnceLock;

use indexmap::IndexMap;
use tpdecomp_rs::model::ParamSlotMirror;
use tpdecomp_rs::s1b::{SpanCtx, VsinkVote};
use tpdecomp_rs::s6::{disassemble_rs, MInsn};

use super::{fv, helpers, span_replay, Corpus};

fn args_fixture() -> &'static Corpus {
    if let Some((live, _)) = super::live_capture() {
        return live;
    }
    static TEXT: OnceLock<String> = OnceLock::new();
    static CORPUS: OnceLock<Corpus> = OnceLock::new();
    CORPUS.get_or_init(|| Corpus::load(TEXT.get_or_init(|| {
        span_replay::inflate(include_bytes!("../fixtures/param-arg-cases.txt.zlib"))
    })))
}

type ArgOutput = (Option<String>, Vec<i64>, Option<Vec<bool>>, Option<Vec<VsinkVote>>);

fn hand_slots() -> [ParamSlotMirror; 12] {
    [
        slot(6, 2, false, "Word", None),
        slot(6, 2, false, "Byte", None),
        slot(6, 2, false, "Boolean", None),
        slot(6, 2, true, "Word", None),
        slot(4, 4, false, "LongInt", None),
        slot(8, 4, false, "string", None),
        slot(8, 4, true, "string", None),
        slot(8, 4, false, "Pointer", None),
        slot(8, 4, true, "Pointer", None),
        slot(8, 4, false, "Text", None),
        slot(6, 6, false, "Word", None),
        slot(6, 2, false, "bogus", None),
    ]
}

fn slot_fields(slot: &ParamSlotMirror) -> (i64, i64, bool, &str, Option<i64>, bool, bool) {
    (slot.offset, slot.size, slot.is_var, &slot.typename, slot.capacity, slot.is_link, slot.is_result)
}

fn assert_sweep_plan(name: &str, hand_only: bool) {
    let fixture = args_fixture();
    let mut rows = fixture.tests[name].rows.lines().peekable();
    let hand = hand_slots();
    let mut span = 0;
    while let Some(row) = rows.peek() {
        let mut fields = row.split('\t');
        fields.next().unwrap();
        let ctx_id = fields.next().unwrap();
        let stream_id = fields.next().unwrap();
        let ctx = &fixture.contexts[ctx_id.parse::<usize>().unwrap()];
        let length = fixture.streams[stream_id.parse::<usize>().unwrap()].len() as i64;
        assert!(length > 0, "{name}: empty stream {stream_id}");
        // Span identity and instruction rows come from the capture; generate
        // the sampling, slot selection and flag combinations independently.
        let mut slots: Vec<_> = Vec::new();
        if hand_only {
            slots.extend(&hand);
        } else {
            slots.extend(ctx.slots.iter().take(2));
            slots.extend(ctx.params.values().next().into_iter().flatten().take(1));
            slots.extend(ctx.cross_slots.values().next().into_iter().flatten().take(1));
            slots.extend(&hand[..3]);
        }
        let flag_sets: &[[bool; 5]] = if hand_only {
            &[[true; 5]]
        } else if span < 10 {
            &[[true, true, true, false, false], [true; 5], [false; 5]]
        } else {
            &[[true, true, true, false, false], [true; 5]]
        };
        let cap = if hand_only { 12 } else { 8 };
        for pos in super::sample((0..length.min(1000)).chain((1000..length).step_by(13)), cap) {
            for slot in &slots {
                for &flags in flag_sets {
                    let mut row = rows.next().expect("missing parameter call").splitn(5, '\t');
                    assert_eq!(row.next(), Some("_param_arg_text"));
                    assert_eq!(row.next(), Some(ctx_id));
                    assert_eq!(row.next(), Some(stream_id));
                    let (p, s, order, a, b, c, d, e): (i64, ParamSlotMirror, Vec<i64>, bool, bool, bool, bool, bool) =
                        fv::from(fv::parse(row.next().unwrap()));
                    assert_eq!((p, slot_fields(&s), [a, b, c, d, e]), (pos, slot_fields(slot), flags));
                    assert!(order.is_empty());
                }
            }
        }
        span += 1;
    }
    if hand_only {
        assert_eq!(span, 4);
    } else if super::live_capture().is_some() {
        assert!(span > 40, "only {span} nonempty captured spans");
    } else {
        assert_eq!(span, 61);
    }
}

fn replay(name: &str) -> (Vec<[bool; 4]>, usize) {
    let fixture = args_fixture();
    let case = &fixture.tests[name];
    let mut seen = Vec::new();
    let mut panics = 0;
    for (index, row) in case.rows.lines().enumerate() {
        let fields: Vec<_> = row.splitn(5, '\t').collect();
        assert_eq!(fields[0], "_param_arg_text");
        let ctx = &fixture.contexts[fields[1].parse::<usize>().unwrap()];
        let captured = &fixture.streams[fields[2].parse::<usize>().unwrap()];
        let decoded;
        let insns = if name == "param_arg_text_fixtures" && index == 8 {
            let mz = tpdecomp_rs::mz::parse_mz_bytes(include_bytes!("../../corpus/DIGIWARR.EXE")).unwrap();
            decoded = decode(&mz.image);
            let window = &decoded[37477..37482];
            assert!(window.iter().map(|ins| (ins.addr, &ins.raw))
                .eq(captured.iter().map(|ins| (ins.addr, &ins.raw))));
            window
        } else {
            captured
        };
        let (pos, slot, mut order, maps_on, own_on, sink_on, vsink_on, temps_on):
            (i64, ParamSlotMirror, Vec<i64>, bool, bool, bool, bool, bool) =
            fv::from(fv::parse(fields[3]));
        let original_len = order.len();
        let mut sink = sink_on.then(Vec::new);
        let mut vsink = vsink_on.then(Vec::new);
        let mut invoke = || helpers::param_arg_text(
            insns, pos, &slot, &ctx.variables, &ctx.record_text, &ctx.prefix, &mut order,
            maps_on.then_some(&ctx.frame_locals), if own_on { &ctx.slots } else { &[] },
            maps_on.then_some(&ctx.table_layouts), maps_on.then_some(&ctx.frame_caps),
            maps_on.then_some(&ctx.string_caps), sink.as_mut(), vsink.as_mut(),
            temps_on.then_some(&ctx.param_temps),
        );
        if fields[4] == "panic" {
            let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(invoke))
                .expect_err("out-of-range positions must panic");
            let message = err.downcast_ref::<String>().map(String::as_str)
                .or_else(|| err.downcast_ref::<&str>().copied()).unwrap();
            assert!(message.contains("index out of bounds"), "{message}");
            panics += 1;
        } else {
            let text = invoke();
            seen.push([
                text.is_some(), order.len() > original_len,
                sink.as_ref().is_some_and(|items| !items.is_empty()),
                vsink.as_ref().is_some_and(|items| !items.is_empty()),
            ]);
            let mut expected: ArgOutput = fv::from(fv::parse(fields[4]));
            // The capture predates literal zero recovery for Word values.
            // Preserve its order and side-effect checks for those calls.
            if slot.size == 2 && slot.typename == "Word" && !slot.is_var && !slot.is_link && !slot.is_result
                && pos >= 0 && insns.get(pos as usize..).is_some_and(|code| {
                    matches!(code, [zero, push, ..] if zero.raw == [0x31, 0xc0] && push.raw == [0x50]
                        && !zero.reloc && !push.reloc)
                })
            {
                expected.0 = Some("0".into());
            }
            assert_eq!((text, order, sink, vsink), expected, "{name} call {index}");
        }
    }
    assert_eq!(seen.len() + panics, case.count);
    (seen, panics)
}

#[test]
fn param_arg_text_sweep() {
    assert_sweep_plan("param_arg_text_sweep", false);
    let (seen, panics) = replay("param_arg_text_sweep");
    assert_eq!(panics, 0);
    assert!(seen.len() > 1000);
    assert!(seen.iter().any(|item| item[0]));
}

#[test]
fn param_arg_text_hand_slots() {
    assert_sweep_plan("param_arg_text_hand_slots", true);
    let (seen, panics) = replay("param_arg_text_hand_slots");
    assert_eq!(panics, 0);
    assert!(seen.len() > 100);
}

#[test]
fn param_arg_text_pos_edges() {
    let fixture = args_fixture();
    let mut positions = fixture.tests["param_arg_text_pos_edges"].rows.lines().map(|row| {
        let fields: Vec<_> = row.splitn(5, '\t').collect();
        let insns = &fixture.streams[fields[2].parse::<usize>().unwrap()];
        let pos: i64 = fv::from(fv::items(fv::parse(fields[3])).remove(0));
        (insns.len() as i64, pos)
    });
    let (length, first) = positions.next().unwrap();
    assert_eq!(first, -1);
    assert_eq!(positions.collect::<Vec<_>>(), [(length, -length), (length, length), (length, -length - 1)]);
    // Rust panics at an invalid index; the Python probe guards those calls
    // and maps the bounds failure to IndexError before calling the leaf.
    let (seen, panics) = replay("param_arg_text_pos_edges");
    assert_eq!((seen.len(), panics), (2, 2));
}

#[test]
fn param_arg_text_fixtures() {
    let (seen, panics) = replay("param_arg_text_fixtures");
    assert_eq!((seen.len(), panics), (9, 0));
}

#[test]
fn param_arg_text_real_spans() {
    let (seen, panics) = replay("param_arg_text_real_spans");
    assert_eq!(panics, 0);
    assert_eq!(seen, [
        [true, true, false, false], [true, false, false, false], [true, false, false, false],
    ]);
}

fn slot(offset: i64, size: i64, is_var: bool, typename: &str, capacity: Option<i64>) -> ParamSlotMirror {
    ParamSlotMirror { offset, size, is_var, typename: typename.into(), capacity, is_link: false, is_result: false }
}

fn cells(items: &[(i64, &str, &str)]) -> IndexMap<i64, (String, String)> {
    items.iter().map(|&(at, name, kind)| (at, (name.into(), kind.into()))).collect()
}

fn decode(raw: &[u8]) -> Vec<MInsn> {
    disassemble_rs(raw, 0, &Default::default())
}

fn arg(insns: &[MInsn], slot: &ParamSlotMirror, ctx: &SpanCtx) -> Option<String> {
    helpers::param_arg_text(
        insns, 0, slot, &ctx.variables, &ctx.record_text, &ctx.prefix, &mut Vec::new(),
        Some(&ctx.frame_locals), &ctx.slots, Some(&ctx.table_layouts), Some(&ctx.frame_caps),
        Some(&ctx.string_caps), None, None, Some(&ctx.param_temps),
    )
}

#[test]
fn zero_word_requires_a_value_formal() {
    let ctx = SpanCtx::default();
    let code = decode(b"\x31\xc0\x50");
    let mut formal = slot(6, 2, false, "Word", None);
    assert_eq!(arg(&code, &formal, &ctx).as_deref(), Some("0"));
    assert_eq!(arg(&code[..1], &formal, &ctx), None);
    formal.is_var = true;
    assert_eq!(arg(&code, &formal, &ctx), None);
    formal.is_var = false;
    formal.is_link = true;
    assert_eq!(arg(&code, &formal, &ctx), None);
}

#[test]
fn frame_word_arg_names() {
    let param = decode(b"\xff\x76\x08");
    let word = slot(8, 2, false, "Word", None);
    let mut ctx = SpanCtx { slots: vec![word.clone()], ..Default::default() };
    assert_eq!(arg(&param, &word, &ctx).as_deref(), Some("A0"));
    ctx.slots.clear();
    assert!(arg(&param, &word, &ctx).is_none());
    let local = decode(b"\xff\x76\xfe");
    ctx.frame_locals = cells(&[(2, "W", "word")]);
    assert_eq!(arg(&local, &word, &ctx).as_deref(), Some("W"));
    ctx.frame_locals = cells(&[(2, "S", "string")]);
    assert!(arg(&local, &word, &ctx).is_none());
}

#[test]
fn byte_slot_arg_casts_wide_cells() {
    let byte = slot(6, 2, false, "Byte", None);
    let wide = decode(b"\xa0\x7c\x58\x50");
    let mut ctx = SpanCtx::default();
    for (cells_, want) in [
        (&[(0x587c, "G587C", "integer")][..], Some("Byte(G587C)")),
        (&[(0x587c, "B587C", "byte")][..], Some("B587C")),
        (&[][..], None),
    ] {
        ctx.variables = cells(cells_).into();
        assert_eq!(arg(&wide, &byte, &ctx).as_deref(), want);
    }
    let narrow = decode(b"\x8a\x86\xa6\xf4\x50");
    ctx.frame_locals = cells(&[(0xb5a, "L2906", "word")]);
    assert_eq!(arg(&narrow, &byte, &ctx).as_deref(), Some("Byte(L2906)"));
    ctx.frame_locals = cells(&[(0xb5a, "L2906", "string")]);
    assert!(arg(&narrow, &byte, &ctx).is_none());
    ctx.frame_locals.clear();
    ctx.variables = cells(&[(0x587c, "G587C", "integer")]).into();
    assert!(arg(&wide, &slot(6, 2, false, "Word", None), &ctx).is_none());
    ctx.variables = cells(&[(0x100, "B", "byte")]).into();
    assert!(arg(&decode(b"\x8a\x26\x00\x01\x50"), &byte, &ctx).is_none());
}

#[test]
fn param_temp_arg_names_parameter() {
    let arm = decode(b"\x8d\xbe\x00\xff\x16\x57");
    let value = slot(8, 4, false, "string", None);
    let var = slot(12, 4, true, "string", None);
    let mut ctx = SpanCtx { param_temps: [(256, "A0".into())].into(), ..Default::default() };
    assert_eq!(arg(&arm, &value, &ctx).as_deref(), Some("A0"));
    assert_eq!(arg(&arm, &var, &ctx).as_deref(), Some("A0"));
    ctx.frame_locals = cells(&[(256, "L256", "string")]);
    assert_eq!(arg(&arm, &value, &ctx).as_deref(), Some("L256"));
    assert!(arg(&arm, &value, &SpanCtx::default()).is_none());
}

#[test]
fn param_arg_caller_local_string() {
    let string = slot(6, 4, false, "string", None);
    let lea = decode(b"\x8d\xbe\xfa\xfb\x16\x57");
    let mut ctx = SpanCtx { frame_locals: cells(&[(0x406, "L406", "string")]), ..Default::default() };
    assert_eq!(arg(&lea, &string, &ctx).as_deref(), Some("L406"));
    assert!(arg(&lea, &string, &SpanCtx::default()).is_none());
    let pointer = slot(6, 4, false, "Pointer", None);
    assert_eq!(arg(&lea, &pointer, &ctx).as_deref(), Some("@L406"));
    let mov = decode(b"\xbf\x34\x12\x16\x57");
    assert!(arg(&mov, &string, &ctx).is_none());
    ctx.frame_locals = cells(&[(0x406, "L406", "word")]);
    assert!(arg(&lea, &string, &ctx).is_none());
}

#[test]
fn param_arg_var_string_identity() {
    let var = slot(6, 4, true, "string", None);
    let value = slot(6, 4, false, "string", None);
    let lea = decode(b"\x8d\xbe\xfa\xfb\x16\x57");
    let mut ctx = SpanCtx { frame_locals: cells(&[(0x406, "L406", "string")]), ..Default::default() };
    ctx.frame_caps.insert(0x406, 0xff);
    assert_eq!(arg(&lea, &var, &ctx).as_deref(), Some("L406"));
    ctx.frame_caps.insert(0x406, 80);
    assert!(arg(&lea, &var, &ctx).is_none());
    assert_eq!(arg(&lea, &value, &ctx).as_deref(), Some("L406"));

    let mov = decode(b"\xbf\x34\x12\x1e\x57");
    ctx.variables = cells(&[(0x1234, "G1234", "string")]).into();
    ctx.string_caps.insert(0x1234, 0xff);
    assert_eq!(arg(&mov, &var, &ctx).as_deref(), Some("G1234"));
    ctx.string_caps.insert(0x1234, 80);
    assert!(arg(&mov, &var, &ctx).is_none());
    assert_eq!(arg(&mov, &value, &ctx).as_deref(), Some("G1234"));
}

#[test]
fn untyped_file_name() {
    let ctx = SpanCtx {
        frame_locals: cells(&[(128, "L128", "file"), (256, "L256", "text")]),
        variables: cells(&[(0xc612, "GC612", "file"), (0xc92a, "GC92A", "text")]).into(),
        prefix: "U_".into(), ..Default::default()
    };
    for (offset, expected) in [(-128, Some("L128")), (0xc612, Some("U_GC612")), (-256, None),
        (0xc92a, None), (-64, None), (0x100, None)] {
        assert_eq!(helpers::untyped_file_name(&ctx, offset).as_deref(), expected);
    }
}

#[test]
fn result_temp_bytes_by_funct() {
    use tpdecomp_rs::s1a::result_temp_bytes;

    let word = slot(6, 2, false, "Word", None);
    let var = slot(6, 4, true, "string", None);
    let op = slot(8, 4, false, "string", None);
    let op2 = slot(12, 4, false, "string", None);
    let cap8 = slot(6, 4, false, "string", Some(8));
    let cap7 = slot(6, 4, false, "string", Some(7));
    for (funct, slots, expected) in [
        (Some("Word"), vec![], Some(2)), (Some("Word"), vec![op.clone()], Some(2)),
        (None, vec![], Some(0)), (Some("string"), vec![], Some(0)),
        (Some("Boolean"), vec![], Some(1)), (Some("Boolean"), vec![word], Some(1)),
        (Some("Boolean"), vec![var], Some(1)), (Some("Boolean"), vec![op.clone()], Some(2)),
        (Some("Boolean"), vec![cap8.clone()], Some(0)), (Some("Boolean"), vec![cap7], None),
        (Some("Boolean"), vec![op.clone(), op2], Some(2)), (Some("Boolean"), vec![op, cap8], None),
    ] {
        assert_eq!(result_temp_bytes(funct.map(str::to_owned), &slots), expected);
    }
}
