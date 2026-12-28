#![cfg(not(feature = "python"))]

use std::collections::HashMap;
use std::ops::Range;
use std::sync::OnceLock;

use tpdecomp_rs::exe::{self, MainCode};
use tpdecomp_rs::frame_layout::{partition_locals, FrameEvidence};
use tpdecomp_rs::m1::{self, AsgArm, NumValue};
use tpdecomp_rs::mz::{self, Mz};
use tpdecomp_rs::s6::{disassemble_rs, MInsn};
use tpdecomp_rs::span::ProbeCtx;
use tpdecomp_rs::{helpers, s1a, s2};

fn decode(raw: &[u8], start: i64, relocs: &[i64]) -> Vec<MInsn> {
    disassemble_rs(raw, start, &relocs.iter().copied().collect())
}

#[test]
fn var_word_slot_unsigned_taint() {
    use tpdecomp_rs::{param_recovery::var_word_slot_unsigned, x86_ids::*};

    let les6 = (X86_INS_LES, "les", "di, ptr [bp + 6]");
    let les10 = (X86_INS_LES, "les", "di, ptr [bp + 10]");
    let read = (X86_INS_MOV, "mov", "ax, word ptr es:[di]");
    let zero = (X86_INS_XOR, "xor", "dx, dx");
    let body = |rows: &[(i64, &str, &str)]| rows.iter().enumerate().map(|(index, &(id, mnemonic, operands))| {
        MInsn {
            addr: index as i64, raw: vec![0x90], mnemonic: mnemonic.into(), op_str: operands.into(),
            reloc: false, branch_target: None, far_call: None, id, original: None,
        }
    }).collect::<Vec<_>>();

    let xor_read = body(&[les6, read, zero]);
    assert!(var_word_slot_unsigned(&xor_read, 6));
    assert!(!var_word_slot_unsigned(&xor_read, 8));
    let cwd_read = body(&[les6, read, (decode(&[0x99], 0, &[])[0].id, "cwd", "")]);
    assert!(!var_word_slot_unsigned(&cwd_read, 6));
    let stores = body(&[les6, (X86_INS_XOR, "xor", "ax, ax"), (X86_INS_MOV, "mov", "word ptr es:[di], ax")]);
    assert!(!var_word_slot_unsigned(&stores, 6));
    let superseded = body(&[les6, les10, read, zero]);
    assert!(!var_word_slot_unsigned(&superseded, 6));
    assert!(var_word_slot_unsigned(&superseded, 10));
    let split = body(&[les6, (X86_INS_LCALL, "lcall", "0x1bae, 0x530"), read, zero]);
    assert!(!var_word_slot_unsigned(&split, 6));
}

#[test]
fn real_operator_helpers_do_not_type_slots() {
    use tpdecomp_rs::param_recovery::{is_real_slot, real_slot_helpers};

    let body = decode(b"\x9a\xa3\x10\xae\x1b\x9a\x95\x10\xae\x1b", 0x100, &[0x103, 0x108]);
    let helpers = [(0x10a3, "int_to_real".into()), (0x1095, "real_div".into())].into();
    assert!(!is_real_slot(&body, 0x56, &real_slot_helpers(&helpers)));
}

#[test]
fn random_head_and_tail_shapes() {
    use s1a::{ArithOp, LongDst, LongNode, RandomCallee, TruncRef};

    let helpers = [
        (0x10c9, "random_limit"), (0x10a3, "int_to_real"),
        (0x108f, "real_mul"), (0x10a7, "real_trunc"),
    ].map(|(offset, name)| (offset, name.to_owned())).into();
    let decode_hex = |text: &str| {
        let bytes: Vec<_> = text.split_whitespace().map(|s| u8::from_str_radix(s, 16).unwrap()).collect();
        decode(&bytes, 0, &[])
    };
    let call = "9a c9 10 ae 1b";
    let with_call = |before, after| decode_hex(&format!("{before} {call} {after}"));
    for (setup, expected) in [
        ("b8 0a 00 50", ("imm", 10, 0, 0)), ("ff 36 34 12", ("varpush", 0x1234, 0, 0)),
        ("a1 34 12 d1 e0 50", ("mem", 0x1234, 1, 0)), ("a0 34 12 30 e4 50", ("byte", 0x1234, 0, 0)),
        ("a0 34 12 98 50", ("cbwbyte", 0x1234, 0, 0)), ("ff 76 fe", ("frame", 2, 0, 0)),
        ("ff 76 06", ("local", 6, 0, 0)), ("50", ("regax", 0, 0, 0)),
        ("a1 34 12 05 0a 00 50", ("mem", 0x1234, 0, 10)),
    ] {
        let code = with_call(setup, "a3 78 56");
        let (kind, value, doubling, computed, _, _, _) = s1a::random_head(&code, 0, &helpers).unwrap();
        assert_eq!((kind, value, doubling, computed), expected, "{setup}");
    }
    let zero = decode_hex("31 d2 9a e4 0b 71 1c 9a f0 0b 71 1c");
    assert!(s1a::random_arith_tail(&zero, 0, None, false).is_none());
    assert!(matches!(s1a::random_arith_tail(&zero, 0, None, true), Some((ops, 2)) if ops.is_empty()));
    let immediate = with_call("b8 0a 00 50", "a3 78 56");
    assert!(matches!(s1a::random_head(&immediate, 0, &Default::default()),
        Some((_, _, _, _, _, RandomCallee::Far(_, _), _))));
    assert!(s1a::random_head(&with_call("90", "a3 78 56"), 0, &helpers).is_none());
    let tail = decode_hex("40 48 05 14 00 2d 05 00 03 06 34 12 2b 06 34 12 d1 e0 d1 e8 f7 26 34 12 a3 78 56");
    let (ops, _) = s1a::random_arith_tail(&tail, 0, None, false).unwrap();
    assert!(matches!(ops.as_slice(), [ArithOp::Inc, ArithOp::Dec, ArithOp::AddImm(20), ArithOp::SubImm(5),
        ArithOp::AddMem(0x1234), ArithOp::SubMem(0x1234), ArithOp::Shl, ArithOp::Shr, ArithOp::Mul(0x1234)]));
    assert!(s1a::random_arith_tail(&tail, 1, None, false).is_some());
    for text in ["05 01 00 a3 78 56", "a3 78 56"] {
        assert!(s1a::random_arith_tail(&decode_hex(text), 0, None, false).is_none());
    }
    for (raw, expected) in [
        ("a3 78 56", ("global", 0x5678, 2, 3)), ("89 46 fc", ("frame", 4, 2, 3)),
        ("88 46 fd", ("frame", 3, 1, 3)), ("c4 7e 0a 26 89 05", ("far", 10, 2, 6)),
        ("50 9a c9 10 ae 1b", ("push", 0, 2, 1)),
    ] {
        assert_eq!(s1a::random_word_sink(&decode_hex(raw), 0), Some(expected), "{raw}");
    }
    let stash = with_call("b8 0a 00 50", "05 14 00 31 d2 8b c8 8b da a1 34 12 99 03 c1 13 d3 a3 34 12");
    let mem = |node: &LongNode| matches!(node, LongNode::Mem(0x1234, op, 0, widen) if op.is_empty() && widen == "cwd");
    assert!(matches!(s1a::long_expr_chain(&stash, 0, &helpers, None),
        Some((_, LongNode::Bin(op, left, right), _)) if op == "+" && mem(&left)
            && matches!(right.as_ref(), LongNode::Random(kind, 10, 0, 0, 20) if kind == "imm")));
    let pushed = with_call(concat!("8b 46 1c 99 9a a3 10 ae 1b b9 7e cd be cc cc bf cc 4c ",
        "9a 8f 10 ae 1b 9a a7 10 ae 1b 50"),
        concat!("31 d2 52 50 8b 46 1c 99 9a a3 10 ae 1b b9 7f cd be cc cc bf cc 4c ",
            "9a 8f 10 ae 1b 9a a7 10 ae 1b 8b c8 8b da 8b 46 1c 99 03 c1 13 d3 59 5b 03 c1 13 d3"));
    let (source, signed, left, right, doubling, reverse, length) =
        s1a::random_pushed_trunc_long(&pushed, 0, &helpers).unwrap();
    assert!(matches!(source, TruncRef::FramePlus(0x1c)));
    assert_eq!((signed, doubling, reverse, length), (true, 0, true, 84));
    assert_eq!(left, [0x7e, 0xcd, 0xcc, 0xcc, 0xcc, 0x4c]);
    assert_eq!(right, [0x7f, 0xcd, 0xcc, 0xcc, 0xcc, 0x4c]);
    assert!(!decode_hex("8b 46 5e").is_empty());
    for (tail, expected) in [
        ("8b d0 b8 64 00 2b c2", ("imm", 10, ("imm", 100), "-", 16)),
        ("8b d0 a0 34 12 30 e4 03 c2", ("imm", 10, ("mem", 0x1234), "+", 18)),
    ] {
        assert_eq!(s1a::random_rev_sub(&with_call("b8 0a 00 50", tail), 0, &helpers), Some(expected));
    }
    let reversed = with_call("a1 34 12 99 52 50 b8 0a 00 50", "31 d2 59 5b 2b c1 1b d3 a3 34 12");
    assert!(matches!(s1a::long_expr_chain(&reversed, 0, &helpers, None),
        Some((_, LongNode::Bin(op, left, right), _)) if op == "-" && mem(&right)
            && matches!(left.as_ref(), LongNode::Random(kind, 10, 0, 0, 0) if kind == "imm")));
    let far = with_call("b8 14 00 50", "05 14 00 31 d2 8b c8 8b da 8b 46 5e 99 2b c1 1b d3 c4 7e 36 26 89 05");
    let (destination, tree, _) = s1a::long_expr_chain(&far, 0, &helpers, None).unwrap();
    assert!(matches!(destination, LongDst::Far(0x36)));
    assert!(matches!(tree, LongNode::Bin(op, left, right) if op == "-"
        && matches!(left.as_ref(), LongNode::Param(0x5e, adjustment, 0) if adjustment.is_empty())
        && matches!(right.as_ref(), LongNode::Random(kind, 20, 0, 0, 20) if kind == "imm")));
    for (first, second, expected) in [
        ("b8 14 00 50", "b8 0a 00 50", (("imm", 20, 0), ("imm", 10, 0), "add")),
        ("b8 0a 00 50", "b8 14 00 50", (("imm", 10, 0), ("imm", 20, 0), "add")),
        ("a0 54 00 98 50", "b8 0a 00 50", (("cbwbyte", 0x54, 0), ("imm", 10, 0), "add")),
    ] {
        let code = decode_hex(&format!("{first} {call} 50 {second} {call} 5a 03 c2"));
        let (left, right, operator, _) = s1a::random_two_call(&code, 0, &helpers).unwrap();
        assert_eq!((left, right, operator), expected);
    }
    assert_eq!(s1a::random_call_push(&with_call("b8 0a 00 50", "50"), 0, &helpers), Some(("imm", 10, 0, 10)));
    assert_eq!(s1a::random_cond_cmp(&with_call("b8 0a 00 50", "3d 05 00"), 0, &helpers), Some(("imm", 10, 0, 5, 12)));
    let word_table = decode_hex("8b f8 d1 e7 8b 85 64 00");
    assert_eq!(s1a::random_index_use(&word_table, 0), Some(("wordtab", 0x64, 2, 8)));
    let byte_table = decode_hex("8b f8 8a 85 78 00 30 e4");
    assert_eq!(s1a::random_index_use(&byte_table, 0), Some(("bytetab", 0x78, 1, 8)));
    let modulo = with_call("b8 0a 00 50", "31 d2 b9 07 00 f7 f1 92");
    assert_eq!(s1a::random_divmod(&modulo, 0, &helpers), Some(("imm", 10, 0, "mod", ("imm", 7), 17)));
    assert_eq!(s1a::random_index_use(&word_table, 0), Some(("wordtab", 0x64, 2, 8)));
}

struct Otchlan {
    image: Mz,
    main: MainCode,
    bounds: HashMap<i64, i64>,
    helpers: HashMap<i64, String>,
}

fn otchlan() -> &'static Otchlan {
    static INPUT: OnceLock<Otchlan> = OnceLock::new();
    INPUT.get_or_init(|| {
        let image = mz::parse_mz_bytes(include_bytes!("../corpus/OTCHLAN.EXE")).unwrap();
        let main = exe::decode_main(&image);
        let bounds: HashMap<_, _> = image.relocation_segment_ranges().into_iter().collect();
        let system = main.system_segment.unwrap();
        let helpers = helpers::shape_offsets(&image.image[system as usize * 16..bounds[&system] as usize * 16])
            .into_iter().map(|(offset, shape)| (offset, shape.name)).collect();
        Otchlan { image, main, bounds, helpers }
    })
}

impl Otchlan {
    fn segment(&self, paragraph: i64) -> &[u8] {
        let start = paragraph as usize * 16;
        let end = (self.bounds[&paragraph] as usize * 16).min(self.image.image.len());
        &self.image.image[start..end]
    }

    fn unit_slice(&self, paragraph: i64, range: Range<usize>) -> Vec<MInsn> {
        decode(&self.segment(paragraph)[range.clone()], range.start as i64, &[])
    }

    fn located_spans(&self, paragraph: i64) -> Vec<(i64, i64)> {
        let mut spans = Vec::new();
        for (start, stop) in exe::procedure_spans(self.segment(paragraph), 0x10000) {
            if spans.last().is_none_or(|&(_, end)| start >= end) {
                spans.push((start, stop));
            }
        }
        spans
    }

    fn span_at(&self, paragraph: i64, addr: i64) -> Vec<MInsn> {
        let (start, stop) = self.located_spans(paragraph).into_iter()
            .find(|&(start, stop)| (start..stop).contains(&addr)).unwrap();
        self.unit_slice(paragraph, start as usize..stop as usize)
    }

    fn sweep_streams(&self, paragraph: i64) -> Vec<Vec<MInsn>> {
        let split = exe::split_main(&self.main.instructions, true).unwrap();
        let relocs = self.image.relocs.iter().filter_map(|&(holder, offset)| {
            (holder == paragraph).then_some(offset)
        }).collect();
        let segment = self.segment(paragraph);
        std::iter::once(self.main.instructions[split.body].to_vec())
            .chain(self.located_spans(paragraph).into_iter().map(|(start, stop)| {
                disassemble_rs(&segment[start as usize..stop as usize], start, &relocs)
            })).collect()
    }
}

fn position(insns: &[MInsn], address: i64) -> i64 {
    insns.iter().position(|insn| insn.addr == address).unwrap() as i64
}

fn probe_context(helpers: HashMap<i64, String>) -> ProbeCtx {
    ProbeCtx {
        helper_names: helpers, span_starts: Default::default(), ret_bytes: Default::default(),
        cross_bytes: None, helpers_id: 0, starts_id: 0, ret_id: 0, cross_id: None,
    }
}

mod linked_parameters {
    use super::*;
    use std::collections::HashSet;
    use tpdecomp_rs::model::ParamSlotMirror;
    use tpdecomp_rs::param_recovery::recover_parameters;
    use tpdecomp_rs::s3::{unit_caller_shapes, PopsMaps};

    type CallerEvidence = (Vec<i64>, Vec<Vec<(String, i64)>>);

    fn bodies(paragraph: i64) -> HashMap<i64, Vec<MInsn>> {
        let game = otchlan();
        let relocations = game.image.relocs.iter().filter_map(|&(holder, offset)| {
            (holder == paragraph).then_some(offset)
        }).collect();
        let segment = game.segment(paragraph);
        exe::analyse_linked_code(&game.image, paragraph).unwrap().spans.into_iter()
            .map(|(start, end)| {
                (start, disassemble_rs(&segment[start as usize..end as usize], start, &relocations))
            }).collect()
    }

    fn main_verified(game: &Otchlan) -> Vec<MInsn> {
        let main = &game.main;
        let split = exe::split_main(&main.instructions, true).unwrap();
        let pre = exe::pre_entry_layout(&main.pre_entry, &main.pre_entry_relocs);
        pre.verified_instructions().chain(&main.instructions[split.body]).cloned().collect()
    }

    fn long_globals() -> &'static HashSet<i64> {
        static GLOBALS: OnceLock<HashSet<i64>> = OnceLock::new();
        GLOBALS.get_or_init(|| {
            use tpdecomp_rs::s5::{var_core, LayoutFlags};
            let game = otchlan();
            let data = game.image.reloc_targets().into_iter().max().unwrap();
            let size = (game.image.ss - data) * 16;
            let flags = LayoutFlags { conservative_bytes: false, scalar_bytes: true, scalar_run_max: 32, runtime_evidence: false };
            var_core(&main_verified(game), &[], size, &game.helpers, &flags).unwrap()
                .into_iter().filter_map(|(kind, offset, _)| (kind == "longint").then_some(offset)).collect()
        })
    }

    fn callers(paragraph: i64, units: &HashMap<i64, Vec<MInsn>>) -> HashMap<i64, CallerEvidence> {
        let game = otchlan();
        let mut returns = HashMap::new();
        let mut far = HashMap::new();
        let mut streams = Vec::new();
        let mut ordered: Vec<_> = units.iter().collect();
        ordered.sort_unstable_by_key(|(&start, _)| start);
        for (&start, body) in ordered {
            let (pops, is_far) = match body.last().unwrap().raw.as_slice() {
                [0xcb] => (0, true),
                &[0xca, lo, hi] => (i64::from(u16::from_le_bytes([lo, hi])), true),
                raw => {
                    assert_ne!(paragraph, 0x17c6, "{start:04x}: malformed far return {raw:02x?}");
                    (0, false)
                }
            };
            returns.insert(start, pops);
            far.insert(start, is_far);
            streams.push(("unit".into(), body.clone()));
        }
        streams.push(("main".into(), main_verified(game)));
        let system = game.main.system_segment.unwrap();
        let maps = PopsMaps {
            paragraph, system_seg: system,
            unit_rets: exe::unit_return_map(&game.image, &[0xcfb, 0xd57, 0x13ed, 0x17c6, 0x1b44, 0x1b4c, 0x1cdd])
                .into_iter().collect(),
            pre_rets: exe::pre_entry_return_map(&game.main.pre_entry).into_iter().collect(),
            helper_pops: helpers::shape_offsets(game.segment(system)).into_iter()
                .map(|(offset, helper)| (offset, helper.pops)).collect(),
        };
        unit_caller_shapes(paragraph, units, &returns, &far, &streams, &maps)
    }

    fn split(start: i64, body: &[MInsn]) -> (exe::SpanShell, &[MInsn]) {
        let shell = exe::split_span_shell(body, start, body.last().unwrap().end(), otchlan().main.system_segment).unwrap();
        let from = body.partition_point(|insn| insn.addr < shell.local_end);
        let to = body.partition_point(|insn| insn.addr < shell.epilogue);
        (shell, &body[from..to])
    }

    fn declaration(slots: &[ParamSlotMirror]) -> Vec<(i64, i64, bool, &str)> {
        slots.iter().map(|slot| (slot.offset, slot.size, slot.is_var, slot.typename.as_str())).collect()
    }

    #[test]
    fn recover_unit_far_params() {
        for (paragraph, start, pushes, want) in [
            (0xd57, 0x1b83, [4], (6, 4, false, "string")),
            (0x13ed, 0x3cfb, [2], (6, 2, false, "Byte")),
        ] {
            let unit = bodies(paragraph);
            let full = &unit[&start];
            assert!(exe::frame_of(full).param_bytes > 0);
            let tail = full.last().unwrap();
            let &[0xca, lo, hi] = tail.raw.as_slice() else { panic!("{start:04x}: {tail:?}") };
            let ret = i64::from(u16::from_le_bytes([lo, hi]));
            let stop = full.partition_point(|insn| insn.addr < tail.addr - 1);
            let (slots, _) = recover_parameters(&full[2..stop], ret, true, &pushes,
                &Default::default(), &Default::default(), &[]).unwrap();
            assert_eq!(declaration(&slots), [want], "{start:04x}");
        }
    }

    #[test]
    fn recover_1f34_mixed_params() {
        let unit = bodies(0xd57);
        let full = &unit[&0x1f34];
        let tail = full.last().unwrap();
        assert_eq!(tail.raw, [0xca, 0x0c, 0]);
        assert_eq!(exe::frame_of(full).param_bytes, 12);
        let stop = full.partition_point(|insn| insn.addr < tail.addr - 1);
        let body = &full[2..stop];
        let mut pushes = vec![12; 39];
        let recover = |pushes: &[i64]| recover_parameters(body, 12, true, pushes, long_globals(), &otchlan().helpers, &[]);
        let (slots, reason) = recover(&pushes).unwrap();
        assert_eq!(declaration(&slots), [
            (14, 4, false, "string"), (12, 2, false, "Word"),
            (10, 2, false, "Byte"), (6, 4, true, "string"),
        ]);
        assert!(reason.contains("Byte@10"), "{reason}");
        pushes.push(8);
        assert!(recover(&pushes).unwrap_err().contains("pushes 8"));
        let mut probe = probe_context(Default::default());
        probe.span_starts = unit.keys().copied().collect();
        probe.ret_bytes = [(0x1f34, 12)].into();
        let site = &unit[&0x083e];
        let (target, arguments, len) = m1::call_with_args(site, &probe, position(site, 0x08da), None, false, 0).unwrap();
        let kinds: Vec<_> = arguments.iter().map(|&(kind, _, _)| kind).collect();
        assert_eq!((target, len), (0x1f34, 23));
        assert_eq!(kinds, ["far", "word", "word", "far"]);
    }

    #[test]
    fn recover_2c8e_hole_from_caller_pushes() {
        let unit = bodies(0x17c6);
        let full = &unit[&0x2c8e];
        assert_eq!(exe::frame_of(full).param_bytes, 16);
        let evidence = callers(0x17c6, &unit);
        let (totals, shapes) = &evidence[&0x2c8e];
        assert_eq!(totals, &[16]);
        assert_eq!(shapes, &[vec![("far".into(), 2); 4]]);
        let extent = exe::analyse_linked_code(&otchlan().image, 0x17c6).unwrap().spans;
        let expected_end = extent.iter().find(|&&(start, _)| start == 0x2c8e).unwrap().1;
        assert_eq!((full[0].addr, full.last().unwrap().end()), (0x2c8e, expected_end));
        let (shell, middle) = split(0x2c8e, full);
        assert_eq!((shell.check_offset, shell.local_bytes, shell.return_bytes, shell.far),
            (Some(0x530), 1028, 16, true));
        assert_eq!(shell.local_end - shell.check_end, 4);
        assert!(shell.epilogue > shell.local_end);
        assert_eq!(exe::frame_of(middle).params, [(18, 4), (14, 4), (6, 4)]);
        let (slots, reason) = recover_parameters(middle, shell.return_bytes, shell.far, totals,
            long_globals(), &otchlan().helpers, shapes).unwrap();
        assert_eq!(declaration(&slots), [
            (18, 4, false, "string"), (14, 4, false, "string"), (10, 4, false, "Pointer"), (6, 4, true, "Word"),
        ]);
        assert!(reason.contains("unused-ptr@10"), "{reason}");
        assert_eq!(tpdecomp_rs::unit_text::parameter_declarations(&slots, false, &Default::default()),
            "(A0: string; A1: string; A2: Pointer; var A3: Word)");
        let temps = s1a::frame_temp_bytes(&slots);
        assert_eq!(temps, 512);
        assert_eq!(shell.local_bytes - temps, 516);
    }

    #[test]
    fn unit_recovery_chain_counts() {
        let unit = bodies(0xd57);
        let evidence = callers(0xd57, &unit);
        for (start, count, expected) in [
            (0x1f34, 40, &[(14, 4, false, "string"), (12, 2, false, "Word"), (10, 2, false, "Byte"),
                (6, 4, true, "string")][..]),
            (0x1a17, 49, &[(6, 4, false, "string")][..]),
            (0x0573, 11, &[(14, 4, false, "string"), (10, 4, false, "string"), (6, 4, true, "string")][..]),
            (0x47f5, 42, &[(14, 2, false, "Boolean"), (10, 4, false, "string"), (6, 4, true, "string")][..]),
            (0x55ca, 2, &[(14, 4, false, "string"), (10, 4, true, "Byte"), (6, 4, true, "Word")][..]),
        ] {
            let (totals, shapes) = &evidence[&start];
            let (shell, body) = split(start, &unit[&start]);
            assert_eq!(totals.len(), count, "{start:04x}");
            assert!(totals.iter().all(|&total| total == shell.return_bytes), "{start:04x}: {totals:?}");
            let (slots, _) = recover_parameters(body, shell.return_bytes, shell.far, totals,
                long_globals(), &otchlan().helpers, shapes).unwrap();
            assert_eq!(declaration(&slots), expected, "{start:04x}");
        }
    }

    #[test]
    fn partition_frame_locals_names_exact_strings() {
        let unit = bodies(0x17c6);
        let full = &unit[&4];
        assert_eq!(exe::frame_of(full).param_bytes, 4);
        let extent = exe::analyse_linked_code(&otchlan().image, 0x17c6).unwrap().spans;
        let end = extent.iter().find(|&&(start, _)| start == 4).unwrap().1;
        assert_eq!((full[0].addr, full.last().unwrap().end()), (4, end));
        let (shell, body) = split(4, full);
        assert_eq!((shell.local_bytes, shell.return_bytes, shell.far), (1798, 4, true));
        let evidence = callers(0x17c6, &unit);
        let (totals, shapes) = &evidence[&4];
        assert_eq!(totals.iter().copied().collect::<std::collections::BTreeSet<_>>(), [4].into());
        let (slots, _) = recover_parameters(body, shell.return_bytes, shell.far, totals,
            long_globals(), &otchlan().helpers, shapes).unwrap();
        assert_eq!(slots.iter().map(|slot| (slot.offset, slot.size, slot.typename.as_str())).collect::<Vec<_>>(),
            [(6, 4, "string")]);
        let temps = s1a::frame_temp_bytes(&slots);
        assert_eq!(temps, 256);
        let (decls, names) = partition_locals(body, shell.local_bytes, temps, &FrameEvidence::default()).unwrap();
        assert_eq!(decls.iter().map(|(name, kind, _)| (name.as_str(), kind.as_str())).collect::<Vec<_>>(), [
            ("L257", "Byte"), ("Pad1", "Byte"), ("L514", "string"), ("L770", "string"),
            ("Pad2", "array[0..253] of Byte"), ("Pad3", "Byte"), ("L1026", "Byte"), ("L1282", "string"),
            ("Pad4", "array[0..255] of Byte"), ("L1540", "Word"), ("L1541", "Byte"), ("Pad5", "array[0..256] of Byte"),
        ]);
        assert_eq!(decls.iter().map(|(_, _, size)| size).sum::<i64>(), 1542);
        assert_eq!(names, [
            (257, "L257", "byte"), (514, "L514", "string"), (770, "L770", "string"),
            (1026, "L1026", "byte"), (1282, "L1282", "string"), (1540, "L1540", "word"), (1541, "L1541", "byte"),
        ].into_iter().map(|(depth, name, kind)| (depth, (name.into(), kind.into())))
            .collect::<tpdecomp_rs::frame_layout::LocalNames>());
        assert_eq!(partition_locals(&[], 0, 0, &FrameEvidence::default()), Some(Default::default()));
        assert!(partition_locals(&[], -2, 0, &FrameEvidence::default()).is_none());
    }
}

#[test]
fn ptr_str_assign_through_pointer() {
    let shape = decode(
        b"\xbf\x00\x00\x0e\x57\xc4\x3e\x50\x00\x81\xc7\x01\x00\x06\x57\xb8\x1c\x00\x50\x9a\x16\x07\x07\x00",
        0, &[22],
    );
    let helpers = [(0x716, "str_insert".into())].into();
    assert_eq!(s1a::ptr_str_assign(&shape, 0, &helpers), Some((0x50, 1, 0, 28, 24)));
    assert_eq!(s1a::ptr_str_assign(&shape, 1, &helpers), None);
    assert_eq!(s1a::ptr_str_assign(&shape[..shape.len() - 1], 0, &helpers), None);
    assert_eq!(s1a::ptr_str_assign(&shape, 0, &Default::default()), None);
    let game = otchlan();
    let insns = game.unit_slice(0xd57, 0x15f..0x535);
    for (address, expected) in [
        (0x321, (0x304c, 9, 0xd3, 28, 24)), (0x339, (0x304c, 0, 0xda, 8, 20)),
        (0x34d, (0x3050, 9, 0xe1, 28, 24)), (0x365, (0x3050, 0, 0xe5, 8, 20)),
    ] {
        assert_eq!(s1a::ptr_str_assign(&insns, position(&insns, address), &game.helpers), Some(expected));
    }
}

#[test]
fn lea_str_arm_and_assign_shapes() {
    let arm = decode(b"\x8d\xbe\x00\xff\x16\x57", 0, &[]);
    assert_eq!(m1::lea_str_arm(&arm, 0), Some((0x100, 6)));
    assert_eq!(m1::lea_str_arm(&arm, 1), None);
    let mut shape = decode(b"\xbf\x00\x00\x0e\x57", 0, &[]);
    // The hand fixture deliberately reuses the arm's addresses.
    shape.extend(arm);
    shape.extend(decode(b"\xb8\xff\x00\x50\x9a\x84\x0a\xae\x1b", 12, &[19]));
    let ctx = probe_context([(0xa84, "str_insert".into())].into());
    assert!(matches!(m1::lea_str_assign(&shape, &ctx, 0), Some((AsgArm::Lit(0), AsgArm::Lea(0x100), 0xff, 20))));
    assert!(m1::lea_str_assign(&shape, &ctx, 1).is_none());
    let game = otchlan();
    let span = game.span_at(0xd57, 0x14c6);
    let ctx = probe_context(game.helpers.clone());
    assert!(matches!(m1::lea_str_assign(&span, &ctx, position(&span, 0x14c6)),
        Some((AsgArm::Lit(5204), AsgArm::Lea(768), 0xff, 20))));
}

#[test]
fn param_copy_sequence_drops() {
    let seq = b"\x8d\xbe\x00\xff\xc5\x76\x0e\xac\xaa\x91\x30\xed\xf3\xa4";
    let insns = decode(seq, 0, &[]);
    let matched = Some((14, 0x100, 14, 7, None));
    assert_eq!(s1a::param_copy_sequence(&insns, 0), matched);
    assert_eq!(s1a::param_copy_sequence(&insns, 1), None);
    let mut shifted = insns.clone();
    shifted[0] = decode(b"\x8d\xbe\xfe\xfe", 0, &[]).remove(0);
    assert_eq!(s1a::param_copy_sequence(&shifted, 0), Some((14, 0x102, 14, 7, None)));
    let clamped = decode(b"\x8d\x7e\xf2\xc5\x76\x0a\xac\x3c\x0c\x72\x02\xb0\x0c\xaa\x91\x30\xed\xf3\xa4", 0, &[]);
    assert_eq!(s1a::param_copy_sequence(&clamped, 0), Some((10, 0xe, 19, 10, Some(12))));
    assert_eq!(s1a::param_copy_sequence(&clamped, 1), None);
    let mut mismatched = clamped;
    mismatched[5] = decode(b"\xb0\x0d", 11, &[]).remove(0);
    assert_eq!(s1a::param_copy_sequence(&mismatched, 0), None);
    let mut trailed = insns.clone();
    trailed.extend(decode(b"\x8e\xdb\x68\x00\xfa\x9a\x8a\x02\x34\x1a", 14, &[22]));
    assert_eq!(s1a::param_copy_sequence(&trailed, 0), matched);
    let mut poisoned = insns;
    poisoned[3].reloc = true;
    assert_eq!(s1a::param_copy_sequence(&poisoned, 0), None);
    let game = otchlan();
    let body = game.unit_slice(0xd57, 0x573..0x6c5);
    assert_eq!(s1a::param_copy_sequence(&body, position(&body, 0x589)), matched);
    assert_eq!(s1a::param_copy_sequence(&body, position(&body, 0x597)), Some((10, 0x200, 14, 7, None)));
    assert_eq!(s1a::param_copy_sequence(&game.unit_slice(0x13ed, 0x365b..0x3680), 0),
        Some((10, 0x102, 14, 7, None)));
}

#[test]
fn indexed_assign_through_scaled_index() {
    let shape = decode(
        b"\xbf\x00\x00\x0e\x57\x8a\x86\xff\xfe\x30\xe4\xba\x1f\x00\xf7\xe2\x8b\xf8\
          \x81\xc7\x7b\x45\x1e\x57\xb8\x1e\x00\x50\x9a\x84\x0a\xae\x1b", 0, &[31],
    );
    let helpers = [(0xa84, "str_insert".into())].into();
    assert_eq!(s1a::indexed_str_assign(&shape, 0, &helpers), Some((0, ("local", 0x101), 31, 0x457b, 30, 33)));
    assert_eq!(s1a::indexed_str_assign(&shape, 1, &helpers), None);
    let game = otchlan();
    let body = game.unit_slice(0x17c6, 0x2c6..0x386);
    assert_eq!(s1a::indexed_str_assign(&body, position(&body, 0x320), &game.helpers),
        Some((0x2c2, ("local", 0x101), 31, 0x457b, 30, 33)));
}

#[test]
fn str_num_call_matches_game_sites() {
    let game = otchlan();
    let ctx = probe_context(game.helpers.clone());
    let body = game.unit_slice(0x17c6, 0x1570..0x180a);
    assert!(matches!(m1::str_num_call(&body, &ctx, position(&body, 0x15d4)),
        Some((NumValue::Mem(false, "local", 0x302, 2), ("lea", 0x300), 0xff, _))));
    let body = game.unit_slice(0x17c6, 0x2ef6..0x367d);
    assert!(matches!(m1::str_num_call(&body, &ctx, position(&body, 0x2f74)),
        Some((NumValue::Mem(false, "local", 0x201, 1), _, _, _))));
    let (start, _) = mz::main_segment(&game.image);
    let body = decode(&game.image.image[start as usize + 0x7a40..start as usize + 0x7a80], 0x7a40, &[]);
    assert!(matches!(m1::str_num_call(&body, &ctx, position(&body, 0x7a5f)),
        Some((NumValue::Mem(true, "local", 2, 1), ("lea", 22), 9, _))));
}

#[test]
fn frame_array_arm_shape() {
    let mut body = decode(b"\x8a\x46\xfe\x30\xe4\xba\x51\x00\xf7\xe2\x8b\xf8\x8d\xbb\x51\xf9", 0x300, &[]);
    assert_eq!(m1::frame_array_arm(&body, 0), Some((0x6af, 81, ("local", 2), 6)));
    assert_eq!(m1::frame_array_arm(&body[1..], 0), None);
    body[0] = decode(b"\xa0\xda\x00", 0x300, &[]).remove(0);
    assert_eq!(m1::frame_array_arm(&body, 0), Some((0x6af, 81, ("global", 0xda), 6)));
    let main = &otchlan().main;
    let body = disassemble_rs(&main.pre_entry[0x4e2..0x921], 0x4e2, &main.pre_entry_relocs);
    assert_eq!(m1::frame_array_arm(&body, position(&body, 0x5bd)), Some((0x6af, 81, ("local", 2), 6)));
    assert_eq!(m1::frame_array_arm(&body, position(&body, 0x74f)), Some((0x69b, 9, ("local", 4), 6)));
}

#[test]
fn sweep_frame_caps_and_sized_partition() {
    let game = otchlan();
    let body = game.span_at(0xd57, 0x52c6);
    let caps = s2::sweep_frame_caps(&body, &game.helpers);
    assert_eq!(caps.get(&16), Some(&12));
    let body = body.into_iter().filter(|insn| (0x52c0..0x5420).contains(&insn.addr)).collect::<Vec<_>>();
    let evidence = FrameEvidence { caps: caps.into_iter().collect(), ..Default::default() };
    let (decls, _) = partition_locals(&body, 0x200, 0, &evidence).unwrap();
    assert!(decls.contains(&("L16".into(), "string[12]".into(), 13)));
}

#[test]
fn partition_fit_sized_string() {
    let body = decode(b"\x8b\x86\xf8\xfe\x8b\x86\x06\xff\x8d\xbe\xfc\xfe", 0, &[]);
    let evidence = FrameEvidence { operations: [0x104].into(), ..Default::default() };
    let decl = ("L260".into(), "string[9]".into(), 10);
    let (decls, names) = partition_locals(&body, 0x108, 0, &evidence).unwrap();
    assert!(decls.contains(&decl));
    assert_eq!(names[&0x104], ("L260".into(), "string".into()));
    assert_eq!(names[&0xfa].1, "word");
    assert_eq!(names[&0x108].1, "word");
    let (without, _) = partition_locals(&body, 0x108, 0, &Default::default()).unwrap();
    assert!(!without.contains(&decl));
}

#[test]
fn frame_text_partition() {
    let game = otchlan();
    let body = game.span_at(0x13ed, 0x390b);
    let files = s2::sweep_frame_files(&body, &game.helpers);
    assert_eq!(files, [0x102].into());
    let body = body.into_iter().filter(|insn| (0x3905..0x3a15).contains(&insn.addr)).collect::<Vec<_>>();
    let evidence = FrameEvidence { files: files.into_iter().collect(), ..Default::default() };
    let (decls, names) = partition_locals(&body, 0x302, 0, &evidence).unwrap();
    assert!(decls.contains(&("L258".into(), "Text".into(), 256)));
    assert_eq!(names[&0x102], ("L258".into(), "text".into()));
    assert_eq!(decls.iter().map(|(_, _, bytes)| bytes).sum::<i64>(), 0x302);
}

#[test]
fn callarg_depths_evidence_strings() {
    let game = otchlan();
    let body = game.span_at(0xd57, 0x5caa);
    let starts = game.located_spans(0xd57).into_iter().map(|(start, _)| start).collect();
    assert!(s2::sweep_callarg_strings(&body, &starts, &[(0x47f5, 10)].into(), Some(0xd57), None).contains(&0x204));
    assert!(s2::sweep_callarg_strings(&body, &Default::default(), &Default::default(), Some(0xd57), None).is_empty());
}

#[test]
fn partition_carves_use_only_shallow_string() {
    let game = otchlan();
    let body = disassemble_rs(&game.main.pre_entry[0x9029..0x9289], 0x9029, &game.main.pre_entry_relocs);
    let caps = s2::sweep_frame_caps(&body, &game.helpers);
    assert_eq!(caps, [(74, 70)].into());
    let operations = s2::sweep_string_op_depths(&body, &game.helpers);
    assert_eq!(operations, [74, 146].into());
    let evidence = FrameEvidence {
        caps: caps.into_iter().collect(), operations: operations.into_iter().collect(), ..Default::default()
    };
    let (decls, names) = partition_locals(&body, 0x292, 0, &evidence).unwrap();
    assert!(decls.contains(&("L146".into(), "string[71]".into(), 72)));
    assert_eq!(names[&146], ("L146".into(), "string".into()));
}

#[test]
fn table_bounds_and_uses_shapes() {
    let scope = Some("17c6:02c6".to_owned());
    let other = Some("0000:0000".to_owned());
    let mut byte_cmp = decode(b"\x80\xbe\xff\xfe\x0a\x75\xd3", 0, &[]);
    byte_cmp[1].branch_target = Some(0x2f3);
    assert_eq!(s1a::sweep_table_bounds(&byte_cmp, scope.clone()), [((scope.clone(), "local".into(), 0x101), 10)].into());
    assert!(s1a::sweep_table_bounds(&byte_cmp, Some("main".into())).is_empty());
    assert!(s1a::sweep_table_bounds(&byte_cmp[..1], other.clone()).is_empty());
    let mut word_cmp = decode(b"\x83\x3e\x64\x00\x09\x75\xf0", 0, &[]);
    word_cmp[1].branch_target = Some(0);
    assert_eq!(s1a::sweep_table_bounds(&word_cmp, scope.clone()), [((scope.clone(), "global".into(), 0x64), 9)].into());
    let chain = decode(b"\x8a\x86\xff\xfe\x30\xe4\xba\x1f\x00\xf7\xe2\x8b\xf8\x81\xc7\x7b\x45", 0, &[]);
    assert_eq!(s1a::sweep_table_uses(&chain, scope.clone()), [((scope.clone(), "local", 0x101), 31, Some(0x457b), 6)]);
    assert_eq!(s1a::sweep_table_uses(&chain[..5], other.clone()), [((other, "local", 0x101), 31, None, 5)]);
    for (raw, index, stride, base, count) in [
        (b"\x8b\x3e\x64\x00\xd1\xe7\x89\x85\x50\x00".as_slice(), 0x64, 2, None, 2),
        (b"\xa0\x64\x00\x30\xe4\x8b\xf8\xd1\xe7\x89\x95\x50\x00", 0x64, 2, None, 4),
        (b"\x8b\x3e\x78\x00\xd1\xe7\xd1\xe7\x89\x85\x50\x00", 0x78, 4, None, 3),
        (b"\x8b\x3e\x6e\x00\x8b\xf7\xd1\xe7\x01\xf7\xc6\x85\x50\x00\x01", 0x6e, 3, None, 4),
        (b"\x8b\x3e\x64\x00\xd1\xe7\x81\xc7\x50\x00", 0x64, 2, Some(0x50), 3),
    ] {
        assert_eq!(s1a::sweep_table_uses(&decode(raw, 0, &[]), scope.clone()),
            [((scope.clone(), "global", index), stride, base, count)]);
    }
}

#[test]
fn arith_guard_text_roles() {
    let names = [(0x25d, ("B025D".into(), "shortint".into())), (0x19e, ("G019E".into(), "integer".into()))].into();
    let add = || ("add".into(), 0x25d, 735, 0x19e, "jg".into(), 0x100, 13);
    let double = || ("dbl".into(), 0x25d, 735, 0x19e, "jle".into(), 0x100, 17);
    for (shape, role, prefix, expected) in [
        (add(), "true", "", "G019E < B025D + 735"), (add(), "false", "", "G019E >= B025D + 735"),
        (double(), "true", "", "G019E >= B025D + 735 + B025D"),
        (double(), "false", "", "G019E < B025D + 735 + B025D"),
        (add(), "true", "P", "PG019E < PB025D + 735"),
    ] {
        assert_eq!(s1a::arith_guard_text(shape, role, &names, prefix).as_deref(), Some(expected));
    }
    let mut miss = add();
    miss.4 = "jmp".into();
    assert_eq!(s1a::arith_guard_text(miss, "true", &names, ""), None);
    let mut word_names = names;
    word_names.get_mut(&0x25d).unwrap().1 = "word".into();
    assert_eq!(s1a::arith_guard_text(add(), "true", &word_names, ""), None);
}

#[test]
fn str_chain_arg_call_shapes() {
    use tpdecomp_rs::span::Val;

    fn fields(value: &Val) -> &[Val] {
        let Val::Tuple(parts) = value else { panic!("unexpected chain part: {value:?}") };
        parts
    }
    let mut ctx = probe_context([
        (0xaa8, "str_copy_fn".into()), (0xa6a, "str_copy".into()), (0xae9, "str_append".into()),
    ].into());
    ctx.span_starts = [0x1008].into();
    ctx.ret_bytes = [(0x1008, 8)].into();
    let copies = b"\x8d\xbe\xe2\xfd\x16\x57\x8d\xbe\xe6\xfe\x16\x57\xb8\x01\x00\x50\xb8\x04\x00\x50\x9a\xa8\x0a\xae\x1b\
                   \x8d\xbe\xe2\xfc\x16\x57\x8d\xbe\xe6\xfe\x16\x57\xb8\x05\x00\x50\xb8\x09\x00\x50\x9a\xa8\x0a\xae\x1b\xe8\xd3\x0f";
    let body = decode(copies, 0, &[]);
    let (target, args, len) = m1::str_chain_arg_call(&body, &ctx, 0, None).unwrap();
    assert_eq!((target, len), (0x1008, copies.len() as i64));
    assert_eq!(args.iter().map(|(temp, _)| *temp).collect::<Vec<_>>(), [0x21e, 0x31e]);
    assert!(matches!(&fields(&args[0].1[0])[1], Val::Str(core) if core == "copyfn"));
    for (arg, index) in args.iter().zip([1, 5]) {
        let inputs = fields(&fields(&arg.1[0])[2]);
        assert!(matches!(fields(&inputs[1])[1], Val::Int(value) if value == index));
    }
    ctx.span_starts = [0x1010].into();
    ctx.ret_bytes = [(0x1010, 4)].into();
    let concat = b"\x8d\xbe\x00\xff\x16\x57\xbf\xb0\x01\x1e\x57\x9a\x6a\x0a\xae\x1b\xbf\x42\x01\x1e\x57\x9a\xe9\x0a\xae\x1b\xe8\xf3\x0f";
    let body = decode(concat, 0, &[]);
    let (target, args, len) = m1::str_chain_arg_call(&body, &ctx, 0, None).unwrap();
    assert_eq!((target, len), (0x1010, concat.len() as i64));
    assert_eq!(args.len(), 1);
    assert!(matches!(&fields(&args[0].1[0])[1], Val::Str(core) if core == "copy"));
    assert!(matches!(&fields(&args[0].1[1])[0], Val::Str(core) if core == "src"));
    ctx.helper_names.insert(0xae9, "str_eq".into());
    assert!(m1::str_chain_arg_call(&body, &ctx, 0, None).is_none());
}

#[test]
fn str_mixed_arg_call_matches_threaded_plains() {
    let raw = b"\x8d\xbe\x00\xff\x16\x57\xbf\xd8\x8f\x0e\x57\x9a\x6a\x0a\xae\x1b\xbf\xb0\x01\x1e\x57\x9a\xe9\x0a\xae\x1b\
                \x8d\xbe\x00\xfe\x16\x57\xbf\xe0\x8f\x0e\x57\x9a\x6a\x0a\xae\x1b\xbf\xb0\x01\x1e\x57\x9a\xe9\x0a\xae\x1b\
                \xbf\x42\x01\x1e\x57\xbf\x42\x01\x1e\x57\x8d\x7e\xfd\x16\x57\x9a\xbf\x5e\x57\x0d";
    let body = decode(raw, 0, &[14, 24, 40, 50, 70]);
    let key = 0xd57_5ebf;
    let mut ctx = probe_context([(0xa6a, "str_copy".into()), (0xae9, "str_append".into())].into());
    ctx.cross_bytes = Some([(key, 20)].into());
    let (target, items, _) = m1::str_mixed_arg_call(&body, &ctx, 0, None).unwrap();
    assert_eq!(target, key);
    use m1::MixedItem::{Chain, Plain};
    assert!(matches!(items.as_slice(), [Chain(0x100, _), Chain(0x200, _), Plain(..), Plain(..), Plain(..)]));
    ctx.cross_bytes = Some([(key, 16)].into());
    assert!(m1::str_mixed_arg_call(&body, &ctx, 0, None).is_none());
    let chains: Vec<_> = body[..22].iter().chain(&body[body.len() - 1..]).cloned().collect();
    ctx.cross_bytes = Some([(key, 8)].into());
    assert!(m1::str_mixed_arg_call(&chains, &ctx, 0, None).is_none());
    assert!(m1::str_chain_arg_call(&chains, &ctx, 0, None).is_some());
}

#[test]
fn decoded_scale_overflow_declines() {
    let shift = [0xD1, 0xE7]; // shl di, 1
    let shifts = decode(&shift.repeat(63), 0, &[]);
    let mut table = b"\xA0\x10\x00\x30\xE4\x8B\xF8".to_vec();
    table.extend(shift.repeat(63));
    let mut pointer = table.clone();
    pointer.extend(b"\xC4\x7D\x10");
    table.extend(b"\x81\xC7\x00\x01\x1E\x57");
    let mut mixed = b"\x8D\x7E\xF0\x16\x57".to_vec();
    mixed.extend(&table);
    mixed.extend(b"\x9A\x10\x00\x01\x00\xFF\x36\x34\x12\x9A\x30\x00\x02\x00");
    let mut ctx = probe_context([(0x10, "str_copy".into())].into());
    ctx.cross_bytes = Some([(0x20030, 6)].into());

    // The limit is representability, rather than a shorter arbitrary run cap.
    assert_eq!(m1::ifield_shifts(&shifts[..62], 0, 62), Some((1 << 62, 62)));
    assert!(m1::ifield_shifts(&shifts, 0, 63).is_none());
    assert!(m1::ptr_table_arm(&decode(&pointer, 0, &[]), 0).is_none());
    assert!(m1::str_table_arm(&decode(&table, 0, &[]), 0).is_none());
    assert!(s1a::scaled_index(&decode(&table, 0, &[]), 0, None).is_none());
    assert!(m1::str_mixed_arg_call(&decode(&mixed, 0, &[]), &ctx, 0, None).is_none());
}

fn read_helpers() -> HashMap<i64, String> {
    [(0x635, "text_read_str".into()), (0x59d, "text_readln".into()), (0x291, "io_check".into())].into()
}

#[test]
fn readln_local_call_shape() {
    let body = decode(
        b"\xbf\x52\x00\x1e\x57\x8d\xbe\x00\xff\x16\x57\xb8\xff\x00\x50\
          \x9a\x35\x06\x05\x00\x9a\x9d\x05\x05\x00\x9a\x91\x02\x05\x00", 0, &[18, 23, 28],
    );
    let helpers = read_helpers();
    assert_eq!(s1a::readln_local_call(&body, 0, &helpers), Some((0x52, 0x100, 0xff, 30)));
    assert_eq!(s1a::readln_local_call(&body[3..], 0, &helpers), None);
    let game = otchlan();
    let span = game.unit_slice(0xd57, 0x1f34..0x22fd);
    assert!(matches!(s1a::readln_local_call(&span, position(&span, 0x20c9), &game.helpers),
        Some((0x2b32, 0x306, 0xff, _))));
    let streams = game.sweep_streams(0xd57);
    let bodies: Vec<_> = streams.iter().map(Vec::as_slice).collect();
    assert!(s2::sweep_file_offsets(&bodies, &game.helpers).contains(&0x2b32));
}

#[test]
fn read_dests_evidence_capacities() {
    let body = decode(
        b"\xbf\x02\x00\x1e\x57\x8d\xbe\xfd\xfd\x16\x57\xb8\x0a\x00\x50\
          \x9a\x35\x06\x05\x00\x9a\x9d\x05\x05\x00\x9a\x91\x02\x05\x00", 0, &[18, 23, 28],
    );
    assert_eq!(s2::sweep_frame_caps(&body, &read_helpers()), [(0x203, 10)].into());
    let game = otchlan();
    let caps = tpdecomp_rs::s5::string_caps_sweep(&game.sweep_streams(0xd57), &game.helpers);
    assert_eq!(caps.get(&0x2e3a), Some(&0xff));
}
