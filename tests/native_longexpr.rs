#![cfg(not(feature = "python"))]

use std::collections::HashMap;

use tpdecomp_rs::model::{HelperMirror, ParamSlotMirror};
use tpdecomp_rs::s1a::{long_expr_chain, longexpr_funccall, FunccallCtx, LongDst, LongNode};
use tpdecomp_rs::s1b::{Engine, SpanCtx};
use tpdecomp_rs::s1b_drive::shapes;
use tpdecomp_rs::s6::{disassemble_rs, MInsn};

#[path = "support/instruction_rows.rs"]
mod instruction_rows;
#[path = "support/match_value.rs"]
#[allow(dead_code)]
mod match_value;
#[path = "support/shape_oracle.rs"]
mod shape_oracle;

// The compiler windows and source spellings from tests/test_longexpr.py.
// Keep each pytest vector independently selectable in Cargo.
const L05: &str = "b80500509a8005080031d28bc88bdaa150009903c113d38bc88bdab8e80331d22bc11bd3a35000";
const L10: &str = "b80a00509a8005070031d28bc88bdaa150009903c113d3a35000";
const L18: &str = "a15600995250b80500509a8005090031d28bc88bdaa150009903c113d3595b2bc11bd35250b80700509a8005090031d28bc88bdaa154009903c113d3595b2bc11bd3a35000";
const L19: &str = "b80500509a8005070031d28bc88bda9a8a020700030650009903c113d3a35000";
const L21: &str = "b80500509a8005090031d25250b8050050e892ff0306500099595b03c113d3a35000";
const L25: &str = "a15400050500509a8005070031d28bc88bdaa150009903c113d3a35000";
const L26: &str = "b81400509a8005070005140031d28bc88bdaa15000992bc11bd3a35000";
const L28: &str = "b80500509a8005070031d28bc88bda9a8a020700030650009903c113d3a35000";
const L29: &str = "b80500509a8005090031d25250b8050050e892ff0306500099595b03c113d3a35000";

#[test]
fn longexpr_funccall_edges() {
    let insn = |raw: &[u8], mnemonic: &str, id, branch_target| MInsn {
        addr: 0, raw: raw.to_vec(), mnemonic: mnemonic.into(), op_str: String::new(),
        reloc: false, branch_target, far_call: None, id, original: None,
    };
    let call = insn(b"\xe8\x00\x10", "call", 62, Some(0x100));
    let bare = [call.clone(), insn(b"\x31\xd2", "xor", 1503, None)];
    let fold = [call, insn(b"\x03\x06\x44\x02", "add", 8, None), insn(b"\x99", "cwd", 0, None)];
    let helpers = Default::default();
    for (code, observed, body_start, result, tail) in [
        (bare.as_slice(), true, 0x60, "Word", 5), (&bare, false, 0x200, "Word", 5),
        (&fold, true, 0x60, "Integer", 8),
    ] {
        let ctx = FunccallCtx {
            span_set: [0x100].into(), ret_of: [(0x100, 0)].into(),
            params: [(0x100, Vec::new())].into(), results: [(0x100, result.into())].into(),
            entries: if observed { [(0x50, [(0x100, "F".into())].into())].into() } else { HashMap::new().into() },
            paragraph: 0x50, body_start, cross_bytes: None,
        };
        let run = |pos| longexpr_funccall(code, pos, &helpers, &ctx);
        for pos in -1..code.len() as i64 {
            if pos != 0 {
                assert!(run(pos).is_none(), "{result} at {pos}");
                continue;
            }
            let (node, bytes) = run(pos).unwrap();
            assert_eq!(bytes, tail);
            let is_call = |node| matches!(node, LongNode::FuncCall(0x100, args) if args.is_empty());
            if result == "Word" {
                assert!(is_call(node));
            } else {
                let LongNode::Bin(op, left, right) = node else { panic!("missing folded addition") };
                assert_eq!(op, "+");
                assert!(is_call(*left));
                assert!(matches!(*right, LongNode::FMem(0x244)));
            }
        }
        let end = code.len();
        let Err(panic) = std::panic::catch_unwind(|| run(end as i64)) else {
            panic!("{result} at {end}: expected an out-of-bounds panic");
        };
        assert_eq!(
            panic.downcast_ref::<String>(),
            Some(&format!("index out of bounds: the len is {end} but the index is {end}")),
            "{result} at {end}",
        );
    }
}

#[test]
fn live_shape_parity() {
    use match_value::SweepValue;
    use shape_oracle::arg;

    let Some(mut cases) = shape_oracle::cases() else {
        return;
    };
    let calls = cases.remove("longexpr_funccall_edges").expect("missing function-call edge case");
    assert!(cases.is_empty());
    assert_eq!(calls.len(), 16);
    let mut panics = 0;
    for (index, call) in calls.into_iter().enumerate() {
        assert_eq!(call.probe, "longexpr_funccall");
        let args = &call.args;
        let rows: Vec<String> = arg(args, 0);
        let view: Vec<_> = rows.iter().map(|row| instruction_rows::instruction(row)).collect();
        let pos = arg(args, 1);
        let helpers = arg(args, 2);
        let empty_slots: HashMap<i64, [(); 0]> = arg(args, 5);
        let ctx = FunccallCtx {
            span_set: arg(args, 3),
            ret_of: arg(args, 4),
            params: empty_slots.into_keys().map(|target| (target, Vec::new())).collect(),
            results: tpdecomp_rs::shared::Shared::new(arg(args, 6)),
            entries: tpdecomp_rs::shared::Shared::new(arg(args, 7)),
            paragraph: arg(args, 8),
            body_start: arg(args, 9),
            cross_bytes: arg(args, 10),
        };
        let run = || longexpr_funccall(&view, pos, &helpers, &ctx);
        if let Some(expected) = call.panic {
            assert!(call.expected.is_none());
            assert_eq!(pos, view.len() as i64);
            let Err(panic) = std::panic::catch_unwind(run) else {
                panic!("function-call edge {index}: expected an out-of-bounds panic");
            };
            assert_eq!(panic.downcast_ref::<String>(), Some(&expected), "function-call edge {index}");
            panics += 1;
        } else {
            let mut actual = String::new();
            run().encode(&mut actual);
            assert_eq!(Some(actual), call.expected, "function-call edge {index}");
        }
    }
    assert_eq!(panics, 3);
}

fn instructions(base: i64, hex: &str) -> Vec<MInsn> {
    let raw: Vec<_> = (0..hex.len()).step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    disassemble_rs(&raw, base, &Default::default())
}

fn context(base: i64) -> SpanCtx {
    let mut ctx = SpanCtx {
        spans: vec![base], paragraph: -1, body_start: base, body_end: base + 0x200,
        rtl_safe: true, ..Default::default()
    };
    ctx.helpers.insert(0x580, helper("random_limit"));
    ctx.variables = [
        (0x50, ("I", "integer")), (0x52, ("J", "integer")),
        (0x54, ("G", "integer")), (0x56, ("H", "integer")),
        (0x58, ("W", "word")), (0x5A, ("B", "byte")),
        (0x5B, ("B2", "byte")), (0x5C, ("L", "longint")),
    ].into_iter().map(|(off, (name, kind))| (off, (name.into(), kind.into()))).collect();
    ctx
}

fn helper(name: &str) -> HelperMirror {
    HelperMirror { name: name.into(), pops: 0, framed: false, note: String::new() }
}

fn render(base: i64, hex: &str, ctx: SpanCtx, expected: &str) {
    let mut engine = Engine::new(instructions(base, hex), ctx, false);
    assert!(shapes(&mut engine, false));
    assert_eq!(engine.found.flats[&base].1, [expected]);
}

macro_rules! rendered_cases {
    ($($test:ident: $hex:expr => $line:expr;)*) => {$(
        #[test]
        fn $test() {
            render(0x3C, $hex, context(0x3C), $line);
        }
    )*};
}

rendered_cases! {
    chain_renders_l01: "a05a00988bf0d1e0d1e001f0995250b83200509a8005080031d28bc88bdaa150002dfa009903c113d3595b2bc11bd3a35000" => "  I := I - 250 + Random(50) - 5 * ShortInt(B);";
    chain_renders_l02: "a05a00988bf0d1e0d1e001f0995250b83200509a8005090031d28bc88bdaa150002dfa009903c113d305010083d200595b2bc11bd3a35000" => "  I := I - 250 + Random(50) + 1 - 5 * ShortInt(B);";
    chain_renders_l03: "a05a00988bf0d1e0d1e001f0995250b83200509a8005090031d28bc88bdaa150002dfa009903c113d305140083d200595b2bc11bd3a35000" => "  I := I - 250 + Random(50) + 20 - 5 * ShortInt(B);";
    chain_renders_l04: "a05b0030e4d1e0d1e0995250a05a0030e48bf0d1e001f0995250b80a00509a8005090031d28bc88bdaa150009903c113d3595b2bc11bd3595b2bc11bd3a35000" => "  I := I + Random(10) - 3 * B - 4 * B2;";
    chain_renders_l05: L05 => "  I := 1000 - (I + Random(5));";
    chain_renders_l06: "a05a00988bf0d1e0d1e001f0995250ff3654009a8005080031d28bc88bdaa150002dfa009903c113d3595b2bc11bd3a35000" => "  I := I - 250 + Random(G) - 5 * ShortInt(B);";
    chain_renders_l07: "b80500509a8005080031d25250a1580031d28bc88bdaa150009903c113d3595b03c113d3a35000" => "  I := I + W + Random(5);";
    chain_renders_l08: "a15600995250b80500509a8005080031d28bc88bdaa150009903c113d3595b2bc11bd38bc88bdaa15400992bc11bd3a35000" => "  I := G - (I + Random(5) - H);";
    chain_renders_l09: "a15000995250b80a00509a8005070031d2595b2bc11bd3a35000" => "  I := Random(10) - I;";
    chain_renders_l10: L10 => "  I := I + Random(10);";
    chain_renders_l11: "b80500509a8005070031d28bc88bdaa1500005fa00992bc11bd3a35000" => "  I := I + 250 - Random(5);";
    chain_renders_l13: "b80500509a8005070031d28bc88bdaa15000992bc11bd32dfa0083da00a35000" => "  I := I - Random(5) - 250;";
    chain_renders_l14: "b80500509a8005070031d28bc88bdaa150009903c113d3a35800" => "  W := I + Random(5);";
    chain_renders_l15: "a05a0030e48bf0d1e0d1e001f0995250b80a00509a8005080031d28bc88bdaa150009903c113d3595b2bc11bd3a35000" => "  I := I + Random(10) - 5 * B;";
    chain_renders_l16: "a05a0030e4d1e0995250b80a00509a8005080031d28bc88bdaa150009903c113d3595b2bc11bd3a35000" => "  I := I + Random(10) - 2 * B;";
    chain_renders_l17: "b80500509a8005080031d28bc88bdaa150009903c113d38bc88bdab818fcbaffff2bc11bd3a35000" => "  I := -1000 - (I + Random(5));";
    chain_renders_l18: L18 => "  I := G + Random(7) - (I + Random(5) - H);";
    chain_renders_l25: L25 => "  I := I + Random(G + 5);";
    chain_renders_l26: L26 => "  I := I - (Random(20) + 20);";
}

fn tree(node: &LongNode) -> String {
    match node {
        LongNode::Mem(off, op, c, width) => format!("mem {off:X} {op:?} {c} {width}"),
        LongNode::Const(c) => format!("const {c}"),
        LongNode::ByteProd(off, factor, signed) => format!("byteprod {off:X} {factor} {signed}"),
        LongNode::Random(kind, off, width, extra, add) => {
            format!("random {kind} {off:X} {width} {extra} {add}")
        }
        LongNode::Bin(op, left, right) => format!("({op} ({}) ({}))", tree(left), tree(right)),
        LongNode::HelperCall(name) => format!("helpercall {name}"),
        LongNode::FMem(off) => format!("fmem {off:X}"),
        _ => panic!("unexpected tree node"),
    }
}

#[test]
fn chain_trees() {
    let helpers = HashMap::from([(0x580, "random_limit".into())]);
    let (dst, node, size) = long_expr_chain(&instructions(0x3C, L10), 0, &helpers, None).unwrap();
    assert!(matches!(dst, LongDst::Global(0x50)));
    assert_eq!(tree(&node), "(+ (mem 50 \"\" 0 cwd) (random imm A 0 0 0))");
    assert_eq!(size as usize, L10.len() / 2);
    for (hex, expected) in [
        (L05, "(- (const 1000) ((+ (mem 50 \"\" 0 cwd) (random imm 5 0 0 0))))"),
        (L18, "(- ((+ (mem 54 \"\" 0 cwd) (random imm 7 0 0 0))) ((- ((+ (mem 50 \"\" 0 cwd) (random imm 5 0 0 0))) (mem 56 \"\" 0 cwd))))"),
        (L25, "(+ (mem 50 \"\" 0 cwd) (random mem 54 0 5 0))"),
        (L26, "(- (mem 50 \"\" 0 cwd) (random imm 14 0 0 20))"),
    ] {
        let (_, node, _) = long_expr_chain(&instructions(0x3C, hex), 0, &helpers, None).unwrap();
        assert_eq!(tree(&node), expected);
    }
}

#[test]
fn chain_declines_l12() {
    let body = instructions(0x3C, "b80500509a8005080031d28bc88bdaa150009903c113d3a35c0089165e00");
    assert!(long_expr_chain(&body, 0, &[(0x580, "random_limit".into())].into(), None).is_none());
    let mut engine = Engine::new(body, context(0x3C), false);
    assert!(shapes(&mut engine, false));
    assert!(engine.found.flats.is_empty());
}

fn check_helper_fold(hex: &str) {
    let helpers = [(0x580, "random_limit".into()), (0x28A, "ioresult".into())].into();
    let (_, node, _) = long_expr_chain(&instructions(0x3C, hex), 0, &helpers, None).unwrap();
    assert_eq!(tree(&node), "(+ ((+ (helpercall IOResult) (fmem 50))) (random imm 5 0 0 0))");
    let mut ctx = context(0x3C);
    ctx.helpers.insert(0x28A, helper("ioresult"));
    render(0x3C, hex, ctx, "  I := IOResult + I + Random(5);");
}

#[test]
fn chain_helper_fold_l19() { check_helper_fold(L19); }

#[test]
fn chain_helper_fold_l28() { check_helper_fold(L28); }

#[test]
fn chain_fold_commutes() {
    assert_eq!(L28, L19);
    assert_eq!(L29, L21);
}

fn function_context(base: i64, name: &str, slot_offset: Option<i64>, result: &str) -> SpanCtx {
    let mut ctx = context(base);
    ctx.spans = vec![0, base];
    ctx.entries.insert(-1, [(0, name.into())].into());
    ctx.own_entries = ctx.entries.clone();
    ctx.params.insert(0, slot_offset.into_iter().map(|offset| ParamSlotMirror {
        offset, size: 2, is_var: false, typename: "Word".into(),
        capacity: None, is_link: false, is_result: false,
    }).collect());
    ctx.results.insert(0, result.into());
    ctx
}

macro_rules! value_call_cases {
    ($($test:ident: $base:expr, $hex:expr, $name:expr, $slot:expr, $kind:expr => $line:expr;)*) => {$(
        #[test]
        fn $test() {
            render($base, $hex, function_context($base, $name, $slot, $kind), $line);
        }
    )*};
}

value_call_cases! {
    chain_value_calls_l20: 0x5A, "b80500509a80050a0031d25250b8050050e892ff31d28bc88bdaa150009903c113d3595b03c113d3a35000", "FW", Some(4), "Word" => "  I := I + FW(5) + Random(5);";
    chain_value_calls_l22: 0x5A, "b80500509a80050a0031d25250b80500500ee891ff31d28bc88bdaa150009903c113d3595b03c113d3a35000", "FF", Some(6), "Word" => "  I := I + FF(5) + Random(5);";
    chain_value_calls_l23: 0x56, "b80500509a8005090031d25250e89aff31d28bc88bdaa150009903c113d3595b03c113d3a35000", "FZ", None, "Word" => "  I := I + FZ + Random(5);";
    chain_value_calls_l21: 0x5A, L21, "FI", Some(4), "Integer" => "  I := FI(5) + I + Random(5);";
    chain_value_calls_l27: 0x5A, "b80500509a8005090031d25250b8050050e892ff2b06500099595b03c113d3a35000", "FI", Some(4), "Integer" => "  I := FI(5) - I + Random(5);";
    chain_value_calls_l29: 0x5A, L29, "FI", Some(4), "Integer" => "  I := FI(5) + I + Random(5);";
}

#[test]
fn chain_integer_call_leaf() {
    let mut ctx = function_context(0x5A, "FI", Some(4), "Integer");
    ctx.variables.insert(0x5C, ("W2".into(), "word".into()));
    render(0x5A, "b80500509a8005090031d25250b8050050e892ff99595b03c113d3a35c00",
        ctx, "  W2 := FI(5) + Random(5);");
}
