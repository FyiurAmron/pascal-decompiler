use std::collections::{HashMap, HashSet};
use std::panic::catch_unwind;
use std::sync::OnceLock;

use indexmap::IndexMap;
use serde::{de::DeserializeOwned, Deserialize};
use tpdecomp_rs::model::{ParamSlotMirror, SigMin};
use tpdecomp_rs::span::Val;
use tpdecomp_rs::{s1a, s1b_help};

#[path = "write_groups.rs"]
mod write_groups;
#[path = "typed_operands.rs"]
mod typed_operands;

#[path = "../support/fixture_value.rs"]
#[allow(dead_code)]
mod fixture_value;
#[path = "../support/match_value.rs"]
#[allow(dead_code)]
mod match_value;
use match_value::{List, SweepValue};

fn live_oracle<T: DeserializeOwned>() -> Option<T> {
    std::env::var_os("TPDECOMP_TEST_NATIVE_ORACLE").map(|path| {
        let json = std::fs::read(path).expect("read helper oracle");
        serde_json::from_slice(&json).expect("decode helper oracle")
    })
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum NativeFailure {
    UnknownArithmeticOp,
    EmptySubscript,
    Unsubscriptable,
    MissingRealExponent,
}

fn check_failure(expected: NativeFailure, run: impl FnOnce() + std::panic::UnwindSafe) {
    let panic = catch_unwind(run).expect_err("expected a native panic");
    let message = panic.downcast_ref::<String>().map(String::as_str)
        .or_else(|| panic.downcast_ref::<&str>().copied()).unwrap();
    let actual = match message {
        "unknown arith op" => NativeFailure::UnknownArithmeticOp,
        "empty subscript" => NativeFailure::EmptySubscript,
        "unsubscriptable" => NativeFailure::Unsubscriptable,
        "index out of bounds: the len is 0 but the index is 0" => NativeFailure::MissingRealExponent,
        _ => panic!("unexpected failure: {message}"),
    };
    assert_eq!(actual, expected);
}

fn names<const N: usize>(
    rows: [(i64, &str, &str); N],
) -> impl Iterator<Item = (i64, (String, String))> {
    rows.map(|(offset, name, kind)| (offset, (name.into(), kind.into()))).into_iter()
}

#[test]
fn long_imm_battery() {
    for (raw, width, expected) in [
        (b"\x83\x7e\xfc\x05\x00".as_slice(), 9, None),
        (b"\x83\x7e\xfc\x05", 1, None),
        (b"\x83\x7e\xfc\xff", 1, None),
        (b"\x83\x7e\xfc\x80", 1, None),
        (b"\x81\x7e\xfc\x34\x12\x00", 9, None),
        (b"\x81\x7e\xfc\x34\x12", 2, None),
        (b"\x81\x7e\xfc\x00\x80", 2, None),
        (b"\x81\x7e\xfc\xff\x7f", 2, None),
        (b"\x83\xbe\x00\xff\x80", 1, Some(-128)),
        (b"\x81\xbe\x00\xff\x00\x80", 2, Some(-32768)),
        (b"\x90", 1, None),
        (b"", 2, None),
    ] {
        assert_eq!(s1a::long_imm(raw, width), expected, "{raw:02x?}, {width}");
    }
}

#[test]
fn array_element_battery() {
    assert_eq!(s1b_help::array_element(&IndexMap::new(), 5), None);
    let ranges = [(0, ("A".into(), 10)), (5, ("B".into(), 10))].into();
    for (offset, expected) in [
        (0, Some(("A", 0))), (4, Some(("A", 4))), (5, Some(("A", 5))),
        (7, Some(("A", 7))), (9, Some(("A", 9))), (10, Some(("B", 5))),
        (14, Some(("B", 9))), (15, None), (-1, None),
    ] {
        assert_eq!(s1b_help::array_element(&ranges, offset), expected.map(|(name, index)| (name.into(), index)));
    }
    let reverse_ranges = [(5, ("B".into(), 10)), (0, ("A".into(), 10))].into();
    for offset in [5, 7, 9] {
        assert_eq!(s1b_help::array_element(&reverse_ranges, offset), Some(("B".into(), offset - 5)));
    }
}

#[test]
fn param_slot_name_battery() {
    for index in [0, 1, 25, 26, -1, 100, 1_000_000] {
        assert_eq!(s1a::param_slot_name(index), format!("A{index}"));
    }
}

#[test]
fn s1b_param_slot_name() {
    for index in -2..30 {
        assert_eq!(s1b_help::param_slot_name(index), format!("A{index}"));
    }
}

#[test]
fn char_literal_battery() {
    for byte in (0x1e..=0x80).chain([0, 1, 255, 256, -1, 1000]) {
        let expected = match byte {
            0x27 => "''''".into(),
            0x20..=0x7e => format!("'{}'", char::from(byte as u8)),
            _ => format!("#{byte}"),
        };
        assert_eq!(s1a::char_literal(byte), expected);
    }
}

#[test]
fn wordmul_text_battery() {
    let vars = names([(1, "G", "word"), (2, "A", "integer"), (3, "B", "word"), (4, "S", "string")]).collect();
    for (term, expected) in [(3, Some("  G := G - (A - B) * 6;")), (4, None), (99, None)] {
        assert_eq!(s1a::wordmul_text((1, 2, term, 6, 9), &vars).as_deref(), expected);
    }
}

#[test]
fn boolean_call_battery() {
    let sigs = [
        (0x1000, [
            (0x20, SigMin { name: "FB".into(), returns_bool: true }),
            (0x21, SigMin { name: "FX".into(), returns_bool: false }),
        ].into()),
        (0x2000, HashMap::new()),
    ].into();
    for (seg, off, expected) in [
        (0x1000, 0x20, Some("FB")), (0x1000, 0x21, None), (0x1000, 0x99, None),
        (0x2000, 0x20, None), (0x9999, 0x20, None),
    ] {
        assert_eq!(s1a::boolean_call(&sigs, seg, off).as_deref(), expected);
    }
}

#[test]
fn real_prec_battery() {
    for (left, lp, op, right, rp, expected, prec) in [
        ("a", 0, "+", "b", 0, "a + b", 2),
        ("a", 2, "+", "b", 2, "a + (b)", 2),
        ("a", 3, "+", "b", 1, "(a) + b", 2),
        ("a", 1, "*", "b", 1, "a * (b)", 1),
        ("a", 0, "*", "b", 2, "a * (b)", 1),
        ("a", 2, "-", "b", 2, "a - (b)", 2),
        ("a", 0, "*/", "b", 0, "a */ b", 1),
        ("a", 0, "", "b", 0, "a  b", 1),
        ("a", 0, "x", "b", 0, "a x b", 2),
        ("a", 0, "**", "b", 0, "a ** b", 2),
        ("a+b", 2, "*", "c", 0, "(a+b) * c", 1),
    ] {
        assert_eq!(s1a::real_prec(left, lp, op, right, rp), (expected.into(), prec));
    }
}

#[test]
fn file_argument_battery() {
    for standard in [HashSet::new(), [0x06a2, 0x07a2].into(), [1].into(), [0].into()] {
        for (name, offset) in [("F", 0x06a2), ("G", 1), ("H", 0), ("I", 0xffff), ("", 5)] {
            let expected = if standard.contains(&offset) { String::new() } else { format!("{name}, ") };
            assert_eq!(s1a::file_argument(&standard, name, offset), expected, "{standard:?}, {offset}");
        }
    }
    let (standard, expected): (HashSet<i64>, [String; 2]) =
        if let Some(path) = std::env::var_os("TPDECOMP_TEST_NATIVE_ORACLE") {
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
        } else {
            ([0x06a2, 0x07a2].into(), [String::new(), "G, ".into()])
        };
    assert_eq!(s1a::file_argument(&standard, "F", 0x06a2), expected[0]);
    assert_eq!(s1a::file_argument(&standard, "G", 0x1234), expected[1]);
}

#[test]
fn leaf_prec_battery() {
    for (text, expected) in [
        ("X", 0), ("20 * X", 1), ("G[i - 200]", 0), ("(a+b)*c", 1), ("a*(b+c)", 1),
        ("((x))", 0), (")(", 0), ("", 0), ("*", 1), ("a/b/c", 1), ("a + b", 0),
        ("f(G[2 * i])", 0), ("20 * X + Y", 1),
    ] {
        assert_eq!(s1a::leaf_prec(text), expected, "{text:?}");
    }
}

#[test]
fn wordsub_text_battery() {
    let vars = names([(1, "G", "word"), (2, "B", "byte"), (3, "S", "shortint"), (4, "I", "integer")]).collect();
    for (site, expected) in [
        ((1, 2, true, 5, true, 9), Some("  G := G - 5 - 2 * B;")),
        ((1, 3, false, 5, false, 9), Some("  G := G - S - 5;")),
        ((1, 4, true, 5, true, 9), None), ((9, 2, true, 5, true, 9), None),
        ((1, 9, true, 5, true, 9), None),
    ] {
        assert_eq!(s1a::wordsub_text(site, &vars).as_deref(), expected, "{site:?}");
    }
}

#[test]
fn byteexpr_text_battery() {
    let vars = names([(1, "B", "byte"), (2, "I", "integer"), (3, "W", "word")]).collect();
    for ((dst, mul, word, op, arg, len), expected) in [
        ((1, Some(3), 2, "+", 1, 9), Some("  B := B + I * 3 + 1;")),
        ((1, None, 2, "-", 5, 9), Some("  B := B + I - 5;")),
        ((1, Some(3), 3, "+", 1, 9), None),
        ((9, Some(3), 2, "+", 1, 9), None),
        ((1, Some(3), 9, "+", 1, 9), None),
    ] {
        assert_eq!(s1a::byteexpr_text((dst, mul, word, op.into(), arg, len), &vars).as_deref(), expected);
    }
}

#[test]
fn arith_operand_battery() {
    for (raw, op, expected) in [
        (b"\x03\x06\x34\x12".as_slice(), "add", Some(("mem", 0x1234))),
        (b"\x2b\x06\x34\x12", "sub", Some(("mem", 0x1234))),
        (b"\x83\xc0\x05", "add", Some(("imm", 5))),
        (b"\x83\xc0\xff", "add", Some(("imm", -1))),
        (b"\x83\xe8\x05", "sub", Some(("imm", 5))),
        (b"\x05\x34\x12", "add", Some(("imm", 0x1234))),
        (b"\x05\x80\xff", "add", None),
        (b"\x05\x7f\xff", "add", Some(("imm", 0xff7f))),
        (b"\x2d\x34\x12", "sub", Some(("imm", 0x1234))),
        (b"\x03\x06\x34\x12", "sub", None), (b"\x83\xc0\x05", "sub", None),
        (b"\x90", "add", None), (b"", "sub", None),
    ] {
        assert_eq!(s1a::arith_operand(raw, op), expected, "{raw:02x?}, {op}");
    }
    // Both Python entry points raise KeyError; the raw native leaf reports
    // the same unsupported operation as a panic.
    let (raw, op, expected) = live_oracle().unwrap_or_else(|| {
        (b"\x90".to_vec(), "xor".to_owned(), NativeFailure::UnknownArithmeticOp)
    });
    check_failure(expected, || { s1a::arith_operand(&raw, &op); });
}

fn string_slot(capacity: Option<i64>) -> ParamSlotMirror {
    ParamSlotMirror {
        offset: 0, size: 2, is_var: false, typename: "string".into(),
        capacity, is_link: false, is_result: false,
    }
}

#[test]
fn frame_temp_bytes_battery() {
    let var = ParamSlotMirror { is_var: true, ..string_slot(None) };
    let word = ParamSlotMirror { typename: "Word".into(), ..string_slot(None) };
    let link = ParamSlotMirror { is_link: true, ..string_slot(None) };
    let result = ParamSlotMirror { is_result: true, ..string_slot(None) };
    for (slots, expected) in [
        (vec![], 0), (vec![string_slot(None)], 256),
        (vec![string_slot(Some(20))], 22), (vec![string_slot(Some(12))], 14),
        (vec![string_slot(Some(8))], 10), (vec![string_slot(None), string_slot(Some(20))], 278),
        (vec![var], 0), (vec![word], 0), (vec![link], 0), (vec![result], 0),
        (vec![string_slot(Some(0))], 2), (vec![string_slot(Some(1))], 2),
    ] {
        assert_eq!(s1a::frame_temp_bytes(&slots), expected, "{slots:?}");
    }
}

#[test]
fn result_temp_bytes_battery() {
    let var = ParamSlotMirror { is_var: true, ..string_slot(None) };
    let word = ParamSlotMirror { typename: "Word".into(), ..string_slot(None) };
    for (func, slots, expected) in [
        (Some("Word"), vec![], Some(2)), (Some("Boolean"), vec![], Some(1)),
        (None, vec![], Some(0)), (Some("Integer"), vec![], Some(0)),
        (Some("Boolean"), vec![string_slot(None)], Some(2)),
        (Some("Boolean"), vec![string_slot(Some(8))], Some(0)),
        (Some("Boolean"), vec![string_slot(None), string_slot(None)], Some(2)),
        (Some("Boolean"), vec![string_slot(Some(20))], None),
        (Some("Boolean"), vec![string_slot(Some(8)), string_slot(None)], None),
        (Some("Boolean"), vec![var], Some(1)), (Some("Boolean"), vec![word], Some(1)),
        (Some("Word"), vec![string_slot(None)], Some(2)),
    ] {
        assert_eq!(s1a::result_temp_bytes(func.map(str::to_owned), &slots), expected, "{func:?} {slots:?}");
    }
}

#[test]
fn layout_lo_battery() {
    // The native helper owns the fallback from an absent bound. Only the
    // extension can see that the bound was absent on a legacy Python tuple.
    let cases: [(Option<i64>, i64); 3] =
        live_oracle().unwrap_or([(Some(1), 1), (Some(0), 0), (None, 0)]);
    for (lo, expected) in cases {
        assert_eq!(s1a::layout_lo(lo), expected, "{lo:?}");
    }
}

#[test]
fn widen_operand_battery() {
    for (raw, load, word_load, expected) in [
        (b"\xa0\x34\x12".as_slice(), true, false, Some(("global", 0x1234))),
        (b"\xa1\x34\x12", true, true, Some(("global", 0x1234))),
        (b"\xa3\x34\x12", false, false, Some(("global", 0x1234))),
        (b"\x8a\x46\xf0", true, false, Some(("local", 16))),
        (b"\x8a\x86\x00\x10", true, false, Some(("param", 4096))),
        (b"\x8b\x46\xf0", true, true, Some(("local", 16))),
        (b"\x89\x86\x00\x10", false, false, Some(("param", 4096))),
        (b"\x8a\x46\x00", true, false, None), (b"\x8a\x46", true, false, None),
        (b"\x90", true, false, None), (b"", false, true, None),
    ] {
        assert_eq!(s1a::widen_operand(raw, load, word_load), expected, "{raw:02x?}, {load}, {word_load}");
    }
}

#[test]
fn bare_string_mnemonic_edges() {
    for (text, prefix, bare) in [
        ("rep movsb", "rep", "movsb"), ("repe cmpsb", "repe", "cmpsb"),
        ("repne scasb", "repne", "scasb"), ("mov", "", "mov"), ("rep", "", "rep"),
        ("rep ", "rep", ""), (" rep movsb", "", " rep movsb"), ("", "", ""),
        ("repx movsb", "", "repx movsb"), ("rep movsb extra", "rep", "movsb extra"),
    ] {
        assert_eq!(s1a::bare_string_mnemonic(text), (prefix.into(), bare.into()), "{text:?}");
    }
}

#[test]
fn strip_bare_ptr_edges() {
    for (text, expected) in [
        ("lds si, ptr [bp+4]", "lds si, [bp+4]"),
        ("mov ax, word ptr [1234]", "mov ax, word ptr [1234]"),
        ("ptr", ""), ("byte ptr ptr", "byte ptr"), ("mov ptr word ptr [1]", "mov word ptr [1]"),
        ("", ""), ("ptr [x], ptr", "[x],"),
        ("near ptr far ptr short ptr", "near ptr far ptr short ptr"), ("ptr ptr", ""),
    ] {
        assert_eq!(s1a::strip_bare_ptr(text), expected, "{text:?}");
    }
}

#[test]
fn arith_guard_text_battery() {
    let vars = names([(1, "B", "byte"), (2, "W", "word"), (3, "S", "shortint"), (4, "I", "integer")]).collect();
    let site = |op: &str, source, dest, jcc: &str| (op.into(), source, 5, dest, jcc.into(), 0, 9);
    assert_eq!(s1a::arith_guard_text(site("add", 1, 2, "jne"), "true", &vars, "").as_deref(), Some("W <> B + 5"));
    assert_eq!(s1a::arith_guard_text(site("add", 1, 2, "jne"), "false", &vars, "THOST.").as_deref(), Some("THOST.W = THOST.B + 5"));
    assert_eq!(s1a::arith_guard_text(site("sub", 3, 4, "jl"), "true", &vars, "").as_deref(), Some("I > S + 5 + S"));
    for (jcc, taken, skipped) in [
        ("je", Some("="), Some("<>")), ("jne", Some("<>"), Some("=")),
        ("jl", Some(">"), Some("<=")), ("jle", Some(">="), Some("<")),
        ("jg", Some("<"), Some(">=")), ("jge", Some("<="), Some(">")),
        ("jb", Some(">"), Some("<=")), ("jbe", Some(">="), Some("<")),
        ("ja", Some("<"), Some(">=")), ("jae", Some("<="), Some(">")),
        ("jo", None, None), ("jmp", None, None),
    ] {
        for (role, operator) in [("true", taken), ("false", skipped)] {
            assert_eq!(s1a::arith_guard_text(site("add", 1, 2, jcc), role, &vars, ""),
                operator.map(|operator| format!("W {operator} B + 5")), "{jcc}, {role}");
        }
    }
    for (source, dest, jcc) in [(9, 2, "jne"), (1, 9, "jne"), (1, 2, "jo"), (2, 1, "jne")] {
        assert_eq!(s1a::arith_guard_text(site("add", source, dest, jcc), "true", &vars, ""), None);
    }
}

#[test]
fn arith_cond_text_battery() {
    let vars = names([(1, "V", "word"), (2, "W", "word"), (3, "I", "integer"), (4, "J", "integer")]).collect();
    for (op, a, b, c, jcc, prefix, taken, expected) in [
        ("mul", 10, 1, 2, "jl", "", false, None),
        ("mul", 10, 1, 2, "jb", "", false, Some("10 * V >= W")),
        ("mul", 10, 3, 4, "jl", "", false, Some("10 * I >= J")),
        ("mul", 10, 1, 2, "jo", "", false, None),
        ("sub", 1, 10, 2, "jge", "", true, None),
        ("sub", 1, 10, 2, "jge", "P.", false, None),
        ("add", 3, 10, 4, "jne", "", false, Some("(I + 10) = J")),
        ("add", 1, 10, 3, "jne", "", false, None),
        ("div", 1, 10, 2, "jne", "", false, None),
        ("mul", 9, 1, 2, "jne", "", false, Some("9 * V = W")),
    ] {
        let site = (op.into(), a, b, c, jcc.into(), 0, 9);
        assert_eq!(s1a::arith_cond_text(site, &vars, prefix, taken).as_deref(), expected, "{op} {jcc}");
    }
}

#[test]
fn upcase_text_battery() {
    for (entry, expected) in [
        (None, None), (Some(("X", "word")), None),
        (Some(("G01AB", "byte")), Some("  G01AB := Byte(UpCase(Char(G01AB)));")),
        (Some(("G01AB", "shortint")), Some("  G01AB := ShortInt(UpCase(Char(G01AB)));")),
        (Some(("Byte(X[1])", "byte")), Some("  X[1] := UpCase(X[1]);")),
        (Some(("ShortInt(A[1][22])", "shortint")), Some("  A[1][22] := UpCase(A[1][22]);")),
        (Some(("Byte(X)", "byte")), Some("  Byte(X) := Byte(UpCase(Char(Byte(X))));")),
        (Some(("Byte()", "byte")), Some("  Byte() := Byte(UpCase(Char(Byte())));")),
        (Some(("X[1]", "byte")), Some("  X[1] := Byte(UpCase(Char(X[1])));")),
        (Some(("Byte(X[1])", "word")), None),
        (Some(("ShortInt(A[b])", "shortint")), Some("  ShortInt(A[b]) := ShortInt(UpCase(Char(ShortInt(A[b]))));")),
    ] {
        assert_eq!(s1a::upcase_text(entry.map(|(name, kind)| (name.into(), kind.into()))).as_deref(), expected, "{entry:?}");
    }
}

#[test]
fn label_decl_battery() {
    assert_eq!(s1a::label_decl(&HashMap::new()), ["label"]);
    assert_eq!(s1a::label_decl(&[(5, "L5".into()), (1, "L1".into())].into()), ["label L1, L5;"]);
    assert_eq!(s1a::label_decl(&(0..30).map(|i| (i, format!("L{i:04}"))).collect()), [
        concat!("label L0000, L0001, L0002, L0003, L0004, L0005, L0006, L0007, ",
            "L0008, L0009, L0010, L0011, L0012,"),
        concat!("  L0013, L0014, L0015, L0016, L0017, L0018, L0019, ",
            "L0020, L0021, L0022, L0023, L0024, L0025, L0026,"),
        "  L0027, L0028, L0029;",
    ]);
    let within_limit = format!("L{}", "o".repeat(92));
    let past_limit = format!("L{}", "o".repeat(93));
    assert_eq!(s1a::label_decl(&[(0, within_limit.clone())].into()), [format!("label {within_limit};")]);
    assert_eq!(s1a::label_decl(&[(0, past_limit.clone())].into()), ["label".into(), format!("  {past_limit};")]);
    assert_eq!(s1a::label_decl(&(0..40).map(|i| (i, format!("L{i}"))).collect()), [
        "label L0, L1, L2, L3, L4, L5, L6, L7, L8, L9, L10, L11, L12, L13, L14, L15, L16, L17, L18, L19, L20,",
        "  L21, L22, L23, L24, L25, L26, L27, L28, L29, L30, L31, L32, L33, L34, L35, L36, L37, L38, L39;",
    ]);
}

#[test]
fn string_chain_levels_battery() {
    let tag = |tag: &str, value| Val::Tuple(vec![Val::Tuple(vec![Val::Str(tag.into()), Val::Int(value)])]);
    let source = Val::Tuple(vec![Val::Tuple(vec![Val::Str("src".into()), Val::Str("lit".into()), Val::Int(5)])]);
    let copy = Val::Tuple(vec![Val::Tuple(vec![Val::Str("copyfn".into()), Val::Int(1), Val::Int(2), Val::Int(3)])]);
    for (parts, expected) in [
        (vec![], 0), (vec![source.clone()], 0), (vec![copy], 0),
        (vec![tag("call", 1), source.clone()], 1), (vec![source, tag("call", 1)], 1),
        (vec![tag("char", 1), tag("copyfn", 1)], 1),
        (vec![tag("threaded", 1)], 0), (vec![tag("tcopyfn", 1)], 0),
        (vec![Val::Str("call".into())], 0), (vec![Val::Str("".into())], 0),
        (vec![Val::Int(0)], 0),
    ] {
        assert_eq!(s1a::string_chain_levels(&parts), expected, "{parts:?}");
    }
    // Distinguish the two failures without giving the native leaf Python
    // exception types. The optional oracle carries the original tuple shape.
    let failures = live_oracle::<[(String, NativeFailure); 2]>().map(|cases| {
        cases.map(|(parts, expected)| (fixture_value::items(fixture_value::parse(&parts)), expected))
    }).unwrap_or_else(|| [
        (vec![Val::Tuple(vec![]), Val::Tuple(vec![])], NativeFailure::EmptySubscript),
        (vec![Val::Int(0), Val::Int(1)], NativeFailure::Unsubscriptable),
    ]);
    for (parts, expected) in failures {
        check_failure(expected, || { s1a::string_chain_levels(&parts); });
    }
}

#[test]
fn record_slot_vote_battery() {
    let slot = ParamSlotMirror { offset: 4, typename: "Word".into(), is_var: true, ..string_slot(None) };
    let vars = names([(8, "G", "integer"), (9, "H", "word")]).collect();
    let var = |offset, kind: &str| Val::Tuple(vec![Val::Str("var".into()), offset, Val::Str(kind.into())]);
    let vote = Val::Tuple(vec![
        Val::Str("slot".into()), Val::Int(1), Val::Int(2), Val::Int(4),
        Val::Str("Integer".into()), Val::Int(8),
    ]);
    let var8 = var(Val::Int(8), "word");
    let Val::Tuple(mut extra) = var8.clone() else { unreachable!() };
    extra.push(Val::Str("extra".into()));
    for (input, appended) in [
        (var8.clone(), Some(vote.clone())), (var(Val::Int(9), "word"), None),
        (var(Val::Int(99), "word"), None), (var(Val::Int(8), "byte"), None),
        (vote, None), (Val::Tuple(extra), None), (var(Val::Bool(true), "word"), None),
    ] {
        let mut actual = vec![input.clone()];
        let expected: Vec<_> = std::iter::once(input).chain(appended).collect();
        s1a::record_slot_vote(&mut actual, &vars, (1, 2), &slot);
        assert_eq!(actual, expected);
    }
    let mut actual = vec![var8.clone()];
    s1a::record_slot_vote(&mut actual, &vars, (1, 2), &ParamSlotMirror { is_var: false, ..slot });
    assert_eq!(actual, [var8]);
}

#[test]
fn expr_text_battery() {
    let vars = names([(1, "G", "word"), (2, "A", "word"), (3, "B", "word"), (4, "I", "integer"), (5, "J", "integer")]).collect();
    for (dst, tag, value, ops, len, expected) in [
        (1, "imm", 5, vec![], 9, Some("  G := 5;")),
        (1, "mem", 2, vec![("mul", 3)], 9, Some("  G := A * B;")),
        (4, "imm", 5, vec![("add", 3)], 9, Some("  I := 5 + 3;")),
        (4, "imm", 0x8000, vec![], 9, None),
        (1, "mem", 2, vec![("shl2", 0), ("shl", 3)], 12, Some("  G := A * 2 * 8;")),
        (1, "mem", 9, vec![], 9, None), (9, "imm", 5, vec![], 9, None),
        (4, "mem", 5, vec![("sub", 0x9000)], 9, Some("  I := J - -28672;")),
    ] {
        let start = Val::Tuple(vec![Val::Str(tag.into()), Val::Int(value)]);
        let ops = ops.into_iter().map(|(op, arg)| (Val::Str(op.into()), Val::Int(arg))).collect();
        assert_eq!(s1a::expr_text((Val::Int(dst), start, ops, Val::Int(len)), &vars).as_deref(), expected);
    }
}

#[test]
fn fold_call_battery() {
    let long_arg = "a".repeat(200);
    let long_line = format!("F({long_arg});");
    let accented = "\u{e9}\u{e8}";
    let accented_line = format!("F({accented});");
    for (open, args, close, trail, limit, cap, expected) in [
        ("F(", vec!["a", "bb"], ");", ",", 100, 127, vec!["F(a, bb);"]),
        ("F(", vec![], ");", ",", 100, 127, vec!["F();"]),
        ("F(", vec![], ");", ",", 100, 0, vec!["F("]),
        ("F(", vec![long_arg.as_str()], ");", ",", 100, 127, vec![long_line.as_str()]),
        ("W(", vec!["x", "y", "z"], ");", ",", 10, 10, vec!["W(x, y,", "    z);"]),
        ("W(", vec!["x", "y", "z"], ");", ",", 10, 100, vec!["W(x, y, z);"]),
        ("", vec![""], "", "", 100, 127, vec![""]),
        ("F(", vec![accented], ");", ",", 100, 127, vec![accented_line.as_str()]),
        ("F(", vec![accented], ");", ",", 100, 6, vec![accented_line.as_str()]),
    ] {
        let args: Vec<_> = args.into_iter().map(str::to_owned).collect();
        assert_eq!(s1a::fold_call(open, &args, close, trail, limit, cap), expected);
    }

    // The native API receives explicit settings. Compare them with actual
    // two-argument Python calls, including both default width boundaries.
    let default_cases = live_oracle::<[(String, Vec<String>, Vec<String>); 5]>().unwrap_or_else(|| {
        let a = "a".repeat(60);
        let b = "b".repeat(61);
        let c = "c".repeat(62);
        let left = "x".repeat(48);
        let right = "y".repeat(47);
        let over = "y".repeat(48);
        let tail = "z".repeat(30);
        [
            ("F(".into(), vec!["a".into()], vec!["F(a);".into()]),
            ("F(".into(), vec![a.clone(), b.clone()], vec![format!("F({a}, {b});")]),
            ("F(".into(), vec![a.clone(), c.clone()], vec![format!("F({a},"), format!("    {c});")]),
            ("F(".into(), vec![left.clone(), right.clone(), tail.clone()],
                vec![format!("F({left}, {right},"), format!("    {tail});")]),
            ("F(".into(), vec![left.clone(), over.clone(), tail.clone()],
                vec![format!("F({left},"), format!("    {over}, {tail});")]),
        ]
    });
    for (opener, args, expected) in default_cases {
        assert_eq!(s1a::fold_call(&opener, &args, ");", ",", 100, 127), expected, "{args:?}");
    }
}

#[test]
fn trivial_arg_text_battery() {
    let vars = names([(0x134, "G", "integer"), (0x200, "W", "word"), (0x300, "B", "byte")]).collect();
    for (arg, expected) in [
        (None, Some("")), (Some(("imm", 42)), Some("42")), (Some(("imm", -7)), Some("-7")),
        (Some(("longvar", 0x134)), Some("G")), (Some(("longvar", 0x200)), None),
        (Some(("var", 0x200)), Some("W")), (Some(("var", 0x134)), Some("G")),
        (Some(("var", 0x300)), None), (Some(("var", 0x999)), None),
    ] {
        let args: Vec<_> = arg.into_iter().map(|(tag, value)| (tag.into(), value)).collect();
        assert_eq!(s1a::trivial_arg_text(&args, &vars).as_deref(), expected);
    }
}

#[test]
fn if_cond_text_battery() {
    let vars = names([
        (0x134, "W", "word"), (0x144, "X", "word"), (0x200, "I", "integer"), (0x300, "B", "byte"),
        (0x304, "S", "shortint"), (0x308, "T", "string"), (0x30c, "C", "char"), (0x400, "L", "longint"),
    ]).collect();
    for (form, a, b, imm, width, jcc, prefix, expected) in [
        ("mem", 0x134, 10, true, 1, "jne", "", Some("W = 10")),
        ("mem", 0x200, 0xff80, true, 2, "jl", "", Some("I >= -128")),
        ("mem", 0x300, 250, true, 0, "ja", "", Some("B <= 250")),
        ("mem", 0x308, 0, true, 0, "jne", "", Some("T = ''")),
        ("long", 0x400, 5, true, 2, "gt", "", Some("L > 5")),
        ("mem", 0x134, 0x200, false, 1, "jne", "", None),
        ("mem", 0x30c, 65, true, 0, "jne", "", Some("C = 'A'")),
        ("mem", 0x304, 250, true, 0, "jne", "", Some("S = -6")),
        ("mem", 0x134, 0x144, false, 1, "jne", "", Some("W = X")),
        ("mem", 0x134, 0x144, false, 1, "jne", "U.", Some("U.W = U.X")),
        ("mem", 0x134, 10, true, 1, "jo", "", None),
    ] {
        let site = (form.into(), a, b, imm, width, jcc.into(), 0, 10);
        assert_eq!(s1a::if_cond_text(site, &vars, prefix).as_deref(), expected);
    }
}

#[test]
fn or_rung_text_battery() {
    let vars = names([(0x134, "W", "word"), (0x200, "I", "integer")]).collect();
    for (a, b, jcc, prefix, expected) in [
        (0x134, 10, "je", "", Some("W = 10")),
        (0x134, 10, "jo", "", None),
        (0x200, 5, "jl", "", Some("I < 5")),
        (0x134, 10, "je", "U.", Some("U.W = 10")),
    ] {
        let site = ("mem".into(), a, b, true, 1, jcc.into(), 0, 10);
        assert_eq!(s1a::or_rung_text(site, &vars, prefix).as_deref(), expected);
    }
}

#[test]
fn repeat_exit_text_battery() {
    let vars = names([(0x134, "W", "word"), (0x144, "X", "word"), (0x200, "I", "integer")]).collect();
    for (form, b, width, jcc, expected) in [
        ("mem", 10, 1, "je", Some("W = 10")),
        ("reg", 0x144, 0, "ja", Some("W > X")),
        ("x", 10, 1, "je", None),
        ("mem", 10, 1, "jo", None),
    ] {
        let site = (form.into(), 0x134, b, width, jcc.into(), 0, 0, 10);
        assert_eq!(s1a::repeat_exit_text(site, &vars, "").as_deref(), expected);
    }
}

fn literal_reference(section: &str) -> impl Iterator<Item = (Vec<u8>, Option<&'static str>, &'static str)> {
    static FIXTURE: OnceLock<String> = OnceLock::new();
    let text = FIXTURE.get_or_init(|| {
        let bytes = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(
            include_bytes!("../fixtures/literal-reference.txt.zlib"), 2 * 1024 * 1024,
        ).unwrap();
        String::from_utf8(bytes).unwrap()
    });
    let rows = text.split("\n@").skip(1).find_map(|part| {
        let (name, rows) = part.split_once('\n').unwrap();
        (name == section).then_some(rows)
    }).unwrap();
    rows.lines().map(|row| {
        let (raw, rest) = row.split_once('\t').unwrap();
        let (arg, want) = rest.split_once('\t').unwrap();
        assert_eq!(raw.len() % 2, 0);
        let bytes = (0..raw.len()).step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
            .collect();
        (bytes, (arg != "-").then_some(arg), want)
    })
}

fn check_literal_results<T: SweepValue>(
    section: &str,
    count: usize,
    render: impl Fn(&[u8], Option<&str>) -> T,
) {
    let mut actual_count = 0;
    for (raw, arg, expected) in literal_reference(section) {
        let mut actual = String::new();
        render(&raw, arg).encode(&mut actual);
        assert_eq!(actual, expected, "{section}: {raw:02x?} {arg:?}");
        actual_count += 1;
    }
    assert_eq!(actual_count, count, "{section}");
}

#[test]
fn pas_string_parts_battery() {
    check_literal_results("pas_string_parts_battery", 9, |raw, _| List(s1a::pas_string_parts(raw)));
}

#[test]
fn s1b_pas_string_literal() {
    check_literal_results("pas_string_literal", 2007, |raw, _| s1b_help::pas_string_literal(raw));
    assert_eq!(s1b_help::pas_string_literal(b""), "''");
}

#[test]
fn pascal_string_literal_escapes_shortstring_bytes() {
    assert_eq!(s1b_help::pas_string_literal(b"plain 'text'"), "'plain ''text'''");
    assert_eq!(s1b_help::pas_string_literal(b"A\x01B\x80\xff"), "'A'#1'B'#128#255");
    assert_eq!(s1b_help::pas_string_literal(b""), "''");
}

#[test]
fn s1b_real_literal_targeted() {
    check_literal_results("real_literal_targeted", 11, |raw, _| s1b_help::real_literal(raw));
    assert_eq!(s1b_help::real_literal(&[0; 6]), "0.0");
    // The extension guards the missing exponent with IndexError before the
    // native leaf can panic on the same zero-length input.
    let (raw, expected) = live_oracle::<(Vec<u8>, NativeFailure)>()
        .unwrap_or((Vec::new(), NativeFailure::MissingRealExponent));
    check_failure(expected, || { s1b_help::real_literal(&raw); });
}

#[test]
fn s1b_real_literal_fuzz() {
    check_literal_results("real_literal_fuzz", 20_000, |raw, _| s1b_help::real_literal(raw));
}

#[test]
fn s1b_pool_statement_lines() {
    check_literal_results("pool_statement_lines", 30, |raw, var| {
        s1b_help::pool_statement_lines(raw, var).map(List)
    });
}

#[test]
fn real_literal_shortest_decimal() {
    for (bytes, expected) in [
        (b"\x7a\x71\x3d\x0a\xd7\x23".as_slice(), "0.01"),
        (b"\x7d\xcd\xcc\xcc\xcc\x4c", "0.1"),
        (b"\x7e\x9a\x99\x99\x99\x19\x99", "0.15"),
        (b"\x81\x00\x00\x00\x00\x00", "1.0"),
        (b"\x81\x00\x00\x00\x00\x40", "1.5"),
        (b"\x81\x00\x00\x00\x00\xc0", "-1.5"),
        (b"\x82\x00\x00\x00\x00\x00", "2.0"),
        (b"\x82\x00\x00\x00\x00\x20", "2.5"),
        (b"\x84\x00\x00\x00\x00\x20", "10.0"),
        (b"\x87\x00\x00\x00\x00\x48", "100.0"),
        (b"\x80\x00\x00\x00\x00\x00", "0.5"),
        (b"\x00\x00\x00\x00\x00\x00", "0.0"),
    ] {
        assert_eq!(s1b_help::real_literal(bytes), expected);
    }
}

#[test]
fn frame_temp_bytes_pins_frm_probe() {
    let open = ParamSlotMirror { offset: 6, size: 4, ..string_slot(None) };
    assert_eq!(s1a::frame_temp_bytes(std::slice::from_ref(&open)), 256);
    assert_eq!(s1a::frame_temp_bytes(&[open.clone(), open.clone()]), 512);
    let capped = ParamSlotMirror { capacity: Some(20), ..open };
    assert_eq!(s1a::frame_temp_bytes(&[capped]), 22);
    let scalar_slots = [
        ParamSlotMirror { offset: 6, typename: "Word".into(), ..string_slot(None) },
        ParamSlotMirror { offset: 8, size: 4, is_var: true, ..string_slot(None) },
        ParamSlotMirror { offset: 12, size: 4, typename: "LongInt".into(), ..string_slot(None) },
        ParamSlotMirror { offset: 16, typename: "Word".into(), is_link: true, ..string_slot(None) },
        ParamSlotMirror { offset: 18, size: 4, is_result: true, ..string_slot(None) },
    ];
    assert_eq!(s1a::frame_temp_bytes(&scalar_slots), 0);
    assert_eq!(s1a::frame_temp_bytes(&[]), 0);
}

#[test]
fn or_rung_text_taken_meaning() {
    for (jcc, kind, expected) in [
        ("ja", "word", Some("G > 10")), ("je", "word", Some("G = 10")),
        ("jg", "integer", Some("G > 10")), ("jg", "word", None), ("jo", "word", None),
    ] {
        let vars = names([(0, "G", kind)]).collect();
        assert_eq!(s1a::or_rung_text(("mem".into(), 0, 10, true, 1, jcc.into(), 0, 0), &vars, "").as_deref(),
            expected, "{jcc}, {kind}");
    }
}
