#![cfg(not(feature = "python"))]

//! Jumps that share their bytes with a structured statement, as
//! probes/py/structured_jump_probe.py compiled them with TPC 7.0 and 7.01.

use tpdecomp_rs::s1b::SpanCtx;
use tpdecomp_rs::s6::disassemble_rs;
use tpdecomp_rs::span_text::{recover_span_text, SpanOp};

/// `W := 7`, `count` times over.
fn fill(count: usize) -> Vec<u8> {
    [0xc7, 0x06, 0x10, 0, 7, 0].repeat(count)
}

fn near(opcode: u8, from: usize, to: usize) -> [u8; 3] {
    let [low, high] = (to as i16 - from as i16 - 3).to_le_bytes();
    [opcode, low, high]
}

/// `if B = 0 then goto <to>;` at `from`.
fn guard(from: usize, to: usize) -> Vec<u8> {
    let mut code = vec![0x80, 0x3e, 0x12, 0, 0];
    if (to as i64 - from as i64 - 9).abs() > 127 {
        code.extend([0x75, 3]);
        code.extend(near(0xe9, from + 7, to));
    } else {
        code.extend([0x75, 2, 0xeb, (to as i64 - from as i64 - 9) as u8]);
    }
    code
}

fn lines(code: &[u8]) -> Vec<String> {
    let context = SpanCtx {
        variables: [(0x10, ("W".into(), "word".into())), (0x12, ("B".into(), "byte".into())),
            (0x14, ("I".into(), "byte".into()))].into(),
        body_end: code.len() as i64, allow_for: true, rtl_safe: true, ..SpanCtx::default()
    };
    let span = recover_span_text(disassemble_rs(code, 0, &Default::default()), context).1.unwrap();
    span.operations.iter().map(|operation| {
        let SpanOp::Line(line) = operation else { panic!("kept assembler") };
        line.text.trim().to_owned()
    }).filter(|line| !span.dead.contains(&format!("  {line}")) && line != "W := 7;").collect()
}

#[test]
fn only_a_long_guard_becomes_a_block() {
    // The short goto has two jumps where `if B <> 0 then` would have one.
    for (count, expected) in [
        (30, &["if B <> 0 then", "begin", "end;"][..]),
        (3, &["if B = 0 then goto L001B;", "L001B:"][..]),
    ] {
        let head = if count == 30 { 10 } else { 9 };
        let end = head + 6 * count;
        let code = [guard(0, end), fill(count + 1)].concat();
        assert_eq!(lines(&code), expected, "{count}");
    }
}

#[test]
fn guard_and_jump_over_the_rest_become_an_else() {
    let (otherwise, join) = (10 + 180 + 3, 10 + 180 + 3 + 180);
    let code = [guard(0, otherwise), fill(30), near(0xe9, 190, join).to_vec(), fill(31)].concat();
    assert_eq!(lines(&code), ["if B <> 0 then", "begin", "end else begin", "end;"]);
}

#[test]
fn guard_that_jumps_back_is_a_while() {
    let code = [guard(0, 193), fill(30), near(0xe9, 190, 0).to_vec(), fill(1)].concat();
    assert_eq!(lines(&code), ["while B <> 0 do", "begin", "end;"]);
}

#[test]
fn block_entered_from_outside_stays_a_goto() {
    // The second goto jumps past the first guard into its statements.
    let code = [guard(0, 9 + 10 + 6), guard(9, 9 + 10 + 180), fill(31)].concat();
    assert_eq!(lines(&code), ["if B = 0 then goto L0019;", "if B = 0 then goto L00C7;", "L0019:", "L00C7:"]);
}

#[test]
fn counted_loop_names_its_transfers() {
    // for I := 1 to 9 do begin if B = 0 then <target>; <body> end
    let body = 5 + 2 + 4;
    let tail = body + 10 + 6 * 30;
    let exit = tail + 5 + 2 + 3;
    for (target, transfer) in [(tail, "Continue;"), (exit, "Break;")] {
        let code = [vec![0xc6, 0x06, 0x14, 0, 1, 0xeb, 4, 0xfe, 0x06, 0x14, 0], guard(body, target), fill(30),
            vec![0x80, 0x3e, 0x14, 0, 9, 0x74, 3], near(0xe9, tail + 7, 7).to_vec(), fill(1)].concat();
        let text = lines(&code);
        // A guard over the rest of the body reads as a block there.
        let expected = if transfer == "Break;" {
            vec!["for I := 1 to 9 do", "begin", "if B = 0 then Break;", "end;"]
        } else {
            vec!["for I := 1 to 9 do", "begin", "if B <> 0 then", "begin", "end;", "end;"]
        };
        assert_eq!(text, expected);
    }
}

#[test]
fn backward_guard_is_a_repeat() {
    let code = [fill(30), guard(180, 0), fill(1)].concat();
    assert_eq!(lines(&code), ["repeat", "until B <> 0;"]);
    let forever = [fill(30), near(0xe9, 180, 0).to_vec()].concat();
    assert_eq!(lines(&forever), ["repeat", "until False;"]);
}
