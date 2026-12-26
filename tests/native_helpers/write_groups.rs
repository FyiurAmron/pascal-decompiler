use std::collections::HashSet;

use tpdecomp_rs::model::{ParamSlotMirror, RecordLayoutMirror};
use tpdecomp_rs::s1b::SpanCtx;
use tpdecomp_rs::s1b_help::{render_write as render, IfieldCounter, IfieldPart, WriteGroup};

use super::names;

fn context(by_ref: bool) -> SpanCtx {
    SpanCtx {
        variables: names([
            (0x100, "I", "integer"), (0x102, "J", "integer"), (0x104, "L", "longint"),
            (0x106, "B", "byte"), (0x108, "S", "shortint"), (0x10a, "W", "word"),
        ]).collect(),
        prefix: "G".into(),
        slots: vec![ParamSlotMirror {
            offset: 6, size: 2, is_var: by_ref, typename: "Word".into(), capacity: None,
            is_link: false, is_result: false,
        }],
        ..Default::default()
    }
}

fn check(
    ctx: &mut SpanCtx, groups: &[WriteGroup], file: i64, writeln: bool,
    std: &HashSet<i64>, expected: Option<&[&str]>,
) {
    let mut order = Vec::new();
    let got = render(ctx, file, groups, writeln, &[], &mut order, std, &Default::default());
    let got = got.as_ref().map(|lines| lines.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(got.as_deref(), expected, "{groups:?}");
    assert!(order.is_empty(), "{groups:?}: {order:?}");
    assert!(ctx.vrelax.is_empty(), "{groups:?}: {:?}", ctx.vrelax);
}

#[test]
fn render_write() {
    use WriteGroup::*;
    let mut ctx = context(false);
    ctx.frame_locals = names([(8, "F", "text"), (12, "N", "word"), (16, "C", "byte")]).collect();
    ctx.record_text.insert(0, b"hi".to_vec());
    let std = HashSet::new();
    for (group, writeln, want) in [
        (Long(0x100, 0), false, Some("  Write(F, GI);")),
        (Long(0x100, 0), true, Some("  WriteLn(F, GI);")),
        (Long(0x100, 5), false, Some("  Write(F, GI:5);")),
        (Long(0x104, 0), false, Some("  Write(F, GL);")),
        (Long(0x10a, 0), false, None),
        (WordLong(0x10a, 0), false, Some("  Write(F, GW);")),
        (WordLocal(12, 0), false, Some("  Write(F, N);")),
        (ByteLong("local".into(), 16, 0), false, Some("  Write(F, C);")),
        (ByteLong("global".into(), 0x106, 0), false, Some("  Write(F, GB);")),
        (Cbw(0x106, 0), false, Some("  Write(F, ShortInt(GB));")),
        (Cbw(0x108, 0), false, Some("  Write(F, GS);")),
        (LLocal(12, false), false, None),
        (Char(65), false, Some("  Write(F, 'A');")),
        (Char(0), false, Some("  Write(F, #0);")),
        (Unknown, false, None),
    ] {
        check(&mut ctx, &[group], -8, writeln, &std, want.as_ref().map(std::slice::from_ref));
    }
    check(&mut ctx, &[], -8, false, &std, Some(&["  Write(F);"]));
    let mut order = Vec::new();
    let groups = [Str("cs".into(), 0)];
    let lines = render(&mut ctx, -8, &groups, false, &[], &mut order, &std, &Default::default());
    assert_eq!(lines.unwrap(), ["  Write(F, 'hi');"]);
    assert_eq!(order, [0]);
    // The bridge reads this set from Python's STANDARD_FILES; the native API
    // takes a set directly.
    let std = [0x6a2].into();
    check(&mut ctx, &[Long(0x100, 0)], 0x6a2, false, &std, None);
    ctx.variables.insert(0x6a2, ("Out".into(), "text".into()));
    check(&mut ctx, &[Long(0x100, 0)], 0x6a2, false, &std, Some(&["  Write(GI);"]));
}

#[test]
fn write_pools_nested_arguments_between_direct_literals() {
    use WriteGroup::*;
    let mut ctx = context(false);
    ctx.frame_locals = names([(8, "F", "text")]).collect();
    ctx.record_text.extend([(10, b"before".to_vec()), (20, b";".to_vec()), (30, b"after".to_vec())]);
    ctx.results.insert(64, "Word".into());
    ctx.params.insert(64, vec![ParamSlotMirror {
        offset: 6, size: 4, is_var: false, typename: "string".into(), capacity: None,
        is_link: false, is_result: false,
    }]);
    // mov di,20; push cs; push di
    let code = tpdecomp_rs::s6::disassemble_rs(&[0xbf, 20, 0, 0x0e, 0x57], 0, &Default::default());
    let groups = [
        Str("cs".into(), 10),
        WordCall { target: 64, raw_args: vec![("far".into(), 2, 0)], width: 0 },
        Str("cs".into(), 30), Str("cs".into(), 10),
    ];
    let mut order = vec![3];
    let lines = render(&mut ctx, -8, &groups, true, &code, &mut order, &HashSet::new(), &Default::default());
    assert_eq!(lines.unwrap(), ["  WriteLn(F, 'before', P0040(';'), 'after', 'before');"]);
    assert_eq!(order, [3, 10, 20, 30]);
}

#[test]
fn render_write_arms() {
    use WriteGroup::*;
    let mut ctx = context(true);
    ctx.frame_locals = names([(8, "F", "text"), (12, "N", "word")]).collect();
    ctx.variables.extend(names([(0x200, "R", "record"), (0x300, "T", "table")]));
    ctx.record_layouts.insert(0x200, RecordLayoutMirror {
        count: 4, stride: 8, fields: vec![(0, "word".into(), None)], lo: 0,
    });
    ctx.table_layouts.insert(0x300, (10, 8, "string".into(), None));
    let part = IfieldPart {
        counter: IfieldCounter::from_counter4("counter", "local", 12, 0),
        factor: 8, disp: 0x200, width: 2,
    };
    let std = HashSet::new();
    for (group, want) in [
        (Table("local".into(), 12, 0, 8, 0x300), Some("  Write(F, GT[N]);")),
        (FarParam(6), Some("  Write(F, A0);")),
        (TableField {
            space: "local".into(), ident: 12, adjust: 0, factor: 8, addbase: None,
            fd: 0x200, width: 2, explicit: false,
        }, Some("  Write(F, GR[N].F0000);")),
        (RecField { signed: true, part: part.clone(), mult: 1, width: 0 },
            Some("  Write(F, Integer(GR[N].F0000));")),
        (RecField { signed: false, part, mult: 2, width: 0 }, Some("  Write(F, 2 * GR[N].F0000);")),
        (CharAt("local".into(), 12, 0), None),
        (WordCall { target: 0x40, raw_args: vec![("word".into(), 1, 0)], width: 0 }, None),
        (WordCall { target: 0x40, raw_args: vec![("word".into(), 1, 0)], width: 5 }, None),
    ] {
        check(&mut ctx, &[group], -8, false, &std, want.as_ref().map(std::slice::from_ref));
    }
    ctx.record_text.insert(1, vec![b'x'; 130]);
    check(&mut ctx, &[Str("cs".into(), 1)], -8, false, &std, None);
    let first = format!("  Write(F{}", ", GI".repeat(22)) + ",";
    let last = format!("    {});", ["GI"; 8].join(", "));
    check(&mut ctx, &vec![Long(0x100, 0); 30], -8, false, &std, Some(&[&first, &last]));
    check(&mut ctx, &[Long(0x100, 0), Char(65)], -8, false, &std, Some(&["  Write(F, GI, 'A');"]));
}
