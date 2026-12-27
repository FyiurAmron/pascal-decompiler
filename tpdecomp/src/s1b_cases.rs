//! `case` statements with ranges and lists of labels.
//!
//! TPC tests each arm on the selector in `ax` or `al` and jumps to the
//! next arm when no label matches:
//!
//! ```text
//! cmp ax, V; jne next                            V:
//! cmp ax, Lo; jl next; cmp ax, Hi; jg next       Lo..Hi
//! cmp ax, A; je body; cmp ax, B; jne next        A, B
//! cmp ax, Lo; jl skip; cmp ax, Hi; jle body      Lo..Hi, B
//! skip: cmp ax, B; jne next
//! ```
//!
//! The range jumps are signed for an Integer selector and unsigned for a
//! Word, Byte or Char one. Each arm but the last ends with a jump to the
//! end of the statement.

use std::collections::HashSet;

use crate::s1b::{CaseArm, Engine, RowVerdict, STATEMENT_CAP};
use crate::s6::MInsn;
use crate::x86_ids::{X86_INS_JMP};

#[path = "retained_al.rs"]
mod retained_al;

#[cfg(all(test, not(feature = "python")))]
mod long_parameter_tests {
    use crate::model::ParamSlotMirror;
    use crate::s1b::{Engine, RowVerdict, SpanCtx};
    use crate::span_text::{structure_span, SpanOp};

    fn dispatch() -> Engine {
        // TPC 7.01: case A of 1: begin if G=0 then goto Tail;
        // [34 Inc(G)] Tail: end; 2: [34 Dec(G)]; 3: G:=5; end;
        let mut code = vec![
            0x8a, 0x46, 4, 0x3c, 1, 0x74, 3, 0xe9, 0x95, 0,
            0x83, 0x3e, 0x50, 0, 0, 0x75, 3, 0xe9, 0x88, 0,
        ];
        code.extend([0xff, 6, 0x50, 0].repeat(34));
        code.extend([0xe9, 0x9b, 0, 0x3c, 2, 0x74, 3, 0xe9, 0x8a, 0]);
        code.extend([0xff, 0x0e, 0x50, 0].repeat(34));
        code.extend([0xeb, 10, 0x3c, 3, 0x75, 6, 0xc7, 6, 0x50, 0, 5, 0]);
        let ctx = SpanCtx {
            body_end: code.len() as i64,
            slots: vec![ParamSlotMirror {
                offset: 4, size: 2, typename: "Byte".into(), capacity: None,
                is_var: false, is_link: false, is_result: false,
            }],
            ..Default::default()
        };
        Engine::new(crate::s6::disassemble_rs(&code, 0, &Default::default()), ctx, true)
    }

    #[test]
    fn boolean_slot_keeps_the_full_selector_byte() {
        let mut e = dispatch();
        e.ctx.g_plus = true;
        e.ctx.slots[0].typename = "Boolean".into();
        e.ctx.slots[0].is_var = true;
        assert_eq!(e.attempt_case(0), RowVerdict::Next);
        e.ctx.slots[0].is_var = false;
        assert_eq!(e.attempt_case(0), RowVerdict::Commit(1));
        assert_eq!(e.found.cases[&0].2, "  case Byte(A0) of");
    }

    #[test]
    fn last_arm_can_be_a_single_exit() {
        let code = b"\x3c\x05\x75\x02\xeb\x03\xff\x46\xfe";
        let ctx = SpanCtx { body_end: code.len() as i64, g_plus: true, ..Default::default() };
        let mut e = Engine::new(crate::s6::disassemble_rs(code, 0, &Default::default()), ctx, true);
        assert_eq!(e.attempt_bare_goto(2), RowVerdict::Next);
        let arm = (0, 4, 6, None, "5".into());
        e.found.cases.insert(0, (0, 6, "  case A of".into(), vec![arm], None));
        assert_eq!(e.attempt_bare_goto(2), RowVerdict::Commit(3));
        assert_eq!(e.found.gotos[&4], (9, "  Exit;".into(), 6));
    }

    #[test]
    fn byte_parameter_and_targeted_arm_exit() {
        let mut engine = dispatch();
        assert_eq!(engine.attempt_case(0), RowVerdict::Commit(1));
        let (_, end, header, arms, _) = &engine.found.cases[&0];
        assert_eq!(header, "  case A0 of");
        assert_eq!(*end, 314);
        assert_eq!(arms.iter().map(|arm| arm.3).collect::<Vec<_>>(), [Some(156), Some(302), None]);
        engine.found.gotos.insert(10, (156, "  if G = 0 then goto L009C;".into(), 20));
        assert_eq!(crate::s1b_drive::tail(&mut engine), Some(false));
        let span = structure_span(&engine.insns, &engine.found, 0, 314).unwrap();
        assert!(span.live.contains_key(&156));
        assert!(span.operations.windows(2).any(|ops| matches!(ops,
            [SpanOp::Line(label), SpanOp::Line(close)]
            if label.defines == Some(156) && close.span == Some((156, 159)))));
    }

    #[test]
    fn decline_indirect_or_wide_selector() {
        let mut engine = dispatch();
        engine.ctx.slots[0].is_var = true;
        assert_eq!(engine.attempt_case(0), RowVerdict::Next);
        engine.ctx.slots[0].is_var = false;
        engine.ctx.slots[0].typename = "Word".into();
        assert_eq!(engine.attempt_case(0), RowVerdict::Next);
    }
}

/// One label of an arm: a value or a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Label {
    Value(i64),
    Range(i64, i64),
}

/// The labels of one arm, where its body starts and where a miss goes.
struct ArmTest {
    labels: Vec<Label>,
    body: i64,
    miss: i64,
    /// Instruction count of the test.
    count: usize,
}

/// The value of `cmp ax, imm` or `cmp al, imm`.
fn compared(insn: &MInsn, byte: bool) -> Option<i64> {
    if insn.reloc {
        return None;
    }
    match (insn.raw.as_slice(), byte) {
        (&[0x3d, low, high], false) => Some(i64::from(u16::from_le_bytes([low, high]))),
        (&[0x83, 0xf8, value], false) => Some(i64::from(value as i8) & 0xffff),
        (&[0x3c, value], true) => Some(i64::from(value)),
        _ => None,
    }
}

/// A short conditional jump: its opcode and its target.
fn jump(insn: &MInsn) -> Option<(u8, i64)> {
    match insn.raw.as_slice() {
        &[opcode @ 0x70..=0x7f, _] if !insn.reloc => Some((opcode, insn.branch_target?)),
        _ => None,
    }
}

/// The test of one arm at `pos`. Ranges must use the signed jumps when
/// `signed`, the unsigned ones otherwise.
fn arm_test(v: &[MInsn], pos: usize, byte: bool, signed: bool) -> Option<ArmTest> {
    // Compare and deduplicate in the selector's domain, including ranges
    // spanning zero where the encoded lower bound exceeds the upper one.
    let bound = |insn: &MInsn| {
        compared(insn, byte).map(|x| if byte && signed { i64::from(x as i8) } else { x })
    };
    let (below, above, within) = if signed { (0x7c, 0x7f, 0x7e) } else { (0x72, 0x77, 0x76) };
    let mut labels = Vec::new();
    let mut at = pos;
    // Jumps to the body of the arm, checked once it is known.
    let mut hits = Vec::new();
    loop {
        let low = bound(v.get(at)?)?;
        let (opcode, target) = jump(v.get(at + 1)?)?;
        match opcode {
            0x74 => {
                labels.push(Label::Value(low));
                // A large arm can end a mixed list/range dispatch.
                // Its JE skips the near miss jump, not another label.
                if byte && v.get(at + 2)?.raw.first() == Some(&0xe9) {
                    let (_, _, next, body, miss) = crate::s1a::case_test(v, at as i64)?;
                    if body != target || miss - body <= 127 {
                        return None;
                    }
                    return finish(labels, hits, body, miss, next as usize - pos);
                }
                hits.push(target);
                at += 2;
            }
            0x75 => {
                labels.push(Label::Value(low));
                let body = v.get(at + 2)?.addr;
                return finish(labels, hits, body, target, at + 2 - pos);
            }
            // Long signed ranges invert both conditions around near JMPs.
            0x7d if byte && signed => {
                let [skip, upper, hit, miss, body] = v.get(at + 2..at + 7)? else { return None };
                let high = bound(upper)?;
                if target != upper.addr || low > high || jump(hit)? != (0x7e, body.addr)
                    || skip.reloc || miss.reloc || skip.raw.first() != Some(&0xe9)
                    || miss.raw.first() != Some(&0xe9) || skip.branch_target != miss.branch_target {
                    return None;
                }
                labels.push(Label::Range(low, high));
                return finish(labels, hits, body.addr, miss.branch_target?, at + 6 - pos);
            }
            _ if opcode == below => {
                let high = bound(v.get(at + 2)?)?;
                let (closing, end) = jump(v.get(at + 3)?)?;
                if low > high {
                    return None;
                }
                labels.push(Label::Range(low, high));
                if closing == above && end == target {
                    let body = v.get(at + 4)?.addr;
                    return finish(labels, hits, body, target, at + 4 - pos);
                }
                // A range before other labels skips to the next label.
                if closing != within || v.get(at + 4)?.addr != target {
                    return None;
                }
                hits.push(end);
                at += 4;
            }
            _ => return None,
        }
    }
}

fn finish(labels: Vec<Label>, hits: Vec<i64>, body: i64, miss: i64, count: usize) -> Option<ArmTest> {
    hits.iter().all(|&hit| hit == body).then_some(ArmTest { labels, body, miss, count })
}

/// The Pascal spelling of a label.
fn spell(label: Label, kind: &str) -> String {
    let value = |value: i64| match kind {
        "char" => crate::s1a::char_literal(value),
        "shortint" => (value as i8).to_string(),
        "integer" if value >= 0x8000 => (value - 0x10000).to_string(),
        _ => value.to_string(),
    };
    match label {
        Label::Value(single) => value(single),
        Label::Range(low, high) => format!("{}..{}", value(low), value(high)),
    }
}

impl Engine {
    /// G+ unit selectors that leave the result in AL/AX for the whole
    /// dispatch. The ordinary case row owns the tests and common exit.
    pub(crate) fn retained_case_selector(&self, pos: usize) -> Option<(String, String, i64)> {
        if !self.ctx.g_plus {
            return None;
        }
        let rows = self.insns.get(pos..)?;
        let load = rows.first().filter(|i| !i.reloc)?;
        match load.raw.as_slice() {
            [0x55] if rows.get(2)?.raw.first() == Some(&0x3c) => {
                let function = self.child_byte_function(pos as i64)?;
                Some((function, "byte".into(), pos as i64 + 2))
            }
            // A recovered Boolean can carry ordinal values beyond 1.
            // Cast at the dispatch without changing a public signature.
            &[0x8a, 0x46, d @ 4..=127] if rows.get(1)?.raw.first() == Some(&0x3c) => {
                let (name, slot) = crate::s1b_help::value_param(&self.ctx, i64::from(d))?;
                (slot.size == 2 && slot.typename == "Boolean")
                    .then(|| (format!("Byte({name})"), "byte".into(), pos as i64 + 1))
            }
            &[0xa0 | 0xa1, lo, hi] if matches!(rows.get(1)?.raw.first(), Some(0x3c | 0x3d | 0x83)) => {
                let offset = i64::from(u16::from_le_bytes([lo, hi]));
                let (name, kind, _) = crate::s1b_help::record_field_at(&self.ctx, offset)
                    .or_else(|| {
                        let entry = self.ctx.variables.get(&offset)?;
                        (load.raw[0] == 0xa0 && matches!(entry.1.as_str(), "byte" | "shortint"))
                            .then(|| (crate::s1b_help::var_text(&self.ctx, offset, entry), entry.1.clone(), None))
                    })?;
                match (load.raw[0], kind.as_str()) {
                    (0xa0, "byte" | "char" | "shortint") | (0xa1, "word" | "integer") =>
                        Some((name, kind, pos as i64 + 1)),
                    _ => None,
                }
            }
            [0x8b | 0xa1, ..] if rows.get(1)?.raw == [0x99] => self.remainder_selector(pos, 1),
            [0x8a | 0xa0, ..] if rows.get(1)?.raw == [0x98] && rows.get(2)?.raw == [0x99] =>
                self.remainder_selector(pos, 2),
            [0xc4, ..] | [0x8b, 0x7e, 4] | [0x26, 0x8a, ..] => self.far_case_selector(pos as i64)
                .or_else(|| Some((self.captured_selector(pos)?, "byte".into(), pos as i64 + 2))),
            _ => None,
        }
    }

    fn remainder_selector(&self, pos: usize, loads: usize) -> Option<(String, String, i64)> {
        let rows = self.insns.get(pos..pos + loads + 4)?;
        let (name, kind, _) = self.case_selector(pos)?;
        let lhs = match kind.as_str() {
            "integer" => name,
            "word" => format!("Integer({name})"),
            // CBW sign-extends AL even when the recovered slot is unsigned.
            "byte" => format!("ShortInt({name})"),
            _ => return None,
        };
        let tail = &rows[loads..];
        let &[0xb9, lo, hi] = tail[1].raw.as_slice() else { return None };
        let divisor = i16::from_le_bytes([lo, hi]);
        if divisor < 2 || tail[2].raw != [0xf7, 0xf9]
            || tail[3].raw != [0x92] || rows.iter().any(|i| i.reloc)
        {
            return None;
        }
        Some((format!("{lhs} mod {divisor}"), "integer".into(), (pos + rows.len()) as i64))
    }

    /// The selector of a case at `pos`: its text and kind, and whether
    /// TPC compares it in `al`.
    fn case_selector(&self, pos: usize) -> Option<(String, String, bool)> {
        let load = self.insns.get(pos)?;
        if load.reloc {
            return None;
        }
        let (text, kind) = match load.raw.as_slice() {
            &[0xa1, low, high] | &[0xa0, low, high] => {
                let offset = i64::from(u16::from_le_bytes([low, high]));
                let entry = self.ctx.variables.get(&offset)?;
                (crate::s1b_help::var_text(&self.ctx, offset, entry), entry.1.clone())
            }
            &[0x8a, 0x86, lo, hi] if !self.ctx.compose && self.ctx.g_plus => {
                let depth = i64::from(i16::from_le_bytes([lo, hi]));
                if depth >= -128 {
                    return None;
                }
                self.ctx.frame_locals.get(&-depth)?.clone()
            }
            [0x8b | 0x8a, 0x46, displacement] => {
                let depth = i64::from(*displacement as i8);
                if depth > 0 {
                    let (name, slot) = crate::s1b_help::value_param(&self.ctx, depth)?;
                    (name, slot.typename.to_lowercase())
                } else {
                    self.ctx.frame_locals.get(&-depth)?.clone()
                }
            }
            _ => return None,
        };
        let byte = matches!(load.raw[0], 0xa0 | 0x8a);
        let fits = if byte { matches!(kind.as_str(), "byte" | "char") } else { matches!(kind.as_str(), "word" | "integer") };
        fits.then_some((text, kind, byte))
    }

    /// Commit range/list cases and grid selectors requiring an alias.
    pub fn attempt_case_ranges(&mut self, pos: i64) -> RowVerdict {
        self.commit_case_ranges(pos as usize).map_or(RowVerdict::Next, |stop| RowVerdict::Commit(stop as i64))
    }

    fn commit_case_ranges(&mut self, pos: usize) -> Option<usize> {
        let unit = !self.ctx.compose;
        if unit && !self.ctx.g_plus {
            return None;
        }
        let matrix = self.matrix_selector(pos);
        let mut grid = if unit && matrix.is_none() { self.lookup_case_selector(pos) } else { None };
        let lookup = grid.is_some();
        if unit && matrix.is_none() && !lookup {
            grid = self.grid_case_selector(pos);
        }
        // The ordinary singleton case row cannot install the grid alias.
        // Keep the same common-exit and AL liveness checks as for lists.
        let grid_selector = grid.is_some();
        // A shifted three-byte row also keeps AL across singleton misses
        // into an unsigned range. Leave singleton-only chains to attempt_case.
        if unit && matrix.is_none() && grid.is_none() {
            if let Some((text, name, view)) = self.shifted_triple(pos as i64) {
                grid = Some((text, pos + 8, (name, view)));
            }
        }
        let mut cell_keys = None;
        if unit && matrix.is_none() && grid.is_none() {
            if let Some(cell) = self.cell_matrix(pos as i64, 0x8a) {
                grid = Some((cell.text, cell.stop as usize, cell.view));
                cell_keys = Some(cell.keys);
            }
        }
        let v = &self.insns;
        // A var Byte may index its own three-byte rows. Require a signed
        // range in the first test before casting the selected byte.
        let mut signed_row = false;
        let mut prefix = None;
        if unit && matrix.is_none() && grid.is_none() && v.get(pos)?.raw == [0x8b, 0x7e, 4] {
            if let Some((text, test_at, view, inc)) = self.triple_case_selector(pos) {
                let test = arm_test(v, test_at, true, true)?;
                if !test.labels.iter().any(|label| matches!(label, Label::Range(..))) {
                    return None;
                }
                grid = Some((text, test_at, view));
                prefix = inc;
                signed_row = true;
            }
        }
        let global = unit && matches!(v.get(pos)?.raw.as_slice(), [0xa0, _, _]);
        // A parameterless child can supply AL for a list of labels.
        // The static link and call must both belong to the selector.
        let child = unit && v[pos].raw == [0x55];
        let captured = if unit && matrix.is_none() && grid.is_none()
            && v.get(pos + 3).is_some_and(|i| i.raw.first() == Some(&0x7c))
        {
            self.captured_selector(pos)
        } else { None };
        let mut nested_end = None;
        let mut long_local = false;
        let mut local_singleton = false;
        let (mut text, mut kind, byte) = if let Some((element, _)) = &matrix {
            (format!("ShortInt({element})"), "shortint".into(), true)
        } else if let Some((element, _, _)) = &grid {
            (element.clone(), if signed_row { "shortint" } else { "byte" }.into(), true)
        } else if let Some(name) = &captured {
            (format!("ShortInt({name})"), "shortint".into(), true)
        } else if child {
            (self.child_byte_function(pos as i64)?, "byte".into(), true)
        } else if global {
            // Unsigned range branches determine the selector's type even
            // when the recovered DS declaration is signed.
            let (name, kind, _) = self.retained_case_selector(pos)?;
            let text = match kind.as_str() {
                "byte" => name,
                "shortint" => format!("Byte({name})"),
                _ => return None,
            };
            (text, "byte".into(), true)
        } else if self.ctx.g_plus && v.get(pos)?.raw.starts_with(&[0x8a, 0x86]) {
            // TPC folds the first character into the BP displacement.
            let depth = self.frame_disp(pos as i64, 0x8a, 0)?;
            if depth <= 128 || v[pos].reloc { return None; }
            if self.ctx.frame_locals.contains_key(&depth) {
                if self.frame_string(depth + 1).is_some() { return None; }
                self.case_selector(pos)?
            } else {
                let (space, name) = self.frame_string(depth + 1)?;
                if space != "local" { return None; }
                (format!("{name}[1]"), "char".into(), true)
            }
        } else { self.case_selector(pos)? };
        if unit && matrix.is_none() && grid.is_none() && captured.is_none()
            && !global && !child && !v[pos].raw.starts_with(&[0x8a, 0x86]) {
            if kind != "byte" || !matches!(v[pos].raw.as_slice(), [0x8a, 0x46, 1..=255]) {
                return None;
            }
            // TPC can end the last arm with a single nested range.
            // Both bounds then miss directly to the enclosing case exit.
            let shared_exit = |signed| {
                let miss = arm_test(v, pos + 1, true, signed)?.miss;
                self.found.cases.values().any(|(_, end, _, arms, _)|
                    *end == miss && arms.last().is_some_and(|arm|
                        arm.1 <= v[pos].addr && arm.2 == miss && arm.3.is_none()))
                    .then_some(miss)
            };
            match v.get(pos + 2)?.raw.first()? {
                0x74 if v[pos + 2].raw == [0x74, 3] => {
                    // A long singleton can precede a list arm. Keep AL
                    // live through the miss instead of closing the case
                    // after the singleton in frame_byte_case.
                    long_local = true;
                }
                // A short local can start with ordinary singleton arms.
                // AL survives each miss into a final unsigned range list.
                0x75 => local_singleton = true,
                0x7c => {
                    text = format!("ShortInt({text})");
                    kind = "shortint".into();
                    if v[pos].raw[2] >= 128 {
                        nested_end = shared_exit(true);
                    }
                }
                0x72 if v[pos].raw[2] >= 128 => {
                    nested_end = Some(shared_exit(false)?);
                }
                _ => return None,
            }
        }
        let signed = matches!(kind.as_str(), "integer" | "shortint");
        let index = |addr: i64| self.by_addr.get(&addr).map(|&at| at as usize);
        let span_end = v.last()?.end();
        let mut arms: Vec<CaseArm> = Vec::new();
        let first_test = match &grid {
            Some((_, test, _)) => *test,
            None if matrix.is_some() => pos + 18,
            None if captured.is_some() || child => pos + 2,
            None => pos + 1,
        };
        let mut claim: Vec<_> = (pos..first_test).collect();
        let mut end: Option<i64> = None;
        let mut else_addr = None;
        let mut seen = HashSet::new();
        let mut cur = first_test;
        let mut ranged = false;
        let mut has_range = false;
        loop {
            let test = arm_test(v, cur, byte, signed)?;
            if (global || child || nested_end.is_some()) && test.miss <= test.body {
                return None;
            }
            for label in &test.labels {
                let (low, high) = match *label { Label::Value(x) => (x, x), Label::Range(a, b) => (a, b) };
                if unit && signed && high > 127 || high - low > 4096 || !(low..=high).all(|value| seen.insert(value)) {
                    return None;
                }
            }
            has_range |= test.labels.iter().any(|label| matches!(label, Label::Range(..)));
            ranged |= test.labels.len() > 1 || has_range;
            let test_addr = v[cur].addr;
            let label = test.labels.iter().map(|&label| spell(label, &kind)).collect::<Vec<_>>().join(", ");
            claim.extend(cur..cur + test.count);
            let target = test.miss;
            let target_at = index(target);
            let follows = end.is_none_or(|end| target < end)
                && target_at.is_some_and(|at| arm_test(v, at, byte, signed).is_some());
            if local_singleton && !follows && (end != Some(target)
                || !matches!(test.labels.last(), Some(Label::Range(..))))
            {
                return None;
            }
            // The exit jump of the body, just before the next test or the else.
            let exit = target_at.and_then(|at| at.checked_sub(1)).map(|at| &v[at])
                .filter(|insn| insn.addr >= test.body && insn.id == X86_INS_JMP && !insn.reloc
                    && matches!(insn.raw.first(), Some(0xeb | 0xe9)));
            if follows {
                let exit = exit?;
                let out = exit.branch_target.filter(|&out| out > target)?;
                if end.is_some_and(|end| end != out) {
                    return None;
                }
                end = Some(out);
                claim.push(index(exit.addr)?);
                arms.push((test_addr, test.body, exit.addr, Some(exit.addr), label));
                cur = target_at?;
                continue;
            }
            if end == Some(target) {
                arms.push((test_addr, test.body, target, None, label));
                break;
            }
            if let Some(exit) = exit.filter(|exit| {
                exit.branch_target.is_some_and(|out| out > target && end.is_none_or(|end| end == out))
            }) {
                end = exit.branch_target;
                else_addr = Some(target);
                claim.push(index(exit.addr)?);
                arms.push((test_addr, test.body, exit.addr, Some(exit.addr), label));
                break;
            }
            if end.is_none() {
                end = Some(target);
                arms.push((test_addr, test.body, target, None, label));
                break;
            }
            return None;
        }
        let end = end?;
        if (global || nested_end.is_some()) && !has_range
            || nested_end.is_some_and(|miss| end != miss || arms.len() != 1) {
            return None;
        }
        if long_local && (has_range || else_addr.is_none()) {
            return None;
        }
        if (grid.is_some() || long_local || child) && !self.valid_al_dispatch(pos as i64, &arms,
            &claim.iter().map(|&at| at as i64).collect()) {
            return None;
        }
        if unit && (arms.len() < 2 && nested_end.is_none() || claim.iter().any(|&at| self.ctx.unlifted_sites.contains(&v[at].addr))
            || claim.iter().any(|&at| self.jumpers.get(&v[at].addr).is_some_and(|sources| {
                at != pos && sources.iter().any(|&addr| {
                    // A nested case may converge on its enclosing arm's
                    // exit jump. It may never enter another arm's test.
                    !arms.iter().any(|arm| arm.3 == Some(v[at].addr) && (arm.1..arm.2).contains(&addr))
                        && index(addr).is_none_or(|i| !claim.contains(&i))
                })
            }))) {
            return None;
        }
        // A long singleton miss already passed case_test's JE +3 and
        // displacement > 127 checks. TPC keeps E9 even in the extra
        // 16-byte margin used by shortenable_jump for BASM.
        let shortenable = |&at: &usize| {
            let ins = &v[at];
            crate::s1a::shortenable_jump(ins) && !(lookup && at > pos && v[at - 1].raw == [0x74, 3]
                && ins.branch_target.is_some_and(|to| to - ins.end() > 127))
        };
        if !ranged && (!grid_selector || else_addr.is_some() || claim.iter().any(shortenable))
        {
            return None;
        }
        if end > self.ctx.body_end || index(end).is_none() && end != span_end {
            return None;
        }
        // No jump from outside may enter the statement, except at its start.
        let start = v[pos].addr;
        let end_at = index(end).unwrap_or(v.len());
        for at in pos + 1..end_at {
            if let Some(origins) = self.jumpers.get(&v[at].addr) {
                if origins.iter().any(|&origin| (origin < start || origin >= end)
                    && self.by_addr.get(&origin).is_none_or(|&at| !self.consumed.contains(&at)))
                {
                    return None;
                }
            }
        }
        if claim.iter().any(|&at| self.consumed.contains(&(at as i64))) {
            return None;
        }
        let header = format!("  case {text} of");
        if header.lines().any(|line| line.len() > STATEMENT_CAP)
            || arms.iter().any(|arm| arm.4.len() + 12 > STATEMENT_CAP) {
            return None;
        }
        self.consumed.extend(claim.iter().map(|&at| at as i64));
        if let Some((_, key)) = matrix { self.found.array_refs.insert(key); }
        if let Some(keys) = cell_keys { self.found.array_refs.extend(keys); }
        if let Some((_, _, (name, view))) = grid { self.ctx.index_views.insert(name, view); }
        let first = v[first_test].addr;
        if unit && kind == "shortint" && self.ctx.funct.as_deref() == Some("Boolean") {
            for arm in &arms {
                if let Some((at, stop, line)) = self.byte_result_arm(arm) {
                    self.commit_flat(at, stop, line);
                }
            }
        }
        let case_start = if let Some((at, line)) = prefix {
            self.commit_flat(pos as i64, at as i64, line);
            self.insns[at].addr
        } else { start };
        self.found.cases.insert(case_start, (first, end, header, arms, else_addr));
        Some(first_test)
    }

    // A Boolean declaration may carry the full AL value. Preserve the byte
    // with an explicit cast rather than testing it for nonzero.
    fn byte_result_arm(&self, arm: &CaseArm) -> Option<(i64, i64, String)> {
        let at = *self.by_addr.get(&arm.1)?;
        let name = self.unit_result_name(at, "Boolean")?;
        let (source, store) = match self.insns[at as usize].raw.as_slice() {
            &[0x8a, 0x46, disp @ 1..=127] => {
                let (arg, slot) = crate::s1b_help::value_param(&self.ctx, i64::from(disp))?;
                if slot.typename != "Byte" { return None; }
                (arg, at + 1)
            }
            _ => {
                let leaf = self.far_leaf(at)?;
                if leaf.base.start != at || !leaf.base.is_var || leaf.base.typename != "Byte"
                    || leaf.width != 1 || leaf.reg != 0 || leaf.index.is_some()
                    || !(1..=32767).contains(&leaf.disp) { return None; }
                (format!("PChar(@{})[{}]", leaf.base.name, leaf.disp), leaf.end)
            }
        };
        let last = self.insns.get(store as usize)?;
        if last.raw != [0x88, 0x46, 0xff] || last.end() != arm.2
            || self.ctx.frame_locals.contains_key(&1)
            || self.take(at, arm.2 - arm.1)? != store + 1
            || self.insns[at as usize..=store as usize].iter().any(|i|
                i.reloc || self.ctx.unlifted_sites.contains(&i.addr) || self.jumpers.contains_key(&i.addr))
        { return None; }
        let line = format!("  {name} := Boolean({source});");
        (line.len() <= STATEMENT_CAP).then_some((at, store + 1, line))
    }
}

#[cfg(all(test, not(feature = "python")))]
mod native_tests {
    use super::*;

    #[test]
    fn signed_byte_remainder_dispatches_on_ax() {
        let bytes = [
            0x8a, 0x46, 4, 0x98, 0x99, 0xb9, 5, 0, 0xf7, 0xf9, 0x92,
            0x3d, 1, 0, 0x75, 3, 0x90, 0xeb, 6,
            0x3d, 0, 0, 0x75, 1, 0x90, 0x90,
        ];
        let ctx = crate::s1b::SpanCtx {
            g_plus: true, body_end: bytes.len() as i64,
            slots: vec![crate::model::ParamSlotMirror {
                offset: 4, size: 2, typename: "Byte".into(), capacity: None,
                is_var: false, is_link: false, is_result: false,
            }],
            ..Default::default()
        };
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        e.insns[1].reloc = true;
        assert!(e.retained_case_selector(0).is_none());
        e.insns[1].reloc = false;
        e.insns[5].raw[0] = 0x90;
        assert!(e.retained_case_selector(0).is_none());
        e.insns[5].raw[0] = 0x92;
        assert!(matches!(e.attempt_case(0), RowVerdict::Commit(6)));
        assert_eq!(e.found.cases[&0].2, "  case ShortInt(A0) mod 5 of");
        assert_eq!(e.found.cases[&0].3.len(), 2);
    }

    #[test]
    fn long_local_singleton_then_list_and_else() {
        let mut bytes = vec![0x8a, 0x46, 0xff, 0x3c, 1, 0x74, 3, 0xe9, 131, 0];
        bytes.extend([0x90; 128]);
        bytes.extend([0xe9, 14, 1, 0x3c, 4, 0x74, 7, 0x3c, 9, 0x74, 3, 0xe9, 131, 0]);
        bytes.extend([0x90; 128]);
        bytes.extend([0xe9, 128, 0]);
        bytes.extend([0x90; 128]);
        let mut ctx = crate::s1b::SpanCtx {
            g_plus: true, body_end: bytes.len() as i64, ..Default::default()
        };
        ctx.frame_locals.insert(1, ("I".into(), "byte".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        e.jumpers.entry(141).or_default().push(10);
        assert_eq!(e.commit_case_ranges(0), None);
        assert!(e.consumed.is_empty());
        e.jumpers.get_mut(&141).unwrap().pop();
        assert_eq!(e.commit_case_ranges(0), Some(1));
        let (_, end, header, arms, fallback) = &e.found.cases[&0];
        assert_eq!(header, "  case I of");
        assert_eq!((*end, *fallback), (411, Some(283)));
        assert_eq!(arms[1].4, "4, 9");
        assert_eq!(e.consumed.len(), 11);
    }

    #[test]
    fn signed_byte_parameter_range_crosses_zero() {
        let bytes = [
            0x8a, 0x46, 4, 0x3c, 0xf6, 0x7c, 7, 0x3c, 10, 0x7f, 3,
            0x90, 0xeb, 5, 0x3c, 11, 0x75, 1, 0x90, 0x90,
        ];
        let ctx = crate::s1b::SpanCtx {
            g_plus: true, body_end: bytes.len() as i64,
            slots: vec![crate::model::ParamSlotMirror {
                offset: 4, size: 2, typename: "Byte".into(), capacity: None,
                is_var: false, is_link: false, is_result: false,
            }],
            ..Default::default()
        };
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        e.insns[7].raw[1] = 0xff;
        assert_eq!(e.commit_case_ranges(0), None);
        e.insns[7].raw[1] = 11;
        assert_eq!(e.commit_case_ranges(0), Some(1));
        assert_eq!(e.found.cases[&0].2, "  case ShortInt(A0) of");
        assert_eq!(e.found.cases[&0].3[0].4, "-10..10");
    }

    fn nested_local_range(low: u8, below: u8, high: u8, above: u8) -> Engine {
        let bytes = [
            0xa0, 0, 0, 0x3c, 1, 0x75, 3, 0x90, 0xeb, 21,
            0x3c, 5, 0x72, 17, 0x3c, 8, 0x77, 13, 0x90,
            0x8a, 0x46, 0xfe, 0x3c, low, below, 5, 0x3c, high, above, 1, 0x90, 0x90,
        ];
        let mut ctx = crate::s1b::SpanCtx {
            g_plus: true, body_end: bytes.len() as i64, ..Default::default()
        };
        ctx.variables.insert(0, ("B".into(), "shortint".into()));
        ctx.frame_locals.insert(2, ("I".into(), "byte".into()));
        Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false)
    }

    #[test]
    fn unsigned_global_and_nested_local_ranges_share_exit() {
        let mut e = nested_local_range(128, 0x72, 200, 0x77);
        assert_eq!(e.commit_case_ranges(10), None);
        e.insns[8].branch_target = Some(30);
        assert_eq!(e.commit_case_ranges(0), None);
        assert!(e.consumed.is_empty());
        e.insns[8].branch_target = Some(31);
        assert_eq!(e.commit_case_ranges(0), Some(1));
        assert_eq!(e.found.cases[&0].2, "  case Byte(B) of");
        assert_eq!(e.found.cases[&0].3[1].4, "5..8");
        assert_eq!(e.commit_case_ranges(10), Some(11));
        assert_eq!(e.found.cases[&19].3[0].4, "128..200");
        assert!([3, 9, 15].iter().all(|i| !e.consumed.contains(i)));
    }

    #[test]
    fn signed_nested_range_needs_the_enclosing_exit() {
        let mut e = nested_local_range(0xfc, 0x7c, 7, 0x7f);
        assert_eq!(e.commit_case_ranges(10), None);
        assert_eq!(e.commit_case_ranges(0), Some(1));
        e.insns[12].branch_target = Some(30);
        assert_eq!(e.commit_case_ranges(10), None);
        e.insns[12].branch_target = Some(31);
        assert_eq!(e.commit_case_ranges(10), Some(11));
        assert_eq!(e.found.cases[&19].2, "  case ShortInt(I) of");
        assert_eq!(e.found.cases[&19].3[0].4, "-4..7");
        assert!(!e.consumed.contains(&15));
    }

    #[test]
    fn first_character_range_and_list_share_the_selector() {
        // TPC 7.0 G+: case S[1] of 'A'..'E': ...; 'X', 'Y': ...; end.
        let bytes = [0x8a, 0x86, 1, 0xff,
            0x3c, 65, 0x72, 7, 0x3c, 69, 0x77, 3, 0x90, 0xeb, 9,
            0x3c, 88, 0x74, 4, 0x3c, 89, 0x75, 1, 0x90, 0x90];
        let mut ctx = crate::s1b::SpanCtx {
            g_plus: true, body_end: bytes.len() as i64, ..Default::default()
        };
        ctx.frame_locals.insert(256, ("S".into(), "string".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        e.ctx.frame_locals.insert(255, ("C".into(), "byte".into()));
        assert_eq!(e.commit_case_ranges(0), None);
        e.ctx.frame_locals.swap_remove(&255);
        e.insns[0].reloc = true;
        assert_eq!(e.commit_case_ranges(0), None);
        e.insns[0].reloc = false;
        assert_eq!(e.commit_case_ranges(0), Some(1));
        let (_, end, header, arms, _) = &e.found.cases[&0];
        assert_eq!(header, "  case S[1] of");
        assert_eq!(*end, 24);
        assert_eq!(arms[0].4, "'A'..'E'");
        assert_eq!(arms[1].4, "'X', 'Y'");
        assert!(!e.consumed.contains(&5) && !e.consumed.contains(&11));
    }

    #[test]
    fn deep_byte_list_range_and_long_nested_dispatch() {
        let mut bytes = vec![
            0x8a, 0x86, 0, 0xff,
            0x3c, 1, 0x74, 4, 0x3c, 2, 0x75, 4, 0x90, 0xe9, 158, 0,
            0x3c, 3, 0x72, 8, 0x3c, 4, 0x77, 4, 0x90, 0xe9, 146, 0,
            0x3c, 5, 0x74, 3, 0xe9, 139, 0,
            0xa0, 8, 0, 0x3c, 9, 0x75, 5, 0x74, 1, 0x90, 0xeb, 127,
            0x3c, 255, 0x75, 123,
        ];
        bytes.extend([0x90; 123]);
        let mut ctx = crate::s1b::SpanCtx {
            g_plus: true, body_end: bytes.len() as i64, ..Default::default()
        };
        ctx.frame_locals.insert(256, ("I".into(), "byte".into()));
        ctx.variables.insert(8, ("B".into(), "shortint".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        assert_eq!(e.commit_case_ranges(0), Some(1));
        let outer = &e.found.cases[&0];
        assert_eq!(outer.2, "  case I of");
        assert_eq!(outer.3[0].4, "1, 2");
        assert_eq!(outer.3[1].4, "3..4");
        let nested = outer.3[2].1;
        let at = e.by_addr[&nested];
        // The first nested arm may reach its own exit, but an entry
        // from the second arm must still reject the dispatch.
        e.jumpers.entry(45).or_default().push(51);
        assert_eq!(e.attempt_case(at), RowVerdict::Next);
        e.jumpers.get_mut(&45).unwrap().pop();
        assert_eq!(e.attempt_case(at), RowVerdict::Commit(at + 1));
        assert_eq!(e.found.cases[&nested].3[1].4, "-1");
    }

    #[test]
    fn signed_long_range_requires_a_shared_miss() {
        let bytes = [0x3c, 0, 0x74, 14, 0x3c, 11, 0x7d, 3, 0xe9, 0xfe, 0,
            0x3c, 14, 0x7e, 3, 0xe9, 0xf7, 0, 0x90];
        let mut v = crate::s6::disassemble_rs(&bytes, 0, &Default::default());
        let test = arm_test(&v, 0, true, true).unwrap();
        assert_eq!(test.labels, [Label::Value(0), Label::Range(11, 14)]);
        assert_eq!((test.body, test.miss), (18, 265));
        assert!(arm_test(&v, 0, true, false).is_none());
        v[7].branch_target = Some(264);
        assert!(arm_test(&v, 0, true, true).is_none());
    }

    #[test]
    fn short_local_singleton_then_unsigned_ranges() {
        let bytes = [0x8a, 0x46, 0xfe,
            0x3c, 1, 0x75, 5, 0x74, 1, 0x90, 0xeb, 17,
            0x3c, 20, 0x72, 4, 0x3c, 23, 0x76, 8,
            0x3c, 5, 0x72, 5, 0x3c, 8, 0x77, 1, 0x90, 0x90];
        let mut ctx = crate::s1b::SpanCtx {
            g_plus: true, body_end: bytes.len() as i64, ..Default::default()
        };
        ctx.frame_locals.insert(2, ("Key".into(), "byte".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        // The arm may converge on its exit, but cannot enter the range tests.
        e.jumpers.entry(10).or_default().push(7);
        e.jumpers.entry(20).or_default().push(9);
        assert_eq!(e.commit_case_ranges(0), None);
        e.jumpers.get_mut(&20).unwrap().pop();
        assert_eq!(e.commit_case_ranges(0), Some(1));
        let case = &e.found.cases[&0];
        assert_eq!(case.3[1].4, "20..23, 5..8");
        assert_eq!((case.1, case.4), (29, None));
    }

    #[test]
    fn deep_byte_case_ends_in_unsigned_range_list() {
        let bytes = [0x8a, 0x86, 0x38, 0xff,
            0x3c, 1, 0x75, 3, 0x90, 0xeb, 17,
            0x3c, 20, 0x72, 4, 0x3c, 23, 0x76, 8,
            0x3c, 5, 0x72, 5, 0x3c, 8, 0x77, 1, 0x90, 0x90];
        let mut ctx = crate::s1b::SpanCtx {
            g_plus: true, body_end: bytes.len() as i64, ..Default::default()
        };
        ctx.frame_locals.insert(200, ("Key".into(), "byte".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        e.jumpers.entry(19).or_default().push(8);
        assert_eq!(e.commit_case_ranges(0), None);
        e.jumpers.get_mut(&19).unwrap().pop();
        assert_eq!(e.commit_case_ranges(0), Some(1));
        let case = &e.found.cases[&0];
        assert_eq!(case.2, "  case Key of");
        assert_eq!(case.3[1].4, "20..23, 5..8");
        assert_eq!((case.1, case.4), (28, None));
        assert!(!e.consumed.contains(&3) && !e.consumed.contains(&13));
    }

    #[test]
    fn signed_byte_ranges_leave_arm_bodies_available() {
        let bytes = [0x8a, 0x46, 0xfe,
            0x3c, 0, 0x7c, 7, 0x3c, 2, 0x7f, 3, 0x90, 0xeb, 9,
            0x3c, 3, 0x7c, 5, 0x3c, 10, 0x7f, 1, 0x90, 0x90];
        let mut ctx = crate::s1b::SpanCtx {
            g_plus: true, body_end: bytes.len() as i64, ..Default::default()
        };
        ctx.frame_locals.insert(2, ("I".into(), "byte".into()));
        let mut e = Engine::new(crate::s6::disassemble_rs(&bytes, 0, &Default::default()), ctx, false);
        e.jumpers.entry(14).or_default().push(11);
        assert_eq!(e.commit_case_ranges(0), None);
        e.jumpers.get_mut(&14).unwrap().pop();
        assert_eq!(e.commit_case_ranges(0), Some(1));
        assert_eq!(e.found.cases[&0].2, "  case ShortInt(I) of");
        assert!(!e.consumed.contains(&5) && !e.consumed.contains(&11));
    }

    #[test]
    fn integer_arms_with_ranges_and_lists() {
        // The tests of CI and CL.
        let bytes = [
            0x3d, 0x01, 0x00, 0x75, 0x08, 0xc7, 0x06, 0x52, 0x00, 0x01, 0x00, 0xeb, 0x1d,
            0x3d, 0x02, 0x00, 0x7c, 0x05, 0x3d, 0x05, 0x00, 0x7e, 0x05, 0x3d, 0x08, 0x00, 0x75, 0x08,
            0xc7, 0x06, 0x52, 0x00, 0x02, 0x00, 0xeb, 0x06, 0xc7, 0x06, 0x52, 0x00, 0x04, 0x00,
        ];
        let v = crate::s6::disassemble_rs(&bytes, 0x12, &Default::default());
        let first = arm_test(&v, 0, false, true).unwrap();
        assert_eq!(first.labels, [Label::Value(1)]);
        let second = arm_test(&v, 4, false, true).unwrap();
        assert_eq!(second.labels, [Label::Range(2, 5), Label::Value(8)]);
        assert_eq!(second.count, 6);
        assert_eq!(second.body, 0x2e);
        assert_eq!(spell(Label::Range(2, 5), "integer"), "2..5");
        assert!(arm_test(&v, 4, false, false).is_none());
    }
}
